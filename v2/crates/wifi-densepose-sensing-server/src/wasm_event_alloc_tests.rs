//! Spec for the WASM-output UDP parser allocation bound.
//!
//! These tests fail while `parse_wasm_output` (and the same parser in
//! `csi.rs`) reserves a `Vec` from the declared event count before it
//! checks that the datagram contains those events. A passing fix drops
//! the packet when the declared count does not fit in the bytes that
//! remain, and it does not allocate that count first.

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use super::*;

/// Largest single heap request the parser may make while rejecting a
/// datagram whose declared event count does not fit. A `u16::MAX` reserve
/// of `WasmEvent` is about half a megabyte and must not pass.
const MAX_REJECT_ALLOC: usize = 1024;

const WASM_MAGIC: u32 = 0xC511_0004;

struct AllocProbe;

static PROBE_ENABLED: AtomicBool = AtomicBool::new(false);
static PROBE_OWNER: AtomicU64 = AtomicU64::new(0);
static PROBE_MAX_ALLOC: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static WASM_EVENT_ALLOC_PROBE: AllocProbe = AllocProbe;

extern "C" {
    fn pthread_self() -> u64;
}

fn note_alloc(size: usize) {
    if size == 0 || !PROBE_ENABLED.load(Ordering::Relaxed) {
        return;
    }
    let owner = PROBE_OWNER.load(Ordering::Relaxed);
    if owner == 0 {
        return;
    }
    let tid = unsafe { pthread_self() };
    if tid != owner {
        return;
    }
    PROBE_MAX_ALLOC.fetch_max(size, Ordering::Relaxed);
}

unsafe impl GlobalAlloc for AllocProbe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            note_alloc(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc_zeroed(layout);
        if !ptr.is_null() {
            note_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = System.realloc(ptr, layout, new_size);
        if !new_ptr.is_null() {
            note_alloc(new_size);
        }
        new_ptr
    }
}

fn measure_max_alloc<R>(f: impl FnOnce() -> R) -> (R, usize) {
    let owner = unsafe { pthread_self() };
    PROBE_MAX_ALLOC.store(0, Ordering::SeqCst);
    PROBE_OWNER.store(owner, Ordering::SeqCst);
    PROBE_ENABLED.store(true, Ordering::SeqCst);
    let result = f();
    PROBE_ENABLED.store(false, Ordering::SeqCst);
    PROBE_OWNER.store(0, Ordering::SeqCst);
    let peak = PROBE_MAX_ALLOC.load(Ordering::SeqCst);
    (result, peak)
}

fn wasm_datagram(event_count: u16, body: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + body.len());
    buf.extend_from_slice(&WASM_MAGIC.to_le_bytes());
    buf.push(7); // node id
    buf.push(1); // module id
    buf.extend_from_slice(&event_count.to_le_bytes());
    buf.extend_from_slice(body);
    buf
}

fn one_event(event_type: u8, value: f32) -> [u8; 5] {
    let mut body = [0u8; 5];
    body[0] = event_type;
    body[1..5].copy_from_slice(&value.to_le_bytes());
    body
}

fn assert_rejected(what: &str, parsed_is_none: bool, peak: usize) {
    assert!(
        parsed_is_none && peak <= MAX_REJECT_ALLOC,
        "{what}: dropped={parsed_is_none}, largest single allocation was {peak} bytes (limit {MAX_REJECT_ALLOC}). A declared event count that does not fit must be dropped without reserving it"
    );
}

/// Bytes the UDP receiver would hand the parser: recv into a 2048-byte
/// buffer, then the same vitals-then-wasm order as `udp_receiver_task`.
fn recv_attack_datagram(datagram: &[u8]) -> Vec<u8> {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind loopback udp");
    let port = sock.local_addr().expect("local addr").port();
    sock.send_to(datagram, ("127.0.0.1", port))
        .expect("send datagram");
    sock.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    let mut buf = [0u8; 2048];
    let (len, _src) = sock.recv_from(&mut buf).expect("recv datagram");
    buf[..len].to_vec()
}

#[test]
fn udp_receiver_bytes_with_event_count_65535_are_dropped_without_half_meg_reserve() {
    // 8-byte datagram: magic, node, module, event_count = 65535, empty body.
    let sent = wasm_datagram(u16::MAX, &[]);
    assert_eq!(sent.len(), 8);
    let received = recv_attack_datagram(&sent);
    assert_eq!(received, sent);

    // The receiver tries the fixed-size vitals packet first. This datagram
    // is not one, so it falls through to the WASM parser.
    assert!(parse_esp32_vitals(&received).is_none());

    let (parsed, peak) = measure_max_alloc(|| parse_wasm_output(&received));
    assert_rejected("udp wasm parser", parsed.is_none(), peak);
}

#[test]
fn partial_body_with_declared_count_65535_is_dropped_without_large_reserve() {
    // One real event on the wire, but the header claims 65535.
    let sent = wasm_datagram(u16::MAX, &one_event(3, 1.5));
    let received = recv_attack_datagram(&sent);
    assert!(parse_esp32_vitals(&received).is_none());

    let (parsed, peak) = measure_max_alloc(|| parse_wasm_output(&received));
    assert_rejected("partial wasm body", parsed.is_none(), peak);
}

#[test]
fn truncated_2048_byte_datagram_claiming_65535_events_is_dropped() {
    // The receiver's buffer is 2048 bytes. A longer datagram is truncated,
    // so a hostile count in the header must still not be reserved.
    let mut body = vec![0u8; 2048 - 8];
    body[..5].copy_from_slice(&one_event(1, 2.0));
    let sent = wasm_datagram(u16::MAX, &body);
    assert_eq!(sent.len(), 2048);
    let received = recv_attack_datagram(&sent);
    assert_eq!(received.len(), 2048);

    let (parsed, peak) = measure_max_alloc(|| parse_wasm_output(&received));
    assert_rejected("truncated 2048-byte wasm datagram", parsed.is_none(), peak);
}

#[test]
fn small_mismatch_is_dropped_even_when_the_reserve_would_be_tiny() {
    // Count says 3 events (15 bytes) but only one event is present.
    // Rejecting only the u16::MAX case would leave this path accepting a
    // short body after trusting the header.
    let sent = wasm_datagram(3, &one_event(9, -4.0));
    let (parsed, peak) = measure_max_alloc(|| parse_wasm_output(&sent));
    assert_rejected("count 3 with one event", parsed.is_none(), peak);
}

#[test]
fn burst_of_oversized_datagrams_does_not_keep_a_reservation_per_packet() {
    let sent = wasm_datagram(u16::MAX, &[]);
    let mut held = Vec::new();
    let mut reserved_events = 0usize;
    let mut worst_peak = 0usize;
    for _ in 0..8 {
        let (parsed, peak) = measure_max_alloc(|| parse_wasm_output(&sent));
        worst_peak = worst_peak.max(peak);
        if let Some(pkt) = parsed {
            reserved_events += pkt.events.capacity();
            held.push(pkt);
        }
    }
    assert!(
        held.is_empty(),
        "burst retained {} packets reserving {reserved_events} events",
        held.len()
    );
    assert!(
        worst_peak <= MAX_REJECT_ALLOC,
        "burst reserved {worst_peak} bytes in one allocation"
    );
}

#[test]
fn event_count_that_fits_the_body_is_parsed() {
    let body = {
        let mut b = Vec::new();
        b.extend_from_slice(&one_event(4, 12.5));
        b.extend_from_slice(&one_event(5, -0.25));
        b
    };
    let sent = wasm_datagram(2, &body);
    let (parsed, peak) = measure_max_alloc(|| parse_wasm_output(&sent));
    let parsed = parsed.expect("a datagram whose event count fits must be accepted");
    assert_eq!(parsed.node_id, 7);
    assert_eq!(parsed.module_id, 1);
    assert_eq!(parsed.events.len(), 2);
    assert_eq!(parsed.events[0].event_type, 4);
    assert!((parsed.events[0].value - 12.5).abs() < f32::EPSILON);
    assert_eq!(parsed.events[1].event_type, 5);
    assert!((parsed.events[1].value - (-0.25)).abs() < f32::EPSILON);
    let reserved = parsed.events.capacity() * std::mem::size_of_val(&parsed.events[0]);
    assert!(
        reserved <= 2 * std::mem::size_of_val(&parsed.events[0]) + 64,
        "fitting packet reserved {reserved} bytes (alloc peak {peak})"
    );
    assert!(
        peak <= MAX_REJECT_ALLOC,
        "fitting packet allocated {peak} bytes in one request"
    );
}

#[test]
fn zero_events_fits_an_eight_byte_header_and_is_accepted() {
    let sent = wasm_datagram(0, &[]);
    let (parsed, peak) = measure_max_alloc(|| parse_wasm_output(&sent));
    let parsed = parsed.expect("event_count 0 fits an 8-byte datagram");
    assert!(parsed.events.is_empty());
    assert_eq!(parsed.events.capacity(), 0);
    assert!(peak <= MAX_REJECT_ALLOC, "empty packet allocated {peak} bytes");
}

#[test]
fn csi_parser_drops_oversized_event_count_without_large_reserve() {
    let sent = wasm_datagram(u16::MAX, &[]);
    let received = recv_attack_datagram(&sent);
    let (parsed, peak) = measure_max_alloc(|| crate::csi::parse_wasm_output(&received));
    assert_rejected("csi::parse_wasm_output", parsed.is_none(), peak);
}

#[test]
fn csi_parser_drops_partial_body_and_small_mismatch() {
    let partial = wasm_datagram(u16::MAX, &one_event(2, 8.0));
    let (parsed, peak) = measure_max_alloc(|| crate::csi::parse_wasm_output(&partial));
    assert_rejected("csi partial body", parsed.is_none(), peak);

    let mismatch = wasm_datagram(4, &one_event(2, 8.0));
    let (parsed, peak) = measure_max_alloc(|| crate::csi::parse_wasm_output(&mismatch));
    assert_rejected("csi count 4 with one event", parsed.is_none(), peak);
}

#[test]
fn csi_parser_accepts_a_fitting_event_count() {
    let sent = wasm_datagram(1, &one_event(6, 3.25));
    let (parsed, _peak) = measure_max_alloc(|| crate::csi::parse_wasm_output(&sent));
    let parsed = parsed.expect("csi parser must accept a fitting count");
    assert_eq!(parsed.events.len(), 1);
    assert_eq!(parsed.events[0].event_type, 6);
    assert!((parsed.events[0].value - 3.25).abs() < f32::EPSILON);
    let reserved = parsed.events.capacity() * std::mem::size_of_val(&parsed.events[0]);
    assert!(reserved <= std::mem::size_of_val(&parsed.events[0]) + 64);
}
