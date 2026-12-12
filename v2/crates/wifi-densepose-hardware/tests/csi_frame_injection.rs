//! Unauthenticated CSI datagrams must not become live nodes.
//!
//! These tests are the spec for the aggregator vulnerability. They fail while
//! any host that can reach the UDP socket can inject an ADR-018 frame. They
//! pass once a forged frame is ignored and a frame whose tag matches the
//! deployment key is delivered unchanged.
//!
//! Deployment key: the raw UTF-8 bytes of `RUVIEW_CSI_FRAME_MAC_KEY`.
//! Read that variable on every packet. An unset or empty value fail-closes
//! (every frame is ignored). Do not cache the key for the life of the process.
//!
//! Tag: the first 8 bytes of HMAC-SHA256(key, adr018_frame), appended after
//! the ADR-018 frame. The MAC input is the 20-byte header plus the I/Q bytes
//! the header declares, and nothing else. Verify that tag before recording a
//! node or enqueueing a frame. A failed check must not leave a node, a drop
//! counter, or a queued frame behind.
//!
//! Default listen address: 127.0.0.1:5005 for both `AggregatorConfig::default`
//! and the `aggregator` binary. The socket that `Esp32Aggregator::new` opens
//! for that default must be loopback, not 0.0.0.0.
//!
//! Same missing check, not exercised here:
//! - `wifi-densepose-sensing-server` `udp_receiver_task` (`parse_esp32_frame`,
//!   `parse_esp32_vitals`, `parse_wasm_output`) listens on `0.0.0.0:<udp_port>`.
//! - `wifi-densepose-pointcloud` `start_pipeline` / `parse_adr018` listens on
//!   `0.0.0.0:3333` from `main.rs` and `stream.rs`.

use std::io::Read;
use std::net::UdpSocket;
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use wifi_densepose_hardware::aggregator::{AggregatorConfig, Esp32Aggregator};
use wifi_densepose_hardware::CsiFrame;

const KEY_ENV: &str = "RUVIEW_CSI_FRAME_MAC_KEY";
/// Obvious placeholder. Not a deployment secret.
const TEST_KEY: &str = "test-deployment-frame-mac-key";
const OTHER_KEY: &str = "other-deployment-frame-mac-key";

fn env_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn frame_tag(key: &[u8], frame: &[u8]) -> [u8; 8] {
    let full = hmac_sha256(key, frame);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&full[..8]);
    tag
}

/// HMAC-SHA256. Checked against RFC 4231 test case 1 in `hmac_matches_rfc4231`.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5c;
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);
    let mut outer = Vec::with_capacity(96);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

fn sha256(message: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h = [
        0x6a09e667u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (message.len() as u64).saturating_mul(8);
    let mut data = Vec::with_capacity(message.len() + 72);
    data.extend_from_slice(message);
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in data.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut hh = h[7];
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[test]
fn hmac_matches_rfc4231() {
    let key = [0x0bu8; 20];
    let mac = hmac_sha256(&key, b"Hi There");
    assert_eq!(
        hex_encode(&mac),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
}

fn with_tag(frame: &[u8], key: &str) -> Vec<u8> {
    let mut out = frame.to_vec();
    out.extend_from_slice(&frame_tag(key.as_bytes(), frame));
    out
}

/// ADR-018 frame: magic, node, one antenna, I/Q, no authenticator.
fn adr018_frame(node_id: u8, sequence: u32, iq: &[(i8, i8)]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(20 + iq.len() * 2);
    buf.extend_from_slice(&0xC511_0001u32.to_le_bytes());
    buf.push(node_id);
    buf.push(1);
    buf.extend_from_slice(&(iq.len() as u16).to_le_bytes());
    buf.extend_from_slice(&2437u32.to_le_bytes());
    buf.extend_from_slice(&sequence.to_le_bytes());
    buf.push((-42i8) as u8);
    buf.push((-90i8) as u8);
    buf.extend_from_slice(&[0, 0]);
    for &(i, q) in iq {
        buf.push(i as u8);
        buf.push(q as u8);
    }
    buf
}

fn sample_iq() -> Vec<(i8, i8)> {
    vec![(10, 20), (30, -40), (-5, 7), (1, -1)]
}

fn drive_handle(packet: &[u8]) -> (usize, Option<CsiFrame>) {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    let mut agg = Esp32Aggregator::from_socket(sock, tx);
    agg.handle_packet(packet);
    let frame = rx.try_recv().ok();
    assert!(rx.try_recv().is_err());
    (agg.node_count(), frame)
}

fn drive_run(packets: &[&[u8]]) -> (usize, u64, Vec<CsiFrame>) {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    let addr = sock.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    let mut agg = Esp32Aggregator::from_socket(sock, tx);

    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    for packet in packets {
        sender.send_to(packet, addr).unwrap();
    }

    // `run` reads each datagram and calls `handle_packet`, then blocks until
    // the read timeout ends the loop.
    let _ = agg.run();
    let mut frames = Vec::new();
    while let Ok(frame) = rx.try_recv() {
        frames.push(frame);
    }
    (agg.node_count(), agg.drops_for_node(0x11), frames)
}

fn assert_frame(frame: &CsiFrame, node_id: u8, sequence: u32, iq: &[(i8, i8)]) {
    assert_eq!(frame.metadata.node_id, node_id);
    assert_eq!(frame.metadata.sequence, sequence);
    assert_eq!(frame.metadata.channel_freq_mhz, 2437);
    assert_eq!(frame.subcarriers.len(), iq.len());
    for (got, &(i, q)) in frame.subcarriers.iter().zip(iq.iter()) {
        assert_eq!(got.i, i as i16);
        assert_eq!(got.q, q as i16);
    }
}

fn assert_ignored(packet: &[u8]) {
    let (nodes, frame) = drive_handle(packet);
    assert!(
        frame.is_none(),
        "handle_packet forwarded a forged CSI frame"
    );
    assert_eq!(nodes, 0, "handle_packet recorded a forged CSI frame as a node");

    let (nodes, drops, frames) = drive_run(&[packet]);
    assert!(
        frames.is_empty(),
        "run() forwarded a forged CSI frame onto the processing channel"
    );
    assert_eq!(nodes, 0, "run() recorded a forged CSI frame as a live node");
    assert_eq!(drops, 0, "forged CSI frame updated node drop state");
}

fn assert_accepted(packet: &[u8], node_id: u8, sequence: u32, iq: &[(i8, i8)]) {
    let (nodes, frame) = drive_handle(packet);
    let frame = frame.expect("handle_packet dropped an authenticated CSI frame");
    assert_eq!(nodes, 1);
    assert_frame(&frame, node_id, sequence, iq);

    let (nodes, _, frames) = drive_run(&[packet]);
    assert_eq!(frames.len(), 1, "run() did not forward the authenticated frame");
    assert_eq!(nodes, 1);
    assert_frame(&frames[0], node_id, sequence, iq);
}

fn udp_local_ips(port: u16) -> Vec<String> {
    let text = std::fs::read_to_string("/proc/net/udp").unwrap_or_default();
    let port_hex = format!("{port:04X}");
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let local = line.split_whitespace().nth(1)?;
            let (ip, prt) = local.split_once(':')?;
            if prt.eq_ignore_ascii_case(&port_hex) {
                Some(ip.to_string())
            } else {
                None
            }
        })
        .collect()
}

#[test]
fn default_bind_is_loopback_and_socket_is_not_wildcard() {
    let _guard = env_lock();
    let cfg = AggregatorConfig::default();
    assert_eq!(cfg.bind_addr, "127.0.0.1");
    assert_eq!(cfg.port, 5005);

    let (agg, _rx) = Esp32Aggregator::new(&cfg).expect("default aggregator binds");
    let ips = udp_local_ips(5005);
    drop(agg);

    assert!(
        ips.iter().any(|ip| ip == "0100007F"),
        "default listener was not 127.0.0.1:5005, saw {ips:?}"
    );
    assert!(
        ips.iter().all(|ip| ip != "00000000"),
        "default listener is bound to every IPv4 interface: {ips:?}"
    );
}

#[test]
fn udp_frame_without_mac_is_not_ingested() {
    let _guard = env_lock();
    std::env::remove_var(KEY_ENV);
    let frame = adr018_frame(0xA7, 0x00BC_614E, &sample_iq());
    assert_ignored(&frame);
}

#[test]
fn udp_frame_with_wrong_mac_is_not_ingested() {
    let _guard = env_lock();
    std::env::set_var(KEY_ENV, TEST_KEY);
    let frame = adr018_frame(0xA7, 9, &sample_iq());
    let mut packet = with_tag(&frame, OTHER_KEY);
    assert_ignored(&packet);

    // Tag of the right length computed over a different body.
    packet = with_tag(&adr018_frame(0x01, 9, &sample_iq()), TEST_KEY);
    // Keep the attacker-chosen node id in the bytes that are parsed.
    packet[4] = 0xA7;
    assert_ignored(&packet);
}

#[test]
fn tampered_samples_do_not_pass_an_earlier_mac() {
    let _guard = env_lock();
    std::env::set_var(KEY_ENV, TEST_KEY);
    let authorized = adr018_frame(0x11, 1, &[(1, 2), (3, 4)]);
    let mut presented = with_tag(&authorized, TEST_KEY);
    // Flip an I/Q byte that the tag already covered.
    let iq_index = 20;
    presented[iq_index] ^= 0x7F;
    assert_ignored(&presented);
}

#[test]
fn authenticated_udp_frame_is_forwarded_unchanged() {
    let _guard = env_lock();
    std::env::set_var(KEY_ENV, TEST_KEY);
    let iq = sample_iq();
    let frame = adr018_frame(0xA7, 0x00BC_614E, &iq);
    let packet = with_tag(&frame, TEST_KEY);
    assert_accepted(&packet, 0xA7, 0x00BC_614E, &iq);
}

#[test]
fn mac_does_not_authorize_a_different_node() {
    let _guard = env_lock();
    std::env::set_var(KEY_ENV, TEST_KEY);
    let trusted = adr018_frame(0x11, 4, &[(8, 9)]);
    let mut forged = with_tag(&trusted, TEST_KEY);
    forged[4] = 0xA7;
    assert_ignored(&forged);

    // On one socket: a valid frame, then an unsigned frame that reuses the
    // authorized node id and skips ahead in sequence. The unsigned frame must
    // not enqueue and must not advance that node's drop counter.
    let ok = with_tag(&trusted, TEST_KEY);
    let follow_up = adr018_frame(0x11, 50, &[(8, 9)]);
    let (nodes, drops, frames) = drive_run(&[&ok, &follow_up]);
    assert_eq!(frames.len(), 1, "unsigned follow-up was forwarded");
    assert_frame(&frames[0], 0x11, 4, &[(8, 9)]);
    assert_eq!(nodes, 1);
    assert_eq!(drops, 0, "unsigned follow-up changed the authorized node's gap count");
}

#[test]
fn empty_key_rejects_a_tagged_frame() {
    let _guard = env_lock();
    std::env::set_var(KEY_ENV, "");
    let frame = adr018_frame(0xA7, 3, &sample_iq());
    let packet = with_tag(&frame, TEST_KEY);
    assert_ignored(&packet);
}

#[test]
fn cli_default_bind_is_loopback() {
    let output = Command::new(env!("CARGO_BIN_EXE_aggregator"))
        .arg("--help")
        .output()
        .expect("aggregator --help");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains("[default: 127.0.0.1:5005]"),
        "aggregator default bind must be loopback, help was:\n{text}"
    );
    assert!(
        !text.contains("0.0.0.0"),
        "aggregator help still advertises a wildcard bind:\n{text}"
    );
}

#[test]
fn cli_forged_frame_is_not_printed_and_tagged_frame_is() {
    let _guard = env_lock();
    let port = {
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let bind = format!("127.0.0.1:{port}");
    let iq = sample_iq();
    let forged = adr018_frame(0xA7, 0x00BC_614E, &iq);
    let forged_text = console_after_packet(&bind, None, &forged);
    assert!(
        !forged_text.contains("node:167"),
        "CLI printed a forged node from an unauthenticated datagram:\n{forged_text}"
    );
    assert!(
        !forged_text.contains("BC614E") && !forged_text.contains("12345678"),
        "CLI printed the forged sequence:\n{forged_text}"
    );

    let tagged = with_tag(&forged, TEST_KEY);
    let accepted = console_after_packet(&bind, Some(TEST_KEY), &tagged);
    assert!(
        accepted.contains("node:167") && accepted.contains("seq:12345678"),
        "CLI dropped a frame whose MAC matches the deployment key:\n{accepted}"
    );
}

/// Run the aggregator on a pseudoterminal so stdout line-flushes, send one
/// datagram, and return the combined terminal text.
fn console_after_packet(bind: &str, key: Option<&str>, packet: &[u8]) -> String {
    let script = r#"
import os, pty, select, socket, sys, time
binpath, bind, packet_hex, wait_s = sys.argv[1:5]
packet = bytes.fromhex(packet_hex)
host, port = bind.rsplit(":", 1)
pid, fd = pty.fork()
if pid == 0:
    os.execv(binpath, [binpath, "--bind", bind])
deadline = time.time() + float(wait_s)
sent = False
chunks = []
while time.time() < deadline:
    timeout = max(0.05, deadline - time.time())
    readable, _, _ = select.select([fd], [], [], min(timeout, 0.2))
    if readable:
        try:
            block = os.read(fd, 4096)
        except OSError:
            break
        if not block:
            break
        chunks.append(block)
        if (not sent) and b"Listening" in b"".join(chunks):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.sendto(packet, (host, int(port)))
            sent = True
            deadline = time.time() + 0.6
if not sent:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(packet, (host, int(port)))
    time.sleep(0.6)
try:
    os.kill(pid, 15)
except OSError:
    pass
# Drain what the line-buffered console already wrote.
for _ in range(10):
    readable, _, _ = select.select([fd], [], [], 0.1)
    if not readable:
        break
    try:
        block = os.read(fd, 4096)
    except OSError:
        break
    if not block:
        break
    chunks.append(block)
os.waitpid(pid, 0)
sys.stdout.buffer.write(b"".join(chunks))
"#;
    let mut cmd = Command::new("python3");
    cmd.args([
        "-c",
        script,
        env!("CARGO_BIN_EXE_aggregator"),
        bind,
        &hex_encode(packet),
        "3",
    ])
    .env_remove(KEY_ENV)
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    if let Some(key) = key {
        cmd.env(KEY_ENV, key);
    }
    let mut child = cmd.spawn().expect("python3 pty harness");
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    let status = child.wait().expect("pty harness");
    assert!(status.success(), "pty harness failed: {stdout}");
    stdout
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
