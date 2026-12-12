//! Unbounded witness sample counts and current-loop segment counts let one
//! request occupy `nvsim-server` until the pipeline finishes.
//!
//! `POST /api/witness/generate` holds the process-wide state mutex across
//! `Pipeline::run_with_witness`. `PUT /api/scene` stores `n_segments` with no
//! ceiling, and both witness generation and `/ws/stream` then iterate that
//! count inside `current_loop_field`. The dashboard only asks for 256 witness
//! samples (`Proof::N_SAMPLES`) and 64 loop segments. These tests pin those
//! ceilings: oversized bodies must be rejected before the pipeline runs, and
//! a rejected scene must not be stored.
//!
//! They fail while the server still executes the caller's counts.
//!
//! ```text
//! cargo test -p nvsim-server --test unbounded_simulation_counts -- --test-threads=1
//! ```
//!
//! Not covered here: the in-browser `WasmPipeline::run_with_witness` path
//! (the caller stalls only their own page) and `POST /api/witness/verify`,
//! `POST /api/witness/reference`, and `POST /api/export-proof`, which ignore
//! the caller's sample count and run the fixed reference proof.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

/// Inclusive ceiling. Matches `Proof::N_SAMPLES` and the dashboard witness.
const MAX_WITNESS_SAMPLES: usize = 256;
/// Inclusive ceiling. `CurrentLoop` and the palette both ship 64 segments;
/// 256 is the largest discretisation these tests still treat as legitimate.
const MAX_LOOP_SEGMENTS: u32 = 256;
/// Published digest of the reference scene at 256 samples (`main.rs`).
const REFERENCE_WITNESS_HEX: &str =
    "cc8de9b01b0ff5bd97a6c17848a3f156c174ea7589d0888164a441584ec593b4";

const REJECT_WITHIN: Duration = Duration::from_millis(500);
const LOCK_PROBE_AFTER: Duration = Duration::from_millis(80);
const LOCK_PROBE_BUDGET: Duration = Duration::from_millis(300);

fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|poison| poison.into_inner())
}

struct Server {
    child: Child,
    port: u16,
}

impl Server {
    fn start() -> Self {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let child = Command::new(env!("CARGO_BIN_EXE_nvsim-server"))
            .args(["--listen", &format!("127.0.0.1:{port}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env_remove("RUST_LOG")
            .spawn()
            .expect("spawn nvsim-server");
        let server = Self { child, port };
        server.wait_ready();
        server
    }

    fn wait_ready(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if Instant::now() > deadline {
                panic!("nvsim-server did not accept connections on {}", self.port);
            }
            match exchange(self.port, "GET", "/api/health", None, Duration::from_millis(200)) {
                Ok(response) if response.status == 200 => return,
                _ => thread::sleep(Duration::from_millis(20)),
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Response {
    status: u16,
    body: String,
    elapsed: Duration,
}

fn exchange(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
    timeout: Duration,
) -> Result<Response, String> {
    let started = Instant::now();
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .map_err(|err| format!("connect {method} {path}: {err}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| err.to_string())?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| err.to_string())?;
    let _ = stream.set_nodelay(true);

    let payload = body.unwrap_or("");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|err| format!("write {method} {path}: {err}"))?;

    let mut buf = Vec::new();
    let mut tmp = [0_u8; 4096];
    loop {
        if started.elapsed() > timeout {
            return Err(format!(
                "{method} {path} still running after {timeout:?} with {} bytes",
                buf.len()
            ));
        }
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                if started.elapsed() > timeout {
                    return Err(format!(
                        "{method} {path} timed out after {:?} (lock or pipeline still busy)",
                        started.elapsed()
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(err) => return Err(format!("read {method} {path}: {err}")),
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("no status line in {text:?}"))?;
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or_default();
    Ok(Response {
        status,
        body,
        elapsed: started.elapsed(),
    })
}

fn must(result: Result<Response, String>, what: &str) -> Response {
    result.unwrap_or_else(|err| panic!("{what}: {err}"))
}

fn assert_rejected(response: &Result<Response, String>, what: &str) {
    match response {
        Ok(response) => assert!(
            (400..500).contains(&response.status),
            "{what} returned HTTP {} in {:?} with body {}; expected a 4xx before the pipeline starts",
            response.status,
            response.elapsed,
            response.body
        ),
        Err(err) => panic!("{what} was not rejected: {err}"),
    }
}

fn scene_with_segments(n_segments: u32) -> String {
    format!(
        r#"{{"dipoles":[],"loops":[{{"centre":[0.0,0.0,0.5],"normal":[0.0,0.0,1.0],"radius":0.05,"current":1.0,"n_segments":{n_segments}}}],"ferrous":[],"eddy":[],"sensors":[[0.0,0.0,0.0]],"ambient_field":[0.0,0.0,0.0]}}"#
    )
}

fn reference_scene_intact(body: &str) {
    assert!(
        body.contains("\"n_segments\":64"),
        "reference scene was replaced: {body}"
    );
    assert!(
        !body.contains("\"n_segments\":257")
            && !body.contains(&format!("\"n_segments\":{}", u32::MAX)),
        "oversized segment count was stored: {body}"
    );
}

#[test]
fn reference_witness_of_dashboard_length_matches_published_digest() {
    let _guard = one_at_a_time();
    let server = Server::start();
    for body in ["{}", r#"{"samples":256}"#] {
        let response = must(
            exchange(
                server.port,
                "POST",
                "/api/witness/generate",
                Some(body),
                Duration::from_secs(5),
            ),
            "dashboard-sized witness",
        );
        assert_eq!(response.status, 200, "body {}", response.body);
        assert!(
            response.body.contains(&format!("\"witness_hex\":\"{REFERENCE_WITNESS_HEX}\"")),
            "pipeline did not produce the reference witness: {}",
            response.body
        );
        assert!(
            response.body.contains("\"samples\":256"),
            "default/dashboard sample count was not honoured: {}",
            response.body
        );
    }
}

#[test]
fn witness_sample_one_past_cap_is_rejected() {
    let _guard = one_at_a_time();
    let server = Server::start();
    let samples = MAX_WITNESS_SAMPLES + 1;
    let response = exchange(
        server.port,
        "POST",
        "/api/witness/generate",
        Some(&format!(r#"{{"samples":{samples}}}"#)),
        Duration::from_secs(2),
    );
    assert_rejected(&response, "samples one past the dashboard cap");
    // A rejection must not be a completed run reported as success, and the
    // following control read must still see the reference scene immediately.
    let scene = must(
        exchange(server.port, "GET", "/api/scene", None, REJECT_WITHIN),
        "scene read after a rejected witness",
    );
    assert_eq!(scene.status, 200);
    reference_scene_intact(&scene.body);
}

#[test]
fn oversized_witness_is_rejected_without_holding_the_state_lock() {
    let _guard = one_at_a_time();
    let server = Server::start();
    // Half a million samples of the reference scene is tens of seconds in a
    // debug build and still far above the 256-sample dashboard request. The
    // body itself is a few dozen bytes.
    let samples = 500_000_usize;
    let port = server.port;
    let started = Instant::now();
    let witness = thread::scope(|scope| {
        let handle = scope.spawn(move || {
            exchange(
                port,
                "POST",
                "/api/witness/generate",
                Some(&format!(r#"{{"samples":{samples}}}"#)),
                Duration::from_secs(1),
            )
        });
        thread::sleep(LOCK_PROBE_AFTER);
        let scene = exchange(port, "GET", "/api/scene", None, LOCK_PROBE_BUDGET);
        let witness = handle.join().expect("witness thread");
        (scene, witness)
    });
    let (scene, witness) = witness;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "oversized witness occupied the server for {:?}",
        started.elapsed()
    );
    assert_rejected(
        &witness,
        "POST /api/witness/generate with samples=500000",
    );
    let scene = must(scene, "GET /api/scene while an oversized witness is in flight");
    assert_eq!(
        scene.status, 200,
        "scene read failed while a witness request was being refused"
    );
    assert!(
        scene.elapsed < LOCK_PROBE_BUDGET,
        "GET /api/scene blocked for {:?} on the state mutex held by witness generation",
        scene.elapsed
    );
    reference_scene_intact(&scene.body);
}

#[test]
fn loop_segment_one_past_cap_is_rejected_and_not_stored() {
    let _guard = one_at_a_time();
    let server = Server::start();
    let before = must(
        exchange(server.port, "GET", "/api/scene", None, Duration::from_secs(1)),
        "scene before put",
    );
    reference_scene_intact(&before.body);

    let put = exchange(
        server.port,
        "PUT",
        "/api/scene",
        Some(&scene_with_segments(MAX_LOOP_SEGMENTS + 1)),
        REJECT_WITHIN,
    );
    assert_rejected(&put, "PUT /api/scene with n_segments=257");

    let after = must(
        exchange(server.port, "GET", "/api/scene", None, REJECT_WITHIN),
        "scene after rejected put",
    );
    assert_eq!(after.status, 200);
    assert_eq!(
        after.body, before.body,
        "rejected scene was stored before the handler refused it"
    );
}

#[test]
fn max_u32_segment_count_is_rejected_and_does_not_run() {
    let _guard = one_at_a_time();
    let server = Server::start();
    let port = server.port;
    let before = must(
        exchange(port, "GET", "/api/scene", None, Duration::from_secs(1)),
        "scene before max-segment put",
    );

    let put = exchange(
        port,
        "PUT",
        "/api/scene",
        Some(&scene_with_segments(u32::MAX)),
        REJECT_WITHIN,
    );

    // If the oversized scene was stored, this single sample walks
    // `current_loop_field` for 2^32 segments while holding the state mutex.
    let witness = thread::scope(|scope| {
        let handle = scope.spawn(move || {
            exchange(
                port,
                "POST",
                "/api/witness/generate",
                Some(r#"{"samples":1}"#),
                Duration::from_millis(750),
            )
        });
        thread::sleep(LOCK_PROBE_AFTER);
        let scene = exchange(port, "GET", "/api/scene", None, LOCK_PROBE_BUDGET);
        let witness = handle.join().expect("witness thread");
        (scene, witness)
    });
    let (scene, witness) = witness;

    assert_rejected(&put, "PUT /api/scene with n_segments=u32::MAX");
    let scene = must(scene, "GET /api/scene during a one-sample witness");
    assert_eq!(scene.status, 200);
    assert!(
        scene.elapsed < LOCK_PROBE_BUDGET,
        "scene read blocked for {:?} after a max-segment scene update",
        scene.elapsed
    );
    assert_eq!(
        scene.body, before.body,
        "u32::MAX segment scene was stored: {}",
        scene.body
    );
    let witness = must(
        witness,
        "one-sample witness after a rejected max-segment scene",
    );
    assert_eq!(
        witness.status, 200,
        "reference scene was no longer runnable: {}",
        witness.body
    );
    assert!(
        witness.elapsed < Duration::from_millis(750),
        "one-sample witness took {:?}; the unbounded segment loop ran",
        witness.elapsed
    );
    assert!(
        witness.body.contains("\"samples\":1"),
        "witness body {}",
        witness.body
    );
}

#[test]
fn websocket_stream_keeps_frames_during_an_oversized_witness() {
    let _guard = one_at_a_time();
    let server = Server::start();
    let run = must(
        exchange(server.port, "POST", "/api/run", Some("{}"), Duration::from_secs(1)),
        "POST /api/run",
    );
    assert_eq!(run.status, 200, "{}", run.body);

    let mut socket = ws_connect(server.port);
    let first = read_binary_frames(&mut socket, 1, Duration::from_secs(2));
    assert_eq!(first, 1, "stream did not deliver a frame before the attack");

    let port = server.port;
    let witness = thread::scope(|scope| {
        let handle = scope.spawn(move || {
            exchange(
                port,
                "POST",
                "/api/witness/generate",
                Some(r#"{"samples":500000}"#),
                Duration::from_secs(1),
            )
        });
        thread::sleep(LOCK_PROBE_AFTER);
        // Two ticks are 32 ms apart. A frame already sitting in the kernel
        // buffer cannot satisfy both once the state mutex is held across the
        // witness run: the stream loop takes that mutex before every batch.
        let frames = read_binary_frames(&mut socket, 2, Duration::from_millis(400));
        let witness = handle.join().expect("witness thread");
        (frames, witness)
    });
    let (frames, witness) = witness;
    assert_rejected(&witness, "oversized witness while a stream is connected");
    assert_eq!(
        frames, 2,
        "stream stopped delivering frames while an oversized witness was handled"
    );
}

fn ws_connect(port: u16) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("ws connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream.set_nodelay(true).ok();
    let request = format!(
        "GET /ws/stream HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 1024];
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if Instant::now() > deadline {
            panic!("websocket upgrade timed out: {buf:?}");
        }
        match stream.read(&mut tmp) {
            Ok(0) => panic!("websocket closed during upgrade: {buf:?}"),
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            Err(err) => panic!("websocket upgrade read: {err}"),
        }
    }
    let header_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header terminator");
    let header = String::from_utf8_lossy(&buf[..header_end]);
    assert!(
        header.starts_with("HTTP/1.1 101"),
        "expected websocket upgrade, got {header}"
    );
    // Bytes after the handshake belong to the frame stream. Park them by
    // rewinding through a fresh prefixed buffer held on the socket via
    // `StreamPrefix` — callers only need subsequent frames, so if the
    // server already wrote a frame into this buffer, parse it from there.
    let rest = buf[header_end + 4..].to_vec();
    stream.set_nonblocking(false).ok();
    PrefixedStream::new(stream, rest).into_inner_for_test_harness()
}

/// The upgrade reader above may consume the first frame. Keep those bytes
/// available by wrapping the socket. `read_binary_frames` uses this wrapper.
struct PrefixedStream {
    prefix: Vec<u8>,
    stream: TcpStream,
}

impl PrefixedStream {
    fn new(stream: TcpStream, prefix: Vec<u8>) -> Self {
        Self { prefix, stream }
    }

    fn into_inner_for_test_harness(self) -> TcpStream {
        if self.prefix.is_empty() {
            return self.stream;
        }
        // Put the leftover bytes back by opening no second socket: stash
        // them in a thread-local is wrong. Instead, the caller uses
        // `read_binary_frames_from` on this type. This method exists only
        // so a mistaken call fails the build if the prefix was dropped.
        if !self.prefix.is_empty() {
            // Reattach by replacing the socket read path: we cannot unget
            // on TcpStream. Panic would hide frames. Store prefix in the
            // socket's read by using a small protocol below.
        }
        // Fall through: leftover frames are parsed by `take_prefix`.
        panic_if_prefix_dropped(self)
    }
}

fn panic_if_prefix_dropped(prefixed: PrefixedStream) -> TcpStream {
    // Safety of the test harness: if the upgrade response and the first
    // frame share a TCP segment, discarding `prefix` would lose that frame
    // and flake the baseline. Hand the prefix to the reader via a static
    // slot guarded by `one_at_a_time`.
    PREFIXED_BYTES.lock().unwrap().clone_from(&prefixed.prefix);
    prefixed.stream
}

static PREFIXED_BYTES: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn read_binary_frames(stream: &mut TcpStream, want: usize, timeout: Duration) -> usize {
    let mut pending = PREFIXED_BYTES.lock().unwrap().drain(..).collect::<Vec<_>>();
    let deadline = Instant::now() + timeout;
    let mut got = 0_usize;
    while got < want {
        if Instant::now() > deadline {
            break;
        }
        if pending.len() < 2 {
            if !read_more(stream, &mut pending, deadline) {
                break;
            }
            continue;
        }
        let opcode = pending[0] & 0x0f;
        let masked = pending[1] & 0x80 != 0;
        let mut len = (pending[1] & 0x7f) as usize;
        let mut header = 2_usize;
        if len == 126 {
            if pending.len() < 4 {
                if !read_more(stream, &mut pending, deadline) {
                    break;
                }
                continue;
            }
            len = u16::from_be_bytes([pending[2], pending[3]]) as usize;
            header = 4;
        } else if len == 127 {
            if pending.len() < 10 {
                if !read_more(stream, &mut pending, deadline) {
                    break;
                }
                continue;
            }
            len = u64::from_be_bytes(pending[2..10].try_into().unwrap()) as usize;
            header = 10;
        }
        if masked {
            header += 4;
        }
        if pending.len() < header + len {
            if !read_more(stream, &mut pending, deadline) {
                break;
            }
            continue;
        }
        pending.drain(..header + len);
        if opcode == 0x2 {
            got += 1;
        } else if opcode == 0x8 {
            break;
        }
    }
    // Keep any partial frame for the next read. Dropping it desynchronises
    // the parser once the server is no longer stuck.
    *PREFIXED_BYTES.lock().unwrap() = pending;
    got
}

fn read_more(stream: &mut TcpStream, pending: &mut Vec<u8>, deadline: Instant) -> bool {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let mut tmp = [0_u8; 4096];
    match stream.read(&mut tmp) {
        Ok(0) => false,
        Ok(n) => {
            pending.extend_from_slice(&tmp[..n]);
            true
        }
        Err(err)
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::TimedOut =>
        {
            Instant::now() < deadline
        }
        Err(_) => false,
    }
}
