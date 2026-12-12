//! Spec for unauthenticated ESP32 UDP injection into the sensing server.
//!
//! These tests fail while forged datagrams are applied to live state.
//! They pass once every ESP32 datagram is authenticated before it updates
//! state or is broadcast, and once the UDP socket follows `--bind-addr`.
//!
//! Contract the fix must implement:
//! - Read the per-deployment key from `SENSING_UDP_PSK` (raw bytes of the
//!   variable's value). If it is unset or empty, discard every datagram.
//! - A datagram is authentic only when it ends with a 16-byte tag equal to
//!   `HMAC-SHA256(key, bytes_before_the_tag)[..16]`. The tag covers the
//!   exact bytes that are parsed into vitals, CSI, or WASM fields.
//! - Discard missing, truncated, mismatched, and wrong-key tags. Do not
//!   write state, broadcast, or feed calibration from a discarded datagram.
//! - Bind the UDP socket (including the auto-source probe) to `--bind-addr`,
//!   which defaults to `127.0.0.1`. `--bind-addr 0.0.0.0` may listen widely.

use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Obvious placeholder. Not a deployed secret.
const PSK_PLACEHOLDER: &str = "placeholder-udp-psk";

const VITALS_MAGIC: u32 = 0xC511_0002;
const CSI_MAGIC: u32 = 0xC511_0001;
const WASM_MAGIC: u32 = 0xC511_0004;

fn sha256(msg: &[u8]) -> [u8; 32] {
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
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    let mut data = msg.to_vec();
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
            let ch = (e & f) ^ (!e & g);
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

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);
    let mut outer = Vec::with_capacity(96);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

struct Server {
    child: Child,
    http_port: u16,
    udp_port: u16,
    log_path: PathBuf,
}

impl Server {
    fn spawn(bind_addr: &str, source: &str, with_psk: bool, calibrate: bool) -> Self {
        let dir = tempfile::tempdir().expect("tempdir").keep();
        let log_path = dir.join("server.log");
        let log = std::fs::File::create(&log_path).expect("log");
        let http_port = free_port();
        let ws_port = free_port();
        let udp_port = free_port();
        let bin = sensing_server_bin();
        let mut cmd = Command::new(bin);
        cmd.current_dir(&dir)
            .arg("--bind-addr")
            .arg(bind_addr)
            .arg("--source")
            .arg(source)
            .arg("--http-port")
            .arg(http_port.to_string())
            .arg("--ws-port")
            .arg(ws_port.to_string())
            .arg("--udp-port")
            .arg(udp_port.to_string())
            .arg("--tick-ms")
            .arg("1000")
            .arg("--ui-path")
            .arg(&dir)
            .env("RUST_LOG", "error")
            .stdout(Stdio::from(log.try_clone().expect("clone log")))
            .stderr(Stdio::from(log));
        if with_psk {
            cmd.env("SENSING_UDP_PSK", PSK_PLACEHOLDER);
        } else {
            cmd.env_remove("SENSING_UDP_PSK");
        }
        if calibrate {
            cmd.arg("--calibrate");
        }
        let child = cmd.spawn().expect("spawn sensing-server");
        let mut server = Server {
            child,
            http_port,
            udp_port,
            log_path,
        };
        server.wait_health();
        server
    }

    fn wait_health(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if http_get(self.http_port, "/health")
                .map(|b| b.contains("\"status\":\"ok\"") || b.contains("\"status\": \"ok\""))
                .unwrap_or(false)
            {
                return;
            }
            if let Some(status) = self.child.try_wait().ok().flatten() {
                panic!(
                    "sensing-server exited {status} before health\n{}",
                    log_tail(&self.log_path)
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "sensing-server did not become healthy\n{}",
            log_tail(&self.log_path)
        );
    }

    fn get(&self, path: &str) -> String {
        http_get(self.http_port, path).unwrap_or_else(|e| {
            panic!("GET {path} failed: {e}\n{}", log_tail(&self.log_path))
        })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn sensing_server_bin() -> String {
    if let Ok(path) = std::env::var("CARGO_BIN_EXE_sensing_server") {
        return path;
    }
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.pop();
    path.pop();
    path.push("target");
    path.push("debug");
    path.push("sensing-server");
    path.to_string_lossy().into_owned()
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("addr").port()
}

fn http_get(port: u16, path: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )?;
    let mut buf = String::new();
    stream.read_to_string(&mut buf)?;
    Ok(buf
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or(buf))
}

fn log_tail(path: &PathBuf) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

fn tag(key: &[u8], body: &[u8]) -> [u8; 16] {
    let full = hmac_sha256(key, body);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

#[test]
fn hmac_sha256_matches_rfc_4231() {
    // RFC 4231 test case 2. Confirms the tag the server must verify.
    let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        hex_encode(&mac),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn seal(body: &[u8], key: &[u8]) -> Vec<u8> {
    let mut pkt = body.to_vec();
    pkt.extend_from_slice(&tag(key, body));
    pkt
}

fn send_udp(port: u16, packet: &[u8]) {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("udp bind");
    sock.send_to(packet, ("127.0.0.1", port)).expect("sendto");
}

/// 32-byte edge vitals packet. Heart rate is `hr_raw / 10000` bpm.
fn vitals(node_id: u8, flags: u8, hr_raw: u32, br_raw: u16, n_persons: u8) -> Vec<u8> {
    let mut buf = vec![0u8; 32];
    buf[0..4].copy_from_slice(&VITALS_MAGIC.to_le_bytes());
    buf[4] = node_id;
    buf[5] = flags;
    buf[6..8].copy_from_slice(&br_raw.to_le_bytes());
    buf[8..12].copy_from_slice(&hr_raw.to_le_bytes());
    buf[12] = (-40i8) as u8;
    buf[13] = n_persons;
    buf[16..20].copy_from_slice(&0.5f32.to_le_bytes());
    buf[20..24].copy_from_slice(&0.9f32.to_le_bytes());
    buf[24..28].copy_from_slice(&1_000u32.to_le_bytes());
    buf
}

fn csi(node_id: u8, rssi: i8) -> Vec<u8> {
    let n_sub = 8u8;
    let mut buf = vec![0u8; 20 + n_sub as usize * 2];
    buf[0..4].copy_from_slice(&CSI_MAGIC.to_le_bytes());
    buf[4] = node_id;
    buf[5] = 1;
    buf[6] = n_sub;
    buf[8..10].copy_from_slice(&2437u16.to_le_bytes());
    buf[10..14].copy_from_slice(&7u32.to_le_bytes());
    buf[14] = rssi as u8;
    buf[15] = (-90i8) as u8;
    for i in 0..n_sub as usize {
        buf[20 + i * 2] = 30;
        buf[20 + i * 2 + 1] = 4;
    }
    buf
}

fn wasm(node_id: u8, module_id: u8, event_type: u8, value: f32) -> Vec<u8> {
    let mut buf = vec![0u8; 13];
    buf[0..4].copy_from_slice(&WASM_MAGIC.to_le_bytes());
    buf[4] = node_id;
    buf[5] = module_id;
    buf[6..8].copy_from_slice(&1u16.to_le_bytes());
    buf[8] = event_type;
    buf[9..13].copy_from_slice(&value.to_le_bytes());
    buf
}

fn key() -> &'static [u8] {
    PSK_PLACEHOLDER.as_bytes()
}

/// UDP listeners for `port` as (ip, port) from /proc/net/udp.
fn udp_listeners(port: u16) -> Vec<String> {
    let text = std::fs::read_to_string("/proc/net/udp").unwrap_or_default();
    let want = format!(":{port:04X}");
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let local = cols.get(1)?;
            if local.ends_with(&want) {
                Some((*local).to_string())
            } else {
                None
            }
        })
        .collect()
}

fn assert_bound_to(port: u16, ip_hex_prefix: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut last = Vec::new();
    while Instant::now() < deadline {
        last = udp_listeners(port);
        if !last.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !last.is_empty(),
        "UDP port {port} never appeared in /proc/net/udp"
    );
    for addr in &last {
        assert!(
            addr.starts_with(ip_hex_prefix),
            "UDP listener {addr} does not start with {ip_hex_prefix}"
        );
    }
}

fn ws_open(port: u16) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("ws connect");
    stream
        .set_read_timeout(Some(Duration::from_millis(200)))
        .expect("timeout");
    let req = format!(
        "GET /ws/sensing HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).expect("ws write");
    let mut header = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if stream.read(&mut byte).ok().filter(|n| *n == 1).is_none() {
            break;
        }
        header.push(byte[0]);
        if header.ends_with(b"\r\n\r\n") {
            break;
        }
        if header.len() > 4096 {
            break;
        }
    }
    let head = String::from_utf8_lossy(&header);
    assert!(head.contains("101"), "websocket upgrade failed: {head}");
    // Let the server task subscribe to the broadcast before the datagram arrives.
    std::thread::sleep(Duration::from_millis(50));
    stream
}

fn ws_read(stream: &mut TcpStream, wait: Duration) -> String {
    let deadline = Instant::now() + wait;
    let mut byte = [0u8; 1];
    let mut acc = Vec::new();
    while Instant::now() < deadline {
        match stream.read(&mut byte) {
            Ok(1) => acc.push(byte[0]),
            _ => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    String::from_utf8_lossy(&acc).into_owned()
}

#[test]
fn unsigned_edge_vitals_do_not_update_state_or_broadcast() {
    let server = Server::spawn("127.0.0.1", "esp32", true, false);
    // presence | fall | motion, heart rate 111.5 (exact in f64), breathing 43.21
    let forged = vitals(9, 0x01 | 0x02 | 0x04, 1_115_000, 4321, 3);
    let mut ws = ws_open(server.http_port);
    send_udp(server.udp_port, &forged);
    let frames = ws_read(&mut ws, Duration::from_millis(400));
    let edge = server.get("/api/v1/edge-vitals");
    let latest = server.get("/api/v1/sensing/latest");
    let pose = server.get("/api/v1/pose/current");
    let nodes = server.get("/api/v1/nodes");
    let leaked = edge.contains("111.5")
        || latest.contains("111.5")
        || nodes.contains("\"node_id\":9")
        || frames.contains("111.5")
        || frames.contains("fall_detected");
    assert!(
        !leaked,
        "unsigned vitals reached dashboard state or broadcast\nedge={edge}\nlatest={latest}\npose={pose}\nnodes={nodes}\nws={frames}"
    );
    assert!(
        edge.contains("no_data") || edge.contains("null"),
        "edge vitals stored an unauthenticated packet: {edge}"
    );
}

#[test]
fn tampered_mac_does_not_apply_different_vitals() {
    let server = Server::spawn("127.0.0.1", "esp32", true, false);
    let original = vitals(9, 0x01 | 0x02, 880_000, 1500, 1);
    let mut sealed = seal(&original, key());
    // Flip the heart-rate bytes after the tag was computed so the tag no
    // longer covers the values that would be stored.
    sealed[8] ^= 0xff;
    send_udp(server.udp_port, &sealed);
    std::thread::sleep(Duration::from_millis(250));
    let edge = server.get("/api/v1/edge-vitals");
    assert!(
        !edge.contains("\"heartrate_bpm\":"),
        "tampered datagram updated vitals: {edge}"
    );
    assert!(
        edge.contains("no_data") || edge.contains("null"),
        "tampered datagram was stored: {edge}"
    );
}

#[test]
fn wrong_key_vitals_are_rejected() {
    let server = Server::spawn("127.0.0.1", "esp32", true, false);
    let body = vitals(4, 0x01 | 0x02, 660_000, 1800, 1);
    let pkt = seal(&body, b"other-key-not-the-psk");
    send_udp(server.udp_port, &pkt);
    std::thread::sleep(Duration::from_millis(250));
    let edge = server.get("/api/v1/edge-vitals");
    assert!(
        edge.contains("no_data") || edge.contains("null"),
        "wrong-key datagram was stored: {edge}"
    );
}

#[test]
fn missing_psk_rejects_tagged_vitals() {
    let server = Server::spawn("127.0.0.1", "esp32", false, false);
    let body = vitals(4, 0x01 | 0x02, 770_000, 1600, 1);
    let pkt = seal(&body, key());
    send_udp(server.udp_port, &pkt);
    std::thread::sleep(Duration::from_millis(250));
    let edge = server.get("/api/v1/edge-vitals");
    assert!(
        edge.contains("no_data") || edge.contains("null"),
        "datagram accepted with no deployment key configured: {edge}"
    );
}

#[test]
fn authenticated_vitals_update_state_pose_and_broadcast() {
    let server = Server::spawn("127.0.0.1", "esp32", true, false);
    // presence + fall, 88.0 bpm, 15.00 breaths, one person
    let body = vitals(9, 0x01 | 0x02, 880_000, 1500, 1);
    let pkt = seal(&body, key());
    let mut ws = ws_open(server.http_port);
    send_udp(server.udp_port, &pkt);
    let mut edge = String::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        edge = server.get("/api/v1/edge-vitals");
        if edge.contains("88.0") && edge.contains("\"fall_detected\":true") {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let pose = server.get("/api/v1/pose/current");
    let latest = server.get("/api/v1/sensing/latest");
    let frames = ws_read(&mut ws, Duration::from_millis(800));
    assert!(
        edge.contains("88.0") && edge.contains("\"fall_detected\":true") && edge.contains("\"presence\":true"),
        "authenticated vitals were not stored: {edge}"
    );
    assert!(
        pose.contains("\"total_persons\":1") || latest.contains("\"persons\""),
        "authenticated presence did not produce a pose update\npose={pose}\nlatest={latest}"
    );
    assert!(
        frames.contains("88.0") || frames.contains("fall_detected"),
        "authenticated vitals were not broadcast: {frames}"
    );
}

#[test]
fn unsigned_vitals_cannot_clear_authenticated_presence() {
    let server = Server::spawn("127.0.0.1", "esp32", true, false);
    let real = seal(&vitals(9, 0x01, 800_000, 1600, 2), key());
    send_udp(server.udp_port, &real);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let edge = server.get("/api/v1/edge-vitals");
        if edge.contains("\"presence\":true") && edge.contains("\"n_persons\":2") {
            break;
        }
        if Instant::now() > deadline {
            panic!("authenticated presence never stored: {edge}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // Forged "room empty" packet from an unauthenticated sender.
    send_udp(server.udp_port, &vitals(9, 0x00, 100_000, 100, 0));
    std::thread::sleep(Duration::from_millis(300));
    let edge = server.get("/api/v1/edge-vitals");
    let pose = server.get("/api/v1/pose/current");
    assert!(
        edge.contains("\"presence\":true") && edge.contains("\"n_persons\":2"),
        "unsigned datagram hid an authenticated person: {edge}"
    );
    assert!(
        !pose.contains("\"total_persons\":0"),
        "unsigned datagram cleared the pose display: {pose}"
    );
}

#[test]
fn unsigned_csi_does_not_drive_nodes_or_sensing_update() {
    let server = Server::spawn("127.0.0.1", "esp32", true, false);
    send_udp(server.udp_port, &csi(42, -42));
    std::thread::sleep(Duration::from_millis(300));
    let nodes = server.get("/api/v1/nodes");
    let latest = server.get("/api/v1/sensing/latest");
    let stats = server.get("/api/v1/pose/stats");
    assert!(
        !nodes.contains("\"node_id\":42"),
        "unsigned CSI created a node: {nodes}"
    );
    assert!(
        latest.contains("no data") || latest.contains("no_data"),
        "unsigned CSI became the live sensing update: {latest}"
    );
    assert!(
        stats.contains("\"frames_processed\":0"),
        "unsigned CSI advanced the sensing tick: {stats}"
    );
}

#[test]
fn authenticated_csi_updates_node_rssi() {
    let server = Server::spawn("127.0.0.1", "esp32", true, false);
    let pkt = seal(&csi(42, -42), key());
    send_udp(server.udp_port, &pkt);
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut nodes = String::new();
    while Instant::now() < deadline {
        nodes = server.get("/api/v1/nodes");
        if nodes.contains("\"node_id\":42") {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        nodes.contains("\"node_id\":42"),
        "authenticated CSI did not create a node: {nodes}"
    );
    let latest = server.get("/api/v1/sensing/latest");
    assert!(
        latest.contains("sensing_update") || latest.contains("\"source\":\"esp32\""),
        "authenticated CSI did not publish a sensing update: {latest}"
    );
}

#[test]
fn unsigned_wasm_output_is_not_stored() {
    let server = Server::spawn("127.0.0.1", "esp32", true, false);
    send_udp(server.udp_port, &wasm(3, 77, 9, 42.5));
    std::thread::sleep(Duration::from_millis(300));
    let body = server.get("/api/v1/wasm-events");
    assert!(
        body.contains("no_data") || body.contains("null"),
        "unsigned WASM output was stored: {body}"
    );
    assert!(
        !body.contains("\"module_id\":77"),
        "unsigned WASM module id was stored: {body}"
    );
}

#[test]
fn authenticated_wasm_output_is_stored() {
    let server = Server::spawn("127.0.0.1", "esp32", true, false);
    let pkt = seal(&wasm(3, 77, 9, 42.5), key());
    send_udp(server.udp_port, &pkt);
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut body = String::new();
    while Instant::now() < deadline {
        body = server.get("/api/v1/wasm-events");
        if body.contains("\"module_id\":77") {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        body.contains("\"module_id\":77") && body.contains("42.5"),
        "authenticated WASM output was not stored: {body}"
    );
}

#[test]
fn udp_socket_follows_loopback_bind_address() {
    let server = Server::spawn("127.0.0.1", "esp32", true, false);
    // 127.0.0.1 is 0100007F in /proc/net/udp (little-endian).
    assert_bound_to(server.udp_port, "0100007F:");
    let listeners = udp_listeners(server.udp_port);
    for addr in listeners {
        assert!(
            !addr.starts_with("00000000:"),
            "UDP is bound to 0.0.0.0 while HTTP bind is 127.0.0.1 ({addr})"
        );
    }
}

#[test]
fn explicit_wildcard_bind_may_listen_on_all_interfaces() {
    let server = Server::spawn("0.0.0.0", "esp32", true, false);
    assert_bound_to(server.udp_port, "00000000:");
}

#[test]
fn auto_source_probe_binds_loopback_and_rejects_unsigned_vitals() {
    let dir = tempfile::tempdir().expect("tempdir").keep();
    let log_path = dir.join("server.log");
    let log = std::fs::File::create(&log_path).expect("log");
    let http_port = free_port();
    let ws_port = free_port();
    let udp_port = free_port();
    let bin = sensing_server_bin();
    let mut child = Command::new(bin)
        .current_dir(&dir)
        .arg("--bind-addr")
        .arg("127.0.0.1")
        .arg("--source")
        .arg("auto")
        .arg("--http-port")
        .arg(http_port.to_string())
        .arg("--ws-port")
        .arg(ws_port.to_string())
        .arg("--udp-port")
        .arg(udp_port.to_string())
        .arg("--tick-ms")
        .arg("1000")
        .arg("--ui-path")
        .arg(&dir)
        .env("RUST_LOG", "error")
        .env("SENSING_UDP_PSK", PSK_PLACEHOLDER)
        .stdout(Stdio::from(log.try_clone().expect("clone")))
        .stderr(Stdio::from(log))
        .spawn()
        .expect("spawn");

    // The auto probe binds UDP before HTTP is up. Keep offering an
    // authenticated CSI frame so the probe can select the ESP32 source.
    let offer = seal(&csi(5, -55), key());
    let offer_deadline = Instant::now() + Duration::from_secs(8);
    let mut saw_loopback = false;
    let mut saw_wildcard = false;
    while Instant::now() < offer_deadline {
        send_udp(udp_port, &offer);
        for addr in udp_listeners(udp_port) {
            if addr.starts_with("00000000:") {
                saw_wildcard = true;
            }
            if addr.starts_with("0100007F:") {
                saw_loopback = true;
            }
        }
        if http_get(http_port, "/health")
            .map(|b| b.contains("ok"))
            .unwrap_or(false)
        {
            break;
        }
        if child.try_wait().ok().flatten().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(
        !saw_wildcard,
        "auto-source probe bound UDP to 0.0.0.0 while --bind-addr is 127.0.0.1"
    );
    assert!(
        saw_loopback,
        "auto-source probe did not bind UDP to 127.0.0.1"
    );

    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if http_get(http_port, "/health")
            .map(|b| b.contains("ok"))
            .unwrap_or(false)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    // Unsigned vitals must not become live readings even if the probe
    // accepted the earlier authenticated CSI frame.
    send_udp(udp_port, &vitals(5, 0x01 | 0x02, 1_115_000, 4321, 1));
    std::thread::sleep(Duration::from_millis(300));
    let edge = http_get(http_port, "/api/v1/edge-vitals").unwrap_or_default();
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        !edge.contains("111.5"),
        "unsigned vitals were stored after auto-source startup: {edge}\n{}",
        log_tail(&log_path)
    );
}
