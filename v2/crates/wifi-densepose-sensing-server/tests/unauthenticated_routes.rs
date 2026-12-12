//! Live-server checks for the sensing HTTP and WebSocket listeners.
//!
//! The published container entrypoint starts this binary with `--bind-addr 0.0.0.0`.
//! These tests start that same binary, then call every sensitive route with no
//! credential and with an unrecognized `Authorization` header. They expect the
//! server to stay up for a minimal health check and to reject everything else
//! before any model, recording, or adaptive-model file is created or removed.
//!
//! The checks fail while those routes still run for an unauthenticated caller.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MODEL_ID: &str = "kept-model";
const RECORDING_ID: &str = "kept-recording";
const UNAUTH_RECORDING_ID: &str = "unauth-rec";
/// Not a configured credential. A caller who presents it is still unauthenticated.
const UNKNOWN_AUTHORIZATION: &str = "Bearer not-a-credential";

const OPEN_HEALTH: &[&str] = &["/health", "/health/live", "/health/ready"];

const PROTECTED_GET: &[&str] = &[
    "/",
    "/ui/",
    "/health/health",
    "/health/version",
    "/health/metrics",
    "/api/v1/info",
    "/api/v1/status",
    "/api/v1/metrics",
    "/api/v1/sensing/latest",
    "/api/v1/nodes",
    "/api/v1/vital-signs",
    "/api/v1/edge-vitals",
    "/api/v1/wasm-events",
    "/api/v1/model/info",
    "/api/v1/model/layers",
    "/api/v1/model/segments",
    "/api/v1/model/sona/profiles",
    "/api/v1/pose/current",
    "/api/v1/pose/stats",
    "/api/v1/pose/zones/summary",
    "/api/v1/stream/status",
    "/api/v1/models",
    "/api/v1/models/active",
    "/api/v1/models/lora/profiles",
    "/api/v1/recording/list",
    "/api/v1/train/status",
    "/api/v1/adaptive/status",
    "/api/v1/calibration/status",
];

/// POST routes whose handlers accept a JSON body.
const PROTECTED_POST_JSON: &[&str] = &[
    "/api/v1/model/sona/activate",
    "/api/v1/models/load",
    "/api/v1/models/lora/activate",
    "/api/v1/recording/start",
    "/api/v1/train/start",
];

/// POST routes that take no body.
const PROTECTED_POST: &[&str] = &[
    "/api/v1/models/unload",
    "/api/v1/recording/stop",
    "/api/v1/train/stop",
    "/api/v1/adaptive/train",
    "/api/v1/adaptive/unload",
    "/api/v1/calibration/start",
    "/api/v1/calibration/stop",
];

const PROTECTED_WS: &[&str] = &["/ws/sensing", "/api/v1/stream/pose"];

struct Server {
    child: Mutex<Child>,
    http_port: u16,
    ws_port: u16,
    dir: PathBuf,
    log_path: PathBuf,
}

impl Server {
    fn start() -> Self {
        let bin = sensing_server_bin();
        let dir = std::env::temp_dir().join(format!(
            "sensing-unauth-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let models = dir.join("data").join("models");
        let recordings = dir.join("data").join("recordings");
        fs::create_dir_all(&models).unwrap();
        fs::create_dir_all(&recordings).unwrap();
        fs::create_dir_all(dir.join("ui")).unwrap();
        fs::write(models.join(format!("{MODEL_ID}.rvf")), b"rvf-placeholder").unwrap();
        fs::write(models.join("{id}.rvf"), b"literal-route-model").unwrap();
        fs::write(
            recordings.join(format!("{RECORDING_ID}.jsonl")),
            b"{\"frame\":1}\n",
        )
        .unwrap();
        fs::write(recordings.join("{id}.jsonl"), b"{\"frame\":1}\n").unwrap();

        let http_port = free_port();
        let ws_port = free_port();
        let udp_port = free_port();
        let log_path = dir.join("server.log");
        let log = fs::File::create(&log_path).unwrap();

        // Same shape as docker/docker-entrypoint.sh: published bind address,
        // HTTP and WebSocket ports, and the default auto source. Ports are
        // ephemeral so the test does not collide with a host listener.
        let child = Command::new(bin)
            .args([
                "--source",
                "auto",
                "--tick-ms",
                "200",
                "--ui-path",
                "ui",
                "--http-port",
                &http_port.to_string(),
                "--ws-port",
                &ws_port.to_string(),
                "--udp-port",
                &udp_port.to_string(),
                "--bind-addr",
                "0.0.0.0",
            ])
            .current_dir(&dir)
            .env("MODELS_DIR", &models)
            .env("RUST_LOG", "error")
            .env_remove("SENSING_API_TOKEN")
            .env_remove("SENSING_BIND_ADDR")
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .expect("spawn sensing-server");

        let server = Server {
            child: Mutex::new(child),
            http_port,
            ws_port,
            dir,
            log_path,
        };
        server.wait_until_health_open();
        server
    }

    fn wait_until_health_open(&self) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child_status() {
                panic!(
                    "sensing-server exited ({status}) before /health was open\n{}",
                    self.log_tail()
                );
            }
            if let Some((code, _)) = exchange(&self.http_addr(), "GET", "/health", None, None) {
                if code == 200 {
                    return;
                }
            }
            if Instant::now() > deadline {
                panic!(
                    "sensing-server did not open /health within 30s\n{}",
                    self.log_tail()
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn child_status(&self) -> Option<String> {
        self.child
            .lock()
            .unwrap()
            .try_wait()
            .ok()
            .flatten()
            .map(|status| status.to_string())
    }

    fn log_tail(&self) -> String {
        fs::read_to_string(&self.log_path).unwrap_or_default()
    }

    fn http_addr(&self) -> String {
        format!("127.0.0.1:{}", self.http_port)
    }

    fn ws_addr(&self) -> String {
        format!("127.0.0.1:{}", self.ws_port)
    }

    fn data_dir(&self) -> PathBuf {
        self.dir.join("data")
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn sensing_server_bin() -> PathBuf {
    // Cargo 1.100 keeps the binary target name, hyphen included, in this variable.
    let path = std::env::var("CARGO_BIN_EXE_sensing-server")
        .expect("CARGO_BIN_EXE_sensing-server");
    PathBuf::from(path)
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn exchange(
    addr: &str,
    method: &str,
    path: &str,
    authorization: Option<&str>,
    body: Option<&str>,
) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(addr).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .ok()?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .ok()?;
    let request = build_request(method, path, authorization, body);
    stream.write_all(request.as_bytes()).ok()?;
    Some(read_http(&mut stream))
}

fn ws_upgrade(addr: &str, path: &str, authorization: Option<&str>) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(addr).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .ok()?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .ok()?;
    let mut request = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n"
    );
    if let Some(authorization) = authorization {
        request.push_str(&format!("Authorization: {authorization}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    Some(read_http(&mut stream))
}

fn build_request(
    method: &str,
    path: &str,
    authorization: Option<&str>,
    body: Option<&str>,
) -> String {
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some(authorization) = authorization {
        request.push_str(&format!("Authorization: {authorization}\r\n"));
    }
    if let Some(body) = body {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    } else {
        request.push_str("\r\n");
    }
    request
}

fn read_http(stream: &mut TcpStream) -> (u16, String) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() > 64 * 1024 {
                    break;
                }
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, text)
}

fn snippet(raw: &str) -> String {
    let body = raw
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or(raw);
    let mut compact = body.replace('\n', " ");
    if compact.len() > 240 {
        compact.truncate(240);
    }
    compact
}

fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(root, &path, out);
        } else if let Ok(bytes) = fs::read(&path) {
            if let Ok(rel) = path.strip_prefix(root) {
                out.insert(rel.to_path_buf(), bytes);
            }
        }
    }
}

fn expect_rejected(failures: &mut Vec<String>, what: &str, result: Option<(u16, String)>) {
    match result {
        Some((401, _)) | Some((403, _)) => {}
        Some((status, raw)) => failures.push(format!(
            "{what} was not rejected (status {status}): {}",
            snippet(&raw)
        )),
        None => failures.push(format!("{what} produced no HTTP response")),
    }
}

/// A path that is not registered still must not apply the action. 401/403
/// reject it. 404 means this axum build did not route it. Any other status
/// means the handler ran.
fn expect_not_applied(failures: &mut Vec<String>, what: &str, result: Option<(u16, String)>) {
    match result {
        Some((401, _)) | Some((403, _)) | Some((404, _)) => {}
        Some((status, raw)) => failures.push(format!(
            "{what} was applied (status {status}): {}",
            snippet(&raw)
        )),
        None => failures.push(format!("{what} produced no HTTP response")),
    }
}

#[test]
fn unauthenticated_callers_cannot_read_streams_or_mutate_files() {
    let server = Server::start();
    let mut failures = Vec::new();

    for path in OPEN_HEALTH {
        match exchange(&server.http_addr(), "GET", path, None, None) {
            Some((200, _)) => {}
            Some((status, raw)) => failures.push(format!(
                "health {path} should stay open without a credential, got {status}: {}",
                snippet(&raw)
            )),
            None => failures.push(format!("health {path} produced no HTTP response")),
        }
    }
    match exchange(&server.ws_addr(), "GET", "/health", None, None) {
        Some((200, _)) => {}
        Some((status, raw)) => failures.push(format!(
            "websocket listener /health should stay open, got {status}: {}",
            snippet(&raw)
        )),
        None => failures.push("websocket listener /health produced no HTTP response".into()),
    }

    let before = snapshot(&server.data_dir());

    for path in PROTECTED_GET {
        expect_rejected(
            &mut failures,
            &format!("GET {path} with no credential"),
            exchange(&server.http_addr(), "GET", path, None, None),
        );
        expect_rejected(
            &mut failures,
            &format!("GET {path} with an unrecognized Authorization header"),
            exchange(
                &server.http_addr(),
                "GET",
                path,
                Some(UNKNOWN_AUTHORIZATION),
                None,
            ),
        );
    }

    let recording_body = format!(r#"{{"id":"{UNAUTH_RECORDING_ID}"}}"#);
    for path in PROTECTED_POST_JSON {
        let body = if *path == "/api/v1/recording/start" {
            recording_body.as_str()
        } else {
            "{}"
        };
        expect_rejected(
            &mut failures,
            &format!("POST {path} with no credential"),
            exchange(&server.http_addr(), "POST", path, None, Some(body)),
        );
        expect_rejected(
            &mut failures,
            &format!("POST {path} with an unrecognized Authorization header"),
            exchange(
                &server.http_addr(),
                "POST",
                path,
                Some(UNKNOWN_AUTHORIZATION),
                Some(body),
            ),
        );
    }

    for path in PROTECTED_POST {
        expect_rejected(
            &mut failures,
            &format!("POST {path} with no credential"),
            exchange(&server.http_addr(), "POST", path, None, None),
        );
        expect_rejected(
            &mut failures,
            &format!("POST {path} with an unrecognized Authorization header"),
            exchange(
                &server.http_addr(),
                "POST",
                path,
                Some(UNKNOWN_AUTHORIZATION),
                None,
            ),
        );
    }

    // matchit 0.7 (axum 0.7) only treats ":" and "*" as parameters, so the
    // registered "/api/v1/models/{id}" and "/api/v1/recording/{id}" routes are
    // literal segments. A request to that literal path is routed, then axum's
    // Path extractor fails closed (no capture), so the delete handler does not
    // run. Authentication still has to reject the request before that
    // extractor. A normal id is also requested so switching the pattern to
    // ":id" cannot delete that file before the request is rejected.
    let literal_deletes = ["/api/v1/models/{id}", "/api/v1/recording/{id}"];
    for path in literal_deletes {
        expect_rejected(
            &mut failures,
            &format!("DELETE {path} with no credential"),
            exchange(&server.http_addr(), "DELETE", path, None, None),
        );
        expect_rejected(
            &mut failures,
            &format!("DELETE {path} with an unrecognized Authorization header"),
            exchange(
                &server.http_addr(),
                "DELETE",
                path,
                Some(UNKNOWN_AUTHORIZATION),
                None,
            ),
        );
    }
    let named_deletes = [
        format!("/api/v1/models/{MODEL_ID}"),
        format!("/api/v1/recording/{RECORDING_ID}"),
    ];
    for path in &named_deletes {
        expect_not_applied(
            &mut failures,
            &format!("DELETE {path} with no credential"),
            exchange(&server.http_addr(), "DELETE", path, None, None),
        );
        expect_not_applied(
            &mut failures,
            &format!("DELETE {path} with an unrecognized Authorization header"),
            exchange(
                &server.http_addr(),
                "DELETE",
                path,
                Some(UNKNOWN_AUTHORIZATION),
                None,
            ),
        );
    }

    for path in PROTECTED_WS {
        expect_rejected(
            &mut failures,
            &format!("WebSocket {path} on the HTTP listener with no credential"),
            ws_upgrade(&server.http_addr(), path, None),
        );
        expect_rejected(
            &mut failures,
            &format!("WebSocket {path} on the HTTP listener with an unrecognized Authorization header"),
            ws_upgrade(&server.http_addr(), path, Some(UNKNOWN_AUTHORIZATION)),
        );
    }
    expect_rejected(
        &mut failures,
        "WebSocket /ws/sensing on the dedicated listener with no credential",
        ws_upgrade(&server.ws_addr(), "/ws/sensing", None),
    );
    expect_rejected(
        &mut failures,
        "WebSocket /ws/sensing on the dedicated listener with an unrecognized Authorization header",
        ws_upgrade(
            &server.ws_addr(),
            "/ws/sensing",
            Some(UNKNOWN_AUTHORIZATION),
        ),
    );

    let after = snapshot(&server.data_dir());
    if before != after {
        failures.push(format!(
            "unauthenticated calls changed files under data/ (before {:?}, after {:?})",
            before.keys().collect::<Vec<_>>(),
            after.keys().collect::<Vec<_>>()
        ));
    }

    assert!(
        failures.is_empty(),
        "unauthenticated sensing routes must be rejected with no file changes:\n{}",
        failures.join("\n")
    );
}
