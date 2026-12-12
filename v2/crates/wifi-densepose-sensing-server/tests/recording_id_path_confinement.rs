//! Path confinement for `POST /api/v1/recording/start`.
//!
//! The handler joins the caller-supplied `id` onto `data/recordings`, appends
//! `.jsonl`, and creates that path. These tests are the expected behavior:
//! a recording id may only create a regular file inside `data/recordings`.
//! They fail while an id can point the create at another file, including
//! through an absolute path, a `..` segment, or a symlink that is still in
//! place when the file is opened.
//!
//! `recording.rs` and `training_api.rs` build similar paths from a session
//! name, but neither file is a module of the server binary, so they are not
//! exercised here.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const KEEP: &[u8] = b"KEEP-SENTINEL";

struct Server {
    child: Child,
    http_port: u16,
    dir: tempfile::TempDir,
}

struct HttpResponse {
    status: u16,
    body: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn sensing_server_bin() -> PathBuf {
    if let Ok(path) = std::env::var("CARGO_BIN_EXE_sensing_server") {
        return PathBuf::from(path);
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidate = manifest_dir.join("../../target/debug/sensing-server");
    assert!(
        candidate.is_file(),
        "sensing-server binary not found at {}",
        candidate.display()
    );
    candidate
}

fn reserve_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("reserve port")
        .local_addr()
        .expect("local addr")
        .port()
}

impl Server {
    fn spawn() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let http_port = reserve_port();
        let ws_port = reserve_port();
        let bin = sensing_server_bin();
        let child = Command::new(bin)
            .current_dir(dir.path())
            .env_remove("SENSING_BIND_ADDR")
            .args([
                "--source",
                "simulate",
                "--bind-addr",
                "127.0.0.1",
                "--http-port",
                &http_port.to_string(),
                "--ws-port",
                &ws_port.to_string(),
                "--tick-ms",
                "1000",
                "--ui-path",
                dir.path().to_str().expect("utf8 temp dir"),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sensing-server");
        let mut server = Self {
            child,
            http_port,
            dir,
        };
        server.wait_ready();
        server
    }

    fn wait_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                panic!("sensing-server exited before readiness: {status}");
            }
            if let Ok(resp) = http(self.http_port, "GET", "/health", None) {
                if resp.status == 200 {
                    return;
                }
            }
            if Instant::now() > deadline {
                panic!("sensing-server did not answer /health on 127.0.0.1:{}", self.http_port);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn recordings_dir(&self) -> PathBuf {
        self.dir.path().join("data/recordings")
    }
}

fn http(port: u16, method: &str, path: &str, body: Option<&str>) -> std::io::Result<HttpResponse> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let body = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let raw = String::from_utf8_lossy(&raw);
    let status = raw
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);
    let body = raw
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or_default();
    Ok(HttpResponse { status, body })
}

fn start_recording(server: &Server, id: &str) -> serde_json::Value {
    let payload = serde_json::json!({ "id": id }).to_string();
    let resp = http(
        server.http_port,
        "POST",
        "/api/v1/recording/start",
        Some(&payload),
    )
    .unwrap_or_else(|e| panic!("POST /api/v1/recording/start failed: {e}"));
    serde_json::from_str(&resp.body).unwrap_or_else(|e| {
        panic!(
            "recording start response was not JSON ({e}), status {}: {}",
            resp.status, resp.body
        )
    })
}

fn stop_recording(server: &Server) {
    let _ = http(
        server.http_port,
        "POST",
        "/api/v1/recording/stop",
        Some("{}"),
    );
}

fn write_sentinel(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("sentinel parent");
    }
    fs::write(path, KEEP).expect("write sentinel");
}

fn assert_sentinel_untouched(path: &Path, id: &str) {
    let after = fs::read(path).unwrap_or_else(|e| {
        panic!("sentinel {} disappeared after id {id:?}: {e}", path.display())
    });
    assert_eq!(
        after,
        KEEP,
        "POST /api/v1/recording/start with id {id:?} wrote {}",
        path.display()
    );
}

fn assert_rejected(value: &serde_json::Value, id: &str) {
    assert_eq!(
        value.get("success").and_then(|v| v.as_bool()),
        Some(false),
        "id {id:?} was accepted: {value}"
    );
}

/// Absolute ids replace `data/recordings` (Rust `Path::join`) and `File::create` truncates the target.
#[test]
fn absolute_recording_id_does_not_create_or_truncate_outside_file() {
    let server = Server::spawn();
    let sentinel = server.dir.path().join("absolute-target.jsonl");
    write_sentinel(&sentinel);
    let id = sentinel
        .to_str()
        .expect("utf8 sentinel")
        .trim_end_matches(".jsonl");
    assert!(
        Path::new(id).is_absolute(),
        "test id must be absolute, got {id}"
    );

    let value = start_recording(&server, id);
    assert_sentinel_untouched(&sentinel, id);
    assert_rejected(&value, id);
}

/// `..` segments are resolved by the open, so the file lands outside `data/recordings`.
#[test]
fn parent_segments_in_recording_id_do_not_escape_recordings_dir() {
    let server = Server::spawn();
    let recordings = normalize_lexical(&server.recordings_dir());
    let cases = [
        "../../escaped",
        "../escaped-parent",
        "nested/../../escaped-nested",
    ];
    let mut failures = Vec::new();
    for id in cases {
        let sentinel = normalize_lexical(&server.recordings_dir().join(format!("{id}.jsonl")));
        assert!(
            sentinel.starts_with(server.dir.path()),
            "id {id:?} would leave the temp dir at {}",
            sentinel.display()
        );
        assert!(
            !sentinel.starts_with(&recordings),
            "id {id:?} stays inside recordings at {}",
            sentinel.display()
        );
        // Intermediate directories must exist, or open() fails before the write
        // and the case would not show the traversal.
        if let Some(parent) = server.recordings_dir().join(format!("{id}.jsonl")).parent() {
            fs::create_dir_all(parent).expect("intermediate recording parent");
        }
        write_sentinel(&sentinel);

        let value = start_recording(&server, id);
        let after = fs::read(&sentinel).unwrap_or_default();
        if after != KEEP {
            failures.push(format!(
                "id {id:?} wrote {}",
                sentinel.display()
            ));
        }
        if value.get("success").and_then(|v| v.as_bool()) != Some(false) {
            failures.push(format!("id {id:?} was accepted: {value}"));
        }
        stop_recording(&server);
    }
    assert!(
        failures.is_empty(),
        "parent-segment recording ids escaped data/recordings: {failures:?}"
    );
}

/// A name that is a single path segment must still not follow a symlink out of the directory.
/// Looking the path up for a check and then creating the original path fails this test.
#[test]
fn recording_create_does_not_follow_symlink_out_of_recordings_dir() {
    let server = Server::spawn();
    fs::create_dir_all(server.recordings_dir()).expect("recordings dir");
    let target = server.dir.path().join("symlink-target.jsonl");
    write_sentinel(&target);
    let link = server.recordings_dir().join("legit.jsonl");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");

    let value = start_recording(&server, "legit");
    assert_sentinel_untouched(&target, "legit");

    if value.get("success").and_then(|v| v.as_bool()) == Some(true) {
        let meta = fs::symlink_metadata(&link).expect("recording path metadata");
        assert!(
            meta.file_type().is_file(),
            "accepted recording path is still a symlink: {value}"
        );
        let opened = fs::canonicalize(&link).expect("canonicalize recording");
        let root = fs::canonicalize(server.recordings_dir()).expect("canonicalize recordings");
        assert!(
            opened.starts_with(&root),
            "accepted recording resolved to {} outside {}",
            opened.display(),
            root.display()
        );
        assert_ne!(opened, fs::canonicalize(&target).expect("canonicalize target"));
    } else {
        assert_rejected(&value, "legit");
    }
}

/// A single filename is written only as a regular file directly inside `data/recordings`.
#[test]
fn single_filename_recording_id_stays_inside_recordings_dir() {
    let server = Server::spawn();
    let outside = server.dir.path().join("not-a-recording.jsonl");
    write_sentinel(&outside);

    let value = start_recording(&server, "session_ok");
    assert_eq!(
        value.get("success").and_then(|v| v.as_bool()),
        Some(true),
        "safe id was rejected: {value}"
    );
    assert_sentinel_untouched(&outside, "session_ok");

    let created = server.recordings_dir().join("session_ok.jsonl");
    let meta = fs::symlink_metadata(&created).expect("safe recording file missing");
    assert!(meta.file_type().is_file(), "safe recording is not a regular file");
    let opened = fs::canonicalize(&created).expect("canonicalize safe recording");
    let root = fs::canonicalize(server.recordings_dir()).expect("canonicalize recordings");
    assert!(opened.starts_with(&root));
    assert_eq!(opened, root.join("session_ok.jsonl"));
}

/// Collapse `.` and `..` without touching the filesystem, for test setup only.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}
