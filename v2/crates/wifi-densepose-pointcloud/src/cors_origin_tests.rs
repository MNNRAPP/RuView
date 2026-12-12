//! Spec for the point-cloud server's cross-origin policy.
//!
//! These tests drive `serve` — the same listener `ruview-pointcloud serve`
//! starts — and send the Origin values a browser would. They fail while the
//! server treats `null` or a `http://localhost` / `http://127.0.0.1` prefix
//! as allowed and echoes that origin on the live feed.
//!
//! An origin is acceptable only when it is exactly `https://ruvnet.github.io`,
//! or `http://localhost` / `http://127.0.0.1` with an optional single numeric
//! port in 1..=65535. The `Access-Control-Allow-Origin` value must be that
//! exact request origin. `null`, prefix lookalikes, and `*` are not.

use super::serve;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::OnceLock;
use std::time::Duration;

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

fn header<'a>(res: &'a HttpResponse, name: &str) -> Option<&'a str> {
    res.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn exchange(
    port: u16,
    method: &str,
    path: &str,
    origin: Option<&str>,
    extra: &[(&str, &str)],
) -> HttpResponse {
    let mut last_err = String::new();
    for _ in 0..20 {
        match exchange_once(port, method, path, origin, extra) {
            Ok(res) => return res,
            Err(e) => {
                last_err = e;
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    panic!("request {method} {path} failed: {last_err}");
}

fn exchange_once(
    port: u16,
    method: &str,
    path: &str,
    origin: Option<&str>,
    extra: &[(&str, &str)],
) -> Result<HttpResponse, String> {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n"
    );
    if let Some(origin) = origin {
        req.push_str("Origin: ");
        req.push_str(origin);
        req.push_str("\r\n");
    }
    for (name, value) in extra {
        req.push_str(name);
        req.push_str(": ");
        req.push_str(value);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    sock.write_all(req.as_bytes()).map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    sock.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    parse_response(&raw)
}

fn parse_response(raw: &[u8]) -> Result<HttpResponse, String> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("no header terminator in {text:?}"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or("empty status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("missing status code")?
        .parse()
        .map_err(|e| format!("status parse: {e}"))?;
    let headers = lines
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (name, value) = line.split_once(':').unwrap_or((line, ""));
            (name.trim().to_string(), value.trim().to_string())
        })
        .collect();
    Ok(HttpResponse {
        status,
        headers,
        body: body.to_string(),
    })
}

fn server_port() -> u16 {
    static PORT: OnceLock<u16> = OnceLock::new();
    *PORT.get_or_init(|| {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe bind");
        let port = probe.local_addr().expect("probe addr").port();
        drop(probe);
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("runtime");
            rt.block_on(async move {
                serve(&format!("127.0.0.1:{port}"), None)
                    .await
                    .expect("point cloud server");
            });
        });
        let health = exchange(port, "GET", "/health", None, &[]);
        assert_eq!(health.status, 200, "server did not become ready");
        port
    })
}

fn assert_feed(path: &str, body: &str) {
    let value: serde_json::Value =
        serde_json::from_str(body).unwrap_or_else(|e| panic!("{path} is not JSON: {e}: {body}"));
    match path {
        "/api/splats" => {
            let splats = value["splats"]
                .as_array()
                .unwrap_or_else(|| panic!("splats missing: {body}"));
            assert!(!splats.is_empty(), "expected a point-cloud splat list");
            assert!(
                splats[0].get("center").is_some(),
                "splat is missing geometry"
            );
        }
        "/api/cloud" => {
            let points = value["cloud"]
                .as_array()
                .unwrap_or_else(|| panic!("cloud missing: {body}"));
            assert!(!points.is_empty(), "expected camera/demo cloud points");
        }
        "/api/status" => {
            assert_eq!(value["status"], "ok");
        }
        other => panic!("no feed assertion for {other}"),
    }
    let vitals = &value["pipeline"]["vitals"];
    assert!(
        vitals.get("breathing_rate").and_then(|v| v.as_f64()).is_some(),
        "breathing_rate missing from {path}: {body}"
    );
    assert!(
        vitals.get("heart_rate").and_then(|v| v.as_f64()).is_some(),
        "heart_rate missing from {path}: {body}"
    );
    assert!(
        value["pipeline"].get("skeleton").is_some(),
        "skeleton missing from {path}: {body}"
    );
}

fn wait_for_feed(port: u16) {
    for _ in 0..40 {
        let res = exchange(port, "GET", "/api/splats", None, &[]);
        if res.status == 200 && res.body.contains("\"breathing_rate\"") {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("pipeline vitals were not published on /api/splats");
}

/// Origins a browser on an attacker page can actually send.
fn rejected_origins() -> &'static [&'static str] {
    &[
        // Sandboxed iframe (and file://). Serialized origin is the four letters "null".
        "null",
        // Host only has to *begin* with localhost / 127.0.0.1 under the prefix check.
        "http://localhost.attacker.example",
        "http://localhost.attacker.example:9880",
        "http://localhostevil.example",
        "http://127.0.0.1.attacker.example",
        "http://127.0.0.1.attacker.example:80",
        "http://127.0.0.1.attacker.example:9880",
        "http://127.0.0.1:9880.attacker.example",
        "http://localhost:9880.attacker.example",
        // Prefix match also accepts a non-numeric port and trailing junk.
        "http://127.0.0.1:not-a-port",
        "http://localhost:9880/",
        "http://127.0.0.1:9880/",
        // Unrelated sites.
        "https://evil.example",
        "http://evil.example",
        "https://localhost.attacker.example",
        "https://127.0.0.1.attacker.example",
    ]
}

fn accepted_origins(port: u16) -> Vec<String> {
    vec![
        "https://ruvnet.github.io".to_string(),
        format!("http://127.0.0.1:{port}"),
        format!("http://localhost:{port}"),
        "http://127.0.0.1:9880".to_string(),
        "http://localhost:80".to_string(),
        "http://127.0.0.1".to_string(),
        "http://localhost".to_string(),
    ]
}

const FEED_PATHS: &[&str] = &["/api/splats", "/api/cloud", "/api/status"];

/// Every route on the server uses the same CORS layer, including the ones
/// that do not carry the point cloud.
const ALL_PATHS: &[&str] = &["/api/splats", "/api/cloud", "/api/status", "/", "/health"];

#[test]
fn rejected_origins_cannot_read_the_live_feed() {
    let port = server_port();
    wait_for_feed(port);
    for path in FEED_PATHS {
        for origin in rejected_origins() {
            let res = exchange(port, "GET", path, Some(origin), &[]);
            assert_eq!(
                res.status, 200,
                "{path} must still return the feed to a loopback client; CORS is what hides it"
            );
            assert_feed(path, &res.body);
            let acao = header(&res, "access-control-allow-origin");
            assert_ne!(
                acao,
                Some(*origin),
                "{path} reflected {origin:?}, so a page at that origin can read the feed: {}",
                res.body
            );
            assert_ne!(
                acao,
                Some("*"),
                "{path} used a wildcard, which also exposes the feed"
            );
        }
    }
}

#[test]
fn preflight_does_not_authorize_a_rejected_origin() {
    let port = server_port();
    for path in ALL_PATHS {
        for origin in rejected_origins() {
            let res = exchange(
                port,
                "OPTIONS",
                path,
                Some(origin),
                &[
                    ("Access-Control-Request-Method", "GET"),
                    ("Access-Control-Request-Headers", "content-type"),
                ],
            );
            let acao = header(&res, "access-control-allow-origin");
            assert_ne!(
                acao,
                Some(*origin),
                "preflight for {path} reflected {origin:?}"
            );
            assert_ne!(acao, Some("*"), "preflight for {path} used a wildcard");
            // A second lookup between check and use must not stamp a
            // previously allowed origin onto this preflight.
            let allowed = exchange(
                port,
                "OPTIONS",
                path,
                Some("https://ruvnet.github.io"),
                &[("Access-Control-Request-Method", "GET")],
            );
            assert_eq!(
                header(&allowed, "access-control-allow-origin"),
                Some("https://ruvnet.github.io")
            );
            let again = exchange(
                port,
                "OPTIONS",
                path,
                Some(origin),
                &[("Access-Control-Request-Method", "GET")],
            );
            assert_ne!(
                header(&again, "access-control-allow-origin"),
                Some(*origin),
                "preflight re-checked {origin:?} and still reflected it"
            );
            assert_ne!(
                header(&again, "access-control-allow-origin"),
                Some("https://ruvnet.github.io"),
                "preflight for {origin:?} reused the previously authorized origin"
            );
        }
    }
}

#[test]
fn accepted_origins_are_echoed_exactly_on_the_feed() {
    let port = server_port();
    wait_for_feed(port);
    let origins = accepted_origins(port);
    for path in FEED_PATHS {
        for origin in &origins {
            let res = exchange(port, "GET", path, Some(origin), &[]);
            assert_eq!(res.status, 200, "{path} for {origin}");
            assert_feed(path, &res.body);
            assert_eq!(
                header(&res, "access-control-allow-origin"),
                Some(origin.as_str()),
                "{path} must echo the exact allowed origin {origin}"
            );
        }
    }
}

#[test]
fn rejected_origins_are_not_reflected_on_viewer_or_health() {
    let port = server_port();
    for path in ["/", "/health"] {
        for origin in rejected_origins() {
            let res = exchange(port, "GET", path, Some(origin), &[]);
            assert_eq!(res.status, 200, "{path}");
            let acao = header(&res, "access-control-allow-origin");
            assert_ne!(
                acao,
                Some(*origin),
                "{path} reflected {origin:?}"
            );
            assert_ne!(acao, Some("*"), "{path} used a wildcard");
        }
    }
}

#[test]
fn allowed_origin_is_not_reused_for_the_next_request() {
    let port = server_port();
    wait_for_feed(port);
    let allowed = "https://ruvnet.github.io";
    let attacker = "http://localhost.attacker.example";
    for path in FEED_PATHS {
        let first = exchange(port, "GET", path, Some(allowed), &[]);
        assert_eq!(
            header(&first, "access-control-allow-origin"),
            Some(allowed)
        );
        let second = exchange(port, "GET", path, Some(attacker), &[]);
        assert_feed(path, &second.body);
        assert_ne!(
            header(&second, "access-control-allow-origin"),
            Some(attacker)
        );
        assert_ne!(
            header(&second, "access-control-allow-origin"),
            Some(allowed),
            "{path} applied the previously authorized origin to a different request"
        );
    }
}
