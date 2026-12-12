#!/usr/bin/env python3
"""Spec for the Seed CSI bridge TLS client.

An untrusted peer must not receive the HTTP request. These tests fail while
certificate verification is disabled, and pass once the client refuses that
peer before sending the bearer token.

Run from the repository root:
    python3 tests/security/test_seed_tls_reject_unauthorized.py
"""

from __future__ import annotations

import importlib.util
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BRIDGE_PATH = REPO_ROOT / "scripts" / "seed_csi_bridge.py"
PLACEHOLDER_TOKEN = "placeholder-seed-token"
CERT_ERROR = "CERTIFICATE_VERIFY_FAILED"


def load_bridge():
    spec = importlib.util.spec_from_file_location("seed_csi_bridge", BRIDGE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CapturingHandler(BaseHTTPRequestHandler):
    def _capture(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        authorization = self.headers.get("Authorization") or ""
        self.server.captured.append(
            {
                "method": self.command,
                "path": self.path,
                "bearer": authorization.startswith("Bearer ") and len(authorization) > len("Bearer "),
            }
        )
        if self.path.startswith("/api/v1/status"):
            body = json.dumps(
                {
                    "device_id": "0123456789abcdef",
                    "total_vectors": 0,
                    "epoch": 1,
                    "dimension": 8,
                }
            ).encode()
        else:
            body = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        self._capture()

    def do_POST(self) -> None:
        self._capture()

    def log_message(self, fmt: str, *args) -> None:
        return


class UntrustedPeer:
    def __init__(self) -> None:
        self.directory = tempfile.TemporaryDirectory(prefix="seed-tls-")
        key = Path(self.directory.name) / "key.pem"
        cert = Path(self.directory.name) / "cert.pem"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(key), "-out", str(cert),
                "-days", "1", "-nodes", "-subj", "/CN=untrusted.invalid",
            ],
            check=True,
            capture_output=True,
        )
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), CapturingHandler)
        self.httpd.captured = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.directory.cleanup()


class SeedTlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bridge = load_bridge()

    def setUp(self) -> None:
        self.peer = UntrustedPeer()
        self.client = self.bridge.SeedClient(self.peer.url, PLACEHOLDER_TOKEN)

    def tearDown(self) -> None:
        self.peer.close()

    def assert_refused(self, error: BaseException | None) -> None:
        delivered = ", ".join(
            f"{item['method']} {item['path']} bearer={item['bearer']}"
            for item in self.peer.httpd.captured
        )
        self.assertEqual(
            self.peer.httpd.captured,
            [],
            f"untrusted certificate peer received HTTP: {delivered}",
        )
        self.assertIsNotNone(error, "client accepted the untrusted certificate")
        self.assertIn(CERT_ERROR, str(error))

    def _exercise(self, call) -> None:
        error = None
        try:
            call()
        except Exception as exc:
            error = exc
        self.assert_refused(error)

    def test_ingest_refuses_untrusted_peer(self) -> None:
        self._exercise(lambda: self.client.ingest([(1, [0.0] * 8)]))

    def test_query_refuses_untrusted_peer(self) -> None:
        self._exercise(lambda: self.client.query([0.0] * 8, k=1))

    def test_compact_refuses_untrusted_peer(self) -> None:
        self._exercise(lambda: self.client.compact())

    def test_verify_witness_refuses_untrusted_peer(self) -> None:
        self._exercise(lambda: self.client.verify_witness())

    def test_status_refuses_untrusted_peer(self) -> None:
        self._exercise(lambda: self.client.status())

    def test_boundary_refuses_untrusted_peer(self) -> None:
        self._exercise(lambda: self.client.boundary())

    def test_coherence_profile_refuses_untrusted_peer(self) -> None:
        self._exercise(lambda: self.client.coherence_profile())

    def test_graph_stats_refuses_untrusted_peer(self) -> None:
        self._exercise(lambda: self.client.graph_stats())

    def test_read_pir_refuses_untrusted_peer(self) -> None:
        # read_pir swallows transport errors and returns None. The peer must
        # still not observe an HTTP request.
        result = self.client.read_pir(pin=6)
        delivered = ", ".join(
            f"{item['method']} {item['path']} bearer={item['bearer']}"
            for item in self.peer.httpd.captured
        )
        self.assertEqual(self.peer.httpd.captured, [], f"untrusted peer received HTTP: {delivered}")
        self.assertIsNone(result)

    def test_cli_compact_refuses_untrusted_peer(self) -> None:
        env = os.environ.copy()
        env.pop("NODE_TLS_REJECT_UNAUTHORIZED", None)
        completed = subprocess.run(
            [
                sys.executable,
                str(BRIDGE_PATH),
                "--seed-url",
                self.peer.url,
                "--token",
                PLACEHOLDER_TOKEN,
                "--compact",
            ],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        delivered = ", ".join(
            f"{item['method']} {item['path']} bearer={item['bearer']}"
            for item in self.peer.httpd.captured
        )
        self.assertEqual(self.peer.httpd.captured, [], f"untrusted peer received HTTP: {delivered}")
        self.assertIn(CERT_ERROR, completed.stdout + completed.stderr)

    def test_cli_bridge_does_not_deliver_ingest_to_untrusted_peer(self) -> None:
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", 0))
        udp_port = udp.getsockname()[1]
        udp.close()
        env = os.environ.copy()
        completed = subprocess.Popen(
            [
                sys.executable,
                str(BRIDGE_PATH),
                "--seed-url",
                self.peer.url,
                "--token",
                PLACEHOLDER_TOKEN,
                "--bind-addr",
                "127.0.0.1",
                "--udp-port",
                str(udp_port),
                "--batch-size",
                "1",
                "--flush-interval",
                "0.2",
                "--validate",
            ],
            cwd=REPO_ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            output = ""
            # status() runs before the UDP loop. With verification disabled it
            # succeeds and the loop ingests; with verification enabled the
            # process exits on the certificate error.
            try:
                output, _ = completed.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                packet = struct.pack(
                    self.bridge.FEATURE_PKT_FMT,
                    self.bridge.MAGIC_FEATURES,
                    1,
                    0,
                    1,
                    1,
                    *([0.25] * 8),
                )
                sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sender.sendto(packet, ("127.0.0.1", udp_port))
                sender.close()
                try:
                    output, _ = completed.communicate(timeout=8)
                except subprocess.TimeoutExpired:
                    completed.kill()
                    extra, _ = completed.communicate()
                    output = (output or "") + (extra or "")
        finally:
            if completed.poll() is None:
                completed.kill()
                completed.wait(timeout=5)
        bearer = [item for item in self.peer.httpd.captured if item["bearer"]]
        self.assertEqual(
            bearer,
            [],
            f"untrusted peer received a bearer token on {[item['path'] for item in bearer]}",
        )
        if not bearer:
            self.assertIn(CERT_ERROR, output)


if __name__ == "__main__":
    unittest.main()
