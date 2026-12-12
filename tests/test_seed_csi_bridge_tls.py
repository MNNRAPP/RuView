#!/usr/bin/env python3
"""Spec tests for TLS verification in the CSI-to-Seed bridge.

SeedClient is what ``main`` builds for the default bridge loop, ``--stats``,
and ``--compact``. These tests point that client at a local TLS peer and
require every call to stop before the peer sees an HTTP request.

The peer is either an attacker-generated certificate, or a certificate that
chains to a trust anchor but names a different host. Both are the cases
disabled verification accepts.

The tests fail while verification is disabled. They pass once the client
checks the server certificate and the hostname before it writes a request.
Run them with::

    python -m unittest tests/test_seed_csi_bridge_tls.py
"""

from __future__ import annotations

import http.server
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import seed_csi_bridge  # noqa: E402


# Obvious placeholder. Not a real pairing token.
PLACEHOLDER_TOKEN = "placeholder-token"

# Authenticated calls. Each one is a SeedClient method that sends the bearer
# token through the same SSL context.
AUTHENTICATED_CALLS = (
    ("ingest", lambda client: client.ingest([(1, [0.0, 1.0])])),
    ("query", lambda client: client.query([0.0, 1.0], k=1)),
    ("compact", lambda client: client.compact()),
    ("verify_witness", lambda client: client.verify_witness()),
)

# Calls that share the SSL context but do not attach the bearer token.
# read_pir swallows connection errors, so it is checked separately.
UNAUTHENTICATED_CALLS = (
    ("status", lambda client: client.status()),
    ("boundary", lambda client: client.boundary()),
    ("coherence_profile", lambda client: client.coherence_profile()),
    ("graph_stats", lambda client: client.graph_stats()),
)


class _RecordingHandler(http.server.BaseHTTPRequestHandler):
    """Record that an HTTP request arrived. Do not store header values."""

    def _record(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)
        self.server.captured.append(
            {
                "method": self.command,
                "path": self.path.split("?", 1)[0],
                "had_authorization": self.headers.get("Authorization") is not None,
                "had_body": length > 0,
            }
        )
        payload = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _record
    do_POST = _record

    def log_message(self, fmt: str, *args) -> None:
        return


class _RecordingServer(http.server.ThreadingHTTPServer):
    def __init__(self, certfile: str, keyfile: str):
        super().__init__(("127.0.0.1", 0), _RecordingHandler)
        self.captured: list[dict] = []
        self.daemon_threads = True
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile, keyfile)
        self.socket = context.wrap_socket(self.socket, server_side=True)
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        return f"https://{host}:{port}"

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
        self._thread.join(timeout=5)


def _openssl(workdir: Path, *args: str) -> None:
    subprocess.run(
        ["openssl", *args],
        cwd=workdir,
        check=True,
        capture_output=True,
    )


def _write_attacker_cert(workdir: Path) -> tuple[Path, Path]:
    """Self-signed certificate an on-path peer can generate."""
    cert = workdir / "attacker.pem"
    key = workdir / "attacker.key"
    _openssl(
        workdir,
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        key.name,
        "-out",
        cert.name,
        "-days",
        "1",
        "-nodes",
        "-subj",
        "/CN=attacker.invalid",
        "-addext",
        "subjectAltName=DNS:attacker.invalid",
    )
    return cert, key


def _write_wrong_host_cert(workdir: Path) -> tuple[Path, Path, Path]:
    """Leaf signed by a local CA, with a name that is not the request host."""
    ca_cert = workdir / "ca.pem"
    ca_key = workdir / "ca.key"
    leaf = workdir / "leaf.pem"
    leaf_key = workdir / "leaf.key"
    csr = workdir / "leaf.csr"
    _openssl(
        workdir,
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        ca_key.name,
        "-out",
        ca_cert.name,
        "-days",
        "1",
        "-nodes",
        "-subj",
        "/CN=Test CA",
    )
    _openssl(
        workdir,
        "req",
        "-newkey",
        "rsa:2048",
        "-keyout",
        leaf_key.name,
        "-out",
        csr.name,
        "-nodes",
        "-subj",
        "/CN=not-the-seed.example",
        "-addext",
        "subjectAltName=DNS:not-the-seed.example",
    )
    _openssl(
        workdir,
        "x509",
        "-req",
        "-in",
        csr.name,
        "-CA",
        ca_cert.name,
        "-CAkey",
        ca_key.name,
        "-CAcreateserial",
        "-out",
        leaf.name,
        "-days",
        "1",
        "-copy_extensions",
        "copy",
    )
    return ca_cert, leaf, leaf_key


class _SeedClientTlsTests:
    """Shared assertions for one local TLS peer.

    Not a TestCase itself. Subclasses mix this in so the loader does not
    collect the base.
    """

    server: _RecordingServer
    trust_env: str | None

    @classmethod
    def tearDownClass(cls) -> None:
        saved = getattr(cls, "_saved_ssl_cert_file", None)
        if saved is None:
            os.environ.pop("SSL_CERT_FILE", None)
        else:
            os.environ["SSL_CERT_FILE"] = saved
        server = getattr(cls, "server", None)
        if server is not None:
            server.stop()
        workdir = getattr(cls, "_workdir", None)
        if workdir is not None:
            workdir.cleanup()

    def setUp(self) -> None:
        self.server.captured.clear()
        if self.trust_env is None:
            os.environ.pop("SSL_CERT_FILE", None)
        else:
            os.environ["SSL_CERT_FILE"] = self.trust_env
        self.client = seed_csi_bridge.SeedClient(
            self.server.base_url, PLACEHOLDER_TOKEN
        )

    def _assert_peer_received_nothing(self, call, *, must_raise: bool) -> None:
        raised = False
        try:
            call(self.client)
        except Exception:
            raised = True
        self.assertEqual(
            self.server.captured,
            [],
            "unverified peer received an HTTP request",
        )
        if must_raise:
            self.assertTrue(
                raised,
                "request completed against an unverified peer",
            )

    def test_authenticated_calls_do_not_reach_unverified_peer(self) -> None:
        for name, call in AUTHENTICATED_CALLS:
            with self.subTest(call=name):
                self.server.captured.clear()
                self._assert_peer_received_nothing(call, must_raise=True)

    def test_unauthenticated_calls_do_not_reach_unverified_peer(self) -> None:
        for name, call in UNAUTHENTICATED_CALLS:
            with self.subTest(call=name):
                self.server.captured.clear()
                self._assert_peer_received_nothing(call, must_raise=True)

    def test_read_pir_does_not_reach_unverified_peer(self) -> None:
        # read_pir catches connection failures and returns None. The peer
        # must still not see the request.
        result = self.client.read_pir()
        self.assertEqual(
            self.server.captured,
            [],
            "unverified peer received an HTTP request",
        )
        self.assertIsNone(result)


class AttackerCertificateTests(_SeedClientTlsTests, unittest.TestCase):
    """Peer presents a certificate it generated. No trust anchor knows it."""

    trust_env = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._saved_ssl_cert_file = os.environ.get("SSL_CERT_FILE")
        cls._workdir = tempfile.TemporaryDirectory(prefix="seed-csi-tls-")
        workdir = Path(cls._workdir.name)
        cert, key = _write_attacker_cert(workdir)
        cls.trust_env = None
        os.environ.pop("SSL_CERT_FILE", None)
        cls.server = _RecordingServer(str(cert), str(key))


class WrongHostnameTests(_SeedClientTlsTests, unittest.TestCase):
    """Peer certificate chains to a trust anchor but names another host.

    A fix that only turns certificate checking back on, and leaves hostname
    checking off, still completes this handshake and still sends the token.
    """

    trust_env = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._saved_ssl_cert_file = os.environ.get("SSL_CERT_FILE")
        cls._workdir = tempfile.TemporaryDirectory(prefix="seed-csi-tls-")
        workdir = Path(cls._workdir.name)
        ca_cert, leaf, leaf_key = _write_wrong_host_cert(workdir)
        cls.trust_env = str(ca_cert)
        os.environ["SSL_CERT_FILE"] = cls.trust_env
        cls.server = _RecordingServer(str(leaf), str(leaf_key))


if __name__ == "__main__":
    unittest.main()
