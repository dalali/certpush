#!/usr/bin/env python3
"""Standalone synthetic tests; no appliance, image or external service."""
import contextlib
import http.client
import importlib.util
import io
import pathlib
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
from unittest import mock

spec = importlib.util.spec_from_file_location(
    "opnsense_setup", pathlib.Path(__file__).with_name("opnsense-setup.py")
)
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)


class SaveSettings(unittest.TestCase):
    def test_expected_transport_interruption(self):
        for err in (
            ConnectionResetError("fixture"),
            http.client.RemoteDisconnected("fixture"),
            http.client.IncompleteRead(b"fixture", 50),
            ssl.SSLEOFError("fixture"),
        ):
            for wrapped in (False, True):
                with self.subTest(kind=type(err).__name__, wrapped=wrapped):
                    req = mock.Mock(side_effect=urllib.error.URLError(err) if wrapped else err)
                    stderr = io.StringIO()
                    with contextlib.redirect_stderr(stderr):
                        setup.save_settings(req, [["ssl-certref", "fixture"]])
                    req.assert_called_once_with("POST", "/system_advanced_admin.php", [["ssl-certref", "fixture"]])
                    self.assertEqual(stderr.getvalue(), "save settings response interrupted; checking certificate\n")

    def test_unexpected_failures_and_refusals(self):
        rejected = urllib.error.HTTPError(
            "https://example.test", 403, ConnectionResetError("fixture"), {}, None
        )
        errors = (
            rejected,
            ssl.SSLError("fixture"),
            ssl.SSLCertVerificationError("fixture"),
            TimeoutError("fixture"),
            InterruptedError("fixture"),
            ConnectionRefusedError("fixture"),
            ValueError("fixture"),
            urllib.error.URLError("fixture"),
            http.client.IncompleteRead(b"<div class='alert alert-danger'>fixture", 50),
        )
        for err in errors:
            for wrapped in (False, True):
                with self.subTest(kind=type(err).__name__, wrapped=wrapped):
                    req = mock.Mock(side_effect=urllib.error.URLError(err) if wrapped else err)
                    with self.assertRaisesRegex(SystemExit, "^save settings (failed|rejected)$"):
                        setup.save_settings(req, [])
                    req.assert_called_once()

    def test_application_rejection_and_success(self):
        for status, page in (
            (200, "<div class='other alert-danger alert'>fixture</div>"),
            (200, '<div class="alert alert-danger">fixture</div>'),
            (403, ""),
        ):
            with self.subTest(status=status, page=page):
                with self.assertRaisesRegex(SystemExit, "^save settings rejected$"):
                    setup.save_settings(mock.Mock(return_value=(status, page)), [])
        setup.save_settings(mock.Mock(return_value=(200, "<div class='alert alert-success'>ok</div>")), [])


class SelectedCertificate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        directory = pathlib.Path(cls.temp.name)
        cls.expected_cert, cls.expected_key = directory / "expected.pem", directory / "expected.key"
        cls.other_cert, cls.other_key = directory / "other.pem", directory / "other.key"
        for cert, key in ((cls.expected_cert, cls.expected_key), (cls.other_cert, cls.other_key)):
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                 "-nodes", "-days", "1", "-subj", "/CN=fixture.example.test", "-keyout", str(key), "-out", str(cert)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )

    @contextlib.contextmanager
    def server(self, cert, key, expected_connections=True, switch_to=None):
        connections = []

        class Seen(socketserver.BaseRequestHandler):
            def handle(self):
                connections.append(True)

        with socketserver.TCPServer(("127.0.0.1", 0), Seen) as server:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cert, key)
            if switch_to is not None:
                next_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                next_tls.load_cert_chain(*switch_to)

                def switch(sock, name, context):
                    if connections:
                        sock.context = next_tls

                tls.set_servername_callback(switch)
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
            thread.start()
            try:
                yield f"https://127.0.0.1:{server.server_address[1]}"
            finally:
                server.shutdown()
                thread.join()
            if expected_connections:
                self.assertGreater(len(connections), 0)
            else:
                self.assertEqual(connections, [])
            if switch_to is not None:
                self.assertGreaterEqual(len(connections), 2)

    def test_exact_leaf_positive_and_same_name_negative(self):
        self.assertNotEqual(
            ssl.PEM_cert_to_DER_cert(self.expected_cert.read_text()),
            ssl.PEM_cert_to_DER_cert(self.other_cert.read_text()),
        )
        with self.server(self.expected_cert, self.expected_key) as base:
            setup.wait_selected_certificate(base, self.expected_cert.read_text(), timeout=1, interval=0.01)
        with self.server(self.other_cert, self.other_key) as base:
            with self.assertRaisesRegex(SystemExit, "^selected web GUI certificate was not confirmed before timeout$"):
                setup.wait_selected_certificate(base, self.expected_cert.read_text(), timeout=0.15, interval=0.01)

    def test_old_leaf_then_exact_leaf(self):
        with self.server(self.other_cert, self.other_key, switch_to=(self.expected_cert, self.expected_key)) as base:
            setup.wait_selected_certificate(base, self.expected_cert.read_text(), timeout=1, interval=0.01)

    def test_no_listener_negative(self):
        # Reserving a port without listen() guarantees no successful connection.
        with socket.socket() as conn:
            conn.bind(("127.0.0.1", 0))
            base = f"https://127.0.0.1:{conn.getsockname()[1]}"
            with self.assertRaisesRegex(SystemExit, "^selected web GUI certificate was not confirmed before timeout$"):
                setup.wait_selected_certificate(base, self.expected_cert.read_text(), timeout=0.1, interval=0.01)

    def test_handshake_stall_obeys_deadline(self):
        accepted = threading.Event()
        release = threading.Event()

        class Stalled(socketserver.BaseRequestHandler):
            def handle(self):
                accepted.set()
                release.wait(2)

        with socketserver.TCPServer(("127.0.0.1", 0), Stalled) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
            thread.start()
            try:
                start = time.monotonic()
                with self.assertRaisesRegex(SystemExit, "^selected web GUI certificate was not confirmed before timeout$"):
                    setup.wait_selected_certificate(
                        f"https://127.0.0.1:{server.server_address[1]}", self.expected_cert.read_text(),
                        timeout=0.15, interval=0.01,
                    )
                self.assertTrue(accepted.is_set())
                self.assertLess(time.monotonic() - start, 3)
            finally:
                release.set()
                server.shutdown()
                thread.join()

    def test_unexpected_tls_error_is_fatal(self):
        with mock.patch.object(setup.socket, "create_connection", side_effect=ssl.SSLError("fixture")):
            with self.assertRaisesRegex(SystemExit, "^web GUI TLS certificate readback failed$"):
                setup.wait_selected_certificate(
                    "https://127.0.0.1:8443", self.expected_cert.read_text(), timeout=1, interval=0.01
                )

    def mock_setup_requests(self, save_result):
        return mock.patch.object(setup, "request", side_effect=[
            (200, '<form method="post"><input name="usernamefld"></form>'),
            (200, "logout"),
            (200, 'X-CSRFToken", "fixture"'),
            (200, '{"result":"ok","key":"fixture-key","secret":"fixture-secret"}'),
            (200, '{"result":"saved"}'),
            (200, '<form method="post"><select name="ssl-certref"><option value="fixture">certpush</option></select></form>'),
            save_result,
        ])

    def test_actual_main_never_emits_credentials_before_confirmation(self):
        actual_wait = setup.wait_selected_certificate
        for cert, key, save, success in (
            (self.expected_cert, self.expected_key, (200, ""), True),
            (self.expected_cert, self.expected_key, ConnectionResetError("fixture"), True),
            (self.other_cert, self.other_key, ConnectionResetError("fixture"), False),
            (self.other_cert, self.other_key, (200, ""), False),
            (self.expected_cert, self.expected_key, TimeoutError("fixture"), False),
            (self.expected_cert, self.expected_key, (200, "<div class='alert-danger'>fixture</div>"), False),
        ):
            with self.subTest(success=success, save=type(save).__name__, selected=cert.name):
                readback_expected = isinstance(save, ConnectionResetError) or save == (200, "")
                with self.server(cert, key, expected_connections=readback_expected) as base:
                    stdout, stderr = io.StringIO(), io.StringIO()

                    def bounded_wait(url, pem):
                        self.assertEqual(stdout.getvalue(), "")
                        actual_wait(url, pem, timeout=1 if success else 0.25, interval=0.01)

                    with self.mock_setup_requests(save) as req, \
                         mock.patch.object(setup, "wait_selected_certificate", side_effect=bounded_wait), \
                         contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                        if success:
                            setup.main([base, str(self.expected_cert), str(self.expected_key)])
                            self.assertEqual(stdout.getvalue(), "KEY=fixture-key\nSECRET=fixture-secret\n")
                        else:
                            with self.assertRaises(SystemExit):
                                setup.main([base, str(self.expected_cert), str(self.expected_key)])
                            self.assertEqual(stdout.getvalue(), "")
                    self.assertEqual(req.call_count, 7)
                    self.assertNotIn("fixture", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
