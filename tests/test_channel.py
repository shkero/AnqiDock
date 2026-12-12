"""Run the same authenticated binary frames over an ephemeral local HTTPS socket."""

import json
import shutil
import ssl
import subprocess
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from anqidock.dockcore.channel import HTTPSPost, PREFIX
from anqidock.dockcore.guard import Denied
from anqidock.dockcore.migration import PENDING
from anqidock.dockcore.transfer import TransferReplayError
from tests.test_workflow import Fixture


class ChannelTests(Fixture):
    def test_scope_mac_expiration_replay(self):
        frames = []
        counters = []

        def test_receiver(session):
            def post(frame):
                with self.assertRaises(Denied):
                    session.receive(
                        frame[:12] + b"!" + frame[13:]
                        if frame[12] != 33
                        else frame[:12] + b"X" + frame[13:]
                    )
                with self.assertRaises(Denied):
                    session.receive(frame[:-1])
                if frames:
                    with self.assertRaises(Denied):
                        session.receive(frames[0])
                result = session.receive(frame)
                with self.assertRaises(TransferReplayError):
                    session.receive(frame)
                counters.append(1)
                return result

            if not frames:
                frames.append(session.frame(0, 0, b"invalid"))
            return post

        self.engine.transport = test_receiver
        self.start()
        self.assertEqual(self.row()["phase"], PENDING)
        self.assertEqual(len(counters), 2)

    def test_revocation_before_first_chunk(self):
        before = self.b.state()

        def revoke(session):
            def post(frame):
                self.engine.gate.revoke(self.job)
                return session.receive(frame)

            return post

        self.engine.transport = revoke
        self.start()
        self.assertEqual(self.row()["phase"], "IMPORTING")
        self.assertEqual(before, self.b.state())
        self.assertFalse(list(self.b.stage.rglob("*.bin")))

    @unittest.skipUnless(shutil.which("openssl"), "Needs OpenSSL for a disposable loopback certificate")
    def test_verified_tls_direct_and_redirect_refusal(self):
        conf = self.root / "test.cnf"
        cert, key = self.root / "loopback.crt", self.root / "loopback.key"
        conf.write_text(
            "[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=ext\n"
            "[dn]\nCN=localhost\n[ext]\nsubjectAltName=IP:127.0.0.1\n",
            "ascii",
        )
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-config",
                str(conf),
            ],
            capture_output=True,
            check=True,
        )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert), str(key))
        captures = []
        sessions = []
        redirect = [True]

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                captures.append(self.path)
                frame = self.rfile.read(int(self.headers["Content-Length"]))
                if redirect[0]:
                    self.send_response(301)
                    self.send_header("Location", "https://127.0.0.1:1/")
                    self.end_headers()
                    return
                result = sessions[-1].receive(frame)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({"complete": result}, separators=(",", ":")).encode())

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                trusted = ssl.create_default_context(cafile=str(cert))
                post = HTTPSPost("127.0.0.1", server.server_port, trusted)
                with self.assertRaises(ssl.SSLCertVerificationError):
                    HTTPSPost("127.0.0.1", server.server_port)(bytes(PREFIX + 1))
                with self.assertRaises(Denied):
                    post(bytes(PREFIX + 1))
                self.assertEqual(len(captures), 1)
                redirect[0] = False

                def connect(session):
                    sessions.append(session)
                    return post

                self.engine.transport = connect
                self.start()
                self.assertEqual(self.row()["phase"], PENDING, self.row()["error"])
                self.assertEqual(captures, ["/anqidock/receive.json"] * 3)
                self.assertFalse(any(sessions[0]._secret))
            finally:
                server.shutdown()
                thread.join()
