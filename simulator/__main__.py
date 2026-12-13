"""Run with `python -m simulator`. Single-host loopback rehearsal server (not packaged in ZIP)."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from anqidock import anqidock_main
from .host import LabHost

WEB = Path(__file__).resolve().parents[1] / "anqidock"
FILES = {"/anqidock/static/app.css": "text/css", "/anqidock/static/app.js": "text/javascript"}


def make_server(host, port=0):
    session = {"login": True}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, data, content_type="application/json", status=200):
            body = data.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (ConnectionError, OSError):
                pass

        def do_GET(self):
            if self.headers.get("Host") != address:
                return self.reply("{}", status=403)
            req_path = urlsplit(self.path).path
            if req_path == "/":
                html = (WEB / "index.html").read_text("utf-8")
                return self.reply(
                    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
                    '<meta name="viewport" content="width=device-width, initial-scale=1">'
                    '<title>AnqiDock · 本机演练</title></head><body style="margin:0">'
                    + html
                    + "</body></html>",
                    "text/html",
                )
            if req_path in FILES:
                return self.reply(
                    (WEB / "static" / req_path.rsplit("/", 1)[1]).read_text("utf-8"),
                    FILES[req_path],
                )
            return self.reply("{}", status=404)

        def do_POST(self):
            parsed = urlsplit(self.path)
            if (
                parsed.path != "/plugin"
                or self.headers.get("Host") != address
                or self.headers.get("Origin") != "http://" + address
            ):
                return self.reply("{}", status=403)
            try:
                length = int(self.headers.get("Content-Length") or "0")
                if length < 1 or length > 65536:
                    return self.reply("{}", status=413)
                args = {k: v[-1] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
                form = {k: v[-1] for k, v in parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True).items()}
                req = SimpleNamespace(
                    method="POST",
                    path=parsed.path,
                    scheme="http",
                    host=address,
                    args=args,
                    form=form,
                    headers=self.headers,
                )
                result = anqidock_main.respond(anqidock_main._management, req, session, host.service)
                return self.reply(json.dumps(result, ensure_ascii=False))
            except (ValueError, TypeError, KeyError, RecursionError):
                return self.reply("{}", status=400)

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    address = "127.0.0.1:" + str(server.server_port)
    return server


def main():
    parser = argparse.ArgumentParser(description="AnqiDock single-host rehearsal server")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--instances", type=int, choices=(1, 2), default=1)
    parser.add_argument("--sites", type=int, choices=range(3, 101), default=26)
    parser.add_argument("--state", type=Path, help="Private persistent rehearsal directory")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="anqidock-") as temporary:
        if args.state:
            directory = args.state.resolve()
            if directory.is_symlink():
                parser.error("演练数据目录不能是软链")
            directory.mkdir(parents=True, exist_ok=True)
            host = LabHost(directory, count=args.sites, instances=args.instances, persist=True)
        else:
            host = LabHost(Path(temporary).resolve(), count=args.sites, instances=args.instances, persist=False)
        with make_server(host, args.port) as server:
            print("Local lab:", "http://127.0.0.1:" + str(server.server_port) + "/", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass


if __name__ == "__main__":
    main()
