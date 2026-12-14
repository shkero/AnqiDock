"""Run with `python -m simulator`. Single-host loopback rehearsal server (not packaged in ZIP)."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import re
import tempfile
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from anqidock import anqidock_main
from .host import LabHost

WEB = Path(__file__).resolve().parents[1] / "anqidock"
FILES = {"/anqidock/static/app.css": "text/css", "/anqidock/static/app.js": "text/javascript"}
_MULTIPART_MAX = 5 * 1024 * 1024


def _parse_multipart(content_type, raw_body):
    m = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', content_type, re.I)
    if not m:
        raise ValueError("missing boundary")
    boundary = (m.group(1) or m.group(2)).encode("latin-1")
    delim = b"--" + boundary
    form, files = {}, {}
    for part in raw_body.split(delim)[1:]:
        if part.startswith(b"--") or not part.strip():
            continue
        if part.startswith(b"\r\n"):
            part = part[2:]
        elif part.startswith(b"\n"):
            part = part[1:]
        if part.endswith(b"\r\n"):
            part = part[:-2]
        elif part.endswith(b"\n"):
            part = part[:-1]
        head_raw, sep, content = part.partition(b"\r\n\r\n")
        if not sep:
            head_raw, sep, content = part.partition(b"\n\n")
        if not sep:
            continue
        cd = ""
        for line in head_raw.decode("latin-1").splitlines():
            k, _, v = line.partition(":")
            if k.strip().lower() == "content-disposition":
                cd = v.strip()
        nm = re.search(r'name="([^"]+)"', cd)
        if not nm:
            continue
        field = nm.group(1)
        if "filename=" in cd:
            files[field] = io.BytesIO(content)
        else:
            form[field] = content.decode("utf-8")
    return form, files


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
                ctype = str(self.headers.get("Content-Type") or "")
                is_mp = ctype.lower().startswith("multipart/form-data")
                max_len = _MULTIPART_MAX if is_mp else 65536
                length = int(self.headers.get("Content-Length") or "0")
                if length < 1 or length > max_len:
                    return self.reply("{}", status=413)
                raw_body = self.rfile.read(length)
                args = {k: v[-1] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
                if is_mp:
                    form, files = _parse_multipart(ctype, raw_body)
                else:
                    form = {k: v[-1] for k, v in parse_qs(raw_body.decode("utf-8"), keep_blank_values=True).items()}
                    files = {}
                req = SimpleNamespace(
                    method="POST",
                    path=parsed.path,
                    scheme="http",
                    host=address,
                    args=args,
                    form=form,
                    files=files,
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
