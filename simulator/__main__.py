"""Run with python -m simulator. Local loopback only. No simulator code in the ZIP."""

import argparse
import json
import secrets
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from anqidock.dockcore.rpc import respond
from .service import Lab


WEB = Path(__file__).resolve().parents[1] / "anqidock"
PAGES = {"/": "source", "/target": "target"}
FILES = {"/anqidock/static/app.css": "text/css", "/anqidock/static/app.js": "text/javascript"}


def state_path(path):
    """Only resume an explicitly marked lab. Never adopt a user's existing site tree."""
    if not path.name or path.name == "..":
        raise ValueError("请选择独立的演练数据子目录")
    root = path.parent.resolve() / path.name
    marker = root / ".anqidock-lab"
    if root.is_symlink() or root.resolve() != root or root.is_mount():
        raise ValueError("演练数据目录不能是链接或挂载点")
    if root.exists():
        if (
            not marker.is_file()
            or marker.is_symlink()
            or marker.stat().st_size != 3
            or marker.read_bytes() != b"v1\n"
        ):
            raise ValueError("目录未标记为演练环境，请提供未使用的新路径")
    else:
        root.mkdir(parents=True, mode=0o700)
        marker.write_bytes(b"v1\n")
    return root


def make_server(lab, port=0):
    tokens = {role: secrets.token_urlsafe(32) for role in PAGES.values()}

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
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; frame-ancestors 'none'; style-src 'self' 'unsafe-inline'; "
                "object-src 'none'; base-uri 'none'; form-action 'self'",
            )
            self.end_headers()
            try:
                self.wfile.write(body)
            except (ConnectionError, OSError):
                pass

        def do_GET(self):
            if self.headers.get("Host") != address:
                return self.reply("{}", status=403)
            if self.path in PAGES:
                role = PAGES[self.path]
                html = (
                    (WEB / "index.html")
                    .read_text("utf-8")
                    .replace(
                        'id="anqidock"',
                        'id="anqidock" data-role="%s" data-session="%s"' % (role, tokens[role]),
                    )
                )
                return self.reply(
                    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
                    '<meta name="viewport" content="width=device-width, initial-scale=1">'
                    '<title>AnqiDock · 离线演练</title></head><body style="margin:0">'
                    + html
                    + "</body></html>",
                    "text/html",
                )
            if self.path in FILES:
                return self.reply(
                    (WEB / "static" / self.path.rsplit("/", 1)[1]).read_text("utf-8"), FILES[self.path]
                )
            return self.reply("{}", status=404)

        def do_POST(self):
            role = self.path[5:] if self.path.startswith("/rpc/") else ""
            if (
                self.path != "/rpc/" + role
                or role not in tokens
                or self.headers.get("Host") != address
                or self.headers.get("Origin") != "http://" + address
                or self.headers.get("Content-Type") != "application/json"
                or not secrets.compare_digest(
                    self.headers.get("X-AnqiDock", "").encode(), tokens[role].encode()
                )
            ):
                return self.reply("{}", status=403)
            try:
                length = int(self.headers["Content-Length"])
                if length < 1 or length > 65536:
                    return self.reply("{}", status=413)
                params = json.loads(self.rfile.read(length))
                result = respond(lab.request, role, params["op"], params.get("data", {}))
                return self.reply(json.dumps(result, ensure_ascii=False))
            except (ValueError, TypeError, KeyError, RecursionError):
                return self.reply("{}", status=400)

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    address = "127.0.0.1:" + str(server.server_port)
    return server


def main():
    parser = argparse.ArgumentParser(description="AnqiDock isolated migration lab")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--instances", type=int, choices=(1, 2), default=1)
    parser.add_argument("--sites", type=int, choices=range(3, 101), default=26)
    parser.add_argument("--state", type=Path, help="Private persistent lab directory")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="anqidock-") as temporary:
        try:
            directory = state_path(args.state) if args.state else Path(temporary).resolve()
        except (OSError, ValueError) as exc:
            parser.error(str(exc) if isinstance(exc, ValueError) else "无法安全打开演练目录")
        lab = Lab(directory, args.sites, args.instances)
        try:
            with make_server(lab, args.port) as server:
                base = "http://127.0.0.1:" + str(server.server_port)
                print("Source", base + "/", "Target", base + "/target", flush=True)
                server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            lab.close()


if __name__ == "__main__":
    main()
