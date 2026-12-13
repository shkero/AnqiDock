"""Lightweight stdlib black-box loopback HTTP/HTTPS probes (`127.0.0.1` only).

Replaces white-box Nginx `.conf` parsing and custom socket framing with direct
symptom checks against the local AnQiCMS port and local Nginx gateway.
Compatible with Python 3.7 through Python 3.13+.
"""

import http.client
import json
import socket
import ssl
import time
from urllib.parse import urlsplit

from .guard import Denied, require

_REDIRECT_CODES = frozenset({301, 302, 307, 308})
_MAX_PROBE_BYTES = 256 * 1024


def make_loopback_fetch(timeout=2.0):
    """Return `fetch(port, host, path, tls) -> (status, headers, body)` pinned to `127.0.0.1`."""

    def fetch(port, host, path="/", tls=False):
        target_path = path if (isinstance(path, str) and path.startswith("/")) else ("/" + str(path or ""))
        clean_host = str(host or "127.0.0.1").strip()
        if any(c in clean_host or c in target_path for c in ("\r", "\n", "\x00")):
            raise ValueError("invalid probe header")
        raw = socket.create_connection(("127.0.0.1", int(port)), timeout=timeout)
        sock = raw
        try:
            if tls:
                ctx = ssl._create_unverified_context()
                sock = ctx.wrap_socket(raw, server_hostname=clean_host)
            req = (
                "GET " + target_path + " HTTP/1.1\r\n"
                "Host: " + clean_host + "\r\n"
                "User-Agent: AnqiDockProbe/1.0\r\n"
                "Accept: text/html,application/json,*/*\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii", errors="strict")
            sock.sendall(req)
            resp = http.client.HTTPResponse(sock, method="GET")
            resp.begin()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            body = resp.read(_MAX_PROBE_BYTES)
            return int(resp.status), headers, body
        finally:
            try:
                sock.close()
            except OSError:
                pass

    return fetch


def probe_startup(port, fetch=None, timeout=1.5):
    """Check whether local AnQiCMS HTTP port is listening and ready.

    Handles both AnQiCMS v3.8.6+ (`/__startup` returning JSON `{"phase": ...}`)
    and earlier releases like v3.6.6 / v3.8.0 (`/__startup` returning HTTP 404).
    """
    runner = fetch or make_loopback_fetch(timeout=timeout)
    try:
        status, _, body = runner(int(port), "127.0.0.1", "/__startup", False)
    except (OSError, ValueError, http.client.HTTPException):
        return False, None

    if status == 200 and body:
        try:
            payload = json.loads(body.decode("utf-8", errors="replace"))
            if isinstance(payload, dict) and isinstance(payload.get("phase"), str):
                phase = payload["phase"].strip().lower()
                return phase != "failed", phase
        except ValueError:
            pass
    if status in (502, 504):
        return False, None
    return True, "ready"


def _body_matches(body, markers, forbidden=()):
    if not body:
        return None
    for item in markers:
        if not item or item in forbidden:
            continue
        token = item.encode("utf-8") if isinstance(item, str) else bytes(item)
        if token and token in body:
            return item if isinstance(item, str) else token.decode("utf-8", errors="replace")
    return None


def probe_app_site(port, domain, markers, forbidden=(), fetch=None, retries=3, interval=0.2):
    """Layer-1 isolated check directly against `127.0.0.1:<app_port>` before opening proxy."""
    runner = fetch or make_loopback_fetch(timeout=2.5)
    last_err = "站点未返回有效内容"
    attempts = max(1, int(retries))
    for idx in range(attempts):
        try:
            status, headers, body = runner(int(port), domain, "/", False)
            if status in _REDIRECT_CODES:
                raise Denied("应用回环入口发生跳转 (" + str(status) + " -> " + str(headers.get("location", "")) + ")")
            if status == 200:
                matched = _body_matches(body, markers, forbidden)
                if matched is not None:
                    return matched
                last_err = "响应正文未命中分站特征（疑似回落到默认主站）"
            else:
                last_err = "应用回环返回 HTTP " + str(status)
        except Denied:
            raise
        except (OSError, ValueError, http.client.HTTPException):
            last_err = "应用回环连接失败"
        if idx + 1 < attempts:
            time.sleep(interval)
    raise Denied("隔离验站未通过：" + last_err)


def probe_gateway_site(
    hosts,
    canonical_domain,
    markers,
    forbidden=(),
    ssl_enabled=False,
    http_port=80,
    https_port=443,
    fetch=None,
    retries=3,
    interval=0.2,
):
    """Layer-2 black-box check against local Nginx (`127.0.0.1:80/443`) for all bound hosts."""
    runner = fetch or make_loopback_fetch(timeout=2.5)
    allowed_hosts = {str(h).strip().lower() for h in hosts if h}
    if canonical_domain:
        allowed_hosts.add(str(canonical_domain).strip().lower())
    require(bool(allowed_hosts), "缺少待验证的绑定域名")

    def check_entry(port, host, tls):
        status, headers, body = runner(int(port), host, "/", tls)
        if status in _REDIRECT_CODES:
            loc = str(headers.get("location") or "").strip()
            parsed = urlsplit(loc)
            target_host = (parsed.hostname or "").strip().lower()
            target_scheme = (parsed.scheme or "").strip().lower()
            if target_scheme not in ("http", "https") or target_host not in allowed_hosts:
                raise Denied("反代入口跳转到了非预期地址：" + loc)
            next_tls = target_scheme == "https"
            next_port = https_port if next_tls else http_port
            next_path = parsed.path or "/"
            if parsed.query:
                next_path = next_path + "?" + parsed.query
            status, _, body = runner(int(next_port), target_host, next_path, next_tls)
        if status != 200:
            raise Denied("反代入口 " + host + " 返回 HTTP " + str(status))
        if b"bt-stop.html" in body:
            raise Denied("反代入口 " + host + " 仍处于停用页")
        if _body_matches(body, markers, forbidden) is None:
            raise Denied("反代入口 " + host + " 正文未命中当前分站特征")

    attempts = max(1, int(retries))
    for host in sorted(allowed_hosts):
        plans = [(http_port, False)]
        if ssl_enabled:
            plans.append((https_port, True))
        for port, tls in plans:
            last_exc = None
            for idx in range(attempts):
                try:
                    check_entry(port, host, tls)
                    last_exc = None
                    break
                except (Denied, OSError, ValueError, http.client.HTTPException) as exc:
                    last_exc = exc
                    if idx + 1 < attempts:
                        time.sleep(interval)
            if last_exc is not None:
                if isinstance(last_exc, Denied):
                    raise last_exc
                raise Denied("反代回环探测连接失败：" + host)
    return True
