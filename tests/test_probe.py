"""Unit tests for anqidock.dockcore.probe."""

from __future__ import annotations

import concurrent.futures
import hashlib
import http.server
import threading
import unittest
from typing import Any

from anqidock.dockcore import probe


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestProbeOfflineTransport(unittest.TestCase):
    def setUp(self) -> None:
        self.asset_path = "/static/logo-b.png"
        self.asset_bytes = b"\x89PNG-site-b-asset-bytes"
        self.asset_sha = _sha256(self.asset_bytes)
        self.marker = b"<!-- anqi-site-b-unique-marker -->"
        self.page_bytes = b"<html><body><h1>Site B</h1>" + self.marker + b"</body></html>"

    def test_verify_app_and_all_hosts_http_success(self) -> None:
        calls: list[tuple[int, str, str, bool]] = []

        def fake_fetch(port: int, host: str, path: str, tls: bool) -> tuple[int, dict[str, str], bytes]:
            calls.append((port, host, path, tls))
            self.assertFalse(tls)
            if path == "/":
                return (200, {"Content-Type": "text/html"}, self.page_bytes)
            if path == self.asset_path:
                return (200, {"Content-Type": "image/png"}, self.asset_bytes)
            return (404, {}, b"not found")

        result = probe.verify(
            port=8001,
            hosts=["example.com", "www.example.com"],
            canonical="www.example.com",
            marker=self.marker,
            asset=self.asset_path,
            asset_sha256=self.asset_sha,
            fetch=fake_fetch,
        )

        self.assertTrue(result)
        self.assertTrue(result["ok"])
        self.assertEqual(result["https_status"], "not_configured")
        self.assertFalse(result["https_verified"])
        self.assertEqual(
            calls,
            [
                (8001, "www.example.com", "/", False),
                (8001, "www.example.com", self.asset_path, False),
                (80, "example.com", "/", False),
                (80, "example.com", self.asset_path, False),
                (80, "www.example.com", "/", False),
                (80, "www.example.com", self.asset_path, False),
            ],
        )

    def test_fallback_to_default_site_200_missing_marker_fails(self) -> None:
        default_page = b"<html><body>Default Main Site</body></html>"

        def fake_fetch(port: int, host: str, path: str, tls: bool) -> tuple[int, dict[str, str], bytes]:
            if path == self.asset_path:
                return (200, {}, self.asset_bytes)
            if port == 8001:
                return (200, {}, self.page_bytes)
            # Nginx falls back to default main site for bare domain
            if host == "example.com":
                return (200, {}, default_page)
            return (200, {}, self.page_bytes)

        with self.assertRaises(probe.ProbeContentError) as ctx:
            probe.verify(
                port=8001,
                hosts=["example.com", "www.example.com"],
                canonical="www.example.com",
                marker=self.marker,
                asset=self.asset_path,
                asset_sha256=self.asset_sha,
                fetch=fake_fetch,
            )
        self.assertIsInstance(ctx.exception, ValueError)
        self.assertEqual(ctx.exception.host, "example.com")
        self.assertEqual(ctx.exception.port, 80)

    def test_static_asset_sha256_mismatch_fails(self) -> None:
        def fake_fetch(port: int, host: str, path: str, tls: bool) -> tuple[int, dict[str, str], bytes]:
            if path == "/":
                return (200, {}, self.page_bytes)
            return (200, {}, b"wrong-asset-from-neighbor")

        with self.assertRaises(probe.ProbeAssetError) as ctx:
            probe.verify(
                port=8001,
                hosts=["www.example.com"],
                canonical="www.example.com",
                marker=self.marker,
                asset=self.asset_path,
                asset_sha256=self.asset_sha,
                fetch=fake_fetch,
            )
        self.assertIsInstance(ctx.exception, ValueError)
        self.assertEqual(ctx.exception.path, self.asset_path)

    def test_startup_503_fail_and_retry_recovery(self) -> None:
        def always_503(port: int, host: str, path: str, tls: bool) -> tuple[int, dict[str, str], bytes]:
            return (503, {}, b"initializing site")

        with self.assertRaises(probe.ProbeNotReadyError) as ctx:
            probe.verify(
                port=8001,
                hosts=["www.example.com"],
                canonical="www.example.com",
                marker=self.marker,
                asset=self.asset_path,
                asset_sha256=self.asset_sha,
                fetch=always_503,
            )
        self.assertIsInstance(ctx.exception, ValueError)
        self.assertEqual(ctx.exception.status, 503)

        # Transient 503 during startup recovers when retries > 0
        attempts = {"count": 0}
        sleeps: list[float] = []

        def flaky_startup(port: int, host: str, path: str, tls: bool) -> tuple[int, dict[str, str], bytes]:
            if port == 8001 and path == "/" and attempts["count"] < 2:
                attempts["count"] += 1
                return (503, {}, b"warming up")
            if path == "/":
                return (200, {}, self.page_bytes)
            return (200, {}, self.asset_bytes)

        res = probe.verify(
            port=8001,
            hosts=["www.example.com"],
            canonical="www.example.com",
            marker=self.marker,
            asset=self.asset_path,
            asset_sha256=self.asset_sha,
            fetch=flaky_startup,
            retries=3,
            retry_interval=0.1,
            sleeper=sleeps.append,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(len(sleeps), 2)

    def test_conditional_https_sni_on_validated_redirect(self) -> None:
        calls: list[tuple[int, str, str, bool]] = []

        def fake_fetch(port: int, host: str, path: str, tls: bool) -> tuple[int, dict[str, str], bytes]:
            calls.append((port, host, path, tls))
            if port == 8001 and not tls:
                return (200, {}, self.page_bytes if path == "/" else self.asset_bytes)
            if port == 80 and not tls:
                # Bare domain upgrades to canonical HTTPS; www upgrades to self HTTPS
                return (301, {"Location": f"https://www.example.com{path}"}, b"")
            if port == 443 and tls and host == "www.example.com":
                return (200, {}, self.page_bytes if path == "/" else self.asset_bytes)
            return (404, {}, b"nope")

        res = probe.verify(
            port=8001,
            hosts=["example.com", "www.example.com"],
            canonical="www.example.com",
            marker=self.marker,
            asset=self.asset_path,
            asset_sha256=self.asset_sha,
            fetch=fake_fetch,
        )

        self.assertTrue(res["ok"])
        self.assertTrue(res["https_verified"])
        self.assertEqual(res["https_status"], "verified")
        self.assertIn("www.example.com", res["https_hosts"])
        self.assertIn((443, "www.example.com", "/", True), calls)
        self.assertIn((443, "www.example.com", self.asset_path, True), calls)

    def test_redirect_without_trailing_slash_and_host_dedup(self) -> None:
        calls: list[tuple[int, str, str, bool]] = []

        def fake_fetch(port: int, host: str, path: str, tls: bool) -> tuple[int, dict[str, str], bytes]:
            calls.append((port, host, path, tls))
            if port == 8001:
                return (200, {}, self.page_bytes if path == "/" else self.asset_bytes)
            if port == 80 and path == "/":
                # Redirect root without trailing slash (common Nginx rule)
                return (301, {"location": "https://www.example.com"}, b"")
            if port == 80 and path == self.asset_path:
                return (200, {}, self.asset_bytes)
            if port == 443 and tls:
                return (200, {}, self.page_bytes if path == "/" else self.asset_bytes)
            return (404, {}, b"")

        res = probe.verify(
            port=8001,
            hosts=["WWW.Example.com", "www.example.com"],
            canonical="WWW.EXAMPLE.COM",
            marker=self.marker,
            asset=self.asset_path,
            asset_sha256=self.asset_sha,
            fetch=fake_fetch,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["hosts"], ["www.example.com"])
        self.assertTrue(res["https_verified"])
        self.assertIn((443, "www.example.com", "/", True), calls)

    def test_disallowed_redirects_fail_closed(self) -> None:
        # 1. Direct app port 301 must ALWAYS fail
        def app_redirects(port: int, host: str, path: str, tls: bool) -> tuple[int, dict[str, str], bytes]:
            return (301, {"Location": f"https://www.example.com{path}"}, b"")

        with self.assertRaises(probe.ProbeRedirectError):
            probe.verify(
                8001,
                ["www.example.com"],
                "www.example.com",
                self.marker,
                self.asset_path,
                self.asset_sha,
                fetch=app_redirects,
            )

        # 2. Nginx HTTP 301 to external/public source host must fail WITHOUT calling 443
        tls_called = []

        def redirect_to_external(
            port: int, host: str, path: str, tls: bool
        ) -> tuple[int, dict[str, str], bytes]:
            if tls:
                tls_called.append((port, host, path))
            if port == 8001:
                return (200, {}, self.page_bytes if path == "/" else self.asset_bytes)
            return (301, {"Location": "https://origin-public-site.org/"}, b"")

        with self.assertRaises(probe.ProbeRedirectError):
            probe.verify(
                8001,
                ["www.example.com"],
                "www.example.com",
                self.marker,
                self.asset_path,
                self.asset_sha,
                fetch=redirect_to_external,
            )
        self.assertEqual(tls_called, [])

        # 3. Nginx HTTP 301 to plain HTTP (non-HTTPS) must fail
        def redirect_http_to_http(
            port: int, host: str, path: str, tls: bool
        ) -> tuple[int, dict[str, str], bytes]:
            if port == 8001:
                return (200, {}, self.page_bytes if path == "/" else self.asset_bytes)
            return (302, {"Location": "http://www.example.com/"}, b"")

        with self.assertRaises(probe.ProbeRedirectError):
            probe.verify(
                8001,
                ["www.example.com"],
                "www.example.com",
                self.marker,
                self.asset_path,
                self.asset_sha,
                fetch=redirect_http_to_http,
            )

        # 4. Redirect to different path must fail
        def redirect_wrong_path(
            port: int, host: str, path: str, tls: bool
        ) -> tuple[int, dict[str, str], bytes]:
            if port == 8001:
                return (200, {}, self.page_bytes if path == "/" else self.asset_bytes)
            return (301, {"Location": "https://www.example.com/login"}, b"")

        with self.assertRaises(probe.ProbeRedirectError):
            probe.verify(
                8001,
                ["www.example.com"],
                "www.example.com",
                self.marker,
                self.asset_path,
                self.asset_sha,
                fetch=redirect_wrong_path,
            )

        # 5. HTTPS redirect chain (301 -> 301) must fail
        def redirect_chain(port: int, host: str, path: str, tls: bool) -> tuple[int, dict[str, str], bytes]:
            if port == 8001:
                return (200, {}, self.page_bytes if path == "/" else self.asset_bytes)
            return (301, {"Location": f"https://www.example.com{path}"}, b"")

        with self.assertRaises(probe.ProbeRedirectError):
            probe.verify(
                8001,
                ["www.example.com"],
                "www.example.com",
                self.marker,
                self.asset_path,
                self.asset_sha,
                fetch=redirect_chain,
            )

        # 6. HTTP -> HTTPS redirect where pinned 127.0.0.1:443 fails TLS/connection must fail
        def https_broken(port: int, host: str, path: str, tls: bool) -> tuple[int, dict[str, str], bytes]:
            if port == 8001:
                return (200, {}, self.page_bytes if path == "/" else self.asset_bytes)
            if port == 80:
                return (301, {"Location": f"https://www.example.com{path}"}, b"")
            raise ConnectionRefusedError("no TLS listener on 127.0.0.1:443")

        with self.assertRaises(probe.ProbeTransportError) as ctx:
            probe.verify(
                8001,
                ["www.example.com"],
                "www.example.com",
                self.marker,
                self.asset_path,
                self.asset_sha,
                fetch=https_broken,
            )
        self.assertIsInstance(ctx.exception, ValueError)

    def test_require_https_forces_sni_check_even_on_http_200(self) -> None:
        seen_tls: list[tuple[int, str, str]] = []

        def fake_fetch(port: int, host: str, path: str, tls: bool) -> tuple[int, dict[str, str], bytes]:
            if tls:
                seen_tls.append((port, host, path))
            return (200, {}, self.page_bytes if path == "/" else self.asset_bytes)

        res = probe.verify(
            port=8001,
            hosts=["www.example.com"],
            canonical="www.example.com",
            marker=self.marker,
            asset=self.asset_path,
            asset_sha256=self.asset_sha,
            fetch=fake_fetch,
            require_https=True,
        )
        self.assertTrue(res["https_verified"])
        self.assertEqual(
            seen_tls,
            [(443, "www.example.com", "/"), (443, "www.example.com", self.asset_path)],
        )

    def test_verify_with_neighbors_pass_and_fail_closed(self) -> None:
        nb_asset = b"neighbor-static"
        nb_marker = b"neighbor-a-marker"

        def make_router(break_neighbor: bool = False):
            def fake_fetch(port: int, host: str, path: str, tls: bool) -> tuple[int, dict[str, str], bytes]:
                if host == "www.site-b.com":
                    return (200, {}, self.page_bytes if path == "/" else self.asset_bytes)
                if host == "www.neighbor-a.com":
                    if break_neighbor:
                        return (502, {}, b"bad gateway")
                    return (
                        200,
                        {},
                        (b"<html>" + nb_marker + b"</html>") if path == "/" else nb_asset,
                    )
                return (404, {}, b"unknown host")

            return fake_fetch

        target = {
            "port": 8001,
            "hosts": ["www.site-b.com"],
            "canonical": "www.site-b.com",
            "marker": self.marker,
            "asset": self.asset_path,
            "asset_sha256": self.asset_sha,
        }
        neighbors = [
            {
                "name": "neighbor-a",
                "port": 8001,
                "hosts": ["www.neighbor-a.com"],
                "canonical": "www.neighbor-a.com",
                "marker": nb_marker,
                "asset": "/static/nb.css",
                "asset_sha256": _sha256(nb_asset),
            }
        ]

        ok_res = probe.verify_with_neighbors(target, neighbors, fetch=make_router(False))
        self.assertTrue(ok_res["ok"])
        self.assertEqual(ok_res["neighbor_count"], 1)

        with self.assertRaises(probe.ProbeNeighborError) as ctx:
            probe.verify_with_neighbors(target, neighbors, fetch=make_router(True))
        self.assertIsInstance(ctx.exception, ValueError)
        self.assertEqual(ctx.exception.status, 502)

    def test_input_validation_and_concurrency(self) -> None:
        def noop_fetch(port: int, host: str, path: str, tls: bool) -> tuple[int, dict[str, str], bytes]:
            return (200, {}, self.page_bytes if path == "/" else self.asset_bytes)

        with self.assertRaises(probe.ProbeConfigError):
            probe.verify(0, ["a.com"], "a.com", b"m", "/a.js", self.asset_sha, fetch=noop_fetch)
        with self.assertRaises(probe.ProbeConfigError):
            probe.verify(8001, [], "a.com", b"m", "/a.js", self.asset_sha, fetch=noop_fetch)
        with self.assertRaises(probe.ProbeConfigError):
            probe.verify(8001, ["a.com"], "a.com", b"", "/a.js", self.asset_sha, fetch=noop_fetch)
        with self.assertRaises(probe.ProbeConfigError):
            probe.verify(8001, ["a.com"], "a.com", b"m", "no-slash.js", self.asset_sha, fetch=noop_fetch)
        with self.assertRaises(probe.ProbeConfigError):
            probe.verify(8001, ["a.com\r\nX: y"], "a.com", b"m", "/a.js", self.asset_sha, fetch=noop_fetch)
        with self.assertRaises(probe.ProbeConfigError):
            probe.verify(8001, ["a.com"], "a.com", b"m", "/a.js", "not-a-sha", fetch=noop_fetch)

        # Concurrent multi-site verification safety
        def multi_site_fetch(
            port: int, host: str, path: str, tls: bool
        ) -> tuple[int, dict[str, str], bytes]:
            if path == "/":
                return (200, {}, f"page-for-{host}".encode("utf-8"))
            return (200, {}, f"asset-for-{host}".encode("utf-8"))

        def verify_site(i: int) -> bool:
            h = f"site-{i}.example.invalid"
            res = probe.verify(
                port=8001,
                hosts=[h],
                canonical=h,
                marker=f"page-for-{h}".encode("utf-8"),
                asset="/static/a.txt",
                asset_sha256=_sha256(f"asset-for-{h}".encode("utf-8")),
                fetch=multi_site_fetch,
            )
            return bool(res["ok"])

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(verify_site, range(16)))
        self.assertEqual(results, [True] * 16)


class TestRealLoopbackTransport(unittest.TestCase):
    """Exercise default 127.0.0.1 transport against local ephemeral HTTP servers (no DNS)."""

    def test_pinned_loopback_sends_host_header_and_blocks_redirects(self) -> None:
        asset_bytes = b"real-loopback-asset"
        asset_sha = _sha256(asset_bytes)
        marker = b"real-loopback-marker-site-b"
        observed_hosts: list[str] = []

        class AppHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                host_hdr = self.headers.get("Host", "")
                observed_hosts.append(host_hdr)
                if host_hdr != "www.unresolvable-site-b.invalid":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"default-site")
                    return
                if self.path == "/":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html>" + marker + b"</html>")
                elif self.path == "/static/b.css":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(asset_bytes)
                elif self.path == "/redir":
                    self.send_response(301)
                    self.send_header("Location", "https://external.example.invalid/")
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), AppHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # Verify real loopback_fetch does not resolve DNS and does not follow 301
            st, hdrs, _ = probe.loopback_fetch(port, "www.unresolvable-site-b.invalid", "/redir", False)
            self.assertEqual(st, 301)
            self.assertEqual(hdrs.get("location"), "https://external.example.invalid/")

            # Full verify() using default real loopback transport (no custom fetch injected!)
            res = probe.verify(
                port=port,
                hosts=["www.unresolvable-site-b.invalid"],
                canonical="www.unresolvable-site-b.invalid",
                marker=marker,
                asset="/static/b.css",
                asset_sha256=asset_sha,
                nginx_http_port=port,
            )
            self.assertTrue(res["ok"])
            self.assertTrue(all(h == "www.unresolvable-site-b.invalid" for h in observed_hosts))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
