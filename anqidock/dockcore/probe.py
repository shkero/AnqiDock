"""Loopback-pinned application and multi-domain anti-cross-site verification probes.

Python 3.9+ standard library only. Connects strictly to 127.0.0.1 (never follows
public DNS or automatic HTTP redirects), supports conditional pinned HTTPS SNI
verification on validated HTTP->HTTPS redirects, distinguishes startup 503 from
ready responses, verifies page markers and static asset SHA-256 digests, and
accepts an injectable `fetch(port, host, path, tls)` transport for offline testing.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import re
import socket
import ssl
import time
from typing import Any, Callable, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit


# Unlike annotations, this type alias is evaluated at import time on panel Python 3.7.
FetchResult = Tuple[int, Mapping[str, str], bytes]
FetchFunc = Callable[[int, str, str, bool], FetchResult]

_LOOPBACK_IP = "127.0.0.1"
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HOST_INVALID_RE = re.compile(r"[\s\x00-\x1f\x7f/@\\]")
_PATH_INVALID_RE = re.compile(r"[\r\n\x00]")
_DEFAULT_MAX_BODY_BYTES = 16 * 1024 * 1024


# ---------------------------------------------------------------------------
# Exceptions (all subclasses of ValueError per fail-closed contract)
# ---------------------------------------------------------------------------


class ProbeError(ValueError):
    """Base verification error carrying structured failure evidence."""

    def __init__(
        self,
        message: str,
        *,
        entry: Optional[str] = None,
        port: Optional[int] = None,
        host: Optional[str] = None,
        path: Optional[str] = None,
        tls: Optional[bool] = None,
        status: Optional[int] = None,
        detail: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.entry = entry
        self.port = port
        self.host = host
        self.path = path
        self.tls = tls
        self.status = status
        self.detail = detail

    @property
    def evidence(self) -> dict[str, Any]:
        return {
            "error": self.__class__.__name__,
            "message": str(self),
            "entry": self.entry,
            "port": self.port,
            "host": self.host,
            "path": self.path,
            "tls": self.tls,
            "status": self.status,
            "detail": self.detail,
        }


class ProbeConfigError(ProbeError):
    """Raised when probe inputs are invalid or unsafe."""


class ProbeTransportError(ProbeError):
    """Raised when loopback socket, TLS handshake, or HTTP framing fails."""


class ProbeNotReadyError(ProbeError):
    """Raised when an endpoint returns HTTP 503 (initializing / not ready)."""


class ProbeRedirectError(ProbeError):
    """Raised on disallowed 3xx redirects, unsafe Location targets, or redirect chains."""


class ProbeStatusError(ProbeError):
    """Raised when an endpoint returns an unexpected non-200 HTTP status."""


class ProbeContentError(ProbeError):
    """Raised when page body does not contain the site's unique marker bytes."""


class ProbeAssetError(ProbeError):
    """Raised when a static asset's SHA-256 digest does not match expected value."""


class ProbeNeighborError(ProbeError):
    """Raised when a default or neighbor site health check fails."""


# ---------------------------------------------------------------------------
# Input Validation & Normalization
# ---------------------------------------------------------------------------


def _validate_port(port: Any, label: str = "port") -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ProbeConfigError(f"invalid {label}: must be int in 1..65535", detail=str(port))
    return port


def _normalize_host(host: Any, label: str = "host") -> str:
    if not isinstance(host, str):
        raise ProbeConfigError(f"invalid {label}: must be str")
    cleaned = host.strip().lower()
    if not cleaned or _HOST_INVALID_RE.search(cleaned):
        raise ProbeConfigError(f"invalid {label}: {host!r}", host=cleaned)
    # Disallow explicit port in host field so port is always governed by loopback target
    if ":" in cleaned:
        raise ProbeConfigError(f"host must not include port: {host!r}", host=cleaned)
    return cleaned


def _validate_asset_path(asset: Any) -> str:
    if not isinstance(asset, str) or not asset.startswith("/"):
        raise ProbeConfigError("asset must be a string starting with '/'", path=str(asset))
    if _PATH_INVALID_RE.search(asset) or " " in asset:
        raise ProbeConfigError(f"invalid asset path: {asset!r}", path=asset)
    return asset


def _validate_sha256(value: Any, label: str = "asset_sha256") -> str:
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise ProbeConfigError(f"invalid {label}: expected 64 hex characters")
    return value.lower()


def _validate_marker(marker: Any) -> bytes:
    if isinstance(marker, (bytearray, memoryview)):
        marker = bytes(marker)
    if not isinstance(marker, bytes) or len(marker) == 0:
        raise ProbeConfigError("marker must be non-empty bytes")
    return marker


def _normalize_headers(headers: Any) -> dict[str, str]:
    if not isinstance(headers, Mapping):
        raise ProbeTransportError("fetch returned non-mapping headers")
    normalized: dict[str, str] = {}
    for k, v in headers.items():
        if isinstance(k, bytes):
            k_str = k.decode("latin-1")
        else:
            k_str = str(k)
        if isinstance(v, bytes):
            v_str = v.decode("latin-1")
        else:
            v_str = str(v)
        normalized[k_str.strip().lower()] = v_str.strip()
    return normalized


# ---------------------------------------------------------------------------
# Pinned 127.0.0.1 HTTP / HTTPS (with TLS SNI) Loopback Transport
# ---------------------------------------------------------------------------


class _PinnedLoopbackHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that ALWAYS dials 127.0.0.1 while sending SNI = target host."""

    def __init__(
        self,
        port: int,
        sni_host: str,
        *,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(_LOOPBACK_IP, port=port, timeout=timeout, context=context)
        self._sni_host = sni_host

    def connect(self) -> None:
        raw_sock = socket.create_connection((_LOOPBACK_IP, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_host)
        except Exception:
            raw_sock.close()
            raise


def loopback_fetch(
    port: int,
    host: str,
    path: str,
    tls: bool,
    *,
    timeout: float = 5.0,
    max_body_bytes: int = _DEFAULT_MAX_BODY_BYTES,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> tuple[int, dict[str, str], bytes]:
    """Perform a single no-redirect HTTP(S) GET strictly to 127.0.0.1:<port>.

    Sets `Host: <host>` explicitly and, when `tls=True`, sets TLS SNI to `<host>`
    with strict certificate verification enabled by default.
    """
    valid_port = _validate_port(port)
    valid_host = _normalize_host(host)
    valid_path = _validate_asset_path(path)
    use_tls = bool(tls)

    conn: http.client.HTTPConnection
    if use_tls:
        ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
        if not ctx.check_hostname or ctx.verify_mode != ssl.CERT_REQUIRED:
            raise ProbeConfigError("HTTPS verification must be enabled")
        conn = _PinnedLoopbackHTTPSConnection(
            valid_port,
            valid_host,
            timeout=timeout,
            context=ctx,
        )
    else:
        conn = http.client.HTTPConnection(_LOOPBACK_IP, port=valid_port, timeout=timeout)

    entry = (
        f"{'https' if use_tls else 'http'}://{_LOOPBACK_IP}:{valid_port} (Host: {valid_host}) {valid_path}"
    )
    try:
        conn.putrequest("GET", valid_path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", valid_host)
        conn.putheader("Accept-Encoding", "identity")
        conn.putheader("Connection", "close")
        conn.putheader("User-Agent", "bt-AnqiDock-Probe/1.0")
        conn.endheaders()

        resp = conn.getresponse()
        body = resp.read(max_body_bytes + 1)
        if len(body) > max_body_bytes:
            raise ProbeTransportError(
                f"response body exceeded {max_body_bytes} bytes at {entry}",
                entry=entry,
                port=valid_port,
                host=valid_host,
                path=valid_path,
                tls=use_tls,
                status=resp.status,
                detail="response_too_large",
            )
        headers: dict[str, str] = {}
        for k, v in resp.getheaders():
            key = k.lower()
            if key in headers:
                headers[key] = f"{headers[key]}, {v}"
            else:
                headers[key] = v
        return int(resp.status), headers, body
    except ProbeError:
        raise
    except (ssl.SSLError, OSError, http.client.HTTPException) as exc:
        raise ProbeTransportError(
            f"loopback probe transport error at {entry}: {exc}",
            entry=entry,
            port=valid_port,
            host=valid_host,
            path=valid_path,
            tls=use_tls,
            detail=type(exc).__name__,
        ) from exc
    finally:
        try:
            conn.close()
        except Exception:
            pass


def make_loopback_fetch(
    *,
    timeout: float = 5.0,
    max_body_bytes: int = _DEFAULT_MAX_BODY_BYTES,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> FetchFunc:
    """Create a configured `fetch(port, host, path, tls)` bound strictly to 127.0.0.1."""

    def _fetch(port: int, host: str, path: str, tls: bool) -> tuple[int, dict[str, str], bytes]:
        return loopback_fetch(
            port,
            host,
            path,
            tls,
            timeout=timeout,
            max_body_bytes=max_body_bytes,
            ssl_context=ssl_context,
        )

    return _fetch


# ---------------------------------------------------------------------------
# Internal Probe Helpers
# ---------------------------------------------------------------------------


def _call_fetch(
    fetch: FetchFunc,
    *,
    layer: str,
    port: int,
    host: str,
    path: str,
    tls: bool,
    retries: int,
    retry_interval: float,
    sleeper: Callable[[float], None],
) -> tuple[int, dict[str, str], bytes]:
    entry = f"{layer}:{'https' if tls else 'http'}://{_LOOPBACK_IP}:{port} (Host: {host}) {path}"
    attempts = retries + 1

    for attempt in range(attempts):
        try:
            raw = fetch(port, host, path, tls)
        except ProbeError:
            raise
        except Exception as exc:
            raise ProbeTransportError(
                f"transport failed at {entry}: {exc}",
                entry=entry,
                port=port,
                host=host,
                path=path,
                tls=tls,
                detail=type(exc).__name__,
            ) from exc

        if not isinstance(raw, tuple) or len(raw) != 3:
            raise ProbeTransportError(
                f"malformed fetch return value at {entry}",
                entry=entry,
                port=port,
                host=host,
                path=path,
                tls=tls,
                detail="invalid_fetch_return",
            )

        status, raw_headers, raw_body = raw
        if isinstance(status, bool) or not isinstance(status, int):
            raise ProbeTransportError(
                f"non-integer HTTP status at {entry}: {status!r}",
                entry=entry,
                port=port,
                host=host,
                path=path,
                tls=tls,
            )
        headers = _normalize_headers(raw_headers)
        if isinstance(raw_body, (bytearray, memoryview)):
            body = bytes(raw_body)
        elif isinstance(raw_body, bytes):
            body = raw_body
        else:
            raise ProbeTransportError(
                f"non-bytes response body at {entry}",
                entry=entry,
                port=port,
                host=host,
                path=path,
                tls=tls,
            )

        if status == 503:
            if attempt < attempts - 1:
                if retry_interval > 0:
                    sleeper(retry_interval)
                continue
            raise ProbeNotReadyError(
                f"endpoint not ready (HTTP 503) at {entry}",
                entry=entry,
                port=port,
                host=host,
                path=path,
                tls=tls,
                status=503,
                detail="service_unavailable_503",
            )

        return status, headers, body

    raise ProbeNotReadyError(
        f"endpoint not ready (HTTP 503) at {entry}",
        entry=entry,
        port=port,
        host=host,
        path=path,
        tls=tls,
        status=503,
        detail="service_unavailable_503",
    )


def _validate_https_redirect_location(
    *,
    location: str,
    entry: str,
    port: int,
    request_host: str,
    allowed_hosts: frozenset[str],
    request_path: str,
    https_port: int,
    status: int,
) -> str:
    """Validate that a 3xx Location is strictly an expected HTTP->HTTPS upgrade to target host.

    Returns the normalized target host for the pinned 127.0.0.1:<https_port> SNI probe.
    Raises ProbeRedirectError on any unexpected scheme, external host, port, or path.
    """
    if not location:
        raise ProbeRedirectError(
            f"redirect HTTP {status} missing Location header at {entry}",
            entry=entry,
            port=port,
            host=request_host,
            path=request_path,
            tls=False,
            status=status,
            detail="missing_location",
        )

    parsed = urlsplit(location)
    if parsed.scheme.lower() != "https":
        raise ProbeRedirectError(
            f"disallowed non-HTTPS redirect ({status} -> {location!r}) at {entry}",
            entry=entry,
            port=port,
            host=request_host,
            path=request_path,
            tls=False,
            status=status,
            detail=f"location={location}",
        )

    if parsed.username is not None or parsed.password is not None:
        raise ProbeRedirectError(
            f"disallowed userinfo in redirect Location {location!r} at {entry}",
            entry=entry,
            port=port,
            host=request_host,
            path=request_path,
            tls=False,
            status=status,
            detail=f"location={location}",
        )

    target_host = (parsed.hostname or "").strip().lower()
    if not target_host or target_host not in allowed_hosts:
        raise ProbeRedirectError(
            f"redirect target host {target_host!r} outside allowed site hosts "
            f"{sorted(allowed_hosts)} ({status} -> {location!r}) at {entry}",
            entry=entry,
            port=port,
            host=request_host,
            path=request_path,
            tls=False,
            status=status,
            detail=f"location={location}",
        )

    try:
        target_port = parsed.port
    except ValueError as exc:
        raise ProbeRedirectError(
            f"invalid port in redirect Location {location!r} at {entry}",
            entry=entry,
            port=port,
            host=request_host,
            path=request_path,
            tls=False,
            status=status,
            detail=f"location={location}",
        ) from exc

    if target_port is not None and target_port not in (443, https_port):
        raise ProbeRedirectError(
            f"unexpected redirect port {target_port} in {location!r} at {entry}",
            entry=entry,
            port=port,
            host=request_host,
            path=request_path,
            tls=False,
            status=status,
            detail=f"location={location}",
        )

    req_parsed = urlsplit(request_path)
    req_norm_path = req_parsed.path or "/"
    loc_norm_path = parsed.path or "/"
    if loc_norm_path != req_norm_path or parsed.query != req_parsed.query:
        raise ProbeRedirectError(
            f"redirect path/query mismatch ({location!r} != expected {request_path!r}) at {entry}",
            entry=entry,
            port=port,
            host=request_host,
            path=request_path,
            tls=False,
            status=status,
            detail=f"location={location}",
        )

    return target_host


def _assert_payload(
    *,
    entry: str,
    port: int,
    host: str,
    path: str,
    tls: bool,
    status: int,
    body: bytes,
    marker: Optional[bytes] = None,
    expected_sha256: Optional[str] = None,
) -> dict[str, Any]:
    if status != 200:
        raise ProbeStatusError(
            f"unexpected HTTP {status} at {entry}",
            entry=entry,
            port=port,
            host=host,
            path=path,
            tls=tls,
            status=status,
            detail=f"expected_200_got_{status}",
        )

    result: dict[str, Any] = {
        "port": port,
        "host": host,
        "path": path,
        "tls": tls,
        "status": status,
        "bytes": len(body),
    }

    if marker is not None:
        if marker not in body:
            raise ProbeContentError(
                f"page marker missing at {entry} (possible fallback to default or neighbor site)",
                entry=entry,
                port=port,
                host=host,
                path=path,
                tls=tls,
                status=status,
                detail="marker_not_found",
            )
        result["marker_matched"] = True

    if expected_sha256 is not None:
        actual_sha = hashlib.sha256(body).hexdigest()
        if not hmac.compare_digest(actual_sha, expected_sha256):
            raise ProbeAssetError(
                f"asset SHA-256 mismatch at {entry}: expected {expected_sha256}, got {actual_sha}",
                entry=entry,
                port=port,
                host=host,
                path=path,
                tls=tls,
                status=status,
                detail=f"actual_sha256={actual_sha}",
            )
        result["sha256"] = actual_sha

    return result


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def verify(
    port: int,
    hosts: list[str],
    canonical: str,
    marker: bytes,
    asset: str,
    asset_sha256: str,
    fetch: Optional[FetchFunc] = None,
    *,
    nginx_http_port: int = 80,
    nginx_https_port: int = 443,
    allow_https_redirect: bool = True,
    require_https: bool = False,
    retries: int = 0,
    retry_interval: float = 0.2,
    timeout: float = 5.0,
    sleeper: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Verify a site on loopback app port and across all bound local Nginx hostnames.

    1. Direct loopback application probe:
       - `fetch(port, canonical, "/", False)` must return 200 containing `marker` (no redirects).
       - `fetch(port, canonical, asset, False)` must return 200 with SHA-256 == `asset_sha256`.
    2. Local Nginx reverse-proxy probe for EVERY host in `hosts`:
       - Probes both `"/"` and `asset` on `nginx_http_port` (default 80) with `tls=False`.
       - Never follows arbitrary redirects (`maxRedirects = 0`).
       - If HTTP returns a validated 301/302/303/307/308 HTTP->HTTPS upgrade to an allowed
         host for this site and the exact same path (and `allow_https_redirect=True`),
         performs a conditional pinned HTTPS SNI probe to `127.0.0.1:<nginx_https_port>`
         via `fetch(nginx_https_port, target_host, path, True)` (no further redirects).
       - If `require_https=True`, verifies pinned HTTPS SNI even when HTTP returns 200.

    Returns a non-empty structured report dict on success; raises a `ProbeError`
    (subclass of `ValueError`) with detailed entry evidence on any failure.
    """
    app_port = _validate_port(port, "port")
    http_port = _validate_port(nginx_http_port, "nginx_http_port")
    https_port = _validate_port(nginx_https_port, "nginx_https_port")
    canonical_host = _normalize_host(canonical, "canonical")
    marker_bytes = _validate_marker(marker)
    asset_path = _validate_asset_path(asset)
    expected_sha = _validate_sha256(asset_sha256, "asset_sha256")

    if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
        raise ProbeConfigError("retries must be a non-negative integer")
    if isinstance(retry_interval, bool) or retry_interval < 0:
        raise ProbeConfigError("retry_interval must be non-negative")

    if not isinstance(hosts, (list, tuple)) or len(hosts) == 0:
        raise ProbeConfigError("hosts must be a non-empty list of hostnames")

    normalized_hosts: list[str] = []
    seen_hosts: set[str] = set()
    for raw_host in hosts:
        h = _normalize_host(raw_host, "hosts item")
        if h not in seen_hosts:
            seen_hosts.add(h)
            normalized_hosts.append(h)

    transport: FetchFunc = fetch if fetch is not None else make_loopback_fetch(timeout=timeout)
    checks: list[dict[str, Any]] = []
    https_verified_hosts: set[str] = set()

    # ------------------------------------------------------------------
    # Layer 1: Direct 127.0.0.1:<port> Go application loopback checks
    # ------------------------------------------------------------------
    for path, check_marker, check_sha in (
        ("/", marker_bytes, None),
        (asset_path, None, expected_sha),
    ):
        entry = f"app:http://{_LOOPBACK_IP}:{app_port} (Host: {canonical_host}) {path}"
        status, headers, body = _call_fetch(
            transport,
            layer="app",
            port=app_port,
            host=canonical_host,
            path=path,
            tls=False,
            retries=retries,
            retry_interval=retry_interval,
            sleeper=sleeper,
        )
        if status in _REDIRECT_STATUSES:
            loc = headers.get("location", "")
            raise ProbeRedirectError(
                f"direct app loopback must not redirect (HTTP {status} -> {loc!r}) at {entry}",
                entry=entry,
                port=app_port,
                host=canonical_host,
                path=path,
                tls=False,
                status=status,
                detail=f"location={loc}",
            )
        rec = _assert_payload(
            entry=entry,
            port=app_port,
            host=canonical_host,
            path=path,
            tls=False,
            status=status,
            body=body,
            marker=check_marker,
            expected_sha256=check_sha,
        )
        rec["layer"] = "app"
        checks.append(rec)

    # ------------------------------------------------------------------
    # Layer 2: Local Nginx probes for every bound domain (HTTP + conditional HTTPS SNI)
    # ------------------------------------------------------------------
    for host in normalized_hosts:
        allowed_redirect_targets = frozenset({host, canonical_host})
        host_https_checked_paths: set[str] = set()

        for path, check_marker, check_sha in (
            ("/", marker_bytes, None),
            (asset_path, None, expected_sha),
        ):
            http_entry = f"nginx_http:http://{_LOOPBACK_IP}:{http_port} (Host: {host}) {path}"
            status, headers, body = _call_fetch(
                transport,
                layer="nginx_http",
                port=http_port,
                host=host,
                path=path,
                tls=False,
                retries=retries,
                retry_interval=retry_interval,
                sleeper=sleeper,
            )

            if status in _REDIRECT_STATUSES:
                loc = headers.get("location", "")
                if not allow_https_redirect:
                    raise ProbeRedirectError(
                        f"redirects disabled (HTTP {status} -> {loc!r}) at {http_entry}",
                        entry=http_entry,
                        port=http_port,
                        host=host,
                        path=path,
                        tls=False,
                        status=status,
                        detail=f"location={loc}",
                    )
                sni_host = _validate_https_redirect_location(
                    location=loc,
                    entry=http_entry,
                    port=http_port,
                    request_host=host,
                    allowed_hosts=allowed_redirect_targets,
                    request_path=path,
                    https_port=https_port,
                    status=status,
                )

                https_entry = (
                    f"nginx_https:https://{_LOOPBACK_IP}:{https_port} (SNI/Host: {sni_host}) {path}"
                )
                tls_status, tls_headers, tls_body = _call_fetch(
                    transport,
                    layer="nginx_https",
                    port=https_port,
                    host=sni_host,
                    path=path,
                    tls=True,
                    retries=retries,
                    retry_interval=retry_interval,
                    sleeper=sleeper,
                )
                if tls_status in _REDIRECT_STATUSES:
                    tls_loc = tls_headers.get("location", "")
                    raise ProbeRedirectError(
                        f"redirect chain disallowed on HTTPS (HTTP {tls_status} -> {tls_loc!r}) "
                        f"at {https_entry}",
                        entry=https_entry,
                        port=https_port,
                        host=sni_host,
                        path=path,
                        tls=True,
                        status=tls_status,
                        detail=f"location={tls_loc}",
                    )

                rec = _assert_payload(
                    entry=https_entry,
                    port=https_port,
                    host=sni_host,
                    path=path,
                    tls=True,
                    status=tls_status,
                    body=tls_body,
                    marker=check_marker,
                    expected_sha256=check_sha,
                )
                rec["layer"] = "nginx_https"
                rec["redirect_from"] = {
                    "port": http_port,
                    "host": host,
                    "status": status,
                    "location": loc,
                }
                checks.append(rec)
                https_verified_hosts.add(sni_host)
                host_https_checked_paths.add(path)
            else:
                rec = _assert_payload(
                    entry=http_entry,
                    port=http_port,
                    host=host,
                    path=path,
                    tls=False,
                    status=status,
                    body=body,
                    marker=check_marker,
                    expected_sha256=check_sha,
                )
                rec["layer"] = "nginx_http"
                checks.append(rec)

        if require_https:
            for path, check_marker, check_sha in (
                ("/", marker_bytes, None),
                (asset_path, None, expected_sha),
            ):
                if path in host_https_checked_paths:
                    continue
                https_entry = f"nginx_https:https://{_LOOPBACK_IP}:{https_port} (SNI/Host: {host}) {path}"
                tls_status, tls_headers, tls_body = _call_fetch(
                    transport,
                    layer="nginx_https",
                    port=https_port,
                    host=host,
                    path=path,
                    tls=True,
                    retries=retries,
                    retry_interval=retry_interval,
                    sleeper=sleeper,
                )
                if tls_status in _REDIRECT_STATUSES:
                    tls_loc = tls_headers.get("location", "")
                    raise ProbeRedirectError(
                        f"disallowed redirect on required HTTPS (HTTP {tls_status} -> {tls_loc!r}) "
                        f"at {https_entry}",
                        entry=https_entry,
                        port=https_port,
                        host=host,
                        path=path,
                        tls=True,
                        status=tls_status,
                        detail=f"location={tls_loc}",
                    )
                rec = _assert_payload(
                    entry=https_entry,
                    port=https_port,
                    host=host,
                    path=path,
                    tls=True,
                    status=tls_status,
                    body=tls_body,
                    marker=check_marker,
                    expected_sha256=check_sha,
                )
                rec["layer"] = "nginx_https"
                checks.append(rec)
                https_verified_hosts.add(host)

    https_verified = len(https_verified_hosts) > 0
    return {
        "ok": True,
        "port": app_port,
        "canonical": canonical_host,
        "hosts": normalized_hosts,
        "asset": asset_path,
        "asset_sha256": expected_sha,
        "https_verified": https_verified,
        "https_hosts": sorted(https_verified_hosts),
        "https_status": "verified" if https_verified else "not_configured",
        "checks": checks,
    }


def verify_with_neighbors(
    target: Mapping[str, Any],
    neighbors: Sequence[Mapping[str, Any]],
    fetch: Optional[FetchFunc] = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Verify a target site plus all required default/neighbor sites on the same instance.

    Each site spec dict must provide:
      `port`, `hosts`, `canonical`, `marker`, `asset`, `asset_sha256`
    and may optionally include `name` or `site_id` for diagnostics.
    """
    target_report = verify(
        port=target["port"],
        hosts=list(target["hosts"]),
        canonical=target["canonical"],
        marker=target["marker"],
        asset=target["asset"],
        asset_sha256=target["asset_sha256"],
        fetch=fetch,
        **kwargs,
    )

    neighbor_reports: list[dict[str, Any]] = []
    for idx, nb in enumerate(neighbors):
        label = str(nb.get("name") or nb.get("site_id") or nb.get("canonical") or f"neighbor-{idx}")
        try:
            rep = verify(
                port=nb["port"],
                hosts=list(nb["hosts"]),
                canonical=nb["canonical"],
                marker=nb["marker"],
                asset=nb["asset"],
                asset_sha256=nb["asset_sha256"],
                fetch=fetch,
                **kwargs,
            )
            rep["neighbor"] = label
            neighbor_reports.append(rep)
        except ProbeError as exc:
            raise ProbeNeighborError(
                f"neighbor site {label!r} verification failed: {exc}",
                entry=exc.entry,
                port=exc.port,
                host=exc.host,
                path=exc.path,
                tls=exc.tls,
                status=exc.status,
                detail=f"neighbor={label}; {exc.detail or ''}".strip("; "),
            ) from exc

    return {
        "ok": True,
        "target": target_report,
        "neighbors": neighbor_reports,
        "neighbor_count": len(neighbor_reports),
    }
