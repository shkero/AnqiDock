"""Read-only, strictly sanitized Baota local discovery and 4-way reconciliation for AnqiCMS.

This module implements:
- Local AnqiCMS Go project discovery via Baota Panel (`public.M`, lazy-imported) and manual
  path/port supplement verification with strict ownership checks.
- Strictly read-only four-way reconciliation per site in exact check order:
  ``[登记 (register), 库 (db), 反代 (proxy), 目录 (dir)]`` -> ``"ok" | "bad" | "unknown"``.
- Read-only Baota backup coverage classification (``ok | failed | uncovered | unknown``).
- Shared dependency detection (default main site, parent/child, multi-language, subdirectory
  routing, shared DB, shared DB account, shared root path, shared/ambiguous reverse proxy,
  external object storage, non-empty ``data/`` and unexpected subdirectories).
- Zero external command execution, zero database mutation, strict path/symlink confinement,
  loopback-only MySQL connections, and multi-layer secret redaction.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import socket
import stat
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Callable, Iterable, Optional

__all__ = ["discover", "sanitize_text"]

CHECK_STATES = frozenset({"ok", "bad", "unknown"})
DEFAULT_ANQI_PORT = 8001
DEFAULT_MYSQL_PORT = 3306
DEFAULT_DB_TIMEOUT = 3
DEFAULT_PROBE_TIMEOUT = 0.5
MAX_CONFIG_BYTES = 256 * 1024

DEFAULT_PANEL_DIR = "/www/server/panel"
DEFAULT_PANEL_CLASS_DIR = "/www/server/panel/class"
DEFAULT_VHOST_NGINX_DIR = "/www/server/panel/vhost/nginx"
DEFAULT_PROXY_META_DIR = "/www/server/proxy_project/sites"
DEFAULT_ALLOWED_ROOTS: tuple[str, ...] = (
    "/www/wwwroot",
    "/www/server/go_project",
    "/www/dk_project",
)
DEFAULT_BACKUP_ROOTS: tuple[str, ...] = ("/www/backup",)

# Directories that must never be scanned or accepted as instance/site directories.
_FORBIDDEN_POSIX_PREFIXES: tuple[str, ...] = (
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
    "/bin",
    "/sbin",
    "/usr",
    "/lib",
    "/lib64",
    "/run",
    "/var/lib/mysql",
    "/var/log",
    "/www/server/panel/data",
    "/www/server/panel/config",
    "/www/server/mysql",
    "/www/backup",
)

_NESTED_ASSET_SEGMENTS = frozenset(
    {
        "public",
        "uploads",
        "static",
        "cache",
        "logs",
        "template",
        "data",
        "runtime",
        "backup",
        ".git",
    }
)

_EXPECTED_SUBSITE_DIRS = frozenset({"template", "public", "cache", "data", "logs"})
_ARCHIVE_OR_DUMP_RE = re.compile(
    r"(?:\.zip|\.rar|\.7z|\.sql(?:\.gz|\.bz2|\.xz|\.zst)?|\.tar(?:\.gz|\.bz2|\.xz|\.zst)?|\.tgz)$",
    re.IGNORECASE,
)
_SAFE_CONF_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")

# MySQL errno classifications: never guess missing ('bad') on auth/permission/timeout ('unknown').
_MYSQL_MISSING_DB_ERRNOS = frozenset({1049})
_MYSQL_MISSING_TABLE_ERRNOS = frozenset({1146})
_MYSQL_PERM_OR_AUTH_ERRNOS = frozenset({1044, 1045, 1142, 1143, 1227, 1698})
_MYSQL_TIMEOUT_OR_CONN_ERRNOS = frozenset({1040, 1159, 1161, 1205, 1213, 2002, 2003, 2006, 2013, 3024})

# Multi-layer secret scrubbing patterns.
_JSON_SECRET_RE = re.compile(
    r'("(?P<key>password|passwd|pwd|token_secret|token|secret|api_key|access_key|'
    r'secret_key|panel_key|receive_code|link_token|admin_password)"\s*:\s*)"[^"]*"',
    re.IGNORECASE,
)
_KV_SECRET_RE = re.compile(
    r"(?P<prefix>\b(?:password|passwd|pwd|token_secret|api_key|access_key|secret_key|"
    r"panel_key|receive_code|secret|token)\s*[:=]\s*)"
    r"(?:'[^']*'|\"[^\"]*\"|[^\s,;)'\"&]+)",
    re.IGNORECASE,
)
_URL_USERINFO_RE = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:)(?P<pw>[^@\s/]+)(?P<at>@)")
_IDENTIFIED_BY_RE = re.compile(
    r"(\bIDENTIFIED\s+BY\s+)(?:'[^']*'|\"[^\"]*\"|\S+)",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(
    r"(\bBearer\s+)[A-Za-z0-9._~+/=-]{6,}",
    re.IGNORECASE,
)
_SQL_TEXT_RE = re.compile(
    r"\b(?:SELECT\s+.+?\s+FROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM|"
    r"ALTER\s+TABLE|CREATE\s+(?:TABLE|USER|DATABASE)|DROP\s+(?:TABLE|USER|DATABASE)|"
    r"GRANT\s+.+?\s+ON)\b[\s\S]*",
    re.IGNORECASE,
)


_RESERVED_NON_SECRET_WORDS = frozenset(
    {
        "root",
        "www",
        "wwwroot",
        "anqi",
        "anqicms",
        "default",
        "mysql",
        "localhost",
        "127.0.0.1",
        "::1",
        "http",
        "https",
        "public",
        "template",
        "admin",
        "status",
        "unknown",
        "bad",
        "ok",
    }
)


class _Redactor:
    """Ephemeral per-call secret registry and text sanitizer."""

    def __init__(self) -> None:
        self._secrets: set[str] = set()

    def register(self, value: Any) -> None:
        if isinstance(value, str):
            for candidate in (value, value.strip()):
                if len(candidate) >= 4 and candidate.lower() not in _RESERVED_NON_SECRET_WORDS:
                    self._secrets.add(candidate)

    def sanitize(self, text: Any) -> str:
        return sanitize_text(str(text or ""), self._secrets)

    def sanitize_result(self, result: dict[str, Any]) -> dict[str, Any]:
        """Sanitize diagnostic strings and strip any forbidden secret keys from output."""
        text_keys = {"evidence", "issues", "protect_reasons", "cleanup_guards", "detail"}
        forbidden_keys = {
            "password",
            "passwd",
            "pwd",
            "token_secret",
            "panel_key",
            "receive_code",
            "secret_key",
        }

        def _walk(node: Any, parent_key: str = "") -> Any:
            if isinstance(node, str):
                if parent_key in text_keys:
                    return self.sanitize(node)
                # Still strip URL userinfo or JSON/KV credential fragments if any ever slipped in.
                return (
                    sanitize_text(node, self._secrets)
                    if "://" in node or "=" in node or ":" in node
                    else node
                )
            if isinstance(node, list):
                return [_walk(item, parent_key) for item in node]
            if isinstance(node, dict):
                cleaned: dict[str, Any] = {}
                for k, v in node.items():
                    ks = str(k)
                    if ks.lower() in forbidden_keys:
                        continue
                    cleaned[ks] = _walk(v, ks)
                return cleaned
            return node

        return _walk(result)


def sanitize_text(text: str, secrets: Iterable[str] = ()) -> str:
    """Scrub credentials, tokens, DSNs, and raw SQL statements from diagnostic text."""
    if not text:
        return ""
    out = str(text)
    # Replace registered dynamic secrets first (longest first to avoid partial residue).
    for secret in sorted({s for s in secrets if isinstance(s, str) and len(s) >= 3}, key=len, reverse=True):
        if secret in out:
            out = out.replace(secret, "[REDACTED]")
    out = _URL_USERINFO_RE.sub(r"\g<scheme>[REDACTED]\g<at>", out)
    out = _JSON_SECRET_RE.sub(r'\1"[REDACTED]"', out)
    out = _IDENTIFIED_BY_RE.sub(r"\1'[REDACTED]'", out)
    out = _BEARER_RE.sub(r"\1[REDACTED]", out)
    out = _KV_SECRET_RE.sub(r"\g<prefix>[REDACTED]", out)
    out = _SQL_TEXT_RE.sub("[SQL REDACTED]", out)
    # Collapse multiline noise into single readable line.
    out = " ".join(out.split())
    return out


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strictly forbid following 3xx redirects during local loopback probes."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _load_bt_public() -> Any:
    """Lazy-import Baota Panel's internal ``public`` module."""
    try:
        import public  # type: ignore[import-not-found]

        return public
    except ImportError:
        if os.name != "nt" and os.path.isdir(DEFAULT_PANEL_CLASS_DIR):
            if DEFAULT_PANEL_CLASS_DIR not in sys.path:
                sys.path.insert(0, DEFAULT_PANEL_CLASS_DIR)
            import public  # type: ignore[import-not-found]

            return public
        raise


def _load_pymysql() -> Any:
    """Lazy-import ``pymysql`` only when connecting to a verified local AnqiCMS DB."""
    import pymysql  # type: ignore[import-not-found]

    return pymysql


def _norm_display_path(raw_path: str) -> str:
    """Normalize a path for stable display without resolving symlinks."""
    if not raw_path:
        return ""
    cleaned = raw_path.strip()
    if not cleaned:
        return ""
    if os.name == "nt" and cleaned.startswith("/") and not cleaned.startswith("//"):
        # Preserve POSIX-style display paths in cross-platform tests if pure POSIX notation was given,
        # unless it maps to an existing Windows path.
        if not os.path.exists(cleaned):
            norm_posix = os.path.normpath(cleaned).replace("\\", "/")
            return norm_posix if norm_posix == "/" else norm_posix.rstrip("/")
    normed = os.path.normpath(cleaned)
    if len(normed) > 1 and normed[-1] in ("/", "\\"):
        if not (os.name == "nt" and len(normed) == 3 and normed[1:] == ":\\"):
            normed = normed.rstrip("/\\")
    return normed


def _canon_key(path_str: str) -> str:
    """Case-normalized canonical path key for comparison on the current OS."""
    return os.path.normcase(os.path.normpath(path_str))


def _is_within_root(target_real: str, root_real: str, *, allow_equal: bool = False) -> bool:
    t_key = _canon_key(target_real)
    r_key = _canon_key(root_real)
    if t_key == r_key:
        return allow_equal
    try:
        common = os.path.commonpath([t_key, r_key])
    except ValueError:
        return False
    return common == r_key


def _is_forbidden_system_path(path_str: str) -> bool:
    if not path_str:
        return True
    posix_view = path_str.replace("\\", "/")
    lower_posix = posix_view.lower().rstrip("/") or "/"
    if lower_posix in {"/", "/www", "/tmp", "/var", "/opt"}:
        return True
    for prefix in _FORBIDDEN_POSIX_PREFIXES:
        p_low = prefix.lower()
        if lower_posix == p_low or lower_posix.startswith(p_low + "/"):
            return True
    if os.name == "nt":
        win_low = os.path.normcase(os.path.normpath(path_str))
        if len(win_low) <= 3 and win_low.endswith(":\\"):
            return True
        for env_key in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
            env_val = os.environ.get(env_key)
            if env_val and _is_within_root(
                win_low, os.path.normcase(os.path.realpath(env_val)), allow_equal=True
            ):
                return True
    home = os.path.expanduser("~")
    if home and home not in ("~", "/"):
        for secret_dir in (".ssh", ".gnupg", ".aws", ".kube"):
            cand = os.path.join(home, secret_dir)
            if _is_within_root(path_str, cand, allow_equal=True):
                return True
    return False


def _resolve_effective_allowed_roots(
    explicit_roots: Optional[Iterable[str]],
    panel_sites_path: Optional[str],
    panel_site_paths: Iterable[str],
) -> tuple[str, ...]:
    if explicit_roots is not None:
        roots: list[str] = []
        for item in explicit_roots:
            if item and isinstance(item, str):
                real = os.path.realpath(item)
                if not _is_forbidden_system_path(real):
                    roots.append(real)
        return tuple(dict.fromkeys(roots))

    candidates: list[str] = list(DEFAULT_ALLOWED_ROOTS)
    if panel_sites_path and isinstance(panel_sites_path, str):
        candidates.append(panel_sites_path)

    # In offline test environments where /www/server/panel does not exist, allow
    # subdirectories under system temp directory and parent roots of mocked panel sites
    # while keeping all system/sensitive paths strictly forbidden.
    is_real_panel_host = os.name != "nt" and os.path.isdir(DEFAULT_PANEL_DIR)
    if not is_real_panel_host:
        tmp_real = os.path.realpath(tempfile.gettempdir())
        candidates.append(tmp_real)
        for p in panel_site_paths:
            if p and isinstance(p, str) and os.path.isabs(p):
                parent = os.path.dirname(os.path.normpath(p))
                if parent and not _is_forbidden_system_path(parent):
                    candidates.append(parent)

    resolved: list[str] = []
    for item in candidates:
        if not item:
            continue
        real = os.path.realpath(item)
        if os.name != "nt" and is_real_panel_host:
            # Never allow /tmp on a real Baota host.
            if real == "/tmp" or real.startswith("/tmp/"):
                continue
        if _is_forbidden_system_path(real) and real != os.path.realpath(tempfile.gettempdir()):
            continue
        resolved.append(real)
    return tuple(dict.fromkeys(resolved))


def _has_raw_traversal(raw_path: str) -> bool:
    if "\x00" in raw_path:
        return True
    normalized_sep = raw_path.replace("\\", "/")
    parts = [seg for seg in normalized_sep.split("/") if seg]
    return ".." in parts


def _is_link_or_reparse(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    return bool(reparse_tag)


def _validate_controlled_dir(
    raw_path: str,
    allowed_roots: tuple[str, ...],
    *,
    reject_nested_assets: bool = False,
    require_single_level: bool = False,
    single_level_roots: Optional[tuple[str, ...]] = None,
) -> tuple[str, str, Optional[str], bool]:
    """Validate and inspect a target directory safely without following symlinks.

    Returns ``(state, real_or_norm_path, issue_reason, is_protected_violation)``.
    ``state`` is ``"ok" | "bad" | "unknown"``.
    """
    if not raw_path or not isinstance(raw_path, str) or not raw_path.strip():
        return ("bad", "", "目录路径为空", True)
    cleaned = raw_path.strip()
    if _has_raw_traversal(cleaned):
        return ("bad", _norm_display_path(cleaned), "目录路径包含非法穿越段", True)
    is_abs = os.path.isabs(cleaned) or (
        os.name == "nt" and cleaned.startswith("/") and not cleaned.startswith("//")
    )
    if not is_abs:
        return ("bad", _norm_display_path(cleaned), "目录路径必须为绝对路径", True)

    norm_path = os.path.normpath(cleaned)
    if _is_forbidden_system_path(norm_path):
        return ("bad", _norm_display_path(cleaned), "目录位于受保护系统路径，拒绝访问", True)

    try:
        st = os.lstat(norm_path)
    except FileNotFoundError:
        parent_real = os.path.realpath(os.path.dirname(norm_path))
        if not any(
            _is_within_root(os.path.join(parent_real, os.path.basename(norm_path)), r)
            for r in allowed_roots
        ):
            return ("bad", _norm_display_path(cleaned), "目录不在受控站点根路径范围内", True)
        return ("bad", _norm_display_path(cleaned), f"目录不存在 ({_norm_display_path(cleaned)})", False)
    except PermissionError:
        return (
            "unknown",
            _norm_display_path(cleaned),
            f"目录无权限读取 ({_norm_display_path(cleaned)})",
            True,
        )
    except OSError:
        return (
            "unknown",
            _norm_display_path(cleaned),
            f"目录状态读取异常 ({_norm_display_path(cleaned)})",
            True,
        )

    if _is_link_or_reparse(st):
        return (
            "bad",
            _norm_display_path(cleaned),
            f"目录为符号链接，已拒绝跟随 ({_norm_display_path(cleaned)})",
            True,
        )
    if not stat.S_ISDIR(st.st_mode):
        return (
            "bad",
            _norm_display_path(cleaned),
            f"路径不是有效目录 ({_norm_display_path(cleaned)})",
            True,
        )

    parent_real_expected = os.path.realpath(os.path.dirname(norm_path))
    real_path = os.path.realpath(norm_path)
    expected_leaf_real = os.path.join(parent_real_expected, os.path.basename(real_path))
    if _canon_key(real_path) != _canon_key(expected_leaf_real):
        return (
            "bad",
            _norm_display_path(cleaned),
            f"目录为符号链接跳转 ({_norm_display_path(cleaned)})",
            True,
        )
    if _is_forbidden_system_path(real_path):
        return ("bad", _norm_display_path(cleaned), "目录真实路径指向受保护系统目录，拒绝访问", True)

    matched_root: Optional[str] = None
    for root in allowed_roots:
        if _is_within_root(real_path, root, allow_equal=False):
            matched_root = root
            break
    if matched_root is None:
        return ("bad", _norm_display_path(cleaned), "目录越出允许的站点根路径范围，已拒绝扫描", True)

    # Walk intermediate segments below matched_root to detect any symlinked parent folder.
    rel = os.path.relpath(real_path, matched_root)
    rel_parts = [p for p in rel.replace("\\", "/").split("/") if p and p != "."]
    if not rel_parts:
        return ("bad", _norm_display_path(cleaned), "不能直接使用站点根容器目录作为单站点目录", True)

    probe_cur = matched_root
    # Reconstruct against non-realpath suffix beneath matched_root if norm_path shares prefix.
    norm_under_root: Optional[list[str]] = None
    if _is_within_root(norm_path, matched_root, allow_equal=False):
        norm_rel = os.path.relpath(norm_path, matched_root)
        norm_under_root = [p for p in norm_rel.replace("\\", "/").split("/") if p and p != "."]
    for seg in norm_under_root or rel_parts:
        probe_cur = os.path.join(probe_cur, seg)
        try:
            seg_st = os.lstat(probe_cur)
            if _is_link_or_reparse(seg_st):
                return (
                    "bad",
                    _norm_display_path(cleaned),
                    f"目录路径包含符号链接段 ({_norm_display_path(cleaned)})",
                    True,
                )
        except OSError:
            pass

    if reject_nested_assets:
        for seg in rel_parts[:-1] if len(rel_parts) > 1 else []:
            if seg.lower() in _NESTED_ASSET_SEGMENTS:
                return ("bad", real_path, "目录位于其他站点的静态/上传或缓存子目录内，拒绝识别为实例", True)
        if rel_parts[-1].lower() in _NESTED_ASSET_SEGMENTS and len(rel_parts) >= 2:
            return ("bad", real_path, "目录名命中站点子资源目录，拒绝识别为独立实例", True)

    if require_single_level:
        check_roots = single_level_roots if single_level_roots else allowed_roots
        is_single = False
        for sroot in check_roots:
            if _is_within_root(real_path, sroot, allow_equal=False):
                srel = os.path.relpath(real_path, sroot)
                sparts = [p for p in srel.replace("\\", "/").split("/") if p and p != "."]
                if len(sparts) == 1:
                    is_single = True
                    break
        if not is_single:
            return ("bad", real_path, "站点目录非站点根目录下的单层目录", True)

    return ("ok", real_path, None, False)


def _read_regular_file_bounded(
    file_path: str,
    allowed_parent_real: str,
    *,
    max_bytes: int = MAX_CONFIG_BYTES,
    executable_header: bool = False,
) -> tuple[str, Optional[bytes], Optional[str]]:
    """Read a regular file in full, or just its prefix for binary identification.

    Config files must fit the limit. A prefix read never loads the rest of the file.
    """
    try:
        st = os.lstat(file_path)
    except FileNotFoundError:
        return ("bad", None, "文件不存在")
    except PermissionError:
        return ("unknown", None, "文件无读取权限")
    except OSError:
        return ("unknown", None, "文件属性读取异常")

    if _is_link_or_reparse(st):
        return ("bad", None, "拒绝读取符号链接文件")
    if not stat.S_ISREG(st.st_mode):
        return ("bad", None, "目标不是普通文件")
    if not executable_header and st.st_size > max_bytes:
        return ("bad", None, "配置文件体积超出安全上限")

    real_file = os.path.realpath(file_path)
    if not _is_within_root(real_file, allowed_parent_real, allow_equal=False):
        return ("bad", None, "文件真实路径越出所属目录")

    open_flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        open_flags |= getattr(os, "O_NOFOLLOW")
    if hasattr(os, "O_BINARY"):
        open_flags |= getattr(os, "O_BINARY")

    try:
        fd = os.open(file_path, open_flags)
    except PermissionError:
        return ("unknown", None, "文件无读取权限")
    except FileNotFoundError:
        return ("bad", None, "文件不存在")
    except OSError:
        return ("bad", None, "拒绝打开非常规或链接文件")

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or not os.path.samestat(st, fst):
            return ("bad", None, "文件校验未通过")
        if executable_header:
            if os.name == "posix" and not fst.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH):
                return ("bad", None, "程序文件缺少执行权限")
            return ("ok", os.read(fd, max_bytes), None)
        if fst.st_size > max_bytes:
            return ("bad", None, "文件校验未通过")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            buf = os.read(fd, min(65536, remaining))
            if not buf:
                break
            chunks.append(buf)
            remaining -= len(buf)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            return ("bad", None, "文件内容超出安全上限")
        return ("ok", data, None)
    except PermissionError:
        return ("unknown", None, "文件读取权限不足")
    except OSError:
        return ("unknown", None, "文件读取异常")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _is_local_host(host: Any) -> bool:
    """Return True strictly for local loopback addresses or empty default."""
    if host is None:
        return True
    if not isinstance(host, str):
        return False
    h = host.strip().lower()
    if h in {"", "localhost", "127.0.0.1", "::1", "[::1]"}:
        return True
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if h.startswith("/") or h.startswith("unix:"):
        return False
    try:
        addr = ipaddress.ip_address(h)
    except ValueError:
        return False
    return bool(addr.is_loopback)


def _normalize_hostname(raw_host: str) -> str:
    """Normalize domain/hostname to lowercase stripped display form (preserving Unicode IDN for UI)."""
    if not raw_host:
        return ""
    h = raw_host.strip().lower()
    if not h:
        return ""
    if "://" in h:
        parsed = urllib.parse.urlsplit(h)
        h = parsed.hostname or ""
    else:
        # Strip port if host:port (non-IPv6).
        if h.startswith("[") and "]" in h:
            h = h[1 : h.index("]")]
        elif h.count(":") == 1:
            h = h.split(":", 1)[0]
        h = h.split("/", 1)[0]
    h = h.strip().rstrip(".")
    return h


def _canonical_host_key(raw_host: str) -> str:
    """Normalize hostname to ASCII IDNA key so Unicode IDN and Punycode compare equal."""
    h = _normalize_hostname(raw_host)
    if not h:
        return ""
    if h.startswith("*."):
        suffix = _canonical_host_key(h[2:])
        return f"*.{suffix}" if suffix else ""
    try:
        return h.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return h.lower()


def _parse_site_url(raw_url: Any) -> tuple[str, str, str, bool]:
    """Parse AnqiCMS URL setting safely, stripping userinfo credentials.

    Returns ``(safe_url, display_host, request_uri, valid_http_url)``.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        return ("", "", "/", False)
    text = raw_url.strip()
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        return ("", "", "/", False)

    scheme = (parts.scheme or "").lower()
    if scheme not in {"http", "https"} or not parts.hostname:
        return ("", "", "/", False)

    host = _normalize_hostname(parts.hostname)
    if not host:
        return ("", "", "/", False)

    try:
        port = parts.port
    except ValueError:
        return ("", "", "/", False)

    host_netloc = f"[{host}]" if ":" in host else host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host_netloc}:{port}"
    else:
        netloc = host_netloc

    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    trimmed_path = path.rstrip("/")
    safe_url = f"{scheme}://{netloc}{trimmed_path}"
    uri = trimmed_path if trimmed_path else "/"
    return (safe_url, host, uri, True)


def _compute_machine_seed() -> str:
    """Obtain stable local machine seed using fixed non-secret host identifier."""
    if os.name != "nt":
        for mid_path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                st = os.lstat(mid_path)
                if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_size <= 256:
                    with open(mid_path, "r", encoding="utf-8", errors="ignore") as fh:
                        val = fh.read(128).strip()
                        if val:
                            return val
            except OSError:
                continue
    return str(uuid.getnode())


def _compute_instance_fingerprint(machine_seed: str, real_dir: str, port: int) -> str:
    payload = f"{machine_seed}|{_canon_key(real_dir)}|{int(port)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _anqi_program_name(path: str) -> bool:
    name = os.path.basename(path).lower()
    return name in {"anqi", "anqi.exe"} or name.startswith("anqicms")


def _looks_like_anqi_executable(
    file_path: str, parent_real: str, hinted_name: Optional[str] = None
) -> bool:
    """Verify whether a regular non-symlink file inside ``parent_real`` is a plausible AnqiCMS binary."""
    base = os.path.basename(file_path)
    low = base.lower()
    # Never treat config/script/web assets as Go executable binary.
    if low.endswith(
        (
            ".json",
            ".txt",
            ".md",
            ".html",
            ".htm",
            ".css",
            ".js",
            ".php",
            ".py",
            ".sh",
            ".bat",
            ".ps1",
            ".sql",
            ".log",
            ".yml",
            ".yaml",
            ".ini",
            ".conf",
            ".zip",
            ".tar",
            ".gz",
        )
    ):
        return False

    if not _anqi_program_name(base) and not (hinted_name and os.path.basename(hinted_name) == base):
        return False
    state, header, _ = _read_regular_file_bounded(file_path, parent_real, max_bytes=64, executable_header=True)
    if state != "ok" or header is None:
        return False

    # ELF binary (\x7fELF), Windows PE binary (MZ), or Mach-O magic.
    return (
        header.startswith(b"\x7fELF")
        or header.startswith(b"MZ")
        or header[:4]
        in {
            b"\xfe\xed\xfa\xce",
            b"\xfe\xed\xfa\xcf",
            b"\xce\xfa\xed\xfe",
            b"\xcf\xfa\xed\xfe",
        }
    )


def _resolve_project_path(
    raw: str, roots: tuple[str, ...], *, registered: bool = False
) -> tuple[str, str, Optional[str], Optional[str]]:
    """Resolve a project directory or a BaoTa Go executable to (state, directory, binary, error)."""
    path = raw.strip()
    is_file = False
    if os.path.isabs(path) and not _has_raw_traversal(path) and not _is_forbidden_system_path(path):
        try:
            st = os.lstat(path)
            is_file = stat.S_ISREG(st.st_mode) and not _is_link_or_reparse(st)
        except OSError:
            pass  # Preserve the directory validator's missing/permission diagnostics.
    state, directory, err, _ = _validate_controlled_dir(
        os.path.dirname(path) if is_file else path, roots, reject_nested_assets=True
    )
    if state != "ok" or not is_file:
        return state, directory, None, err
    # Never turn a missing file, symlink, or arbitrary config file into a trusted directory.
    binary = os.path.join(directory, os.path.basename(path))
    if not _looks_like_anqi_executable(binary, directory, hinted_name=binary if registered else None):
        return "bad", directory, None, "项目路径不是可核验的程序文件"
    return "ok", directory, binary, None


def _verify_instance_ownership(
    real_dir: str,
    panel_go_site: Optional[dict[str, Any]],
) -> tuple[str, Optional[str], str]:
    """Confirm local AnqiCMS instance attribution before trusting ``config.json``.

    Returns ``(state, binary_path, detail)`` where ``state`` is ``"ok" | "bad" | "unknown"``.
    """
    hinted_exec: Optional[str] = None
    if panel_go_site:
        proj_cfg = panel_go_site.get("project_config_parsed") or {}
        for key in ("run_file", "project_exe", "exec_path", "bin"):
            val = proj_cfg.get(key)
            if isinstance(val, str) and val.strip():
                hinted_exec = val.strip()
                break

    try:
        entries = list(os.scandir(real_dir))
    except PermissionError:
        return ("unknown", None, "实例目录内容无读取权限，无法核验归属")
    except OSError:
        return ("unknown", None, "实例目录扫描异常，无法核验归属")

    has_layout_dir = False
    found_binary = (panel_go_site or {}).get("registered_binary")

    # Check hinted binary first if inside real_dir.
    if not found_binary and hinted_exec:
        cand = (
            hinted_exec
            if os.path.isabs(hinted_exec)
            else os.path.join(real_dir, os.path.basename(hinted_exec))
        )
        if _is_within_root(os.path.normpath(cand), real_dir, allow_equal=False):
            if _looks_like_anqi_executable(cand, real_dir, hinted_name=hinted_exec):
                found_binary = os.path.realpath(cand)

    for entry in entries:
        try:
            if entry.is_symlink():
                continue
            if entry.is_dir(follow_symlinks=False) and entry.name in {"locales", "template"}:
                has_layout_dir = True
            elif found_binary is None and entry.is_file(follow_symlinks=False):
                if _looks_like_anqi_executable(entry.path, real_dir, hinted_name=hinted_exec):
                    found_binary = os.path.realpath(entry.path)
        except OSError:
            continue

    # A Go executable with a custom name needs corroborating CMS layout evidence.
    # Otherwise an unrelated registered Go service could supply its own config.json.
    if panel_go_site is not None and (has_layout_dir or (found_binary and _anqi_program_name(found_binary))):
        return ("ok", found_binary, "已通过宝塔 Go 项目登记与实例目录特征核验")
    if found_binary is not None and has_layout_dir:
        return ("ok", found_binary, "已通过本机 AnqiCMS 可执行程序与目录结构核验")
    if panel_go_site is not None:
        return ("bad", None, "宝塔 Go 项目目录缺少 AnqiCMS 可执行程序与 locales/template 结构特征")
    return ("bad", None, "未命中宝塔 Go 项目登记且缺少有效 AnqiCMS 可执行程序与目录结构特征")


def _probe_instance_runtime(
    port: int,
    binary_path: Optional[str],
    public_mod: Any,
    *,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    probe_fn: Optional[Callable[[int, Optional[str]], tuple[bool, Optional[str], Optional[str]]]] = None,
) -> tuple[bool, Optional[str], Optional[str]]:
    """Check whether the local AnqiCMS instance is actively running without shell commands.

    Returns ``(running, startup_phase, warning_evidence)``.
    """
    if probe_fn is not None:
        return probe_fn(port, binary_path)

    proc_alive: Optional[bool] = None
    if public_mod is not None and binary_path and hasattr(public_mod, "process_exists"):
        try:
            res = public_mod.process_exists(os.path.basename(binary_path), exe=binary_path)
            if isinstance(res, bool):
                proc_alive = res
        except Exception:
            proc_alive = None

    tcp_open = False
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout):
            tcp_open = True
    except OSError:
        tcp_open = False

    if not tcp_open:
        if proc_alive is True:
            return (False, None, f"实例进程存在但本机回环端口 127.0.0.1:{port} 尚未监听")
        return (False, None, None)

    if proc_alive is False:
        return (
            False,
            None,
            f"本机端口 127.0.0.1:{port} 正在监听，但面板进程核验与当前实例可执行文件不匹配",
        )

    # Optional non-redirecting loopback readiness probe against AnqiCMS /__startup.
    startup_phase: Optional[str] = None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
    req = urllib.request.Request(
        f"http://127.0.0.1:{int(port)}/__startup",
        headers={"Host": f"127.0.0.1:{int(port)}", "User-Agent": "AnqiDock-ReadOnlyProbe/1.0"},
        method="GET",
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) == 200:
                body = resp.read(4096)
                parsed = json.loads(body.decode("utf-8", errors="replace"))
                if isinstance(parsed, dict) and isinstance(parsed.get("phase"), str):
                    startup_phase = parsed["phase"]
    except Exception:
        # Older AnqiCMS versions or busy instances may not expose /__startup; TCP open still confirms running.
        pass

    note: Optional[str] = None
    if startup_phase == "running":
        note = f"实例端口 :{port} 已监听，但站点仍在后台初始化迁移中 (/__startup phase=running)"
    elif startup_phase == "failed":
        note = f"实例端口 :{port} 已监听，但启动状态异常 (/__startup phase=failed)"
    return (True, startup_phase, note)


def _query_bt_table(
    public_mod: Any,
    table: str,
    primary_fields: str,
    fallback_fields: Optional[str] = None,
    order: str = "id asc",
) -> tuple[str, list[dict[str, Any]], Optional[str]]:
    """Read a Baota SQLite table strictly via ``public.M`` read-only ``select()``.

    Handles Baota's quirk where ``select()`` may return ``"error: ..."`` strings on SQLite errors.
    Returns ``(state, rows, error_summary)`` where ``state`` is ``"ok" | "unknown"``.
    """
    if public_mod is None or not hasattr(public_mod, "M"):
        return ("unknown", [], f"宝塔 public.M 不可用，无法读取 {table} 表")

    fields_to_try = [primary_fields]
    if fallback_fields and fallback_fields != primary_fields:
        fields_to_try.append(fallback_fields)

    last_err = ""
    for fields in fields_to_try:
        try:
            query = public_mod.M(table)
            if hasattr(query, "field"):
                query = query.field(fields)
            if order and hasattr(query, "order"):
                query = query.order(order)
            raw = query.select()
        except Exception as exc:
            msg = str(exc)
            if "no such column" in msg.lower() and fields != fields_to_try[-1]:
                continue
            last_err = msg
            break

        if isinstance(raw, str):
            if "no such column" in raw.lower() and fields != fields_to_try[-1]:
                continue
            last_err = raw
            break
        if not isinstance(raw, list):
            last_err = f"{table} 查询返回值类型异常"
            break

        cleaned_rows: list[dict[str, Any]] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            row = {
                str(k): v
                for k, v in item.items()
                if str(k).lower() not in {"password", "passwd", "pwd", "conn_config", "token", "secret"}
            }
            cleaned_rows.append(row)
        return ("ok", cleaned_rows, None)

    return ("unknown", [], f"宝塔面板 {table} 表只读查询失败 ({last_err or '未知错误'})")


def _parse_upstream_target(raw_url: Any) -> tuple[Optional[str], Optional[int]]:
    """Parse upstream target like ``http://127.0.0.1:8001`` -> ``(host, port)``."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        return (None, None)
    val = raw_url.strip().rstrip(";")
    if "://" not in val:
        val = "http://" + val
    try:
        sp = urllib.parse.urlsplit(val)
        host = (sp.hostname or "").strip().lower()
        port = sp.port
        if port is None:
            port = 443 if sp.scheme == "https" else 80
        return (host or None, int(port))
    except ValueError:
        return (None, None)


def _has_replacements(config):
    # The panel persists this exact empty wrapper even with replacement disabled.
    for name in ("sub_filter", "subfilter"):
        value = config.get(name)
        if value and value != {"sub_filter_str": []}:
            return True
    return False


def _extract_proxy_rules_from_config(
    proj_cfg: dict[str, Any], site_status: Any
) -> tuple[list[dict[str, Any]], bool]:
    """Normalize proxy rules from Baota ``project_config`` JSON variants."""
    raw_list: list[Any] = []
    for key in ("proxys", "proxies", "proxy_list", "proxy_info"):
        val = proj_cfg.get(key)
        if isinstance(val, list):
            raw_list = val
            break
        if isinstance(val, dict):
            raw_list = [val]
            break

    if not raw_list:
        for url_key in ("proxy_pass", "target_url", "to_url", "proxysite", "upstream"):
            if isinstance(proj_cfg.get(url_key), str) and proj_cfg.get(url_key):
                raw_list = [proj_cfg]
                break

    custom_rules = bool(
        proj_cfg.get("custom_conf")
        or proj_cfg.get("custom_nginx")
        or proj_cfg.get("rewrite_conf")
        or _has_replacements(proj_cfg)
    )

    rules: list[dict[str, Any]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        target = (
            item.get("proxy_pass")
            or item.get("target_url")
            or item.get("to_url")
            or item.get("proxysite")
            or item.get("upstream")
            or ""
        )
        host_hdr = (
            item.get("proxy_host")
            or item.get("todomain")
            or item.get("to_domain")
            or item.get("host")
            or ""
        )
        location = (
            item.get("proxy_path")
            or item.get("proxy_dir")
            or item.get("from_path")
            or item.get("location")
            or "/"
        )
        raw_stat = item.get("status", item.get("type", site_status if site_status is not None else 1))
        enabled = str(raw_stat).strip().lower() not in {"0", "false", "stop", "stopped", "disabled"}
        if _has_replacements(item) or item.get("custom_conf"):
            custom_rules = True
        if str(location).strip() not in {"", "/"}:
            custom_rules = True
        u_host, u_port = _parse_upstream_target(target)
        rules.append(
            {
                "location": str(location).strip() or "/",
                "target": str(target).strip(),
                "upstream_host": u_host,
                "upstream_port": u_port,
                "proxy_host": str(host_hdr).strip(),
                "enabled": enabled,
            }
        )
    return (rules, custom_rules)


_NGINX_SERVER_NAME_RE = re.compile(r"^\s*server_name\s+([^;]+);", re.MULTILINE)
_NGINX_PROXY_PASS_RE = re.compile(r"^\s*proxy_pass\s+([^;\s]+)\s*;", re.MULTILINE)
_NGINX_PROXY_HOST_RE = re.compile(r"^\s*proxy_set_header\s+Host\s+([^;]+);", re.MULTILINE)
_NGINX_COMPLEX_RE = re.compile(
    r"^\s*(?:rewrite\s+|sub_filter\s+|location\s+(?!/\s*\{)(?!~?\s*\^?/\.)[^\s{]+\s*\{)",
    re.MULTILINE,
)


def _inspect_vhost_conf(
    vhost_dir: Optional[str],
    site_name: str,
    prefix_candidates: tuple[str, ...] = ("proxy_", "dir_proxy_", ""),
) -> tuple[str, Optional[dict[str, Any]], Optional[str]]:
    """Inspect fixed controlled Baota Nginx vhost config (including ``proxy/<name>/*.conf`` snippets).

    Returns ``(state, parsed_info_or_None, issue)``:
    - ``("absent_dir", None, None)`` when ``vhost_dir`` is not configured or does not exist on host.
    - ``("missing", None, None)`` when ``vhost_dir`` exists and is readable, but no vhost ``.conf`` exists.
    - ``("unknown", None, reason)`` when ``vhost_dir`` or ``.conf`` hits ``PermissionError`` / symlink error.
    - ``("ok", info_dict, None)`` when ``.conf`` is safely read and parsed.
    """
    if not vhost_dir:
        return ("absent_dir", None, None)
    try:
        dst = os.lstat(vhost_dir)
    except FileNotFoundError:
        return ("absent_dir", None, None)
    except PermissionError:
        return ("unknown", None, "Nginx vhost 配置目录无读取权限")
    except OSError:
        return ("unknown", None, "Nginx vhost 配置目录状态异常")

    if _is_link_or_reparse(dst) or not stat.S_ISDIR(dst.st_mode):
        return ("unknown", None, "Nginx vhost 配置目录不是常规目录")

    if not site_name or not _SAFE_CONF_NAME_RE.match(site_name):
        return ("missing", None, None)

    vhost_real = os.path.realpath(vhost_dir)
    for prefix in prefix_candidates:
        fname = f"{prefix}{site_name}.conf"
        fpath = os.path.join(vhost_real, fname)
        try:
            os.lstat(fpath)
        except FileNotFoundError:
            continue
        except PermissionError:
            return ("unknown", None, f"Nginx 配置文件 {fname} 无读取权限")
        except OSError:
            return ("unknown", None, f"Nginx 配置文件 {fname} 状态读取失败")

        state, raw_bytes, err = _read_regular_file_bounded(fpath, vhost_real, max_bytes=MAX_CONFIG_BYTES)
        if state != "ok" or raw_bytes is None:
            return (
                "unknown" if state == "unknown" else "bad",
                None,
                f"Nginx 配置文件 {fname} 无法安全读取: {err}",
            )

        active_chunks = [
            "\n".join(
                line
                for line in raw_bytes.decode("utf-8", errors="replace").splitlines()
                if not line.lstrip().startswith("#")
            )
        ]

        # Also inspect Baota's classic included snippet directory: vhost/nginx/proxy/<site_name>/*.conf
        snippet_dir = os.path.join(vhost_real, "proxy", site_name)
        try:
            sn_st = os.lstat(snippet_dir)
            if not _is_link_or_reparse(sn_st) and stat.S_ISDIR(sn_st.st_mode):
                sn_real = os.path.realpath(snippet_dir)
                if _is_within_root(sn_real, vhost_real, allow_equal=False):
                    for entry in sorted(os.scandir(sn_real), key=lambda e: e.name):
                        if not entry.name.lower().endswith(".conf"):
                            continue
                        s_state, s_bytes, s_err = _read_regular_file_bounded(
                            entry.path, sn_real, max_bytes=MAX_CONFIG_BYTES
                        )
                        if s_state == "unknown":
                            return ("unknown", None, f"Nginx 反代子配置 {entry.name} 无读取权限: {s_err}")
                        if s_state == "ok" and s_bytes is not None:
                            active_chunks.append(
                                "\n".join(
                                    line
                                    for line in s_bytes.decode("utf-8", errors="replace").splitlines()
                                    if not line.lstrip().startswith("#")
                                )
                            )
        except FileNotFoundError:
            pass
        except PermissionError:
            return ("unknown", None, f"Nginx 反代子目录 proxy/{site_name} 无读取权限")
        except OSError:
            pass

        active_lines = "\n".join(active_chunks)
        server_names: list[str] = []
        for match in _NGINX_SERVER_NAME_RE.finditer(active_lines):
            for tok in match.group(1).split():
                norm = _normalize_hostname(tok)
                if norm and norm != "_":
                    server_names.append(norm)

        passes = [m.group(1).strip() for m in _NGINX_PROXY_PASS_RE.finditer(active_lines)]
        hosts = [m.group(1).strip().strip("\"'") for m in _NGINX_PROXY_HOST_RE.finditer(active_lines)]
        has_include = "include " in active_lines
        u_host, u_port = _parse_upstream_target(passes[0]) if passes else (None, None)
        # Recognize only the panel's literal HTTPS upgrade. Keep other rewrites for review.
        review_lines = "\n".join(
            line for line in active_lines.splitlines()
            if line.strip() != "rewrite ^(/.*)$ https://$host$1 permanent;"
        )
        has_complex = bool(_NGINX_COMPLEX_RE.search(review_lines)) or len(passes) > 1
        ssl_enabled = bool(re.search(r"^\s*ssl_certificate\s+", active_lines, re.MULTILINE))

        return (
            "ok",
            {
                "file": fname,
                "server_names": server_names,
                "proxy_pass": passes[0] if passes else "",
                "has_include": has_include,
                "upstream_host": u_host,
                "upstream_port": u_port,
                "proxy_host": hosts[0] if hosts else "",
                "custom_rules": has_complex,
                "ssl_enabled": ssl_enabled,
            },
            None,
        )

    return ("missing", None, None)


def _inspect_proxy_project_json(
    proxy_meta_dir: Optional[str],
    site_name: str,
) -> Optional[dict[str, Any]]:
    """Safely read Baota native proxy metadata JSON if present."""
    if not proxy_meta_dir or not site_name or not _SAFE_CONF_NAME_RE.match(site_name):
        return None
    try:
        meta_st = os.lstat(proxy_meta_dir)
    except OSError:
        return None
    if _is_link_or_reparse(meta_st) or not stat.S_ISDIR(meta_st.st_mode):
        return None
    meta_real = os.path.realpath(proxy_meta_dir)
    site_dir = os.path.join(meta_real, site_name)
    try:
        site_st = os.lstat(site_dir)
    except OSError:
        return None
    if _is_link_or_reparse(site_st) or not stat.S_ISDIR(site_st.st_mode):
        return None
    site_real = os.path.realpath(site_dir)
    if not _is_within_root(site_real, meta_real, allow_equal=False):
        return None
    fpath = os.path.join(site_real, f"{site_name}.json")
    state, raw_bytes, _ = _read_regular_file_bounded(fpath, site_real, max_bytes=MAX_CONFIG_BYTES)
    if state != "ok" or raw_bytes is None:
        return None
    try:
        loaded = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return loaded if isinstance(loaded, dict) else None


def _read_panel_snapshot(
    public_mod: Any,
    redactor: _Redactor,
    *,
    vhost_dir: Optional[str] = DEFAULT_VHOST_NGINX_DIR,
    proxy_meta_dir: Optional[str] = DEFAULT_PROXY_META_DIR,
) -> dict[str, Any]:
    """Collect a read-only snapshot of Baota Panel's sites, domains, databases, and backups."""
    evidence: list[str] = []
    if public_mod is None:
        return {
            "available": False,
            "sites_state": "unknown",
            "domains_state": "unknown",
            "databases_state": "unknown",
            "backups_state": "unknown",
            "sites_path": None,
            "go_projects": [],
            "proxies": [],
            "other_sites": [],
            "databases": [],
            "backups": [],
            "evidence": ["宝塔面板 public 模块未加载，面板登记对账将标记为未知"],
        }

    sites_path: Optional[str] = None
    if hasattr(public_mod, "GetConfigValue"):
        try:
            sp = public_mod.GetConfigValue("sites_path")
            if isinstance(sp, str) and sp.strip():
                sites_path = sp.strip()
        except Exception:
            sites_path = None

    sites_state, site_rows, sites_err = _query_bt_table(
        public_mod,
        "sites",
        "id,name,path,status,ps,project_type,project_config",
        fallback_fields="id,name,path,status,ps",
    )
    if sites_state != "ok" and sites_err:
        evidence.append(redactor.sanitize(sites_err))

    domains_state, domain_rows, domains_err = _query_bt_table(
        public_mod,
        "domain",
        "id,pid,name,port",
        fallback_fields="id,pid,name",
    )
    if domains_state != "ok" and domains_err:
        evidence.append(redactor.sanitize(domains_err))

    databases_state, db_rows, dbs_err = _query_bt_table(
        public_mod,
        "databases",
        "id,name,username,accept,type,sid",
        fallback_fields="id,name,username",
    )
    if databases_state != "ok" and dbs_err:
        evidence.append(redactor.sanitize(dbs_err))

    backups_state, backup_rows, backups_err = _query_bt_table(
        public_mod,
        "backup",
        "id,type,name,pid,filename,size,addtime,ps,status",
        fallback_fields="id,type,name,pid,filename,size,addtime,ps",
        order="id desc",
    )
    if backups_state != "ok" and backups_err:
        evidence.append(redactor.sanitize(backups_err))

    domains_by_pid: dict[int, list[str]] = {}
    for drow in domain_rows:
        try:
            pid = int(drow.get("pid"))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            continue
        dname = _normalize_hostname(str(drow.get("name") or ""))
        if dname and dname not in domains_by_pid.setdefault(pid, []):
            domains_by_pid[pid].append(dname)

    go_projects: list[dict[str, Any]] = []
    proxies: list[dict[str, Any]] = []
    other_sites: list[dict[str, Any]] = []

    for srow in site_rows:
        try:
            sid = int(srow.get("id"))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            continue
        sname = str(srow.get("name") or "").strip()
        spath = str(srow.get("path") or "").strip()
        sstatus_raw = srow.get("status", 1)
        enabled = str(sstatus_raw).strip().lower() not in {"0", "false", "stop", "stopped"}
        ptype = str(srow.get("project_type") or "").strip().lower()

        raw_cfg = srow.get("project_config")
        parsed_cfg: dict[str, Any] = {}
        if isinstance(raw_cfg, dict):
            parsed_cfg = dict(raw_cfg)
        elif isinstance(raw_cfg, str) and raw_cfg.strip():
            try:
                loaded = json.loads(raw_cfg)
                if isinstance(loaded, dict):
                    parsed_cfg = loaded
            except ValueError:
                parsed_cfg = {}

        # Scrub any unexpected secret inside project_config immediately.
        for secret_k in ("password", "passwd", "pwd", "token", "secret"):
            if secret_k in parsed_cfg:
                redactor.register(parsed_cfg.pop(secret_k))

        bound_domains = list(domains_by_pid.get(sid, []))
        cfg_domains = parsed_cfg.get("domains")
        if isinstance(cfg_domains, list):
            for cd in cfg_domains:
                nd = _normalize_hostname(str(cd or ""))
                if nd and nd not in bound_domains:
                    bound_domains.append(nd)
        if not bound_domains and "." in sname:
            nd = _normalize_hostname(sname)
            if nd:
                bound_domains.append(nd)

        record = {
            "id": sid,
            "name": sname,
            "path": spath,
            "enabled": enabled,
            "project_type": ptype,
            "project_config_parsed": parsed_cfg,
            "domains": bound_domains,
        }

        is_proxy = ptype == "proxy" or (
            not ptype
            and any(k in parsed_cfg for k in ("proxys", "proxies", "proxy_list", "proxy_pass", "proxysite"))
        )
        is_go = ptype == "go" or (
            not is_proxy and any(k in parsed_cfg for k in ("run_file", "project_exe"))
        )

        if is_proxy:
            meta_cfg = _inspect_proxy_project_json(proxy_meta_dir, sname)
            rules, custom_rules = _extract_proxy_rules_from_config(parsed_cfg, sstatus_raw)
            if meta_cfg:
                m_rules, m_custom = _extract_proxy_rules_from_config(meta_cfg, sstatus_raw)
                if not rules and m_rules:
                    rules = m_rules
                if m_custom:
                    custom_rules = True
            v_state, v_info, v_issue = _inspect_vhost_conf(
                vhost_dir, sname, prefix_candidates=("proxy_", "")
            )
            if v_info and v_info.get("custom_rules"):
                custom_rules = True
            if not rules and v_info and v_info.get("proxy_pass"):
                rules = [
                    {
                        "location": "/",
                        "target": v_info["proxy_pass"],
                        "upstream_host": v_info["upstream_host"],
                        "upstream_port": v_info["upstream_port"],
                        "proxy_host": v_info["proxy_host"],
                        "enabled": enabled,
                    }
                ]
            record["rules"] = rules
            record["custom_rules"] = custom_rules
            record["vhost_state"] = v_state
            record["vhost_info"] = v_info
            record["vhost_issue"] = v_issue
            record["ssl_enabled"] = bool(v_info and v_info.get("ssl_enabled"))
            proxies.append(record)
        elif is_go:
            go_projects.append(record)
        else:
            other_sites.append(record)

    return {
        "available": True,
        "sites_state": sites_state,
        "domains_state": domains_state,
        "databases_state": databases_state,
        "backups_state": backups_state,
        "sites_path": sites_path,
        "go_projects": go_projects,
        "proxies": proxies,
        "other_sites": other_sites,
        "databases": db_rows,
        "backups": backup_rows,
        "evidence": evidence,
    }


def _rows_to_dicts(cursor: Any, raw_rows: Any, expected_cols: tuple[str, ...]) -> list[dict[str, Any]]:
    if not raw_rows:
        return []
    desc = getattr(cursor, "description", None)
    col_names: tuple[str, ...] = expected_cols
    if desc and isinstance(desc, (list, tuple)):
        extracted = [str(col[0]) for col in desc if isinstance(col, (list, tuple)) and col]
        if extracted:
            col_names = tuple(extracted)

    out: list[dict[str, Any]] = []
    for row in raw_rows:
        if isinstance(row, dict):
            out.append({str(k): v for k, v in row.items()})
        elif isinstance(row, (list, tuple)):
            mapped = {}
            for idx, col in enumerate(col_names):
                if idx < len(row):
                    mapped[col] = row[idx]
            out.append(mapped)
    return out


def _classify_mysql_exception(exc: BaseException, db_label: str, redactor: _Redactor) -> tuple[str, str]:
    """Classify a MySQL exception into ``("bad" | "unknown", sanitized_reason)``.

    Invariant: Only confirmed missing DB (1049) or missing required table (1146) is ``"bad"``.
    Auth failure, insufficient permission, timeout, connection refusal, or unknown error is ``"unknown"``.
    """
    errno: Optional[int] = None
    if getattr(exc, "args", None):
        first = exc.args[0]
        if isinstance(first, int):
            errno = first

    if isinstance(exc, PermissionError) or errno in _MYSQL_PERM_OR_AUTH_ERRNOS:
        code_note = f" (MySQL {errno})" if errno else ""
        return (
            "unknown",
            redactor.sanitize(f"数据库 {db_label} 账号认证失败或无读取权限{code_note}，核对状态未知"),
        )

    if (
        isinstance(exc, (TimeoutError, socket.timeout, ConnectionError))
        or errno in _MYSQL_TIMEOUT_OR_CONN_ERRNOS
    ):
        code_note = f" (MySQL {errno})" if errno else ""
        return (
            "unknown",
            redactor.sanitize(f"数据库 {db_label} 连接或查询超时/中断{code_note}，核对状态未知"),
        )

    msg_low = str(exc).lower()
    if any(
        tok in msg_low for tok in ("timed out", "timeout", "gone away", "lost connection", "can't connect")
    ):
        code_note = f" (MySQL {errno})" if errno else ""
        return ("unknown", redactor.sanitize(f"数据库 {db_label} 连接或查询超时{code_note}，核对状态未知"))

    if any(tok in msg_low for tok in ("access denied", "permission denied", "command denied")):
        code_note = f" (MySQL {errno})" if errno else ""
        return ("unknown", redactor.sanitize(f"数据库 {db_label} 无读取权限{code_note}，核对状态未知"))

    if errno in _MYSQL_MISSING_DB_ERRNOS:
        return ("bad", redactor.sanitize(f"数据库 {db_label} 不存在 (MySQL {errno})"))

    if errno in _MYSQL_MISSING_TABLE_ERRNOS:
        return ("bad", redactor.sanitize(f"数据库 {db_label} 缺少系统必需表 (MySQL {errno})"))

    code_note = f" (MySQL {errno})" if errno else ""
    return ("unknown", redactor.sanitize(f"数据库 {db_label} 只读查询异常{code_note}，核对状态未知"))


def _connect_mysql_readonly(
    mysql_cfg: dict[str, Any],
    redactor: _Redactor,
    *,
    connect_fn: Optional[Callable[..., Any]] = None,
    timeout: int = DEFAULT_DB_TIMEOUT,
) -> tuple[str, Any, Optional[str]]:
    """Open a strictly local, bounded-timeout, local_infile-disabled MySQL connection."""
    db_name = str(mysql_cfg.get("database") or "").strip()
    user = str(mysql_cfg.get("user") or "").strip()
    password = str(mysql_cfg.get("password") or "")
    host = str(mysql_cfg.get("host") or "127.0.0.1").strip() or "127.0.0.1"
    raw_port = mysql_cfg.get("port") or DEFAULT_MYSQL_PORT

    redactor.register(password)

    if not db_name:
        return ("bad", None, "数据库名称为空")
    if not _is_local_host(host):
        return ("bad", None, f"数据库 {db_name} 连接地址非本机回环，已拒绝连接以防凭据外泄")
    try:
        port = int(raw_port)
        if not (1 <= port <= 65535):
            raise ValueError("port out of range")
    except (TypeError, ValueError):
        return ("bad", None, f"数据库 {db_name} 端口配置无效")

    if connect_fn is None:
        try:
            pymysql_mod = _load_pymysql()
            connect_fn = pymysql_mod.connect
        except ImportError:
            return ("unknown", None, f"缺少 pymysql 驱动，无法读取数据库 {db_name}，状态未知")

    connect_host = "127.0.0.1" if host.lower() in {"", "localhost"} else host.strip("[]")
    kwargs: dict[str, Any] = {
        "host": connect_host,
        "port": port,
        "user": user,
        "password": password,
        "database": db_name,
        "charset": "utf8mb4",
        "connect_timeout": timeout,
        "read_timeout": timeout,
        "write_timeout": timeout,
        "autocommit": True,
        "local_infile": False,
    }
    try:
        conn = connect_fn(**kwargs)
        return ("ok", conn, None)
    except Exception as exc:
        state, reason = _classify_mysql_exception(exc, db_name, redactor)
        return (state, None, reason)


def _query_main_websites(
    main_mysql: dict[str, Any],
    redactor: _Redactor,
    *,
    connect_fn: Optional[Callable[..., Any]] = None,
) -> tuple[str, list[dict[str, Any]], Optional[str]]:
    """Read ``websites`` table from the instance's main database without selecting ``token_secret``."""
    db_name = str(main_mysql.get("database") or "").strip()
    c_state, conn, c_err = _connect_mysql_readonly(main_mysql, redactor, connect_fn=connect_fn)
    if c_state != "ok" or conn is None:
        return (c_state, [], c_err)

    cursor = None
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT id, name, root_path, mysql, status, parent_id FROM websites ORDER BY id ASC")
        fetched = cursor.fetchall()
        rows = _rows_to_dicts(cursor, fetched, ("id", "name", "root_path", "mysql", "status", "parent_id"))
        # Immediately strip any token_secret if a mock returned SELECT * dict rows.
        for row in rows:
            if "token_secret" in row:
                redactor.register(row.pop("token_secret"))
        return ("ok", rows, None)
    except Exception as exc:
        state, reason = _classify_mysql_exception(exc, db_name, redactor)
        return (state, [], reason)
    finally:
        if cursor is not None:
            try:
                cursor.close()
            except Exception:
                pass
        try:
            conn.close()
        except Exception:
            pass


def _query_subsite_settings(
    sub_mysql: dict[str, Any],
    redactor: _Redactor,
    *,
    connect_fn: Optional[Callable[..., Any]] = None,
) -> tuple[str, dict[str, Any], list[str]]:
    """Read non-secret routing/template/storage/multi_lang settings from a site's database.

    Never queries third-party secret keys (``ai_setting``, ``pay``, ``sms``, ``sendmail``, etc.).
    """
    db_name = str(sub_mysql.get("database") or "").strip()
    c_state, conn, c_err = _connect_mysql_readonly(sub_mysql, redactor, connect_fn=connect_fn)
    if c_state != "ok" or conn is None:
        return (c_state, {}, [c_err] if c_err else [])

    cursor = None
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT `key`, `value` FROM `settings` WHERE `key` IN ('system', 'storage', 'multi_lang')"
        )
        fetched = cursor.fetchall()
        rows = _rows_to_dicts(cursor, fetched, ("key", "value"))
    except Exception as exc:
        state, reason = _classify_mysql_exception(exc, db_name, redactor)
        return (state, {}, [reason])
    finally:
        if cursor is not None:
            try:
                cursor.close()
            except Exception:
                pass
        try:
            conn.close()
        except Exception:
            pass

    kv: dict[str, str] = {}
    for row in rows:
        k = row.get("key")
        v = row.get("value")
        if isinstance(k, str):
            kv[k] = "" if v is None else str(v)

    issues: list[str] = []
    raw_system = kv.get("system")
    if raw_system is None or not raw_system.strip():
        issues.append(f"子库 {db_name} 缺少 settings.system 系统配置记录")
        return ("bad", {}, issues)

    try:
        sys_cfg = json.loads(raw_system)
        if not isinstance(sys_cfg, dict):
            raise ValueError("system not object")
    except ValueError:
        issues.append(f"子库 {db_name} 的 settings.system JSON 格式损坏")
        return ("bad", {}, issues)

    raw_base_url = sys_cfg.get("base_url")
    safe_base_url, primary_domain, base_uri, valid_base = _parse_site_url(raw_base_url)

    cms_hosts: list[str] = []
    if primary_domain:
        cms_hosts.append(primary_domain)
    for extra_key in ("front_url", "mobile_url", "admin_url"):
        _, extra_host, _, ok_url = _parse_site_url(sys_cfg.get(extra_key))
        if (
            ok_url
            and extra_host
            and all(_canonical_host_key(extra_host) != _canonical_host_key(x) for x in cms_hosts)
        ):
            cms_hosts.append(extra_host)

    tpl_raw = sys_cfg.get("template_name")
    template = str(tpl_raw).strip() if isinstance(tpl_raw, str) and tpl_raw.strip() else "default"

    external_storage = False
    storage_type = "local"
    raw_storage = kv.get("storage")
    if raw_storage and raw_storage.strip():
        try:
            st_cfg = json.loads(raw_storage)
            if isinstance(st_cfg, dict):
                # Register and discard any storage credentials if present in raw JSON.
                for sk in ("access_key", "secret_key", "secret", "password", "ftp_password", "token"):
                    if sk in st_cfg:
                        redactor.register(st_cfg.get(sk))
                raw_stype = str(st_cfg.get("storage_type") or "local").strip().lower()
                if raw_stype:
                    storage_type = raw_stype
                if raw_stype not in {"", "local"}:
                    external_storage = True
        except ValueError:
            issues.append(f"子库 {db_name} 的 settings.storage JSON 格式异常")

    multi_lang_open = False
    multi_lang_site_type = ""
    multi_lang_type = ""
    multi_lang_sub_ids: list[int] = []
    raw_ml = kv.get("multi_lang")
    if raw_ml and raw_ml.strip():
        try:
            ml_cfg = json.loads(raw_ml)
            if isinstance(ml_cfg, dict) and bool(ml_cfg.get("open")):
                multi_lang_open = True
                multi_lang_site_type = str(ml_cfg.get("site_type") or "multi").strip().lower()
                multi_lang_type = str(ml_cfg.get("type") or "").strip().lower()
                subs = ml_cfg.get("sub_sites")
                if isinstance(subs, list):
                    for sub in subs:
                        if isinstance(sub, dict):
                            try:
                                sid = int(sub.get("id"))  # type: ignore[arg-type]
                                if sid > 0:
                                    multi_lang_sub_ids.append(sid)
                            except (TypeError, ValueError):
                                pass
                            if multi_lang_site_type == "single" and multi_lang_type == "domain":
                                _, ml_host, _, ok_ml = _parse_site_url(sub.get("base_url"))
                                if (
                                    ok_ml
                                    and ml_host
                                    and all(
                                        _canonical_host_key(ml_host) != _canonical_host_key(x)
                                        for x in cms_hosts
                                    )
                                ):
                                    cms_hosts.append(ml_host)
        except ValueError:
            issues.append(f"子库 {db_name} 的 settings.multi_lang JSON 格式异常")

    parsed_meta = {
        "base_url": safe_base_url,
        "scheme": safe_base_url.split("://", 1)[0] if "://" in safe_base_url else "",
        "valid_base_url": valid_base,
        "domain": primary_domain,
        "base_uri": base_uri,
        "cms_hosts": cms_hosts,
        "template": template,
        "site_close": int(sys_cfg.get("site_close") or 0)
        if str(sys_cfg.get("site_close") or "0").isdigit()
        else 0,
        "external_storage": external_storage,
        "storage_type": storage_type,
        "multi_lang_open": multi_lang_open,
        "multi_lang_site_type": multi_lang_site_type,
        "multi_lang_type": multi_lang_type,
        "multi_lang_sub_ids": multi_lang_sub_ids,
    }
    return ("ok", parsed_meta, issues)


def _check_panel_db_registration(
    db_name: str,
    effective_user: str,
    panel_snap: dict[str, Any],
) -> tuple[str, Optional[int], list[str]]:
    """Verify whether ``db_name`` is registered in Baota Panel's ``databases`` table.

    Returns ``(state, panel_db_id, issues)``.
    """
    if not db_name:
        return ("bad", None, ["数据库名为空，无法核对宝塔数据库登记"])
    if panel_snap.get("databases_state") != "ok":
        return ("unknown", None, [f"宝塔面板 databases 表不可读，数据库 {db_name} 面板登记状态未知"])

    matches: list[dict[str, Any]] = []
    for row in panel_snap.get("databases", []):
        rname = str(row.get("name") or "").strip()
        rtype = str(row.get("type") or "MySQL").strip().lower()
        rsid = row.get("sid", 0)
        try:
            is_local_sid = int(rsid or 0) == 0
        except (TypeError, ValueError):
            is_local_sid = True
        if rname.lower() == db_name.lower() and rtype in {"", "mysql"} and is_local_sid:
            matches.append(row)

    if not matches:
        return ("bad", None, [f"数据库 {db_name} 未在宝塔面板 databases 列表中登记"])

    matched = matches[0]
    panel_db_id: Optional[int] = None
    try:
        panel_db_id = int(matched.get("id"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        panel_db_id = None

    issues: list[str] = []
    panel_user = str(matched.get("username") or "").strip()
    if panel_user and effective_user and panel_user != effective_user:
        issues.append(
            f"数据库 {db_name} 宝塔登记账号 ({panel_user}) 与站点实际连接账号 ({effective_user}) 不一致"
        )
    return ("ok", panel_db_id, issues)


def _host_matches_binding(target_host: str, bound_pattern: str) -> bool:
    t_key = _canonical_host_key(target_host)
    b_key = _canonical_host_key(bound_pattern)
    if not t_key or not b_key:
        return False
    if t_key == b_key:
        return True
    if b_key.startswith("*.") and len(b_key) > 2:
        suffix = b_key[1:]  # ".example.com"
        return t_key.endswith(suffix) and t_key.count(".") >= b_key.count(".")
    return False


def _reconcile_proxy_for_site(
    *,
    site_id: int,
    domain: str,
    cms_hosts: list[str],
    instance_port: int,
    panel_go_site: Optional[dict[str, Any]],
    panel_snap: dict[str, Any],
    reference=None,
) -> dict[str, Any]:
    """Reconcile site domain bindings and upstream ``proxy_host`` against Baota native ``proxy``."""
    if not domain:
        return {
            "state": "unknown",
            "proxy_id": None,
            "proxy_domains": [],
            "proxy_host": "",
            "custom_rules": False,
            "ambiguous": False,
            "issues": ["未取得有效规范域名，无法核对宝塔反向代理归属"],
        }

    # Default main site (id == 1) configured exclusively on local loopback requires no public proxy.
    if site_id == 1 and _is_local_host(domain):
        return {
            "state": "ok",
            "proxy_id": None,
            "proxy_domains": [],
            "proxy_host": "",
            "custom_rules": False,
            "ambiguous": False,
            "issues": [],
        }

    if panel_snap.get("sites_state") != "ok" or panel_snap.get("domains_state") != "ok":
        return {
            "state": "unknown",
            "proxy_id": None,
            "proxy_domains": [],
            "proxy_host": "",
            "custom_rules": False,
            "ambiguous": False,
            "issues": ["宝塔面板站点或域名绑定表无法读取，反向代理状态未知"],
        }

    effective_cms_hosts = cms_hosts if cms_hosts else [domain]
    matched_proxies: list[dict[str, Any]] = []
    for p in panel_snap.get("proxies", []):
        p_domains = p.get("domains") or []
        if any(_host_matches_binding(ch, pd) for ch in effective_cms_hosts for pd in p_domains):
            matched_proxies.append(p)

    # Check domain collision with non-proxy sites (PHP/static/other Go projects).
    conflicting_other: list[str] = []
    for other in panel_snap.get("other_sites", []) + panel_snap.get("go_projects", []):
        if panel_go_site is not None and other.get("id") == panel_go_site.get("id") and site_id == 1:
            continue
        o_domains = other.get("domains") or []
        if any(_host_matches_binding(ch, od) for ch in effective_cms_hosts for od in o_domains):
            conflicting_other.append(f"{other.get('name')}(#{other.get('id')})")

    if len(matched_proxies) > 1:
        ids_txt = ", ".join(f"#{p['id']}" for p in matched_proxies)
        return {
            "state": "bad",
            "proxy_id": None,
            "proxy_domains": [],
            "proxy_host": "",
            "custom_rules": False,
            "ambiguous": True,
            "issues": [f"规范域名 {domain} 命中多个宝塔反代项目 ({ids_txt})，归属不唯一"],
        }

    if not matched_proxies:
        # For default site id == 1, check if bound directly on this instance's Baota Go project.
        if site_id == 1 and panel_go_site is not None:
            go_domains = panel_go_site.get("domains") or []
            if any(_host_matches_binding(domain, gd) for gd in go_domains):
                issues_go: list[str] = []
                state_go = "ok"
                if not panel_go_site.get("enabled", True):
                    state_go = "bad"
                    issues_go.append(f"默认主站绑定的宝塔 Go 项目 #{panel_go_site['id']} 处于停用状态")
                if conflicting_other:
                    state_go = "bad"
                    issues_go.append(
                        f"域名 {domain} 同时与其他宝塔站点冲突: {', '.join(conflicting_other)}"
                    )
                return {
                    "state": state_go,
                    "proxy_id": None,
                    "proxy_domains": list(go_domains),
                    "proxy_host": domain,
                    "custom_rules": False,
                    "ambiguous": False,
                    "issues": issues_go,
                }

        issues_none = [
            f"未找到匹配的宝塔原生反代项目（规范域名 {domain}，期望上游 127.0.0.1:{instance_port}）"
        ]
        if conflicting_other:
            issues_none.append(f"域名已被宝塔非反代项目占用: {', '.join(conflicting_other)}")
        return {
            "state": "bad",
            "proxy_id": None,
            "proxy_domains": [],
            "proxy_host": "",
            "custom_rules": False,
            "ambiguous": bool(conflicting_other),
            "issues": issues_none,
        }

    proxy = matched_proxies[0]
    proxy_id = int(proxy["id"])
    proxy_domains = list(proxy.get("domains") or [])
    custom_rules = bool(proxy.get("custom_rules"))
    issues: list[str] = []
    state = "ok"

    if conflicting_other:
        state = "bad"
        issues.append(f"域名同时与其他宝塔站点存在绑定冲突: {', '.join(conflicting_other)}")

    # If vhost inspection encountered permission error, never guess missing/ok -> unknown.
    v_state = proxy.get("vhost_state")
    v_info = proxy.get("vhost_info")
    v_issue = proxy.get("vhost_issue")
    if v_state == "unknown":
        return {
            "state": "unknown",
            "proxy_id": proxy_id,
            "proxy_domains": proxy_domains,
            "proxy_host": "",
            "custom_rules": custom_rules,
            "ambiguous": False,
            "issues": [v_issue or f"反代项目 #{proxy_id} 的 Nginx 配置文件无读取权限，状态未知"],
        }
    if v_state in {"missing", "bad"}:
        state = "bad"
        issues.append(v_issue or f"反代项目 #{proxy_id} 缺少生效的 Nginx 配置文件")

    if not proxy.get("enabled", True):
        state = "bad"
        issues.append(f"宝塔反代项目 #{proxy_id} 当前处于停用状态")

    missing_cms_hosts = [
        ch for ch in effective_cms_hosts if not any(_host_matches_binding(ch, pd) for pd in proxy_domains)
    ]
    if missing_cms_hosts:
        state = "bad"
        issues.append(f"反代项目 #{proxy_id} 缺少站点所需域名绑定: {', '.join(missing_cms_hosts)}")

    rules: list[dict[str, Any]] = proxy.get("rules") or []
    root_rules = [r for r in rules if r.get("location") in {"", "/"}]
    chosen_rule = root_rules[0] if root_rules else (rules[0] if rules else None)

    actual_proxy_host = ""
    if chosen_rule is None:
        state = "bad"
        issues.append(f"反代项目 #{proxy_id} 缺少有效的上游转发规则")
    else:
        if not chosen_rule.get("enabled", True):
            state = "bad"
            issues.append(f"反代项目 #{proxy_id} 的根路径转发规则处于停用状态")

        u_host = chosen_rule.get("upstream_host")
        u_port = chosen_rule.get("upstream_port")
        if not u_host or not _is_local_host(u_host) or u_port != instance_port:
            state = "bad"
            up_desc = f"{u_host or '未知'}:{u_port or '?'}"
            issues.append(
                f"反代项目 #{proxy_id} 上游地址 ({up_desc}) 与本机实例端口 127.0.0.1:{instance_port} 不符"
            )

        actual_proxy_host = str(chosen_rule.get("proxy_host") or "").strip()
        is_passthrough_var = actual_proxy_host.lower() in {"$host", "$http_host"}
        if not is_passthrough_var and _canonical_host_key(actual_proxy_host) != _canonical_host_key(domain):
            state = "bad"
            shown = actual_proxy_host or "未显式设置"
            issues.append(f"反代项目 #{proxy_id} 上游 Host ({shown}) 与规范域名 {domain} 不符")

        # Cross-verify Nginx vhost file directives against panel metadata when vhost file was read.
        if v_state == "ok" and isinstance(v_info, dict):
            v_pass = v_info.get("proxy_pass") or ""
            vu_host = v_info.get("upstream_host")
            vu_port = v_info.get("upstream_port")
            vh_hdr = str(v_info.get("proxy_host") or "").strip()
            if v_pass:
                if vu_port != instance_port or not _is_local_host(vu_host or ""):
                    state = "bad"
                    issues.append(
                        f"反代项目 #{proxy_id} Nginx 生效配置上游端口 ({vu_host}:{vu_port}) 与实例端口 :{instance_port} 不一致"
                    )
            elif not v_info.get("has_include"):
                state = "bad"
                issues.append(f"反代项目 #{proxy_id} Nginx 配置文件未检出 proxy_pass 转发指令")
            if (
                vh_hdr
                and actual_proxy_host
                and _canonical_host_key(vh_hdr) != _canonical_host_key(actual_proxy_host)
            ):
                state = "bad"
                issues.append(
                    f"反代项目 #{proxy_id} Nginx 生效 Host ({vh_hdr}) 与面板规则 ({actual_proxy_host}) 不一致"
                )

    if state == "ok" and actual_proxy_host.lower() in {"$host", "$http_host"}:
        # Never infer ownership from the response itself, a redirect or HTTP 200.
        # The reference must come from a trusted, independent site fingerprint.
        from . import probe

        if not reference:
            state = "unknown"
            issues.append("反代透传 Host，尚无独立站点特征可核对各入口归属")
        else:
            try:
                probe.verify(
                    instance_port, proxy_domains, domain, reference["marker"],
                    reference["asset"], reference["sha256"], fetch=reference.get("fetch"),
                    require_https=reference.get("https", True),
                )
            except (probe.ProbeContentError, probe.ProbeAssetError, probe.ProbeRedirectError):
                state = "bad"
                issues.append("反代入口内容、静态资源或跳转目标与本站不符")
            except (probe.ProbeError, KeyError, TypeError):
                state = "unknown"
                issues.append("反代透传 Host，入口归属未能核实")

    if custom_rules:
        issues.append(f"反代项目 #{proxy_id} 含自定义复杂 Nginx 规则，修复或迁移时需人工确认差异")

    return {
        "state": state,
        "proxy_id": proxy_id,
        "proxy_domains": proxy_domains,
        "proxy_host": actual_proxy_host,
        "upstream_port": chosen_rule.get("upstream_port") if chosen_rule else None,
        "custom_rules": custom_rules,
        "ambiguous": False,
        "issues": issues,
    }


def _reconcile_site_directory(
    *,
    site_id: int,
    raw_root: str,
    instance_real_dir: str,
    template: str,
    template_known: bool,
    allowed_roots: tuple[str, ...],
    single_level_roots: tuple[str, ...],
) -> dict[str, Any]:
    """Shallow, strictly read-only inspection of a site's physical directory."""
    display_root = _norm_display_path(raw_root)
    state, real_path, err, prot_violation = _validate_controlled_dir(
        raw_root,
        allowed_roots,
        reject_nested_assets=(site_id != 1),
        require_single_level=(site_id != 1),
        single_level_roots=single_level_roots,
    )
    if state != "ok":
        return {
            "state": state,
            "display_root": display_root,
            "real_root": real_path if state == "ok" else "",
            "protected_violation": prot_violation or (state == "unknown"),
            "non_empty_data": False,
            "unexpected_dirs": [],
            "excluded_entries": [],
            "has_symlink": prot_violation and "符号链接" in (err or ""),
            "issues": [err] if err else ["站点目录状态异常"],
        }

    issues: list[str] = []
    has_symlink = False
    non_empty_data = False
    unexpected_dirs: list[str] = []
    excluded_entries: list[str] = []

    if site_id != 1 and _canon_key(real_path) == _canon_key(instance_real_dir):
        return {
            "state": "bad",
            "display_root": display_root,
            "real_root": real_path,
            "protected_violation": True,
            "non_empty_data": False,
            "unexpected_dirs": [],
            "excluded_entries": [],
            "has_symlink": False,
            "issues": ["分站物理目录与 AnqiCMS 主实例运行目录重合，禁止共用主站目录"],
        }

    try:
        top_entries = list(os.scandir(real_path))
    except PermissionError:
        return {
            "state": "unknown",
            "display_root": display_root,
            "real_root": real_path,
            "protected_violation": True,
            "non_empty_data": False,
            "unexpected_dirs": [],
            "excluded_entries": [],
            "has_symlink": False,
            "issues": [f"站点目录内容无读取权限 ({display_root})"],
        }
    except OSError:
        return {
            "state": "unknown",
            "display_root": display_root,
            "real_root": real_path,
            "protected_violation": True,
            "non_empty_data": False,
            "unexpected_dirs": [],
            "excluded_entries": [],
            "has_symlink": False,
            "issues": [f"站点目录扫描失败 ({display_root})"],
        }

    def _is_excluded_filename(name: str) -> bool:
        low = name.lower()
        return (
            low == ".user.ini"
            or low.endswith((".log", ".zip", ".rar", ".7z", ".tgz", ".tbz2", ".txz"))
            or ".log." in low
            or ".tar" in low
            or ".sql" in low
        )

    def _is_allowed_root_static_file(name: str) -> bool:
        low = name.lower()
        if low in {
            "robots.txt", "sitemap.xml", "sitemap_index.xml", "sitemap.txt",
            "favicon.ico", "favicon.png", "favicon.svg", "apple-touch-icon.png",
            "manifest.json", "site.webmanifest", "browserconfig.xml", "ads.txt",
            "app-ads.txt", "humans.txt", "security.txt", "llms.txt",
            "bingsiteauth.xml", "sogousiteverification.txt",
            "shenma-site-verification.txt", "bytedance-verification.html",
        }:
            return True
        return bool(
            re.match(r"^(?:sitemap[-_a-z0-9]*\.(?:xml|txt)|[a-z0-9._-]+_verify_[a-z0-9._-]+\.(?:html|txt)|google[0-9a-f]{8,64}\.html|yandex_[0-9a-f]{8,64}\.html|mp_verify_[a-z0-9._-]+\.txt|[a-z0-9._-]*site[-_]?verification[a-z0-9._-]*\.(?:html|txt|xml))$", name, re.IGNORECASE)
        )

    seen_dirs: dict[str, os.DirEntry[str]] = {}
    extra_files = False
    check_state = "ok"

    for entry in top_entries:
        name = entry.name
        low = name.lower()
        try:
            is_link = entry.is_symlink()
        except OSError:
            check_state = "unknown"
            issues.append(f"站点目录项 {name} 状态无法读取")
            continue

        if is_link:
            has_symlink = True
            check_state = "bad"
            issues.append(f"站点目录内包含符号链接项 ({name})，存在越界风险")
            continue

        try:
            is_dir = entry.is_dir(follow_symlinks=False)
        except OSError:
            check_state = "unknown"
            issues.append(f"站点子目录 {name} 属性读取失败")
            continue

        if is_dir:
            seen_dirs[low] = entry
            if low in {"cache", "logs"}:
                excluded_entries.append(f"{name}/")
            elif name in {".well-known", "proxy_cache_dir"}:
                if os.path.ismount(entry.path):
                    unexpected_dirs.append(name)
                else:
                    excluded_entries.append(name + "/")
            elif site_id != 1 and low not in _EXPECTED_SUBSITE_DIRS:
                unexpected_dirs.append(name)
        else:
            if _is_excluded_filename(name) or _ARCHIVE_OR_DUMP_RE.search(low):
                excluded_entries.append(name)
            elif site_id != 1:
                try:
                    # Windows DirEntry.stat() can return zero for st_nlink.
                    info = os.stat(entry.path, follow_symlinks=False)
                    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                            or not _is_allowed_root_static_file(name)):
                        extra_files = True
                except OSError:
                    check_state = "unknown" if check_state == "ok" else check_state
                    issues.append("根目录文件属性未能核实。")

    # Check required template/ and public/ directories.
    for req_dir in ("template", "public"):
        if req_dir not in seen_dirs:
            if check_state == "ok":
                check_state = "bad"
            issues.append(f"站点目录缺少必需的 {req_dir}/ 子目录")

    # Verify active template package folder if template name was loaded from sub-DB.
    if "template" in seen_dirs and template_known and template:
        tpl_dir = os.path.join(real_path, "template", template)
        if _has_raw_traversal(template) or "/" in template or "\\" in template:
            check_state = "bad"
            issues.append("子库配置的模板包名包含非法路径字符")
        else:
            try:
                tst = os.lstat(tpl_dir)
                if stat.S_ISLNK(tst.st_mode):
                    has_symlink = True
                    check_state = "bad"
                    issues.append(f"模板目录 template/{template} 为符号链接")
                elif not stat.S_ISDIR(tst.st_mode):
                    if check_state == "ok":
                        check_state = "bad"
                    issues.append(f"模板路径 template/{template} 不是有效目录")
            except FileNotFoundError:
                if check_state == "ok":
                    check_state = "bad"
                issues.append(f"站点目录缺少已启用模板包目录 template/{template}")
            except PermissionError:
                check_state = "unknown"
                issues.append(f"模板目录 template/{template} 无读取权限")
            except OSError:
                check_state = "unknown"
                issues.append(f"模板目录 template/{template} 读取异常")

    # Only the exact, local statistic directory is a routine CMS artifact.
    if "data" in seen_dirs:
        data_path = seen_dirs["data"].path
        try:
            if os.path.ismount(data_path):
                non_empty_data = True
            else:
                with os.scandir(data_path) as it:
                    for child in it:
                        if (child.name == "statistic" and not child.is_symlink()
                                and child.is_dir(follow_symlinks=False) and not os.path.ismount(child.path)):
                            excluded_entries.append("data/statistic/")
                            continue
                        if child.name == "backup":
                            unexpected_dirs.append("data/backup")
                        non_empty_data = True
                        break
        except PermissionError:
            check_state = "unknown"
            issues.append("站点 data/ 子目录无读取权限，例外数据状态未知")
        except OSError:
            check_state = "unknown"
            issues.append("站点 data/ 子目录读取异常")

    return {
        "state": check_state,
        "display_root": display_root,
        "real_root": real_path,
        "protected_violation": has_symlink or (check_state == "unknown"),
        "non_empty_data": non_empty_data,
        "extra_files": extra_files,
        "unexpected_dirs": sorted(unexpected_dirs),
        "excluded_entries": sorted(excluded_entries),
        "has_symlink": has_symlink,
        "issues": issues,
    }


def _evaluate_backup_records(
    records: list[dict[str, Any]],
    backup_roots: tuple[str, ...],
    enforce_file_check: bool,
) -> tuple[str, Optional[str], str]:
    """Evaluate ordered backup rows (newest first) into ``(status, last_ok_time, detail)``."""
    if not records:
        return ("uncovered", None, "无备份记录")

    latest = records[0]
    addtime = str(latest.get("addtime") or "").strip() or None
    raw_status = latest.get("status")
    if raw_status is not None and str(raw_status).strip().lower() in {
        "0",
        "-1",
        "false",
        "failed",
        "error",
        "fail",
    }:
        return ("failed", None, f"最近一次备份记录状态为失败 ({addtime or '时间未知'})")

    raw_size = latest.get("size")
    if raw_size is not None:
        try:
            if int(raw_size) <= 0:
                return ("failed", None, f"最近一次备份文件字节数为 0 ({addtime or '时间未知'})")
        except (TypeError, ValueError):
            pass

    filename = str(latest.get("filename") or "").strip()
    if filename and enforce_file_check:
        if _has_raw_traversal(filename):
            return ("unknown", None, "备份文件路径包含非法片段，无法核实")
        norm_f = os.path.normpath(filename)
        if any(_is_within_root(norm_f, r, allow_equal=False) for r in backup_roots):
            try:
                fst = os.lstat(norm_f)
                if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
                    return ("failed", None, "备份目标不是有效常规文件")
                if fst.st_size <= 0:
                    return ("failed", None, "磁盘备份文件大小为 0")
            except FileNotFoundError:
                return ("failed", None, f"备份记录指向的归档文件缺失 ({os.path.basename(norm_f)})")
            except PermissionError:
                return ("unknown", None, "备份归档目录无读取权限，无法核实备份文件完整性")
            except OSError:
                return ("unknown", None, "备份归档文件状态读取异常")

    return ("ok", addtime, f"最近备份成功 ({addtime or '已记录'})")


def _inspect_site_backup(
    *,
    db_name: str,
    panel_db_id: Optional[int],
    domain: str,
    proxy_id: Optional[int],
    panel_snap: dict[str, Any],
    backup_roots: tuple[str, ...],
) -> dict[str, Any]:
    """Read-only evaluation of Baota Panel scheduled backup coverage for site & database.

    Strictly distinguishes: ``"ok" | "failed" | "uncovered" | "unknown"``.
    """
    if panel_snap.get("backups_state") != "ok":
        return {
            "status": "unknown",
            "db_status": "unknown",
            "site_status": "unknown",
            "last_time": None,
            "detail": "宝塔 backup 备份表无法读取，备份覆盖状态未知",
        }

    enforce_files = any(os.path.isdir(r) for r in backup_roots)
    all_backups: list[dict[str, Any]] = panel_snap.get("backups", [])

    # Sort descending by addtime then id so index 0 is the freshest record.
    def _sort_key(row: dict[str, Any]) -> tuple[str, int]:
        at = str(row.get("addtime") or "")
        try:
            bid = int(row.get("id") or 0)
        except (TypeError, ValueError):
            bid = 0
        return (at, bid)

    sorted_rows = sorted(all_backups, key=_sort_key, reverse=True)

    db_records: list[dict[str, Any]] = []
    site_records: list[dict[str, Any]] = []
    for row in sorted_rows:
        btype = str(row.get("type", "")).strip()
        bname = str(row.get("name") or "").strip()
        try:
            bpid = int(row.get("pid")) if row.get("pid") is not None else None
        except (TypeError, ValueError):
            bpid = None

        if btype == "1":
            if (db_name and bname.lower() == db_name.lower()) or (
                panel_db_id is not None and bpid == panel_db_id
            ):
                db_records.append(row)
        elif btype == "0":
            if (proxy_id is not None and bpid == proxy_id) or (
                domain and _canonical_host_key(bname) == _canonical_host_key(domain)
            ):
                site_records.append(row)

    if not db_name:
        db_status, db_time, db_detail = ("unknown", None, "数据库名未知，无法匹配数据库备份")
    elif not db_records and panel_snap.get("databases_state") != "ok":
        # Without databases.id mapping, pid-only backup rows cannot be ruled out!
        db_status, db_time, db_detail = (
            "unknown",
            None,
            "宝塔 databases 表不可读，无法排除按 ID 关联的备份记录",
        )
    else:
        db_status, db_time, db_detail = _evaluate_backup_records(db_records, backup_roots, enforce_files)

    if not domain and proxy_id is None:
        site_status, site_time, _ = ("unknown", None, "站点域名与反代 ID 未知")
    elif not site_records and panel_snap.get("sites_state") != "ok":
        site_status, site_time, _ = ("unknown", None, "宝塔 sites 表不可读")
    else:
        site_status, site_time, _ = _evaluate_backup_records(site_records, backup_roots, enforce_files)

    if db_status == "unknown":
        overall = "unknown"
        detail = f"数据库备份状态未知：{db_detail}"
    elif db_status == "failed" or site_status == "failed":
        overall = "failed"
        detail = f"检测到备份失败记录（库备份: {db_status}, 站点备份: {site_status}）"
    elif db_status == "ok":
        overall = "ok"
        detail = f"数据库{db_detail}"
    else:
        overall = "uncovered"
        detail = f"未检测到数据库 {db_name} 的宝塔定时备份记录"

    return {
        "status": overall,
        "db_status": db_status,
        "site_status": site_status,
        "last_time": db_time or site_time,
        "detail": detail,
    }


def _read_instance_config(
    real_dir: str,
    panel_go_site: Optional[dict[str, Any]],
    redactor: _Redactor,
) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """Safely read and parse AnqiCMS instance ``config.json`` after ownership verification."""
    display_dir = _norm_display_path(real_dir)
    cfg_path = os.path.join(real_dir, "config.json")
    cfg_state, cfg_bytes, cfg_err = _read_regular_file_bounded(
        cfg_path, real_dir, max_bytes=MAX_CONFIG_BYTES
    )
    if cfg_state != "ok" or cfg_bytes is None:
        return (None, f"实例目录 {display_dir} 的 config.json 无法安全读取：{cfg_err}")

    try:
        raw_cfg = json.loads(cfg_bytes.decode("utf-8"))
        if not isinstance(raw_cfg, dict):
            raise ValueError("config root not object")
    except (UnicodeDecodeError, ValueError):
        # Never echo raw file content or JSONDecodeError snippet!
        return (None, f"实例目录 {display_dir} 的 config.json JSON 结构无效")

    server_sec = raw_cfg.get("server") if isinstance(raw_cfg.get("server"), dict) else {}
    mysql_sec = raw_cfg.get("mysql") if isinstance(raw_cfg.get("mysql"), dict) else {}

    # Immediately register main DB password and secret keys into redactor.
    redactor.register(mysql_sec.get("password"))
    for k, v in raw_cfg.items():
        if "secret" in str(k).lower() or "token" in str(k).lower() or "password" in str(k).lower():
            redactor.register(v)

    explicit_cfg_port = server_sec.get("port")
    panel_cfg_port = (panel_go_site or {}).get("project_config_parsed", {}).get("port")
    port = DEFAULT_ANQI_PORT
    if explicit_cfg_port is not None:
        try:
            port = int(explicit_cfg_port)
        except (TypeError, ValueError):
            return (None, f"实例目录 {display_dir} 的 config.json server.port 无效")
    elif panel_cfg_port is not None:
        try:
            port = int(panel_cfg_port)
        except (TypeError, ValueError):
            port = DEFAULT_ANQI_PORT

    if not (1 <= port <= 65535):
        return (None, f"实例目录 {display_dir} 配置端口 {port} 超出有效范围")

    return ({"server": server_sec, "mysql": mysql_sec, "port": port}, None)


def _reconcile_single_instance(
    *,
    real_dir: str,
    panel_go_site: Optional[dict[str, Any]],
    requested_port: Optional[int],
    panel_snap: dict[str, Any],
    explicit_allowed: bool,
    allowed_roots: tuple[str, ...],
    backup_roots: tuple[str, ...],
    machine_seed: str,
    public_mod: Any,
    redactor: _Redactor,
    mysql_connect_fn: Optional[Callable[..., Any]],
    probe_fn: Optional[Callable[[int, Optional[str]], tuple[bool, Optional[str], Optional[str]]]],
) -> tuple[Optional[dict[str, Any]], list[str]]:
    """Verify ownership, read ``config.json``, probe runtime, and reconcile all sites of an instance."""
    evidence: list[str] = []
    display_dir = _norm_display_path(real_dir)

    own_state, binary_path, own_msg = _verify_instance_ownership(real_dir, panel_go_site)
    if own_state != "ok":
        evidence.append(f"跳过目录 {display_dir}：{own_msg}（未连接任何数据库）")
        return (None, evidence)

    parsed_cfg, cfg_issue = _read_instance_config(real_dir, panel_go_site, redactor)
    if cfg_issue or parsed_cfg is None:
        evidence.append(cfg_issue or f"实例目录 {display_dir} 的 config.json 无效")
        return (None, evidence)

    mysql_sec = parsed_cfg["mysql"]
    port = parsed_cfg["port"]

    if requested_port is not None and port != requested_port:
        evidence.append(
            f"实例 {display_dir} 配置端口 (:{port}) 与指定核验端口 (:{requested_port}) 不一致，已阻断加载"
        )
        return (None, evidence)

    inst_name = str((panel_go_site or {}).get("name") or os.path.basename(real_dir) or "anqi").strip()
    inst_id = _compute_instance_fingerprint(machine_seed, real_dir, port)
    running, startup_phase, runtime_note = _probe_instance_runtime(
        port,
        binary_path,
        public_mod,
        probe_fn=probe_fn,
    )
    if runtime_note:
        evidence.append(f"实例 {inst_name} (:{port})：{runtime_note}")

    main_db_name = str(mysql_sec.get("database") or "").strip()
    main_db_host = str(mysql_sec.get("host") or "127.0.0.1").strip() or "127.0.0.1"
    main_db_user = str(mysql_sec.get("user") or "").strip()

    if not _is_local_host(main_db_host):
        evidence.append(f"实例 {inst_name} (:{port}) 主库地址非本机回环，已拒绝连接以防凭据外泄")
        return (
            {
                "id": inst_id,
                "name": inst_name,
                "port": port,
                "running": running,
                "sites": [],
                "path": display_dir,
                "main_db": main_db_name,
                "db_status": "bad",
                "startup_phase": startup_phase,
            },
            evidence,
        )

    w_state, website_rows, w_err = _query_main_websites(mysql_sec, redactor, connect_fn=mysql_connect_fn)
    if w_state != "ok":
        evidence.append(
            f"实例 {inst_name} (:{port}) 主库 {main_db_name or '(未配置)'} 无法完成 websites 读取：{w_err}（禁止执行孤儿清理）"
        )
        return (
            {
                "id": inst_id,
                "name": inst_name,
                "port": port,
                "running": running,
                "sites": [],
                "path": display_dir,
                "main_db": main_db_name,
                "db_status": w_state,
                "startup_phase": startup_phase,
            },
            evidence,
        )

    # First pass over raw websites rows: parse non-secret metadata & compute instance-wide sharing maps.
    parsed_rows: list[dict[str, Any]] = []
    known_ids: set[int] = set()
    children_by_parent: dict[int, list[int]] = {}
    db_usage: dict[str, list[int]] = {}
    user_usage: dict[tuple[str, int, str], list[int]] = {}
    root_usage: dict[str, list[int]] = {}

    for row in website_rows:
        try:
            sid = int(row.get("id"))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            continue
        if sid <= 0:
            continue
        known_ids.add(sid)

        sname = str(row.get("name") or "").strip()
        try:
            sstatus = int(row.get("status") if row.get("status") is not None else 1)
        except (TypeError, ValueError):
            sstatus = 0
        try:
            sparent = int(row.get("parent_id") or 0)
        except (TypeError, ValueError):
            sparent = 0
        if sparent > 0:
            children_by_parent.setdefault(sparent, []).append(sid)

        raw_root = str(row.get("root_path") or "").strip()
        if sid == 1 and not raw_root:
            raw_root = real_dir

        mysql_valid = True
        site_mysql: dict[str, Any] = {}
        use_default = False
        if sid == 1:
            # Upstream AnqiCMS invariant (provider/website.go): site #1 always uses config.Server.Mysql & ExecPath.
            site_mysql = dict(mysql_sec)
            eff_root = real_dir
        else:
            eff_root = raw_root
            raw_m = row.get("mysql")
            if isinstance(raw_m, dict):
                site_mysql = dict(raw_m)
            elif isinstance(raw_m, str) and raw_m.strip():
                try:
                    loaded_m = json.loads(raw_m)
                    if isinstance(loaded_m, dict):
                        site_mysql = loaded_m
                    else:
                        mysql_valid = False
                except ValueError:
                    mysql_valid = False
            else:
                mysql_valid = False

            redactor.register(site_mysql.get("password"))
            use_default = bool(site_mysql.get("use_default"))
            if use_default:
                site_mysql["user"] = mysql_sec.get("user", "")
                site_mysql["password"] = mysql_sec.get("password", "")
                site_mysql["host"] = mysql_sec.get("host", "127.0.0.1")
                site_mysql["port"] = mysql_sec.get("port", DEFAULT_MYSQL_PORT)

        eff_db = str(site_mysql.get("database") or "").strip()
        eff_user = str(site_mysql.get("user") or "").strip()
        eff_host = str(site_mysql.get("host") or "127.0.0.1").strip() or "127.0.0.1"
        try:
            eff_port = int(site_mysql.get("port") or DEFAULT_MYSQL_PORT)
        except (TypeError, ValueError):
            eff_port = DEFAULT_MYSQL_PORT

        if eff_db:
            db_usage.setdefault(eff_db.lower(), []).append(sid)
        if eff_user:
            norm_h = "127.0.0.1" if eff_host.lower() in {"", "localhost"} else eff_host.lower()
            user_usage.setdefault((norm_h, eff_port, eff_user), []).append(sid)
        if eff_root:
            root_usage.setdefault(_canon_key(_norm_display_path(eff_root)), []).append(sid)

        parsed_rows.append(
            {
                "id": sid,
                "name": sname,
                "status": sstatus,
                "parent": sparent,
                "raw_root": raw_root,
                "eff_root": eff_root,
                "mysql_valid": mysql_valid,
                "site_mysql": site_mysql,
                "use_default": use_default,
                "db": eff_db,
                "db_user": eff_user,
                "db_host": eff_host,
                "db_port": eff_port,
            }
        )

    parent_map = {item["id"]: item["parent"] for item in parsed_rows}

    def _has_parent_cycle(start_id: int) -> bool:
        seen: set[int] = set()
        cur = parent_map.get(start_id, 0)
        while cur > 0:
            if cur == start_id or cur in seen:
                return True
            seen.add(cur)
            cur = parent_map.get(cur, 0)
        return False

    # Reconcile each site across the 4 dimensions: [登记, 库, 反代, 目录].
    site_dicts: list[dict[str, Any]] = []
    for item in parsed_rows:
        sid = item["id"]
        sparent = item["parent"]
        eff_db = item["db"]
        eff_user = item["db_user"]
        eff_host = item["db_host"]
        eff_port = item["db_port"]
        eff_root = item["eff_root"]

        issues: list[str] = []
        protect_reasons: list[str] = []
        cleanup_guards: list[str] = []

        if sid == 1:
            protect_reasons.append("默认主站")

        # --- Dimension 0: 登记 (websites registration) ---
        reg_state = "ok"
        if item["status"] != 1:
            reg_state = "bad"
            issues.append(f"主库 websites 登记状态为停用 (status={item['status']})")
        if not item["mysql_valid"] or not eff_db:
            reg_state = "bad"
            issues.append("主库 websites 子库连接 JSON 缺失或未指定数据库名")
        if not _is_local_host(eff_host):
            reg_state = "bad"
            issues.append("主库登记的子库地址非本机回环，已拒绝跨机连接")
            protect_reasons.append("数据库连接地址非本机回环")

        shared_db_peers = [x for x in db_usage.get(eff_db.lower(), []) if x != sid] if eff_db else []
        shared_db = bool(shared_db_peers) or (
            sid != 1 and eff_db and eff_db.lower() == main_db_name.lower()
        )
        if shared_db:
            reg_state = "bad"
            issues.append(f"多站共用同一数据库 {eff_db}，阻断单站独立变更")
            protect_reasons.append(f"与其他站点共用数据库 {eff_db}")

        norm_h = "127.0.0.1" if eff_host.lower() in {"", "localhost"} else eff_host.lower()
        shared_user_peers = (
            [x for x in user_usage.get((norm_h, eff_port, eff_user), []) if x != sid] if eff_user else []
        )
        shared_db_user = bool(shared_user_peers) or (
            sid != 1 and eff_user == main_db_user and bool(main_db_user)
        )
        if shared_db_user:
            cleanup_guards.append(f"数据库账号 {eff_user} 被多站共用，清源时严禁连带删账号")

        root_key = _canon_key(_norm_display_path(eff_root)) if eff_root else ""
        shared_root_peers = [x for x in root_usage.get(root_key, []) if x != sid] if root_key else []
        shared_root = bool(shared_root_peers) or (
            sid != 1 and bool(eff_root) and _canon_key(_norm_display_path(eff_root)) == _canon_key(real_dir)
        )
        if not eff_root:
            reg_state = "bad"
            issues.append("主库 websites 登记的 root_path 为空")
        elif shared_root:
            reg_state = "bad"
            issues.append("主库登记目录与其他站点或主实例重合")
            protect_reasons.append("与其他站点共用物理目录")

        if (
            sid == 1
            and item["raw_root"]
            and _canon_key(_norm_display_path(item["raw_root"])) != _canon_key(real_dir)
        ):
            issues.append(
                f"主站 websites.root_path ({_norm_display_path(item['raw_root'])}) 与当前实例目录 ({display_dir}) 不一致，运行时以实例目录为准"
            )

        if sparent < 0 or (sparent > 0 and sparent not in known_ids):
            reg_state = "bad"
            issues.append(f"主库登记的父站 ID #{sparent} 不存在")
            protect_reasons.append(f"父站 ID #{sparent} 缺失，依赖关系不明")
        elif sparent > 0:
            if _has_parent_cycle(sid):
                reg_state = "bad"
                issues.append("主库登记的 parent_id 存在循环引用")
            protect_reasons.append(f"存在父站关联依赖 (parent_id=#{sparent})")

        if sid in children_by_parent:
            child_list = ", ".join(f"#{cid}" for cid in children_by_parent[sid])
            protect_reasons.append(f"存在关联子站依赖 ({child_list})")

        # --- Dimension 1: 库 (Sub-site MySQL DB + settings + Baota databases registration) ---
        domain = ""
        scheme = ""
        base_url = ""
        base_uri = "/"
        cms_hosts: list[str] = []
        template = ""
        template_known = False
        external_storage = False
        multi_lang_open = False
        multi_lang_site_type = ""
        multi_lang_sub_ids: list[int] = []

        if not item["mysql_valid"] or not eff_db:
            sub_query_state = "bad"
            sub_meta: dict[str, Any] = {}
            sub_issues = ["因主库子库连接配置无效，无法连接分站数据库"]
        elif (
            sid != 1
            and item["status"] != 1
            and not item["use_default"]
            and not str(item["site_mysql"].get("password") or "")
        ):
            sub_query_state = "bad"
            sub_meta = {}
            sub_issues = ["待启用预留登记（主库暂未写入连接密码）"]
        elif not _is_local_host(eff_host):
            sub_query_state = "bad"
            sub_meta = {}
            sub_issues = ["子库连接地址非本机回环，已拒绝连接"]
        else:
            sub_query_state, sub_meta, sub_issues = _query_subsite_settings(
                item["site_mysql"],
                redactor,
                connect_fn=mysql_connect_fn,
            )

        issues.extend(sub_issues)

        if sub_query_state == "ok":
            domain = sub_meta.get("domain") or ""
            scheme = sub_meta.get("scheme") or ""
            base_url = sub_meta.get("base_url") or ""
            base_uri = sub_meta.get("base_uri") or "/"
            cms_hosts = list(sub_meta.get("cms_hosts") or [])
            template = sub_meta.get("template") or "default"
            template_known = True
            external_storage = bool(sub_meta.get("external_storage"))
            multi_lang_open = bool(sub_meta.get("multi_lang_open"))
            multi_lang_site_type = str(sub_meta.get("multi_lang_site_type") or "")
            multi_lang_sub_ids = list(sub_meta.get("multi_lang_sub_ids") or [])

            if not sub_meta.get("valid_base_url") or not domain:
                if sid == 1:
                    # Default main site may run unconfigured on 127.0.0.1:<port> in pure multi-site hosting.
                    domain = "127.0.0.1"
                    scheme = "http"
                    cms_hosts = ["127.0.0.1"]
                else:
                    sub_query_state = "bad"
                    issues.append(f"子库 {eff_db} 的 settings.system.base_url 未配置有效网址")
            elif sid != 1 and _is_local_host(domain):
                sub_query_state = "bad"
                issues.append(f"分站子库 {eff_db} 的 BaseUrl 不能指向本机回环地址 ({domain})")

            if base_uri != "/":
                protect_reasons.append(f"使用子目录路由绑定 ({base_uri})")
            if external_storage:
                stype = sub_meta.get("storage_type") or "external"
                protect_reasons.append(f"启用外置对象存储 ({stype})")
                cleanup_guards.append(f"站点启用了外置存储 ({stype})，迁出与清源前需单独核对外部附件")
                issues.append(f"站点启用了外置存储 ({stype})，需人工核对外置资源归属")
            if multi_lang_open and (multi_lang_site_type == "multi" or multi_lang_sub_ids):
                protect_reasons.append("启用多语言多站点关联")

        panel_db_state, panel_db_id, panel_db_issues = _check_panel_db_registration(
            eff_db, eff_user, panel_snap
        )
        issues.extend(panel_db_issues)

        if shared_db:
            db_state = "bad"
        elif sub_query_state == "bad":
            db_state = "bad"
        elif sub_query_state == "unknown":
            db_state = "unknown"
        elif panel_db_state == "bad":
            db_state = "bad"
        elif panel_db_state == "unknown":
            db_state = "unknown"
        else:
            db_state = "ok"

        # --- Dimension 2: 反代 (Baota native proxy project) ---
        if sub_query_state == "unknown":
            proxy_res = {
                "state": "unknown",
                "proxy_id": None,
                "proxy_domains": [],
                "proxy_host": "",
                "custom_rules": False,
                "ambiguous": False,
                "issues": ["子库无法读取，未获取规范 BaseUrl，反向代理状态标记为未知（不判定为缺失）"],
            }
        else:
            proxy_res = _reconcile_proxy_for_site(
                site_id=sid,
                domain=domain,
                cms_hosts=cms_hosts,
                instance_port=port,
                panel_go_site=panel_go_site,
                panel_snap=panel_snap,
            )

        proxy_state = proxy_res["state"]
        proxy_id: Optional[int] = proxy_res["proxy_id"]
        issues.extend(proxy_res["issues"])
        if proxy_res.get("ambiguous"):
            protect_reasons.append("反向代理匹配存在冲突或归属不唯一")

        # Build ordered deduplicated hosts list: canonical domain -> extra CMS hosts -> bound proxy domains.
        combined_hosts: list[str] = []
        for h in ([domain] if domain else []) + cms_hosts + list(proxy_res.get("proxy_domains") or []):
            nh = _normalize_hostname(h)
            if nh and all(
                _canonical_host_key(nh) != _canonical_host_key(existing) for existing in combined_hosts
            ):
                combined_hosts.append(nh)

        # --- Dimension 3: 目录 (Physical directory) ---
        if explicit_allowed or (os.name != "nt" and os.path.isdir(DEFAULT_PANEL_DIR)):
            eff_single_roots = allowed_roots
        else:
            inst_parent = os.path.dirname(real_dir)
            eff_single_roots = tuple(dict.fromkeys([inst_parent, *allowed_roots]))
        dir_res = _reconcile_site_directory(
            site_id=sid,
            raw_root=eff_root,
            instance_real_dir=real_dir,
            template=template,
            template_known=template_known,
            allowed_roots=allowed_roots,
            single_level_roots=eff_single_roots,
        )
        dir_state = "bad" if (shared_root and dir_res["state"] == "ok") else dir_res["state"]
        issues.extend(dir_res["issues"])
        if dir_res["protected_violation"]:
            protect_reasons.append("站点目录权限未知、含符号链接或非标准单层站点目录")
        if dir_res["non_empty_data"]:
            cleanup_guards.append("站点目录含非空 data/ 子目录，清源删除目录前须人工核对")
            issues.append("目录含额外 data/ 内容，迁出前需核对。")
        if dir_res["unexpected_dirs"]:
            dirs_txt = ", ".join(dir_res["unexpected_dirs"])
            cleanup_guards.append(f"站点目录含约定外子目录 ({dirs_txt})，清源前须确认处置")
            issues.append(f"检测到约定外子目录: {dirs_txt}")

        # --- Read-only Baota backup coverage ---
        backup_info = _inspect_site_backup(
            db_name=eff_db,
            panel_db_id=panel_db_id,
            domain=domain,
            proxy_id=proxy_id,
            panel_snap=panel_snap,
            backup_roots=backup_roots,
        )
        if backup_info["status"] != "ok":
            cleanup_guards.append(f"宝塔备份状态为 {backup_info['status']}：{backup_info['detail']}")

        checks = [reg_state, db_state, proxy_state, dir_state]
        if any(c == "unknown" for c in checks):
            protect_reasons.append("存在未知/核对失败项，禁止自动清理或作为无依赖普通分站操作")

        # Deduplicate issues & protect_reasons preserving order.
        dedup_issues = list(dict.fromkeys(redactor.sanitize(msg) for msg in issues if msg))
        dedup_reasons = list(dict.fromkeys(redactor.sanitize(msg) for msg in protect_reasons if msg))
        dedup_guards = list(dict.fromkeys(redactor.sanitize(msg) for msg in cleanup_guards if msg))

        site_dicts.append(
            {
                "id": sid,
                "domain": domain,
                "db": eff_db,
                "root": dir_res["display_root"],
                "hosts": combined_hosts,
                "template": template,
                "checks": checks,
                "issues": dedup_issues,
                "protected": bool(dedup_reasons),
                "proxy_id": proxy_id,
                "parent": sparent,
                # Additional safe fields:
                "name": item["name"],
                "status": item["status"],
                "scheme": scheme,
                "base_url": base_url,
                "base_uri": base_uri,
                "proxy_host": proxy_res.get("proxy_host") or "",
                "upstream_port": proxy_res.get("upstream_port"),
                "custom_proxy_rules": bool(proxy_res.get("custom_rules")),
                "db_registered": panel_db_state,
                "db_user": eff_user,
                "use_default_db_auth": item["use_default"],
                "shared_db_user": shared_db_user,
                "shared_db": shared_db,
                "shared_root": shared_root,
                "external_storage": external_storage,
                "non_empty_data": dir_res["non_empty_data"],
                "extra_files": dir_res.get("extra_files", False),
                "unexpected_dirs": dir_res["unexpected_dirs"],
                "excluded_entries": dir_res["excluded_entries"],
                "protect_reasons": dedup_reasons,
                "cleanup_guards": dedup_guards,
                "backup": backup_info,
                "_ml_sub_ids": multi_lang_sub_ids,
            }
        )

    # Second pass across sites in this instance:
    # 1. Cross-link multi_lang sub_sites references onto target sites.
    # 2. Detect subdirectory host coupling (e.g. www.a.com and www.a.com/en).
    # 3. Detect multiple sites sharing the exact same proxy_id or domain.
    by_id = {s["id"]: s for s in site_dicts}
    by_domain: dict[str, list[dict[str, Any]]] = {}
    by_proxy_id: dict[int, list[dict[str, Any]]] = {}

    for s in site_dicts:
        for ref_id in s.pop("_ml_sub_ids", []):
            if ref_id in by_id and ref_id != s["id"]:
                peer = by_id[ref_id]
                reason = f"被站点 #{s['id']} 多语言设置引用"
                if reason not in peer["protect_reasons"]:
                    peer["protect_reasons"].append(reason)
                peer["protected"] = True

        if s["domain"] and not _is_local_host(s["domain"]):
            by_domain.setdefault(_canonical_host_key(s["domain"]), []).append(s)
        if s["proxy_id"] is not None:
            by_proxy_id.setdefault(int(s["proxy_id"]), []).append(s)

    for d_key, group in by_domain.items():
        if len(group) > 1:
            ids_str = ", ".join(f"#{g['id']}" for g in group)
            has_subdir = any(g.get("base_uri", "/") != "/" for g in group)
            for g in group:
                g["protected"] = True
                if has_subdir:
                    msg = f"与同域名站点 ({ids_str}) 存在子目录路由耦合"
                    if msg not in g["protect_reasons"]:
                        g["protect_reasons"].append(msg)
                    if msg not in g["issues"]:
                        g["issues"].append(msg)
                else:
                    g["checks"][1] = "bad"
                    msg = f"多个站点 ({ids_str}) 配置了相同规范域名 {g['domain']}"
                    if msg not in g["issues"]:
                        g["issues"].append(msg)
                    if msg not in g["protect_reasons"]:
                        g["protect_reasons"].append(msg)

    for pid, pgroup in by_proxy_id.items():
        if len(pgroup) > 1:
            ids_str = ", ".join(f"#{g['id']}" for g in pgroup)
            for g in pgroup:
                g["protected"] = True
                g["checks"][2] = "bad"
                msg = f"多个分站 ({ids_str}) 共用同一宝塔反代项目 #{pid}"
                if msg not in g["issues"]:
                    g["issues"].append(msg)
                if msg not in g["protect_reasons"]:
                    g["protect_reasons"].append(msg)

    # Inspect unmatched Baota proxies targeting this instance's port without false orphan claims!
    claimed_proxy_ids = set(by_proxy_id.keys())
    has_unknown_subdb = any(s["checks"][1] == "unknown" for s in site_dicts)
    if panel_snap.get("sites_state") == "ok":
        for p in panel_snap.get("proxies", []):
            if p["id"] in claimed_proxy_ids:
                continue
            rules = p.get("rules") or []
            if any(
                r.get("upstream_port") == port and _is_local_host(r.get("upstream_host") or "")
                for r in rules
            ):
                if has_unknown_subdb:
                    evidence.append(
                        f"反代项目 #{p['id']} ({p.get('name')}) 指向端口 :{port} 但暂未认领；因存在未完成核对的子库 (unknown)，严禁判定为孤儿反代"
                    )
                else:
                    evidence.append(
                        f"发现指向实例 {inst_name} (:{port}) 的未关联宝塔反代项目 #{p['id']} ({p.get('name')})"
                    )

    site_dicts.sort(key=lambda s: int(s["id"]))

    instance_result = {
        "id": inst_id,
        "name": inst_name,
        "port": port,
        "running": running,
        "sites": site_dicts,
        "path": display_dir,
        "main_db": main_db_name,
        "panel_site_id": int(panel_go_site["id"]) if panel_go_site and "id" in panel_go_site else None,
        "db_status": "ok",
        "startup_phase": startup_phase,
    }
    return (instance_result, evidence)


def discover(
    path: Optional[str] = None,
    port: Optional[int] = None,
    *,
    allowed_roots: Optional[Iterable[str]] = None,
    backup_roots: Optional[Iterable[str]] = None,
    vhost_dir: Optional[str] = DEFAULT_VHOST_NGINX_DIR,
    proxy_meta_dir: Optional[str] = DEFAULT_PROXY_META_DIR,
    panel_module: Any = None,
    mysql_connect: Optional[Callable[..., Any]] = None,
    probe_runtime: Optional[
        Callable[[int, Optional[str]], tuple[bool, Optional[str], Optional[str]]]
    ] = None,
    machine_id: Optional[str] = None,
    inventory=None,
) -> dict[str, Any]:
    """Discover local AnqiCMS instances and perform read-only, sanitized 4-way reconciliation.

    Parameters
    ----------
    path:
        Optional manual project directory or AnqiCMS executable path.
        When ``None``, automatically scans Baota Panel registered Go projects.
    port:
        Optional expected listening port (``1..65535``). Filters auto-discovered instances
        when ``path is None``, or cross-verifies ``config.json`` port when ``path`` is given.

    Returns
    -------
    dict
        ``{"instances": list[dict], "evidence": list[str]}`` with all sensitive credentials,
        tokens, connection strings, and SQL text strictly sanitized.
    """
    redactor = _Redactor()
    evidence: list[str] = []

    validated_port: Optional[int] = None
    if port is not None:
        if isinstance(port, bool):
            return {
                "instances": [],
                "evidence": ["指定的端口号类型无效（不能为布尔值）"],
            }
        try:
            validated_port = int(port)
            if not (1 <= validated_port <= 65535):
                raise ValueError("out of range")
        except (TypeError, ValueError):
            return {
                "instances": [],
                "evidence": [redactor.sanitize(f"指定的端口号无效: {port}")],
            }

    # Lazy-load Baota public module unless explicitly supplied.
    bt_public = panel_module
    if bt_public is None:
        try:
            bt_public = _load_bt_public()
        except ImportError:
            bt_public = None
        except Exception as exc:
            bt_public = None
            evidence.append(redactor.sanitize(f"加载宝塔 public 模块异常: {exc}"))

    panel_snap = _read_panel_snapshot(
        bt_public,
        redactor,
        vhost_dir=vhost_dir,
        proxy_meta_dir=proxy_meta_dir,
    )
    evidence.extend(panel_snap.get("evidence") or [])
    if inventory is not None:
        for group in ("go_projects", "proxies", "other_sites"):
            for site in panel_snap.get(group, []):
                inventory["hosts"].update(h.casefold() for h in site.get("domains", []))
                if site.get("path"):
                    inventory["roots"].add(str(site["path"]).rstrip("/").casefold())
        for db in panel_snap.get("databases", []):
            inventory["db"].add(str(db.get("name", "")).casefold())
            inventory["accounts"].add(str(db.get("username", "")).casefold())

    panel_paths = [str(g.get("path") or "") for g in panel_snap.get("go_projects", []) if g.get("path")]
    eff_allowed_roots = _resolve_effective_allowed_roots(
        allowed_roots,
        panel_snap.get("sites_path"),
        panel_paths,
    )
    eff_backup_roots = (
        tuple(os.path.realpath(r) for r in backup_roots if r)
        if backup_roots is not None
        else DEFAULT_BACKUP_ROOTS
    )
    seed = machine_id if (isinstance(machine_id, str) and machine_id.strip()) else _compute_machine_seed()

    # The panel may store the program itself in sites.path. Both discovery modes
    # must use the same canonical directory for attribution and fingerprinting.
    panel_go_by_key: dict[str, dict[str, Any]] = {}
    for g in panel_snap.get("go_projects", []):
        gpath = str(g.get("path") or "").strip()
        if not gpath:
            continue
        v_state, real_gpath, binary, v_err = _resolve_project_path(gpath, eff_allowed_roots, registered=True)
        if v_state != "ok":
            if path is None:
                evidence.append(f"宝塔 Go 项目 {g.get('name')}(#{g.get('id')}) 路径无法核验：{v_err}")
            continue
        panel_go_by_key.setdefault(_canon_key(real_gpath), dict(g, path=real_gpath, registered_binary=binary))

    candidates: list[tuple[str, Optional[dict[str, Any]]]] = []
    if path is not None:
        raw_manual = os.fspath(path) if isinstance(path, (str, os.PathLike)) else None
        if not isinstance(raw_manual, str) or not raw_manual.strip():
            evidence.append("手工补录路径为空或格式无效")
            return redactor.sanitize_result({"instances": [], "evidence": list(dict.fromkeys(evidence))})

        v_state, real_manual, manual_binary, v_err = _resolve_project_path(raw_manual, eff_allowed_roots)
        if v_state != "ok" or not real_manual:
            state_tag = "权限未知" if v_state == "unknown" else "校验拒绝"
            evidence.append(f"手工补录目录核验未通过 ({state_tag})：{v_err}")
            return redactor.sanitize_result({"instances": [], "evidence": list(dict.fromkeys(evidence))})

        matched_panel_go = panel_go_by_key.get(_canon_key(real_manual))
        registered_binary = (matched_panel_go or {}).get("registered_binary")
        if manual_binary and registered_binary and _canon_key(manual_binary) != _canon_key(registered_binary):
            evidence.append("手工补录程序与宝塔登记的程序不一致，已阻断加载")
            return redactor.sanitize_result({"instances": [], "evidence": list(dict.fromkeys(evidence))})
        candidates.append((real_manual, matched_panel_go))
    else:
        candidates.extend((g["path"], g) for g in panel_go_by_key.values())

        if not candidates and panel_snap.get("available"):
            evidence.append("宝塔面板未检出已登记的本机 AnqiCMS Go 项目，可通过手工补录路径与端口核验")

    instances: list[dict[str, Any]] = []
    for real_dir, panel_go in candidates:
        # When auto-discovering with a port filter, avoid connecting to unrelated instances' DBs
        # if config.json / panel port differs, handled cleanly inside _reconcile_single_instance.
        inst_port_filter = validated_port if path is not None else None
        inst, inst_ev = _reconcile_single_instance(
            real_dir=real_dir,
            panel_go_site=panel_go,
            requested_port=inst_port_filter,
            panel_snap=panel_snap,
            explicit_allowed=(allowed_roots is not None),
            allowed_roots=eff_allowed_roots,
            backup_roots=eff_backup_roots,
            machine_seed=seed,
            public_mod=bt_public,
            redactor=redactor,
            mysql_connect_fn=mysql_connect,
            probe_fn=probe_runtime,
        )
        evidence.extend(inst_ev)
        if inst is not None:
            if path is None and validated_port is not None and inst["port"] != validated_port:
                continue
            instances.append(inst)

    if path is None and validated_port is not None and not instances:
        evidence.append(f"未发现监听或配置端口为 :{validated_port} 的本机 AnqiCMS 实例")

    # Cross-instance resource conflict detection (same port, same DB, same root, or same domain across instances).
    if len(instances) > 1:
        port_map: dict[int, list[dict[str, Any]]] = {}
        cross_db_map: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        cross_root_map: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        cross_domain_map: dict[str, list[tuple[str, dict[str, Any]]]] = {}

        for inst in instances:
            port_map.setdefault(inst["port"], []).append(inst)
            for s in inst["sites"]:
                if s["db"]:
                    cross_db_map.setdefault(s["db"].lower(), []).append((inst["name"], s))
                if s["root"]:
                    cross_root_map.setdefault(_canon_key(s["root"]), []).append((inst["name"], s))
                if s["domain"] and not _is_local_host(s["domain"]):
                    cross_domain_map.setdefault(_canonical_host_key(s["domain"]), []).append(
                        (inst["name"], s)
                    )

        for p_num, p_insts in port_map.items():
            if len(p_insts) > 1:
                names = ", ".join(i["name"] for i in p_insts)
                evidence.append(f"检测到本机多个 AnqiCMS 实例 ({names}) 配置了相同端口 :{p_num}")

        for db_low, entries in cross_db_map.items():
            inst_names = {iname for iname, _ in entries}
            if len(inst_names) > 1:
                desc = ", ".join(f"{iname}#{s['id']}" for iname, s in entries)
                evidence.append(f"检测到跨实例共用数据库 {db_low} ({desc})")
                for _, s in entries:
                    s["protected"] = True
                    s["shared_db"] = True
                    s["checks"][0] = "bad"
                    s["checks"][1] = "bad"
                    msg = f"跨 AnqiCMS 实例共用数据库 ({desc})"
                    if msg not in s["issues"]:
                        s["issues"].append(msg)
                    if msg not in s["protect_reasons"]:
                        s["protect_reasons"].append(msg)

        for _, entries in cross_root_map.items():
            inst_names = {iname for iname, _ in entries}
            if len(inst_names) > 1:
                desc = ", ".join(f"{iname}#{s['id']}" for iname, s in entries)
                for _, s in entries:
                    s["protected"] = True
                    s["shared_root"] = True
                    s["checks"][3] = "bad"
                    msg = f"跨 AnqiCMS 实例共用站点目录 ({desc})"
                    if msg not in s["issues"]:
                        s["issues"].append(msg)
                    if msg not in s["protect_reasons"]:
                        s["protect_reasons"].append(msg)

        for _, entries in cross_domain_map.items():
            inst_names = {iname for iname, _ in entries}
            if len(inst_names) > 1:
                desc = ", ".join(f"{iname}#{s['id']}" for iname, s in entries)
                for _, s in entries:
                    s["protected"] = True
                    s["checks"][2] = "bad"
                    msg = f"跨 AnqiCMS 实例绑定相同规范域名 ({desc})"
                    if msg not in s["issues"]:
                        s["issues"].append(msg)
                    if msg not in s["protect_reasons"]:
                        s["protect_reasons"].append(msg)

    instances.sort(key=lambda item: (int(item["port"]), str(item["name"]), str(item["id"])))
    dedup_evidence = list(dict.fromkeys(redactor.sanitize(e) for e in evidence if e and str(e).strip()))

    result = {
        "instances": instances,
        "evidence": dedup_evidence,
    }
    return redactor.sanitize_result(result)
