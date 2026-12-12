"""Safe directory scanning, restricted archiving, safe extraction, and resumable chunked transfer.

Python 3.9+ standard library only. Designed for bt-AnqiDock site migration with
strict fail-closed defaults, path/link containment, quota enforcement, rate
limiting, replay/generation/truncation defense, and thread/process concurrency safety.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import os
import posixpath
import re
import shutil
import stat
import tarfile
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, Optional, Union

if os.name == "nt":
    import msvcrt
else:
    import fcntl


# ---------------------------------------------------------------------------
# Exceptions (all subclasses of ValueError for uniform fail-closed handling)
# ---------------------------------------------------------------------------


class TransferError(ValueError):
    """Base error for all transfer, scan, pack, unpack, and receive failures."""


class TransferSecurityError(TransferError):
    """Raised on path traversal, symlink/hardlink/device abuse, or unsafe target."""


class TransferIntegrityError(TransferError):
    """Raised on SHA-256 mismatch, truncated payload, or corrupted archive."""


class TransferQuotaError(TransferError):
    """Raised when byte quota, max_bytes, or file count limits are exceeded."""


class TransferReplayError(TransferError):
    """Raised on replayed chunk index or post-completion replay."""


class TransferGenerationError(TransferError):
    """Raised on cross-generation conflict or immutable snapshot metadata mismatch."""


class TransferRateLimitError(TransferError):
    """Raised when a non-blocking rate limiter rejects an operation."""


# ---------------------------------------------------------------------------
# Constants & Whitelist / Exclusion Policies
# ---------------------------------------------------------------------------

_IO_CHUNK_SIZE = 64 * 1024
_DEFAULT_MAX_FILES = 50_000
_DEFAULT_MAX_CHUNK_BYTES = 64 * 1024 * 1024
_MAX_CHUNKS_PER_TRANSFER = 1_000_000

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_GENERATION_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")

# Allowed top-level directories under a site root_path
ALLOWED_TOP_DIRS = frozenset({"template", "public"})

# Forced-excluded directory names (at root or nested inside allowed directories)
EXCLUDED_DIR_NAMES = frozenset({"cache", "logs"})

# Forced-excluded exact filenames (lowercase)
EXCLUDED_EXACT_FILES = frozenset({".user.ini"})

# Forced-excluded archive/dump suffixes
EXCLUDED_ARCHIVE_SUFFIXES = (
    ".zip",
    ".rar",
    ".7z",
    ".tgz",
    ".tbz2",
    ".txz",
)

# Root-level public static files explicitly allowed by whitelist
ALLOWED_ROOT_STATIC_EXACT = frozenset(
    {
        "robots.txt",
        "sitemap.xml",
        "sitemap_index.xml",
        "sitemap.txt",
        "favicon.ico",
        "favicon.png",
        "favicon.svg",
        "apple-touch-icon.png",
        "manifest.json",
        "site.webmanifest",
        "browserconfig.xml",
        "ads.txt",
        "app-ads.txt",
        "humans.txt",
        "security.txt",
        "llms.txt",
        "bingsiteauth.xml",
        "sogousiteverification.txt",
        "shenma-site-verification.txt",
        "bytedance-verification.html",
    }
)

ALLOWED_ROOT_STATIC_PATTERNS = (
    re.compile(r"^sitemap[-_a-z0-9]*\.(?:xml|txt)$", re.IGNORECASE),
    re.compile(r"^baidu_verify_[a-z0-9._-]+\.(?:html|txt)$", re.IGNORECASE),
    re.compile(r"^google[0-9a-f]{8,64}\.html$", re.IGNORECASE),
    re.compile(r"^360_verify_[a-z0-9._-]+\.(?:html|txt)$", re.IGNORECASE),
    re.compile(r"^toutiao_verify_[a-z0-9._-]+\.(?:html|txt)$", re.IGNORECASE),
    re.compile(r"^yandex_[0-9a-f]{8,64}\.html$", re.IGNORECASE),
    re.compile(r"^mp_verify_[a-z0-9._-]+\.txt$", re.IGNORECASE),
    re.compile(r"^[a-z0-9._-]+_verify_[a-z0-9._-]+\.(?:html|txt)$", re.IGNORECASE),
    re.compile(r"^[a-z0-9._-]*site[-_]?verification[a-z0-9._-]*\.(?:html|txt|xml)$", re.IGNORECASE),
)

_PathLike = Union[str, os.PathLike]


# ---------------------------------------------------------------------------
# Internal Thread / Process Locking & Rate Limiter Registry
# ---------------------------------------------------------------------------

_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, threading.Lock] = {}

_RATE_LIMITERS_GUARD = threading.Lock()
_RATE_LIMITERS: dict[tuple[str, int], "RateLimiter"] = {}


def _get_thread_lock(key: str) -> threading.Lock:
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _THREAD_LOCKS[key] = lock
        return lock


@contextmanager
def _stage_lock(stage_dir: Path) -> Iterator[None]:
    """Acquire both an in-process thread lock and an OS file lock for stage_dir."""
    lock_key = os.path.normcase(os.path.abspath(str(stage_dir)))
    tlock = _get_thread_lock(lock_key)
    lock_file_path = stage_dir / ".lock"

    with tlock:
        if stage_dir.resolve() != stage_dir.absolute() or lock_file_path.is_symlink():
            raise TransferSecurityError("unsafe staging directory or lock")
        stage_dir.mkdir(parents=True, exist_ok=True)
        if (stage_dir / "chunks").is_symlink():
            raise TransferSecurityError("staging chunks must be private")
        _safe_chmod(stage_dir, 0o700)
        fd = os.open(
            str(lock_file_path),
            os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise TransferSecurityError("lock must be a private regular file")
            _safe_chmod(lock_file_path, 0o600)
            if os.name == "nt":
                # Ensure at least 1 byte exists for msvcrt byte-range locking.
                os.lseek(fd, 0, os.SEEK_END)
                if os.lseek(fd, 0, os.SEEK_CUR) == 0:
                    os.write(fd, b"\x00")
                os.lseek(fd, 0, os.SEEK_SET)
                while True:
                    try:
                        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                        break
                    except OSError as exc:
                        if exc.errno in (errno.EACCES, errno.EDEADLK):
                            time.sleep(0.01)
                            continue
                        raise
            else:
                fcntl.flock(fd, fcntl.LOCK_EX)

            try:
                yield
            finally:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    try:
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    except OSError:
                        pass
                else:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
        finally:
            os.close(fd)


class RateLimiter:
    """Thread-safe token-bucket rate limiter measured in bytes per second."""

    def __init__(
        self,
        bytes_per_second: float,
        *,
        burst_bytes: Optional[int] = None,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        if isinstance(bytes_per_second, bool) or bytes_per_second <= 0:
            raise TransferError("bytes_per_second must be a positive number")
        self._rate = float(bytes_per_second)
        default_burst = max(1, int(self._rate))
        if burst_bytes is not None:
            if isinstance(burst_bytes, bool) or burst_bytes <= 0:
                raise TransferError("burst_bytes must be a positive integer")
            self._capacity = float(burst_bytes)
        else:
            self._capacity = float(default_burst)
        self._clock = clock
        self._sleeper = sleeper
        self._tokens = self._capacity
        self._last_refill = self._clock()
        self._lock = threading.Lock()

    @property
    def bytes_per_second(self) -> float:
        return self._rate

    @property
    def capacity(self) -> float:
        return self._capacity

    def acquire(self, num_bytes: int, *, block: bool = True) -> float:
        """Consume tokens for num_bytes. Returns total seconds waited."""
        if isinstance(num_bytes, bool) or num_bytes < 0:
            raise TransferError("num_bytes must be a non-negative integer")
        if num_bytes == 0:
            return 0.0

        waited = 0.0
        remaining = float(num_bytes)

        while remaining > 0.0:
            with self._lock:
                now = self._clock()
                elapsed = max(0.0, now - self._last_refill)
                if elapsed > 0.0:
                    self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
                    self._last_refill = now

                if not block:
                    if remaining > self._tokens:
                        raise TransferRateLimitError(
                            f"rate limit exceeded: need {int(remaining)} bytes, "
                            f"available {int(self._tokens)} bytes at {self._rate:.0f} B/s"
                        )
                    self._tokens -= remaining
                    return waited

                if self._tokens >= remaining:
                    self._tokens -= remaining
                    return waited

                if self._tokens > 0.0:
                    remaining -= self._tokens
                    self._tokens = 0.0

                # Wait only for what fits in capacity (or the remainder) so large
                # chunks larger than burst_bytes pace smoothly without deadlocking.
                needed_now = min(remaining, self._capacity)
                wait_seconds = needed_now / self._rate

            self._sleeper(wait_seconds)
            waited += wait_seconds

        return waited


def _get_or_create_rate_limiter(stage_dir: Path, rate_limit_bps: int) -> RateLimiter:
    if isinstance(rate_limit_bps, bool) or not isinstance(rate_limit_bps, int) or rate_limit_bps <= 0:
        raise TransferError("rate_limit_bps must be a positive integer")
    key = (os.path.normcase(os.path.abspath(str(stage_dir))), rate_limit_bps)
    with _RATE_LIMITERS_GUARD:
        limiter = _RATE_LIMITERS.get(key)
        if limiter is None:
            limiter = RateLimiter(rate_limit_bps)
            _RATE_LIMITERS[key] = limiter
        return limiter


# ---------------------------------------------------------------------------
# General Helpers
# ---------------------------------------------------------------------------


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: _PathLike) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        while True:
            buf = fp.read(_IO_CHUNK_SIZE)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def _validate_sha256(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise TransferIntegrityError(f"invalid {label}: expected 64 hex characters")
    return value.lower()


def _validate_non_negative_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise TransferError(f"{label} must be a non-negative integer")
    return value


def _safe_chmod(path: Path, mode: int) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def _is_filesystem_root(path: Path) -> bool:
    resolved = Path(os.path.abspath(str(path)))
    return resolved == resolved.parent


def _validate_site_root(root: _PathLike) -> tuple[Path, str]:
    root_path = Path(root)
    if not str(root_path).strip():
        raise TransferSecurityError("site root path is empty")
    if os.path.islink(root_path):
        raise TransferSecurityError(f"site root must not be a symlink: {root_path}")
    if not root_path.exists():
        raise TransferSecurityError(f"site root does not exist: {root_path}")
    if not root_path.is_dir():
        raise TransferSecurityError(f"site root is not a directory: {root_path}")
    if _is_filesystem_root(root_path):
        raise TransferSecurityError(f"refusing to operate on filesystem root: {root_path}")
    real_root = os.path.realpath(str(root_path))
    if (
        Path(real_root) != root_path.absolute()
        or os.path.ismount(real_root)
        or Path(real_root) == Path("/www/wwwroot")
    ):
        raise TransferSecurityError("site must have a dedicated local directory")
    if _is_filesystem_root(Path(real_root)):
        raise TransferSecurityError(f"refusing to operate on filesystem root: {real_root}")
    return root_path, real_root


def _is_excluded_filename(name: str) -> bool:
    lower = name.lower()
    if lower in EXCLUDED_EXACT_FILES:
        return True
    if lower.endswith(".log") or ".log." in lower:
        return True
    if lower.endswith(EXCLUDED_ARCHIVE_SUFFIXES):
        return True
    if ".tar" in lower or ".sql" in lower:
        return True
    return False


def _is_archive_filename(name: str) -> bool:
    lower = name.lower()
    if lower.endswith(EXCLUDED_ARCHIVE_SUFFIXES):
        return True
    if lower.endswith(".tar") or ".tar." in lower:
        return True
    return False


def _is_allowed_root_static_file(name: str) -> bool:
    lower = name.lower()
    if lower in ALLOWED_ROOT_STATIC_EXACT:
        return True
    return any(pattern.match(name) for pattern in ALLOWED_ROOT_STATIC_PATTERNS)


def _open_regular_nofollow(file_path: str, real_root: str) -> tuple[int, os.stat_result]:
    """Open a regular file safely without following symlinks and verify root containment."""
    st_pre = os.lstat(file_path)
    if stat.S_ISLNK(st_pre.st_mode):
        raise TransferSecurityError(f"refusing symlink: {file_path}")
    if not stat.S_ISREG(st_pre.st_mode):
        raise TransferSecurityError(f"refusing non-regular file: {file_path}")
    if st_pre.st_nlink > 1:
        raise TransferSecurityError(f"refusing hardlinked file: {file_path}")

    real_file = os.path.realpath(file_path)
    if os.path.commonpath([real_root, real_file]) != real_root or real_file == real_root:
        raise TransferSecurityError(f"file escapes root boundary: {file_path}")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(file_path, flags)
    try:
        st_fd = os.fstat(fd)
        if not stat.S_ISREG(st_fd.st_mode):
            raise TransferSecurityError(f"opened descriptor is not a regular file: {file_path}")
        if st_fd.st_nlink > 1:
            raise TransferSecurityError(f"opened descriptor is hardlinked: {file_path}")
        return fd, st_fd
    except Exception:
        os.close(fd)
        raise


def _hash_fd(fd: int, expected_size: Optional[int] = None) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(fd, _IO_CHUNK_SIZE)
        if not chunk:
            break
        h.update(chunk)
        total += len(chunk)
    if expected_size is not None and total != expected_size:
        raise TransferIntegrityError(
            f"file size changed during read: expected {expected_size}, read {total}"
        )
    return h.hexdigest(), total


def has_extra_data(dir_path: str) -> bool:
    """Only the local CMS statistics directory is routine under data/."""
    with os.scandir(dir_path) as it:
        for entry in it:
            if (entry.name == "statistic" and entry.is_dir(follow_symlinks=False)
                    and not entry.is_symlink() and not os.path.ismount(entry.path)):
                continue
            return True
    return False


# ---------------------------------------------------------------------------
# 1. Safe Directory Scan
# ---------------------------------------------------------------------------


def scan(root: _PathLike) -> dict[str, Any]:
    """Safely scan an AnqiCMS site directory without following symlinks.

    Returns a dict strictly containing:
      - bytes: int (total size of included whitelisted regular files)
      - excluded: list[str] (sorted POSIX relative paths of forced-excluded items)
      - exceptions: list[str] (sorted POSIX relative paths of exceptions: non-empty data/,
        unexpected dirs/files, symlinks, hardlinks, special files, unreadable entries)
      - manifest: dict[str, str] (sorted POSIX relative path -> SHA-256 hex digest)
    Plus additional diagnostic fields:
      - exception_reasons: dict[str, str]
      - public_excluded_archives: list[str]
      - file_count: int
    """
    root_path, real_root = _validate_site_root(root)

    manifest: dict[str, str] = {}
    excluded: set[str] = set()
    exceptions: dict[str, str] = {}
    public_excluded_archives: set[str] = set()
    total_bytes = 0

    def walk_allowed_dir(fs_dir: str, rel_prefix: str) -> None:
        nonlocal total_bytes
        try:
            entries = sorted(os.scandir(fs_dir), key=lambda e: e.name)
        except OSError as exc:
            exceptions[rel_prefix] = f"unreadable:{exc.errno or 'oserror'}"
            return

        for entry in entries:
            name = entry.name
            rel_posix = f"{rel_prefix}/{name}"
            full_path = entry.path

            try:
                st = os.lstat(full_path)
            except OSError as exc:
                exceptions[rel_posix] = f"unreadable:{exc.errno or 'oserror'}"
                continue

            mode = st.st_mode
            if stat.S_ISLNK(mode):
                exceptions[rel_posix] = "symlink"
                continue

            if stat.S_ISDIR(mode):
                if os.path.ismount(full_path):
                    exceptions[rel_posix] = "mount"
                    continue
                if name.lower() in EXCLUDED_DIR_NAMES:
                    excluded.add(rel_posix)
                    continue
                real_sub = os.path.realpath(full_path)
                if os.path.commonpath([real_root, real_sub]) != real_root:
                    exceptions[rel_posix] = "outside_root"
                    continue
                walk_allowed_dir(full_path, rel_posix)
                continue

            if not stat.S_ISREG(mode):
                exceptions[rel_posix] = "special_file"
                continue

            if _is_excluded_filename(name):
                excluded.add(rel_posix)
                if rel_prefix == "public" or rel_prefix.startswith("public/"):
                    if _is_archive_filename(name):
                        public_excluded_archives.add(rel_posix)
                continue

            if st.st_nlink > 1:
                exceptions[rel_posix] = "hardlink"
                continue

            try:
                fd, st_fd = _open_regular_nofollow(full_path, real_root)
                try:
                    digest, size = _hash_fd(fd, expected_size=st_fd.st_size)
                finally:
                    os.close(fd)
            except TransferSecurityError:
                exceptions[rel_posix] = "security_rejected"
                continue
            except OSError as exc:
                exceptions[rel_posix] = f"unreadable:{exc.errno or 'oserror'}"
                continue

            manifest[rel_posix] = digest
            total_bytes += size

    try:
        top_entries = sorted(os.scandir(str(root_path)), key=lambda e: e.name)
    except OSError as exc:
        raise TransferSecurityError(f"cannot read site root {root_path}: {exc}") from exc

    for entry in top_entries:
        name = entry.name
        full_path = entry.path
        try:
            st = os.lstat(full_path)
        except OSError as exc:
            exceptions[name] = f"unreadable:{exc.errno or 'oserror'}"
            continue

        mode = st.st_mode
        if stat.S_ISLNK(mode):
            exceptions[name] = "symlink"
            continue

        if stat.S_ISDIR(mode):
            if os.path.ismount(full_path):
                exceptions[name] = "mount"
                continue
            lower = name.lower()
            if lower in EXCLUDED_DIR_NAMES or name in {".well-known", "proxy_cache_dir"}:
                excluded.add(name)
                continue
            if name in ALLOWED_TOP_DIRS:
                real_sub = os.path.realpath(full_path)
                if os.path.commonpath([real_root, real_sub]) != real_root:
                    exceptions[name] = "outside_root"
                    continue
                walk_allowed_dir(full_path, name)
                continue
            if lower == "data":
                try:
                    if has_extra_data(full_path):
                        exceptions[name] = "non_empty_data"
                    else:
                        excluded.add(name)
                except OSError as exc:
                    exceptions[name] = f"unreadable:{exc.errno or 'oserror'}"
                continue
            exceptions[name] = "unexpected_dir"
            continue

        if not stat.S_ISREG(mode):
            exceptions[name] = "special_file"
            continue

        if _is_excluded_filename(name):
            excluded.add(name)
            continue

        if not _is_allowed_root_static_file(name):
            exceptions[name] = "unexpected_root_file"
            continue

        if st.st_nlink > 1:
            exceptions[name] = "hardlink"
            continue

        try:
            fd, st_fd = _open_regular_nofollow(full_path, real_root)
            try:
                digest, size = _hash_fd(fd, expected_size=st_fd.st_size)
            finally:
                os.close(fd)
        except TransferSecurityError:
            exceptions[name] = "security_rejected"
            continue
        except OSError as exc:
            exceptions[name] = f"unreadable:{exc.errno or 'oserror'}"
            continue

        manifest[name] = digest
        total_bytes += size

    sorted_manifest = dict(sorted(manifest.items()))
    sorted_excluded = sorted(excluded)
    sorted_exceptions = sorted(exceptions.keys())
    sorted_reasons = {k: exceptions[k] for k in sorted_exceptions}

    return {
        "bytes": total_bytes,
        "excluded": sorted_excluded,
        "exceptions": sorted_exceptions,
        "manifest": sorted_manifest,
        "exception_reasons": sorted_reasons,
        "public_excluded_archives": sorted(public_excluded_archives),
        "file_count": len(sorted_manifest),
    }


# ---------------------------------------------------------------------------
# 2. Restricted Pack
# ---------------------------------------------------------------------------


def pack(root: _PathLike, archive: _PathLike) -> dict[str, Any]:
    """Pack ONLY whitelisted regular files under root into a deterministic tar.gz archive.

    Never includes symlinks, hardlinks, device files, excluded directories/files,
    or unexpected directories/files. Writes atomically via a private temp file.
    """
    root_path, real_root = _validate_site_root(root)
    archive_path = Path(archive)
    if os.path.islink(archive_path):
        raise TransferSecurityError(f"archive destination must not be a symlink: {archive_path}")
    if archive_path.exists() and archive_path.is_dir():
        raise TransferSecurityError(f"archive destination is a directory: {archive_path}")

    scan_result = scan(root_path)
    manifest: dict[str, str] = scan_result["manifest"]

    archive_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_fd, tmp_name = tempfile.mkstemp(
        prefix=f".{archive_path.name}.",
        suffix=".tmp",
        dir=str(archive_path.parent),
    )
    os.close(tmp_fd)
    tmp_path = Path(tmp_name)
    _safe_chmod(tmp_path, 0o600)

    packed_bytes = 0
    try:
        with open(tmp_path, "wb") as raw_fp:
            with tarfile.open(
                fileobj=raw_fp,
                mode="w:gz",
                format=tarfile.PAX_FORMAT,
            ) as tf:
                for rel_posix, expected_sha in manifest.items():
                    parts = rel_posix.split("/")
                    src_path = os.path.join(str(root_path), *parts)
                    fd, st_fd = _open_regular_nofollow(src_path, real_root)
                    try:
                        # Stream from the safely opened descriptor while verifying SHA-256
                        # matches scan() to defend against TOCTOU modification.
                        h = hashlib.sha256()
                        read_size = 0
                        with tempfile.SpooledTemporaryFile(max_size=2 * 1024 * 1024) as spool:
                            while True:
                                chunk = os.read(fd, _IO_CHUNK_SIZE)
                                if not chunk:
                                    break
                                h.update(chunk)
                                spool.write(chunk)
                                read_size += len(chunk)

                            if read_size != st_fd.st_size:
                                raise TransferIntegrityError(f"file changed during pack: {rel_posix}")
                            actual_sha = h.hexdigest()
                            if not hmac.compare_digest(actual_sha, expected_sha):
                                raise TransferIntegrityError(
                                    f"file content changed between scan and pack: {rel_posix}"
                                )

                            spool.seek(0)
                            info = tarfile.TarInfo(name=rel_posix)
                            info.type = tarfile.REGTYPE
                            info.size = read_size
                            info.mode = 0o644
                            info.uid = 0
                            info.gid = 0
                            info.uname = ""
                            info.gname = ""
                            info.mtime = int(st_fd.st_mtime)
                            tf.addfile(info, fileobj=spool)
                            packed_bytes += read_size
                    finally:
                        os.close(fd)
            raw_fp.flush()
            os.fsync(raw_fp.fileno())

        archive_sha = sha256_file(tmp_path)
        archive_size = tmp_path.stat().st_size
        os.replace(str(tmp_path), str(archive_path))
        _safe_chmod(archive_path, 0o600)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return {
        "archive": str(archive_path),
        "archive_sha256": archive_sha,
        "archive_bytes": archive_size,
        "bytes": packed_bytes,
        "file_count": len(manifest),
        "manifest": manifest,
        "excluded": scan_result["excluded"],
        "exceptions": scan_result["exceptions"],
    }


# ---------------------------------------------------------------------------
# 3. Safe Unpack (Staging + Strict Validation + Atomic Publish)
# ---------------------------------------------------------------------------


def _normalize_tar_member_path(raw_name: str, is_dir: bool) -> Optional[str]:
    """Validate and normalize a tar member path; reject any traversal or unsafe syntax."""
    if not isinstance(raw_name, str) or not raw_name:
        raise TransferSecurityError("archive contains empty member name")
    if "\x00" in raw_name or "\r" in raw_name or "\n" in raw_name:
        raise TransferSecurityError(f"archive member contains control characters: {raw_name!r}")
    if "\\" in raw_name:
        raise TransferSecurityError(f"archive member contains backslash: {raw_name!r}")
    if raw_name.startswith("/"):
        raise TransferSecurityError(f"archive member uses absolute path: {raw_name!r}")
    if _WIN_DRIVE_RE.match(raw_name):
        raise TransferSecurityError(f"archive member contains drive prefix: {raw_name!r}")

    raw_parts = raw_name.split("/")
    clean_parts: list[str] = []
    for part in raw_parts:
        if part == "" or part == ".":
            continue
        if part == "..":
            raise TransferSecurityError(f"archive member attempts path traversal: {raw_name!r}")
        if _WIN_DRIVE_RE.match(part):
            raise TransferSecurityError(f"archive member contains drive component: {raw_name!r}")
        clean_parts.append(part)

    if not clean_parts:
        if is_dir:
            return None
        raise TransferSecurityError(f"archive file member resolves to root: {raw_name!r}")

    normalized = posixpath.join(*clean_parts)
    if normalized.startswith("/") or normalized == ".." or normalized.startswith("../"):
        raise TransferSecurityError(f"archive member path invalid after normalization: {raw_name!r}")
    return normalized


def _write_all(fd, data):
    remaining = memoryview(data)
    while remaining:
        written = os.write(fd, remaining)
        if written <= 0:
            raise TransferIntegrityError("short file write")
        remaining = remaining[written:]


def unpack(
    archive: _PathLike,
    dest: _PathLike,
    max_bytes: int,
    *,
    expected_sha256: Optional[str] = None,
    max_files: int = _DEFAULT_MAX_FILES,
) -> dict[str, Any]:
    """Safely extract a tar/tar.gz archive into dest via private staging and atomic publish.

    Rejects:
      - absolute paths, `..` traversal, backslashes, drive prefixes, control characters
      - symlinks, hardlinks, device nodes, FIFOs, and any non-regular/non-dir entry
      - duplicate member paths
      - archives whose uncompressed size exceeds max_bytes (both header and actual stream)
      - archives exceeding max_files entries
      - symlink dest or filesystem root dest

    On any failure, staging is cleaned up and dest remains untouched.
    """
    limit_bytes = _validate_non_negative_int(max_bytes, "max_bytes")
    limit_files = _validate_non_negative_int(max_files, "max_files")

    archive_path = Path(archive)
    if os.path.islink(archive_path):
        raise TransferSecurityError(f"archive must not be a symlink: {archive_path}")
    if not archive_path.is_file():
        raise TransferIntegrityError(f"archive does not exist or is not a file: {archive_path}")

    if expected_sha256 is not None:
        expected_norm = _validate_sha256(expected_sha256, "expected_sha256")
        actual_archive_sha = sha256_file(archive_path)
        if not hmac.compare_digest(actual_archive_sha, expected_norm):
            raise TransferIntegrityError("archive SHA-256 mismatch")

    dest_path = Path(dest)
    if not str(dest_path).strip():
        raise TransferSecurityError("destination path is empty")
    if os.path.islink(dest_path):
        raise TransferSecurityError(f"destination must not be a symlink: {dest_path}")
    if _is_filesystem_root(dest_path):
        raise TransferSecurityError(f"refusing to unpack into filesystem root: {dest_path}")
    if dest_path.exists() and (not dest_path.is_dir() or any(dest_path.iterdir())):
        raise TransferSecurityError("unpack requires a fresh generation")
    if dest_path.resolve() != dest_path.absolute():
        raise TransferSecurityError("destination has a link or traversal component")

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    staging_dir = Path(tempfile.mkdtemp(prefix=f".{dest_path.name}.unpack-", dir=str(dest_path.parent)))
    _safe_chmod(staging_dir, 0o700)
    staging_real = os.path.realpath(str(staging_dir))

    manifest: dict[str, str] = {}
    seen_files: set[str] = set()
    total_extracted = 0
    member_count = 0

    try:
        try:
            tf = tarfile.open(str(archive_path), mode="r:*")
        except (tarfile.TarError, OSError) as exc:
            raise TransferIntegrityError(f"unable to open archive: {exc}") from exc

        with tf:
            for member in tf:
                member_count += 1
                if member_count > limit_files:
                    raise TransferQuotaError(f"archive entry count exceeds limit {limit_files}")

                if member.issym():
                    raise TransferSecurityError(f"archive contains symlink: {member.name!r}")
                if member.islnk():
                    raise TransferSecurityError(f"archive contains hardlink: {member.name!r}")
                if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                    raise TransferSecurityError(f"archive contains special device/fifo: {member.name!r}")
                if not (member.isfile() or member.isdir()):
                    raise TransferSecurityError(
                        f"archive contains unsupported entry type {member.type!r}: {member.name!r}"
                    )

                rel_posix = _normalize_tar_member_path(member.name, is_dir=member.isdir())
                if rel_posix is None:
                    continue

                parts = rel_posix.split("/")
                if (
                    any(
                        ":" in p
                        or p.endswith((".", " "))
                        or any(ord(c) < 32 for c in p)
                        or p.lower() in EXCLUDED_DIR_NAMES
                        for p in parts
                    )
                    or _is_excluded_filename(parts[-1])
                    or (
                        parts[0] not in ALLOWED_TOP_DIRS
                        and (
                            len(parts) != 1 or member.isdir() or not _is_allowed_root_static_file(parts[0])
                        )
                    )
                    or (len(parts) == 1 and parts[0] in ALLOWED_TOP_DIRS and member.isfile())
                ):
                    raise TransferSecurityError("entry outside public file allowlist")
                target_path = Path(staging_dir, *parts)

                # Verify no existing parent inside staging is a symlink or regular file
                walk_cur = staging_dir
                for parent_part in parts[:-1]:
                    walk_cur = walk_cur / parent_part
                    if os.path.islink(walk_cur):
                        raise TransferSecurityError(f"symlink encountered in staging path: {rel_posix}")
                    if walk_cur.exists() and not walk_cur.is_dir():
                        raise TransferSecurityError(
                            f"file/directory collision in archive at {parent_part!r}"
                        )
                    if not walk_cur.exists():
                        walk_cur.mkdir(mode=0o755)
                        _safe_chmod(walk_cur, 0o755)

                target_real = os.path.realpath(str(target_path))
                if (
                    os.path.commonpath([staging_real, target_real]) != staging_real
                    or target_real == staging_real
                ):
                    raise TransferSecurityError(f"member escapes staging boundary: {member.name!r}")

                if member.isdir():
                    if os.path.islink(target_path):
                        raise TransferSecurityError(f"symlink collision at directory: {rel_posix}")
                    if target_path.exists() and not target_path.is_dir():
                        raise TransferSecurityError(f"file/directory collision at: {rel_posix}")
                    target_path.mkdir(mode=0o755, exist_ok=True)
                    _safe_chmod(target_path, 0o755)
                    continue

                # Regular file
                if rel_posix in seen_files:
                    raise TransferSecurityError(f"duplicate file member in archive: {rel_posix}")
                seen_files.add(rel_posix)

                if target_path.exists():
                    raise TransferSecurityError(f"path collision in archive at: {rel_posix}")

                if member.size < 0:
                    raise TransferIntegrityError(f"negative member size for {rel_posix}")
                if total_extracted + member.size > limit_bytes:
                    raise TransferQuotaError(f"unpacked size exceeds max_bytes ({limit_bytes})")

                extracted_stream = tf.extractfile(member)
                if extracted_stream is None:
                    raise TransferIntegrityError(f"cannot read member payload: {rel_posix}")

                h = hashlib.sha256()
                actual_member_bytes = 0
                with extracted_stream:
                    fd = os.open(
                        str(target_path),
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                        0o644,
                    )
                    try:
                        while True:
                            buf = extracted_stream.read(_IO_CHUNK_SIZE)
                            if not buf:
                                break
                            actual_member_bytes += len(buf)
                            total_extracted += len(buf)
                            if total_extracted > limit_bytes:
                                raise TransferQuotaError(
                                    f"unpacked stream exceeds max_bytes ({limit_bytes})"
                                )
                            h.update(buf)
                            _write_all(fd, buf)
                    finally:
                        os.close(fd)

                if actual_member_bytes != member.size:
                    raise TransferIntegrityError(
                        f"truncated archive member {rel_posix}: "
                        f"expected {member.size} bytes, got {actual_member_bytes}"
                    )

                _safe_chmod(target_path, 0o644)
                manifest[rel_posix] = h.hexdigest()

        # Publish staging_dir -> dest_path atomically with minimal permissions (0755)
        _safe_chmod(staging_dir, 0o755)
        _atomic_publish_directory(staging_dir, dest_path)
    except Exception:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise

    return {
        "dest": str(dest_path),
        "bytes": total_extracted,
        "file_count": len(manifest),
        "manifest": dict(sorted(manifest.items())),
    }


def _atomic_publish_directory(staging_dir: Path, dest_path: Path) -> None:
    """Only a private, fresh generation may receive a tree. Never replace business data."""
    if dest_path.is_symlink() or dest_path.resolve() != dest_path.absolute():
        raise TransferSecurityError("destination changed before publish")
    if dest_path.exists():
        dest_path.rmdir()  # Refuses a nonempty directory, including a concurrent writer.
    original = staging_dir.lstat()
    for attempt in range(6):
        # Windows can temporarily deny the rename while a newly created file is open.
        # Never remove another destination or make a fresh extraction on retry.
        if (
            dest_path.exists()
            or dest_path.is_symlink()
            or dest_path.resolve() != dest_path.absolute()
            or staging_dir.resolve() != staging_dir.absolute()
            or not os.path.samestat(original, staging_dir.lstat())
        ):
            raise TransferSecurityError("generation changed during publication")
        try:
            os.rename(staging_dir, dest_path)
            return
        except PermissionError as exc:
            if getattr(exc, "winerror", None) not in (5, 32, 33) or attempt == 5:
                raise
            time.sleep(0.02 * 2**attempt)


# ---------------------------------------------------------------------------
# 4. Resumable, Verified, Quota & Rate-Limited Chunk Receiver
# ---------------------------------------------------------------------------


def _default_stage_dir(dest_path: Path) -> Path:
    return dest_path.parent / f".{dest_path.name}.anqidock-stage"


def _state_file_path(stage_dir: Path) -> Path:
    return stage_dir / "state.json"


def _chunk_file_path(stage_dir: Path, index: int) -> Path:
    return stage_dir / "chunks" / f"chunk_{index:08d}.part"


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    tmp_fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    try:
        raw = json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        try:
            _write_all(tmp_fd, raw)
            os.fsync(tmp_fd)
        finally:
            os.close(tmp_fd)
        _safe_chmod(Path(tmp_name), 0o600)
        os.replace(tmp_name, str(path))
        _safe_chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _load_state(stage_dir: Path) -> Optional[dict[str, Any]]:
    sf = _state_file_path(stage_dir)
    if not sf.exists():
        return None
    if os.path.islink(sf):
        raise TransferSecurityError(f"receive state file is a symlink: {sf}")
    try:
        with open(sf, "rb") as fp:
            data = json.loads(fp.read().decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise TransferIntegrityError(f"corrupted receive state file: {exc}") from exc
    if not isinstance(data, dict):
        raise TransferIntegrityError("corrupted receive state structure")
    return data


def _write_bytes_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    _safe_chmod(path.parent, 0o700)
    tmp_fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    try:
        try:
            _write_all(tmp_fd, data)
            os.fsync(tmp_fd)
        finally:
            os.close(tmp_fd)
        _safe_chmod(Path(tmp_name), 0o600)
        os.replace(tmp_name, str(path))
        _safe_chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _staged_chunks_disk_usage(stage_dir: Path) -> int:
    chunks_dir = stage_dir / "chunks"
    if not chunks_dir.exists():
        return 0
    total = 0
    with os.scandir(str(chunks_dir)) as entries:
        for entry in entries:
            # DirEntry.stat() does not supply a reliable link count on Windows.
            info = os.lstat(entry.path)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise TransferSecurityError("non-private staged chunk")
            total += info.st_size
    return total


def receive(
    dest: _PathLike,
    generation: str,
    index: int,
    data: bytes,
    chunk_sha256: str,
    total_bytes: int,
    full_sha256: str,
    quota: int,
    *,
    rate_limiter: Optional[RateLimiter] = None,
    rate_limit_bps: Optional[int] = None,
    max_chunk_bytes: int = _DEFAULT_MAX_CHUNK_BYTES,
    state_dir: Optional[_PathLike] = None,
) -> bool:
    """Receive, verify, persist, and reassemble a single chunk of an immutable snapshot.

    Parameters
    ----------
    dest:
        Private final file path where the completed file is atomically published.
    generation:
        Immutable snapshot generation identifier.
    index:
        0-based chunk index. Duplicate indices are rejected (replay defense).
    data:
        Raw chunk bytes.
    chunk_sha256:
        Expected SHA-256 hex digest of `data`.
    total_bytes:
        Expected total byte length of the complete reassembled file.
    full_sha256:
        Expected SHA-256 hex digest of the complete reassembled file.
    quota:
        Maximum allowed bytes for this transfer.

    Returns
    -------
    bool:
        False while transfer is still in progress; True ONLY when all chunks 0..N-1
        are received, verified against both per-chunk and full SHA-256, and atomically
        published to `dest`.
    """
    dest_path = Path(dest)
    if not str(dest_path).strip():
        raise TransferSecurityError("dest path is empty")
    if os.path.islink(dest_path) or dest_path.resolve() != dest_path.absolute():
        raise TransferSecurityError("destination must be a private local path")
    if _is_filesystem_root(dest_path):
        raise TransferSecurityError(f"refusing filesystem root as dest: {dest_path}")
    if dest_path.exists() and dest_path.is_dir():
        raise TransferSecurityError(f"dest must be a file path, not a directory: {dest_path}")

    if not isinstance(generation, str) or not _GENERATION_RE.match(generation):
        raise TransferGenerationError("invalid generation identifier")

    idx = _validate_non_negative_int(index, "index")
    tot = _validate_non_negative_int(total_bytes, "total_bytes")
    qta = _validate_non_negative_int(quota, "quota")
    max_chunk = _validate_non_negative_int(max_chunk_bytes, "max_chunk_bytes")
    if max_chunk == 0:
        raise TransferError("max_chunk_bytes must be positive")

    if isinstance(data, (bytearray, memoryview)):
        payload = bytes(data)
    elif isinstance(data, bytes):
        payload = data
    else:
        raise TransferError("data must be bytes")

    expected_chunk_sha = _validate_sha256(chunk_sha256, "chunk_sha256")
    expected_full_sha = _validate_sha256(full_sha256, "full_sha256")

    # Quota and chunk-size checks before touching disk
    if tot > qta:
        raise TransferQuotaError(f"total_bytes ({tot}) exceeds quota ({qta})")
    if len(payload) > qta:
        raise TransferQuotaError(f"chunk size ({len(payload)}) exceeds quota ({qta})")
    if len(payload) > max_chunk:
        raise TransferQuotaError(f"chunk size ({len(payload)}) exceeds max_chunk_bytes ({max_chunk})")
    if len(payload) > tot:
        raise TransferIntegrityError(f"chunk size ({len(payload)}) exceeds total_bytes ({tot})")

    if tot == 0:
        if idx != 0 or len(payload) != 0:
            raise TransferIntegrityError("zero-byte transfer only accepts empty chunk index 0")
    else:
        if len(payload) == 0:
            raise TransferIntegrityError("empty chunk is not allowed for non-empty transfer")
        if idx >= tot or idx >= _MAX_CHUNKS_PER_TRANSFER:
            raise TransferIntegrityError(f"chunk index out of bounds: {idx}")

    # Immediate per-chunk SHA-256 verification (truncation / corruption defense)
    actual_chunk_sha = sha256_bytes(payload)
    if not hmac.compare_digest(actual_chunk_sha, expected_chunk_sha):
        raise TransferIntegrityError(
            f"chunk {idx} SHA-256 mismatch: expected {expected_chunk_sha}, got {actual_chunk_sha}"
        )

    stage_dir = Path(state_dir) if state_dir is not None else _default_stage_dir(dest_path)
    if os.path.islink(stage_dir):
        raise TransferSecurityError(f"staging directory must not be a symlink: {stage_dir}")

    # Apply rate limiting (outside the file lock so other callers don't starve on lock wait
    # only if using an external limiter; token bucket itself is thread-safe)
    limiter = rate_limiter
    if limiter is None and rate_limit_bps is not None:
        limiter = _get_or_create_rate_limiter(stage_dir, rate_limit_bps)
    if limiter is not None:
        limiter.acquire(len(payload))

    dest_path.parent.mkdir(parents=True, exist_ok=True)

    with _stage_lock(stage_dir):
        state = _load_state(stage_dir)
        now = time.time()

        if state is None:
            if dest_path.exists():
                raise TransferGenerationError("refusing to replace an existing artifact")
            state = {
                "version": 1,
                "generation": generation,
                "total_bytes": tot,
                "full_sha256": expected_full_sha,
                "quota": qta,
                "received_chunks": {},
                "received_bytes": 0,
                "completed": False,
                "completed_generations": [],
                "created_at": now,
                "updated_at": now,
            }
            # Bind the generation even if the process dies after the first file
            # was persisted but before its progress record was committed.
            _write_json_atomic(_state_file_path(stage_dir), state)
        else:
            completed_gens = set(state.get("completed_generations", []))
            if state.get("completed"):
                completed_gens.add(state.get("generation"))

            if generation in completed_gens:
                raise TransferReplayError(f"generation {generation!r} already completed; replay rejected")

            if state.get("completed"):
                raise TransferGenerationError("a new generation requires a different private destination")
            else:
                if state.get("generation") != generation:
                    raise TransferGenerationError(
                        f"cross-generation conflict: active {state.get('generation')!r}, "
                        f"received {generation!r}"
                    )
                if state.get("total_bytes") != tot:
                    raise TransferGenerationError(
                        f"immutable total_bytes mismatch for generation {generation!r}: "
                        f"expected {state.get('total_bytes')}, got {tot}"
                    )
                if state.get("full_sha256") != expected_full_sha:
                    raise TransferGenerationError(
                        f"immutable full_sha256 mismatch for generation {generation!r}"
                    )

        received_chunks: dict[str, dict[str, Any]] = state["received_chunks"]
        idx_key = str(idx)
        if idx_key in received_chunks:
            raise TransferReplayError(
                f"chunk index {idx} already received for generation {generation!r}; replay rejected"
            )

        effective_quota = min(int(state.get("quota", qta)), qta)
        current_bytes = int(state["received_bytes"])
        new_total = current_bytes + len(payload)
        if new_total > effective_quota:
            raise TransferQuotaError(
                f"cumulative received bytes ({new_total}) exceeds quota ({effective_quota})"
            )
        if new_total > tot:
            raise TransferIntegrityError(
                f"cumulative received bytes ({new_total}) exceeds total_bytes ({tot})"
            )

        # Also enforce actual on-disk staging usage against quota
        staged_disk_bytes = _staged_chunks_disk_usage(stage_dir)
        chunk_path = _chunk_file_path(stage_dir, idx)
        if chunk_path.exists():
            # The previous worker may have committed this file but not the index.
            # Only adopt the exact bytes declared by the same immutable session.
            if chunk_path.stat().st_size != len(payload) or sha256_file(chunk_path) != actual_chunk_sha:
                raise TransferIntegrityError("unjournaled chunk differs from retransmission")
        else:
            staged_disk_bytes += len(payload)
        if staged_disk_bytes > effective_quota:
            raise TransferQuotaError(
                f"staging disk usage ({staged_disk_bytes}) exceeds quota ({effective_quota})"
            )

        # Persist chunk file atomically in private staging area
        if not chunk_path.exists():
            _write_bytes_atomic(chunk_path, payload)

        received_chunks[idx_key] = {
            "index": idx,
            "size": len(payload),
            "sha256": actual_chunk_sha,
        }
        state["received_bytes"] = new_total
        state["quota"] = effective_quota
        state["updated_at"] = now
        _write_json_atomic(_state_file_path(stage_dir), state)

        # Check if transfer is complete: exact total_bytes AND contiguous indices 0..N-1
        if new_total < tot:
            return False

        return _finalize(dest_path, stage_dir, state)


def recover_finalization(dest_path: Path, generation: str, sha: str, size: int) -> bool:
    """Resume an interrupted assembly without resubmitting the last (already journaled) chunk."""
    stage_dir = _default_stage_dir(dest_path)
    with _stage_lock(stage_dir):
        state = _load_state(stage_dir)
        if not state or state["generation"] != generation or state["full_sha256"] != sha:
            raise TransferGenerationError("session metadata changed")
        if state["total_bytes"] != size or state["received_bytes"] != size:
            raise TransferIntegrityError("payload incomplete")
        if state["completed"]:
            return dest_path.is_file() and sha256_file(dest_path) == sha
        return _finalize(dest_path, stage_dir, state)


def _finalize(dest_path: Path, stage_dir: Path, state: dict[str, Any]) -> bool:
    received_chunks = state["received_chunks"]
    tot, generation = state["total_bytes"], state["generation"]
    expected_full_sha = state["full_sha256"]
    num_chunks = len(received_chunks)
    expected_indices = {str(i) for i in range(num_chunks)}
    if set(received_chunks.keys()) != expected_indices:
        # All bytes accounted for mathematically shouldn't happen with gaps unless 0-byte chunks,
        # but fail closed if any gap exists.
        raise TransferIntegrityError(f"non-contiguous chunk indices for generation {generation!r}")

    # Reassemble in exact index order into a private sibling temp file,
    # re-verifying EVERY persisted chunk (defends against disk truncation/tampering
    # between process restarts) AND verifying full_sha256 + total_bytes.
    tmp_fd, tmp_assembled_name = tempfile.mkstemp(
        prefix=f".{dest_path.name}.assemble-",
        suffix=".tmp",
        dir=str(dest_path.parent),
    )
    tmp_assembled = Path(tmp_assembled_name)
    _safe_chmod(tmp_assembled, 0o600)

    full_hasher = hashlib.sha256()
    assembled_bytes = 0

    try:
        with os.fdopen(tmp_fd, "wb") as out_fp:
            for i in range(num_chunks):
                meta = received_chunks[str(i)]
                cpath = _chunk_file_path(stage_dir, i)
                if os.path.islink(cpath) or not cpath.is_file() or cpath.stat().st_nlink != 1:
                    raise TransferIntegrityError(f"staged chunk {i} missing or invalid during finalization")
                chunk_hasher = hashlib.sha256()
                chunk_read = 0
                with open(cpath, "rb") as in_fp:
                    while True:
                        buf = in_fp.read(_IO_CHUNK_SIZE)
                        if not buf:
                            break
                        chunk_hasher.update(buf)
                        full_hasher.update(buf)
                        out_fp.write(buf)
                        chunk_read += len(buf)
                        assembled_bytes += len(buf)
                if chunk_read != meta["size"]:
                    raise TransferIntegrityError(
                        f"staged chunk {i} truncated on disk: expected {meta['size']}, got {chunk_read}"
                    )
                if not hmac.compare_digest(chunk_hasher.hexdigest(), meta["sha256"]):
                    raise TransferIntegrityError(f"staged chunk {i} corrupted on disk")
            out_fp.flush()
            os.fsync(out_fp.fileno())

        if assembled_bytes != tot:
            raise TransferIntegrityError(f"assembled size mismatch: expected {tot}, got {assembled_bytes}")

        actual_full_sha = full_hasher.hexdigest()
        if not hmac.compare_digest(actual_full_sha, expected_full_sha):
            raise TransferIntegrityError(
                f"full SHA-256 mismatch: expected {expected_full_sha}, got {actual_full_sha}"
            )

        if os.path.islink(dest_path):
            raise TransferSecurityError(f"dest became a symlink before publish: {dest_path}")

        if dest_path.exists():
            if (
                not dest_path.is_file()
                or dest_path.stat().st_nlink != 1
                or sha256_file(dest_path) != expected_full_sha
            ):
                raise TransferIntegrityError("unexpected file at destination")
            tmp_assembled.unlink()
        else:
            # Atomic create-only publication, including a race after the existence check.
            os.link(tmp_assembled, dest_path)
            tmp_assembled.unlink()
        _safe_chmod(dest_path, 0o600)
    except Exception:
        try:
            tmp_assembled.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    # Finalized: mark completed tombstone (blocks future replays) and clean chunk files
    completed_gens = set(state.get("completed_generations", []))
    completed_gens.add(generation)
    state["completed"] = True
    state["completed_generations"] = sorted(completed_gens)
    state["updated_at"] = time.time()
    _write_json_atomic(_state_file_path(stage_dir), state)
    shutil.rmtree(stage_dir / "chunks", ignore_errors=True)
    return True


def get_receive_status(
    dest: _PathLike,
    *,
    state_dir: Optional[_PathLike] = None,
) -> Optional[dict[str, Any]]:
    """Read persisted receive progress for `dest` (safe across restarts)."""
    dest_path = Path(dest)
    stage_dir = Path(state_dir) if state_dir is not None else _default_stage_dir(dest_path)
    if not stage_dir.exists():
        return None
    with _stage_lock(stage_dir):
        state = _load_state(stage_dir)
        if state is None:
            return None
        return {
            "generation": state["generation"],
            "total_bytes": state["total_bytes"],
            "received_bytes": state["received_bytes"],
            "received_indices": sorted(int(k) for k in state.get("received_chunks", {}).keys()),
            "full_sha256": state["full_sha256"],
            "quota": state["quota"],
            "completed": bool(state["completed"]),
        }


def abort_receive(
    dest: _PathLike,
    *,
    state_dir: Optional[_PathLike] = None,
) -> None:
    """Abort an in-progress transfer and remove its staging directory (never removes published dest)."""
    dest_path = Path(dest)
    stage_dir = Path(state_dir) if state_dir is not None else _default_stage_dir(dest_path)
    if not stage_dir.exists():
        return
    if os.path.islink(stage_dir):
        raise TransferSecurityError(f"staging directory is a symlink: {stage_dir}")
    lock_key = os.path.normcase(os.path.abspath(str(stage_dir)))
    with _get_thread_lock(lock_key):
        shutil.rmtree(stage_dir, ignore_errors=True)


def iter_chunks(
    file_path: _PathLike,
    chunk_size: int = 1024 * 1024,
    *,
    rate_limiter: Optional[RateLimiter] = None,
) -> Iterator[tuple[int, bytes, str]]:
    """Yield `(index, data, chunk_sha256)` tuples for streaming a file to `receive()`."""
    size = _validate_non_negative_int(chunk_size, "chunk_size")
    if size == 0:
        raise TransferError("chunk_size must be positive")
    path = Path(file_path)
    if os.path.islink(path) or not path.is_file():
        raise TransferSecurityError(f"source file invalid or symlink: {path}")

    with open(path, "rb") as fp:
        idx = 0
        yielded = False
        while True:
            buf = fp.read(size)
            if not buf:
                if not yielded:
                    yield (0, b"", sha256_bytes(b""))
                break
            if rate_limiter is not None:
                rate_limiter.acquire(len(buf))
            yielded = True
            yield (idx, buf, sha256_bytes(buf))
            idx += 1
