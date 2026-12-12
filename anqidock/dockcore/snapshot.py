"""Database snapshot layer for bt-AnqiDock.

Provides:
1. Read-only MySQL preflight inspection (table engines, triggers, views,
   scheduled events, active DDL/metadata-lock risks) and single-transaction
   consistent streaming export to a structured logical snapshot format
   (``anqidock.logical-snapshot.v1``). Live MySQL writes/imports are
   hard-locked until authorized target-host contract verification completes.
2. High-fidelity SQLite site database simulator (``seed``, ``inspect_site``,
   ``set_marker``, ``dump_site``, ``restore_site``) that snapshots and restores
   structured logical records without ever executing external SQL or opening
   untrusted payloads as SQLite databases.

Security invariants:
- Standard library only (Python 3.9+).
- Default-block on any preflight, schema, integrity, path, or size failure.
- Never accept or execute raw external SQL; never interpolate untrusted SQL.
- Never leak credentials, secret settings, connection strings, or raw SQL
  bodies in inspection outputs, preflight reports, or exception messages.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import date, datetime, time, timezone
from decimal import Decimal
import errno
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import sys
import tempfile
from typing import Any, BinaryIO, Iterator, NoReturn, Sequence

__all__ = [
    "SNAPSHOT_FORMAT",
    "ENGINE_SQLITE_SIMULATOR",
    "ENGINE_MYSQL_READONLY",
    "SIMULATOR_SCHEMA_VERSION",
    "MYSQL_WRITE_LOCKED",
    "DEFAULT_MAX_SNAPSHOT_BYTES",
    "DEFAULT_MAX_SNAPSHOT_ROWS",
    "DEFAULT_MAX_TABLE_ROWS",
    "MAX_LINE_BYTES",
    "SnapshotError",
    "SnapshotPathError",
    "SnapshotExistsError",
    "SnapshotLimitError",
    "SnapshotFormatError",
    "SnapshotSchemaError",
    "RawSQLRejectedError",
    "SnapshotPreflightError",
    "SnapshotDDLRiskError",
    "SnapshotExportError",
    "MySQLWriteLockedError",
    "ColumnSpec",
    "TableSpec",
    "PreflightFinding",
    "MySQLTableInfo",
    "MySQLPreflightReport",
    "SnapshotExportResult",
    "SIMULATOR_SCHEMA",
    "seed",
    "inspect_site",
    "set_marker",
    "dump_site",
    "restore_site",
    "validate_snapshot_file",
    "preflight_mysql_database",
    "export_mysql_snapshot",
    "restore_mysql_snapshot",
    "import_mysql_snapshot",
    "reject_raw_sql",
]

SNAPSHOT_FORMAT = "anqidock.logical-snapshot.v1"
ENGINE_SQLITE_SIMULATOR = "sqlite-simulator"
ENGINE_MYSQL_READONLY = "mysql-readonly"
SIMULATOR_SCHEMA_VERSION = 1
MYSQL_WRITE_LOCKED = True

DEFAULT_MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_SNAPSHOT_ROWS = 100_000
DEFAULT_MAX_TABLE_ROWS = 50_000
MAX_LINE_BYTES = 1 * 1024 * 1024
MAX_TEXT_VALUE_CHARS = 256 * 1024
MAX_JSON_DEPTH = 6
_READ_CHUNK_BYTES = 64 * 1024
_DEFAULT_BATCH_SIZE = 500
_PBKDF2_ITERATIONS = 120_000

_MYSQL_IDENT_RE = re.compile(r"^[A-Za-z0-9_$]{1,64}$")
_DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_TEMPLATE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SQL_PREFIX_RE = re.compile(
    r"^\s*(?:--[^\n]*|/\*.*?\*/|CREATE|DROP|ALTER|INSERT|UPDATE|DELETE|"
    r"REPLACE|TRUNCATE|SELECT|BEGIN|COMMIT|PRAGMA|ATTACH|DETACH|USE|SET|"
    r"LOCK|UNLOCK|GRANT|REVOKE|SHOW|EXPLAIN)\b",
    re.IGNORECASE | re.DOTALL,
)
_DDL_STATEMENT_RE = re.compile(
    r"\b(ALTER\s+TABLE|DROP\s+TABLE|TRUNCATE\s+TABLE|RENAME\s+TABLE|"
    r"CREATE\s+TABLE|CREATE\s+INDEX|DROP\s+INDEX|OPTIMIZE\s+TABLE|"
    r"LOCK\s+TABLES|ALTER\s+DATABASE|DROP\s+DATABASE)\b",
    re.IGNORECASE,
)
_CROSS_SCHEMA_REF_RE = re.compile(
    r"(?:`([A-Za-z0-9_$]{1,64})`|([A-Za-z0-9_$]{1,64}))\s*\.\s*(?:`[A-Za-z0-9_$]{1,64}`|[A-Za-z0-9_$]{1,64})"
)
_CROSS_SCHEMA_IGNORED_PREFIXES = frozenset(
    {"new", "old", "information_schema", "performance_schema"}
)
_SQLITE_MAGIC = b"SQLite format 3\x00"


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class SnapshotError(Exception):
    """Base exception for database snapshot operations."""


class SnapshotPathError(SnapshotError):
    """Raised when a filesystem path is malformed, unsafe, or invalid."""


class SnapshotExistsError(SnapshotError, FileExistsError):
    """Raised when refusing to overwrite an existing target database."""


class SnapshotLimitError(SnapshotError):
    """Raised when byte, line, cell, or row limits/claims are violated."""


class SnapshotFormatError(SnapshotError):
    """Raised when a snapshot payload is malformed or fails integrity checks."""


class SnapshotSchemaError(SnapshotError):
    """Raised when database or snapshot table structure is unacceptable."""


class RawSQLRejectedError(SnapshotFormatError):
    """Raised when raw SQL input is supplied where only structured data is allowed."""


class SnapshotPreflightError(SnapshotError):
    """Raised when read-only preflight checks block snapshot execution."""


class SnapshotDDLRiskError(SnapshotPreflightError):
    """Raised when active DDL or mid-transaction schema drift is detected."""


class SnapshotExportError(SnapshotError):
    """Raised when consistent single-transaction snapshot export fails."""


class MySQLWriteLockedError(SnapshotError):
    """Raised whenever live MySQL write/import is attempted while hard-locked."""


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ColumnSpec:
    name: str
    col_type: str
    not_null: bool = True
    primary_key: bool = False
    unique: bool = False

    def to_snapshot_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "type": self.col_type,
            "not_null": self.not_null,
            "primary_key": self.primary_key,
        }


@dataclass(frozen=True)
class TableSpec:
    name: str
    columns: tuple[ColumnSpec, ...]
    max_rows: int = DEFAULT_MAX_TABLE_ROWS

    @property
    def column_names(self) -> tuple[str, ...]:
        return tuple(col.name for col in self.columns)

    @property
    def primary_key_columns(self) -> tuple[str, ...]:
        return tuple(col.name for col in self.columns if col.primary_key)


@dataclass(frozen=True)
class PreflightFinding:
    code: str
    severity: str
    object_type: str
    object_name: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "object_type": self.object_type,
            "object_name": self.object_name,
            "message": self.message,
        }


@dataclass(frozen=True)
class MySQLTableInfo:
    name: str
    engine: str
    estimated_rows: int
    data_bytes: int
    index_bytes: int
    columns: tuple[ColumnSpec, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "engine": self.engine,
            "estimated_rows": self.estimated_rows,
            "data_bytes": self.data_bytes,
            "index_bytes": self.index_bytes,
            "columns": [col.to_snapshot_dict() for col in self.columns],
        }


@dataclass(frozen=True)
class MySQLPreflightReport:
    database: str
    passed: bool
    tables: tuple[MySQLTableInfo, ...]
    non_transactional_tables: tuple[str, ...]
    triggers: tuple[dict[str, Any], ...]
    views: tuple[dict[str, Any], ...]
    events: tuple[dict[str, Any], ...]
    ddl_risks: tuple[dict[str, Any], ...]
    findings: tuple[PreflightFinding, ...]

    @property
    def blocked(self) -> bool:
        return not self.passed

    @property
    def blockers(self) -> tuple[PreflightFinding, ...]:
        return tuple(f for f in self.findings if f.severity == "blocker")

    def to_dict(self) -> dict[str, Any]:
        return {
            "database": self.database,
            "passed": self.passed,
            "blocked": self.blocked,
            "tables": [t.to_dict() for t in self.tables],
            "non_transactional_tables": list(self.non_transactional_tables),
            "triggers": [dict(item) for item in self.triggers],
            "views": [dict(item) for item in self.views],
            "events": [dict(item) for item in self.events],
            "ddl_risks": [dict(item) for item in self.ddl_risks],
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class SnapshotExportResult:
    dest: Path
    engine: str
    snapshot_id: str
    table_count: int
    total_rows: int
    byte_size: int
    payload_bytes: int
    sha256: str
    consistent_tx: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "dest": str(self.dest),
            "engine": self.engine,
            "snapshot_id": self.snapshot_id,
            "table_count": self.table_count,
            "total_rows": self.total_rows,
            "byte_size": self.byte_size,
            "payload_bytes": self.payload_bytes,
            "sha256": self.sha256,
            "consistent_tx": self.consistent_tx,
        }


# ---------------------------------------------------------------------------
# Canonical allowlisted SQLite simulator schema (static, zero external DDL)
# ---------------------------------------------------------------------------

SIMULATOR_SCHEMA: dict[str, TableSpec] = {
    "admins": TableSpec(
        name="admins",
        columns=(
            ColumnSpec("id", "INTEGER", not_null=True, primary_key=True),
            ColumnSpec("username", "TEXT", not_null=True, unique=True),
            ColumnSpec("email", "TEXT", not_null=True),
            ColumnSpec("role", "TEXT", not_null=True),
            ColumnSpec("password_hash", "TEXT", not_null=True),
            ColumnSpec("status", "INTEGER", not_null=True),
        ),
        max_rows=500,
    ),
    "articles": TableSpec(
        name="articles",
        columns=(
            ColumnSpec("id", "INTEGER", not_null=True, primary_key=True),
            ColumnSpec("slug", "TEXT", not_null=True, unique=True),
            ColumnSpec("title", "TEXT", not_null=True),
            ColumnSpec("body", "TEXT", not_null=True),
            ColumnSpec("marker", "TEXT", not_null=True),
            ColumnSpec("status", "TEXT", not_null=True),
            ColumnSpec("revision", "INTEGER", not_null=True),
        ),
        max_rows=50_000,
    ),
    "attachments": TableSpec(
        name="attachments",
        columns=(
            ColumnSpec("id", "INTEGER", not_null=True, primary_key=True),
            ColumnSpec("rel_path", "TEXT", not_null=True, unique=True),
            ColumnSpec("filename", "TEXT", not_null=True),
            ColumnSpec("mime_type", "TEXT", not_null=True),
            ColumnSpec("size_bytes", "INTEGER", not_null=True),
            ColumnSpec("sha256", "TEXT", not_null=True),
            ColumnSpec("storage_driver", "TEXT", not_null=True),
        ),
        max_rows=50_000,
    ),
    "site_settings": TableSpec(
        name="site_settings",
        columns=(
            ColumnSpec("setting_key", "TEXT", not_null=True, primary_key=True),
            ColumnSpec("setting_value", "TEXT", not_null=True),
            ColumnSpec("is_secret", "INTEGER", not_null=True),
            ColumnSpec("updated_seq", "INTEGER", not_null=True),
        ),
        max_rows=1_000,
    ),
    "storage_config": TableSpec(
        name="storage_config",
        columns=(
            ColumnSpec("id", "INTEGER", not_null=True, primary_key=True),
            ColumnSpec("driver", "TEXT", not_null=True),
            ColumnSpec("root_subdir", "TEXT", not_null=True),
            ColumnSpec("public_url_prefix", "TEXT", not_null=True),
            ColumnSpec("max_upload_mb", "INTEGER", not_null=True),
            ColumnSpec("is_external", "INTEGER", not_null=True),
            ColumnSpec("endpoint_hint", "TEXT", not_null=True),
        ),
        max_rows=100,
    ),
    "template_config": TableSpec(
        name="template_config",
        columns=(
            ColumnSpec("id", "INTEGER", not_null=True, primary_key=True),
            ColumnSpec("template_name", "TEXT", not_null=True),
            ColumnSpec("template_type", "TEXT", not_null=True),
            ColumnSpec("layout_variant", "TEXT", not_null=True),
            ColumnSpec("static_prefix", "TEXT", not_null=True),
            ColumnSpec("is_active", "INTEGER", not_null=True),
        ),
        max_rows=100,
    ),
}

_SIMULATOR_TABLE_NAMES: tuple[str, ...] = tuple(sorted(SIMULATOR_SCHEMA.keys()))


def _build_static_create_sql(spec: TableSpec) -> str:
    col_defs: list[str] = []
    for col in spec.columns:
        parts = [f'"{col.name}"', col.col_type]
        if col.primary_key:
            parts.append("PRIMARY KEY")
        if col.not_null:
            parts.append("NOT NULL")
        if col.unique:
            parts.append("UNIQUE")
        col_defs.append(" ".join(parts))
    return f'CREATE TABLE "{spec.name}" ({", ".join(col_defs)})'


def _build_static_select_sql(spec: TableSpec) -> str:
    cols = ", ".join(f'"{col.name}"' for col in spec.columns)
    order_cols = ", ".join(f'"{pk}" ASC' for pk in spec.primary_key_columns)
    return f'SELECT {cols} FROM "{spec.name}" ORDER BY {order_cols}'


def _build_static_insert_sql(spec: TableSpec) -> str:
    cols = ", ".join(f'"{col.name}"' for col in spec.columns)
    placeholders = ", ".join("?" for _ in spec.columns)
    return f'INSERT INTO "{spec.name}" ({cols}) VALUES ({placeholders})'


_CREATE_TABLE_SQL: dict[str, str] = {
    name: _build_static_create_sql(spec) for name, spec in SIMULATOR_SCHEMA.items()
}
_SELECT_TABLE_SQL: dict[str, str] = {
    name: _build_static_select_sql(spec) for name, spec in SIMULATOR_SCHEMA.items()
}
_INSERT_TABLE_SQL: dict[str, str] = {
    name: _build_static_insert_sql(spec) for name, spec in SIMULATOR_SCHEMA.items()
}


# ---------------------------------------------------------------------------
# Shared validation & path hygiene helpers
# ---------------------------------------------------------------------------


def reject_raw_sql(payload: str | bytes, *, context: str = "external input") -> NoReturn:
    """Explicitly reject raw SQL input without echoing SQL content."""
    raise RawSQLRejectedError(
        f"Raw SQL is strictly prohibited in {context}; only structured logical snapshots are accepted."
    )


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_positive_int(value: Any, name: str) -> int:
    if not _is_strict_int(value) or value <= 0:
        raise SnapshotLimitError(f"{name} must be a positive integer")
    return value


def _validate_mysql_identifier(ident: Any, kind: str = "identifier") -> str:
    if not isinstance(ident, str) or not _MYSQL_IDENT_RE.fullmatch(ident):
        raise SnapshotPreflightError(
            f"Invalid MySQL {kind}; must match ^[A-Za-z0-9_$]{{1,64}}$"
        )
    return ident


def _validate_domain(domain: Any) -> str:
    if not isinstance(domain, str):
        raise SnapshotSchemaError("domain must be a non-empty string")
    raw = domain.strip().lower()
    if not raw or len(raw) > 253:
        raise SnapshotSchemaError("domain length is out of bounds")
    if any(ch in raw for ch in ("\x00", "\r", "\n", "/", "\\", " ", "@", ":", "?", "#")):
        raise SnapshotSchemaError("domain contains forbidden characters")
    if ".." in raw or raw.startswith(".") or raw.endswith("."):
        raise SnapshotSchemaError("domain contains invalid dot sequence")
    try:
        ascii_domain = raw.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise SnapshotSchemaError("domain is not a valid IDNA hostname") from exc
    labels = ascii_domain.split(".")
    if len(labels) < 2 or len(ascii_domain) > 253:
        raise SnapshotSchemaError("domain must contain at least two valid labels")
    for label in labels:
        if not _DOMAIN_LABEL_RE.fullmatch(label):
            raise SnapshotSchemaError("domain contains an invalid label")
    return raw


def _validate_template(template: Any) -> str:
    if not isinstance(template, str) or not _TEMPLATE_RE.fullmatch(template) or ".." in template:
        raise SnapshotSchemaError("template must be a safe identifier without path segments")
    return template


def _validate_marker(marker: Any) -> str:
    if not isinstance(marker, str) or not marker.strip():
        raise SnapshotSchemaError("marker must be a non-empty string")
    if len(marker) > 4096 or "\x00" in marker:
        raise SnapshotSchemaError("marker is invalid or exceeds maximum length")
    return marker


def _validate_rel_asset_path(rel_path: Any, expected_prefix: str = "public/") -> str:
    if not isinstance(rel_path, str) or not rel_path or len(rel_path) > 512:
        raise SnapshotSchemaError("relative asset path is invalid")
    if "\x00" in rel_path or "\\" in rel_path or rel_path.startswith("/"):
        raise SnapshotSchemaError("relative asset path must use safe POSIX relative form")
    parts = rel_path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise SnapshotSchemaError("relative asset path contains traversal or empty segment")
    if expected_prefix and not rel_path.startswith(expected_prefix):
        raise SnapshotSchemaError(f"relative asset path must stay within {expected_prefix}")
    return rel_path


def _domain_slug(domain: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", domain.encode("idna").decode("ascii").lower()).strip("_")
    return (slug[:32] or "site")


def _validate_path(
    path: Any,
    *,
    role: str,
    must_exist: bool = False,
    must_not_exist: bool = False,
    allow_create_parent: bool = False,
) -> Path:
    if not isinstance(path, Path):
        raise SnapshotPathError(f"{role} must be a pathlib.Path")
    raw = str(path)
    if not raw or not raw.strip():
        raise SnapshotPathError(f"{role} path must not be empty")
    if any(ch in raw for ch in ("\x00", "\r", "\n")):
        raise SnapshotPathError(f"{role} path contains control characters")
    if path.name in ("", ".", "..") or ":" in path.name:
        raise SnapshotPathError(f"{role} must refer to a safe regular file name")
    if ".." in path.parts:
        raise SnapshotPathError(f"{role} path must not contain '..' traversal segments")

    # Reject if target itself is a symlink (even a dangling symlink).
    if path.is_symlink():
        raise SnapshotPathError(f"{role} path must not be a symbolic link")

    parent = path.parent
    if parent.is_symlink():
        raise SnapshotPathError(f"{role} parent directory must not be a symbolic link")

    # Check any non-root existing ancestor directly under relative/user segments for symlinks
    # when the path has nested segments being created.
    if parent.exists():
        try:
            parent_st = os.lstat(parent)
        except OSError as exc:
            raise SnapshotPathError(f"{role} parent directory cannot be accessed") from exc
        if stat.S_ISLNK(parent_st.st_mode):
            raise SnapshotPathError(f"{role} parent directory must not be a symbolic link")
        if not stat.S_ISDIR(parent_st.st_mode):
            raise SnapshotPathError(f"{role} parent path is not a directory")
    elif not allow_create_parent:
        raise SnapshotPathError(f"{role} parent directory does not exist")

    exists = False
    st: os.stat_result | None = None
    try:
        st = os.lstat(path)
        exists = True
    except FileNotFoundError:
        exists = False
    except OSError as exc:
        raise SnapshotPathError(f"{role} path cannot be inspected") from exc

    if exists and st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise SnapshotPathError(f"{role} path must not be a symbolic link")
        if stat.S_ISDIR(st.st_mode):
            raise SnapshotPathError(f"{role} path must be a regular file, not a directory")
        if not stat.S_ISREG(st.st_mode):
            raise SnapshotPathError(f"{role} path must be a regular file")
        if must_not_exist:
            raise SnapshotExistsError(f"{role} already exists and will not be overwritten")
    elif must_exist:
        raise SnapshotPathError(f"{role} file does not exist")

    return path


def _ensure_parent_dir(path: Path, *, role: str) -> None:
    parent = path.parent
    if parent.is_symlink():
        raise SnapshotPathError(f"{role} parent directory must not be a symbolic link")
    if not parent.exists():
        # Walk up to verify first existing ancestor isn't a file or symlink.
        probe = parent
        while not probe.exists() and probe != probe.parent:
            if probe.is_symlink():
                raise SnapshotPathError(f"{role} ancestor must not be a symbolic link")
            probe = probe.parent
        if probe.is_symlink():
            raise SnapshotPathError(f"{role} ancestor must not be a symbolic link")
        if probe.exists() and not probe.is_dir():
            raise SnapshotPathError(f"{role} ancestor is not a directory")
        try:
            parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise SnapshotPathError(f"Failed to create parent directory for {role}") from exc


def _chmod_private(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        # Best-effort on platforms/filesystems without POSIX mode bits.
        pass


def _cleanup_sqlite_temp(path: Path) -> None:
    for suffix in ("", "-journal", "-wal", "-shm"):
        candidate = Path(f"{path}{suffix}")
        try:
            candidate.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass


def _atomic_publish_new_file(temp_path: Path, target_path: Path) -> None:
    """Atomically publish ``temp_path`` at ``target_path`` without ever overwriting."""
    if target_path.is_symlink() or target_path.exists():
        raise SnapshotExistsError("Target database already exists and will not be overwritten")
    try:
        os.link(temp_path, target_path)
    except FileExistsError as exc:
        raise SnapshotExistsError(
            "Target database already exists and will not be overwritten"
        ) from exc
    except OSError as exc:
        # Fallback only if hard links are unsupported on the filesystem.
        unsupported = {errno.EXDEV, errno.EPERM, errno.EACCES, getattr(errno, "ENOTSUP", -1)}
        if exc.errno not in unsupported:
            raise SnapshotPathError("Failed to atomically publish target database") from exc
        if os.name == "nt":
            try:
                os.rename(temp_path, target_path)
            except FileExistsError as rename_exc:
                raise SnapshotExistsError(
                    "Target database already exists and will not be overwritten"
                ) from rename_exc
            _chmod_private(target_path)
            return
        raise SnapshotPathError(
            "Filesystem does not support atomic non-overwriting publish"
        ) from exc
    try:
        os.unlink(temp_path)
    except OSError:
        pass
    _chmod_private(target_path)


def _open_sqlite_readonly(db: Path) -> sqlite3.Connection:
    resolved = db.resolve(strict=True)
    uri = f"{resolved.as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=5.0)
    conn.execute("PRAGMA query_only = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def _open_sqlite_readwrite(db: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db), isolation_level=None, timeout=5.0)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = DELETE")
    conn.execute("PRAGMA synchronous = FULL")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def _hash_password_salted(seed_secret: str, salt_hex: str) -> str:
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        seed_secret.encode("utf-8"),
        bytes.fromhex(salt_hex),
        _PBKDF2_ITERATIONS,
    )
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt_hex}${dk.hex()}"


def _canonical_json_line(record: dict[str, Any]) -> bytes:
    encoded = json.dumps(
        record,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )
    return (encoded + "\n").encode("utf-8")


def _parse_json_strict(raw_text: str) -> dict[str, Any]:
    """Parse one NDJSON object strictly: reject SQL, duplicates, NaN/Inf, deep nesting."""
    if _SQL_PREFIX_RE.match(raw_text):
        reject_raw_sql(raw_text, context="snapshot payload")

    def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise SnapshotFormatError("Duplicate key in snapshot JSON object")
            obj[key] = value
        return obj

    def _reject_constant(token: str) -> NoReturn:
        raise SnapshotFormatError(f"Non-standard JSON numeric constant rejected: {token}")

    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except SnapshotError:
        raise
    except (ValueError, RecursionError) as exc:
        raise SnapshotFormatError("Malformed JSON record in snapshot payload") from exc

    if not isinstance(parsed, dict):
        raise SnapshotFormatError("Snapshot record must be a JSON object")

    _check_json_depth(parsed, 1)
    return parsed


def _check_json_depth(value: Any, depth: int) -> None:
    if depth > MAX_JSON_DEPTH:
        raise SnapshotFormatError("Snapshot JSON nesting depth exceeded")
    if isinstance(value, dict):
        for item in value.values():
            _check_json_depth(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_json_depth(item, depth + 1)


def _iter_bounded_ndjson_lines(
    fd: int,
    *,
    max_bytes: int,
) -> Iterator[bytes]:
    """Yield raw ``\\n``-terminated lines from ``fd`` with strict byte and line limits."""
    total_bytes = 0
    line_limit = min(max_bytes, MAX_LINE_BYTES)
    buffer = bytearray()

    while True:
        chunk = os.read(fd, _READ_CHUNK_BYTES)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > max_bytes:
            raise SnapshotLimitError(
                f"Snapshot payload exceeds max_bytes limit ({max_bytes} bytes)"
            )
        if total_bytes == len(chunk) and chunk.startswith(_SQLITE_MAGIC):
            raise SnapshotFormatError(
                "Raw SQLite database binary cannot be opened as a logical snapshot payload"
            )
        buffer.extend(chunk)
        while True:
            nl_idx = buffer.find(b"\n")
            if nl_idx == -1:
                if len(buffer) > line_limit:
                    raise SnapshotLimitError(
                        f"Snapshot line exceeds maximum allowed byte length ({line_limit} bytes)"
                    )
                break
            line_len = nl_idx + 1
            if line_len > line_limit:
                raise SnapshotLimitError(
                    f"Snapshot line exceeds maximum allowed byte length ({line_limit} bytes)"
                )
            line = bytes(buffer[:line_len])
            del buffer[:line_len]
            yield line

    if buffer:
        if len(buffer) > line_limit:
            raise SnapshotLimitError(
                f"Snapshot line exceeds maximum allowed byte length ({line_limit} bytes)"
            )
        raise SnapshotFormatError("Snapshot stream ended with an unterminated line")


def _open_regular_file_readonly_fd(src: Path, *, max_bytes: int) -> int:
    flags = os.O_RDONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY  # type: ignore[attr-defined]
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW  # type: ignore[attr-defined]
    try:
        fd = os.open(str(src), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SnapshotPathError("src path must not be a symbolic link") from exc
        raise SnapshotPathError("Unable to open snapshot source file") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SnapshotPathError("src must be a regular file")
        if st.st_size <= 0:
            raise SnapshotFormatError("Snapshot file is empty")
        if st.st_size > max_bytes:
            raise SnapshotLimitError(
                f"Snapshot file size ({st.st_size} bytes) exceeds max_bytes ({max_bytes})"
            )
    except Exception:
        os.close(fd)
        raise
    return fd


# ---------------------------------------------------------------------------
# SQLite simulator schema verification & canonical digest
# ---------------------------------------------------------------------------


def _verify_simulator_sqlite_schema(conn: sqlite3.Connection) -> None:
    """Verify inside an active transaction that a SQLite DB matches SIMULATOR_SCHEMA."""
    master_rows = conn.execute(
        "SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall()

    tables: list[str] = []
    for obj_type, obj_name in master_rows:
        if obj_type == "table":
            tables.append(obj_name)
        elif obj_type == "index":
            # Auto-indexes from UNIQUE constraints are created by SQLite as sqlite_autoindex_*
            # (already filtered above). Reject unexpected manual indexes to enforce strict schema.
            raise SnapshotSchemaError(f"Unexpected index object in site database: {obj_name}")
        elif obj_type in ("view", "trigger"):
            raise SnapshotSchemaError(
                f"Disallowed SQLite {obj_type} detected in site database: {obj_name}"
            )
        else:
            raise SnapshotSchemaError(f"Unexpected SQLite object type: {obj_type}")

    if tuple(sorted(tables)) != _SIMULATOR_TABLE_NAMES:
        raise SnapshotSchemaError(
            "Site database table set does not match canonical schema"
        )

    for table_name in _SIMULATOR_TABLE_NAMES:
        spec = SIMULATOR_SCHEMA[table_name]
        # Table name is strictly from frozen _SIMULATOR_TABLE_NAMES.
        info_rows = conn.execute(f'PRAGMA table_info("{table_name}")').fetchall()
        if len(info_rows) != len(spec.columns):
            raise SnapshotSchemaError(
                f"Column count mismatch on table '{table_name}'"
            )
        for info_row, col in zip(info_rows, spec.columns):
            # PRAGMA table_info returns: cid, name, type, notnull, dflt_value, pk
            _, col_name, col_type, notnull, _, pk = info_row
            if col_name != col.name:
                raise SnapshotSchemaError(
                    f"Unexpected column '{col_name}' on table '{table_name}'"
                )
            if str(col_type).upper() != col.col_type:
                raise SnapshotSchemaError(
                    f"Unexpected type for column '{table_name}.{col_name}'"
                )
            expected_notnull = 1 if col.not_null else 0
            # SQLite INTEGER PRIMARY KEY implies NOT NULL even if column metadata reports 0/1;
            # our DDL always declares NOT NULL so require exact match.
            if int(notnull) != expected_notnull:
                raise SnapshotSchemaError(
                    f"Unexpected NOT NULL constraint on '{table_name}.{col_name}'"
                )
            if bool(pk) != col.primary_key:
                raise SnapshotSchemaError(
                    f"Unexpected primary key definition on '{table_name}.{col_name}'"
                )


def _validate_simulator_cell(table_name: str, col: ColumnSpec, value: Any) -> Any:
    if value is None:
        if col.not_null:
            raise SnapshotSchemaError(
                f"NULL value rejected for NOT NULL column '{table_name}.{col.name}'"
            )
        return None

    if col.col_type == "INTEGER":
        if not _is_strict_int(value):
            raise SnapshotSchemaError(
                f"Expected integer for column '{table_name}.{col.name}'"
            )
        if value < -(2**62) or value > (2**62):
            raise SnapshotLimitError(
                f"Integer out of safe range for column '{table_name}.{col.name}'"
            )
        if col.name in ("size_bytes", "max_upload_mb", "updated_seq", "revision") and value < 0:
            raise SnapshotLimitError(
                f"Negative value rejected for '{table_name}.{col.name}'"
            )
        if col.name in ("is_secret", "is_external", "is_active", "status") and value not in (0, 1):
            raise SnapshotSchemaError(
                f"Invalid flag value for '{table_name}.{col.name}'"
            )
        return value

    if col.col_type == "TEXT":
        if not isinstance(value, str):
            raise SnapshotSchemaError(
                f"Expected text string for column '{table_name}.{col.name}'"
            )
        if "\x00" in value:
            raise SnapshotSchemaError(
                f"NUL byte rejected in column '{table_name}.{col.name}'"
            )
        if len(value) > MAX_TEXT_VALUE_CHARS:
            raise SnapshotLimitError(
                f"Text value exceeds limit in column '{table_name}.{col.name}'"
            )
        if table_name == "attachments" and col.name == "rel_path":
            _validate_rel_asset_path(value, expected_prefix="public/")
        if table_name == "storage_config" and col.name == "root_subdir":
            _validate_rel_asset_path(value, expected_prefix="public/")
        if table_name == "template_config" and col.name == "template_name":
            _validate_template(value)
        return value

    raise SnapshotSchemaError(f"Unsupported simulator column type: {col.col_type}")


def _validate_simulator_invariants(conn: sqlite3.Connection) -> dict[str, Any]:
    """Validate business invariants & compute credential-free inspection dict inside active tx."""
    hasher = hashlib.sha256()
    hasher.update(f"anqidock.site-digest.v{SIMULATOR_SCHEMA_VERSION}\n".encode("utf-8"))

    table_counts: dict[str, int] = {}
    public_settings: dict[str, str] = {}
    storage_driver = ""

    for table_name in _SIMULATOR_TABLE_NAMES:
        spec = SIMULATOR_SCHEMA[table_name]
        hasher.update(
            _canonical_json_line(
                {"table": table_name, "columns": [c.to_snapshot_dict() for c in spec.columns]}
            )
        )
        cur = conn.execute(_SELECT_TABLE_SQL[table_name])
        row_count = 0
        try:
            while True:
                batch = cur.fetchmany(_DEFAULT_BATCH_SIZE)
                if not batch:
                    break
                for row in batch:
                    row_list = list(row)
                    if len(row_list) != len(spec.columns):
                        raise SnapshotSchemaError(
                            f"Row width mismatch on table '{table_name}'"
                        )
                    for col, val in zip(spec.columns, row_list):
                        _validate_simulator_cell(table_name, col, val)
                    # Canonical digest covers EVERY table and EVERY column (including admins & secrets).
                    hasher.update(_canonical_json_line({"t": table_name, "v": row_list}))
                    row_count += 1
                    if row_count > spec.max_rows:
                        raise SnapshotLimitError(
                            f"Row count limit exceeded on table '{table_name}'"
                        )
                    if table_name == "site_settings":
                        key, val, is_secret, _ = row_list
                        if is_secret == 0:
                            public_settings[key] = val
                    elif table_name == "storage_config" and not storage_driver:
                        storage_driver = row_list[1]
        finally:
            cur.close()
        table_counts[table_name] = row_count

    if table_counts["admins"] < 1:
        raise SnapshotSchemaError("Site database must contain at least one admin record")
    if table_counts["storage_config"] < 1:
        raise SnapshotSchemaError("Site database must contain storage configuration")
    if table_counts["template_config"] < 1:
        raise SnapshotSchemaError("Site database must contain template configuration")

    domain = _validate_domain(public_settings.get("domain"))
    template = _validate_template(public_settings.get("template"))
    marker = _validate_marker(public_settings.get("marker"))
    base_url = public_settings.get("base_url")
    if not isinstance(base_url, str) or not (
        base_url.startswith("http://") or base_url.startswith("https://")
    ):
        raise SnapshotSchemaError("Site database missing valid base_url setting")

    return {
        "domain": domain,
        "base_url": base_url,
        "template": template,
        "marker": marker,
        "digest": hasher.hexdigest(),
        "storage_driver": storage_driver,
        "admin_count": table_counts["admins"],
        "article_count": table_counts["articles"],
        "attachment_count": table_counts["attachments"],
        "table_counts": table_counts,
        "schema_version": SIMULATOR_SCHEMA_VERSION,
    }


# ---------------------------------------------------------------------------
# Public SQLite Simulator API
# ---------------------------------------------------------------------------


def seed(db: Path, domain: str, template: str, marker: str, *, blank=False,
         scheme="https", password=None) -> dict[str, Any]:
    """Initialize a fresh private SQLite site database for simulator testing."""
    target_path = _validate_path(
        db,
        role="db",
        must_not_exist=True,
        allow_create_parent=True,
    )
    norm_domain = _validate_domain(domain)
    norm_template = _validate_template(template)
    norm_marker = _validate_marker(marker)
    _ensure_parent_dir(target_path, role="db")

    slug = _domain_slug(norm_domain)
    if scheme not in ("http", "https"):
        raise SnapshotSchemaError("invalid site scheme")
    base_url = f"{scheme}://{norm_domain}"
    site_token_secret = secrets.token_hex(24)
    admin_salt = secrets.token_hex(16)
    admin_hash = _hash_password_salted(password or secrets.token_hex(24), admin_salt)
    hero_digest = hashlib.sha256(
        f"{norm_domain}|{norm_template}|{norm_marker}|hero".encode("utf-8")
    ).hexdigest()
    logo_digest = hashlib.sha256(
        f"{norm_domain}|{norm_template}|logo".encode("utf-8")
    ).hexdigest()

    fd, temp_name = tempfile.mkstemp(
        prefix=".anqidock-seed-",
        suffix=".db.tmp",
        dir=str(target_path.parent),
    )
    os.close(fd)
    temp_path = Path(temp_name)
    _chmod_private(temp_path)

    conn: sqlite3.Connection | None = None
    try:
        conn = _open_sqlite_readwrite(temp_path)
        conn.execute("BEGIN IMMEDIATE")
        for table_name in _SIMULATOR_TABLE_NAMES:
            conn.execute(_CREATE_TABLE_SQL[table_name])

        conn.executemany(
            _INSERT_TABLE_SQL["site_settings"],
            [
                ("base_url", base_url, 0, 1),
                ("domain", norm_domain, 0, 1),
                ("marker", norm_marker, 0, 1),
                ("site_name", f"AnqiSite {norm_domain}", 0, 1),
                ("site_status", "active", 0, 1),
                ("template", norm_template, 0, 1),
                ("token_secret", site_token_secret, 1, 1),
            ],
        )
        conn.executemany(
            _INSERT_TABLE_SQL["admins"],
            [
                (
                    1,
                    "admin" if blank else f"admin_{slug}",
                    f"admin@{norm_domain}",
                    "superadmin",
                    admin_hash,
                    1,
                )
            ],
        )
        conn.executemany(
            _INSERT_TABLE_SQL["storage_config"],
            [
                (
                    1,
                    "local",
                    f"public/uploads/{slug}",
                    f"{base_url}/uploads/{slug}",
                    20,
                    0,
                    "",
                )
            ],
        )
        conn.executemany(
            _INSERT_TABLE_SQL["template_config"],
            [
                (
                    1,
                    norm_template,
                    "adaptive",
                    "default",
                    f"/static/{norm_template}",
                    1,
                )
            ],
        )
        conn.executemany(
            _INSERT_TABLE_SQL["articles"],
            [] if blank else [
                (
                    1,
                    "home",
                    f"{norm_domain} Home [{norm_marker}]",
                    f"Business landing content for {norm_domain} using template {norm_template}; marker={norm_marker}.",
                    norm_marker,
                    "published",
                    1,
                ),
                (
                    2,
                    "about",
                    f"About {norm_domain}",
                    f"Site profile for {norm_domain}; verified business marker={norm_marker}.",
                    norm_marker,
                    "published",
                    1,
                ),
            ],
        )
        conn.executemany(
            _INSERT_TABLE_SQL["attachments"],
            [] if blank else [
                (
                    1,
                    f"public/uploads/{slug}/hero.png",
                    "hero.png",
                    "image/png",
                    4096 + (len(norm_marker) * 16),
                    hero_digest,
                    "local",
                ),
                (
                    2,
                    f"public/uploads/{slug}/logo.svg",
                    "logo.svg",
                    "image/svg+xml",
                    1024,
                    logo_digest,
                    "local",
                ),
            ],
        )
        summary = _validate_simulator_invariants(conn)
        conn.execute("COMMIT")

        integrity_row = conn.execute("PRAGMA integrity_check").fetchone()
        if not integrity_row or integrity_row[0] != "ok":
            raise SnapshotError("SQLite integrity check failed after seed")

        conn.close()
        conn = None
        _atomic_publish_new_file(temp_path, target_path)
        return summary
    except Exception:
        if conn is not None:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            try:
                conn.close()
            except sqlite3.Error:
                pass
        _cleanup_sqlite_temp(temp_path)
        raise


def inspect_site(db: Path) -> dict[str, Any]:
    """Read-only inspection of a simulator SQLite database without leaking credentials."""
    db_path = _validate_path(db, role="db", must_exist=True)
    conn: sqlite3.Connection | None = None
    try:
        conn = _open_sqlite_readonly(db_path)
        conn.execute("BEGIN")
        _verify_simulator_sqlite_schema(conn)
        summary = _validate_simulator_invariants(conn)
        conn.execute("ROLLBACK")
        return summary
    except SnapshotError:
        raise
    except sqlite3.DatabaseError as exc:
        raise SnapshotSchemaError("Target file is not a valid simulator SQLite database") from exc
    finally:
        if conn is not None:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            try:
                conn.close()
            except sqlite3.Error:
                pass


def set_marker(db: Path, marker: str) -> dict[str, Any]:
    """Simulate a business content write by updating marker-driven site records."""
    db_path = _validate_path(db, role="db", must_exist=True)
    norm_marker = _validate_marker(marker)

    conn: sqlite3.Connection | None = None
    try:
        conn = _open_sqlite_readwrite(db_path)
        conn.execute("BEGIN IMMEDIATE")
        _verify_simulator_sqlite_schema(conn)

        settings_rows = dict(
            conn.execute(
                'SELECT "setting_key", "setting_value" FROM "site_settings" '
                'WHERE "setting_key" IN (?, ?)',
                ("domain", "template"),
            ).fetchall()
        )
        domain = _validate_domain(settings_rows.get("domain"))
        template = _validate_template(settings_rows.get("template"))

        updated = conn.execute(
            'UPDATE "site_settings" '
            'SET "setting_value" = ?, "updated_seq" = "updated_seq" + 1 '
            'WHERE "setting_key" = ? AND "is_secret" = 0',
            (norm_marker, "marker"),
        ).rowcount
        if updated != 1:
            raise SnapshotSchemaError("Site database missing canonical 'marker' setting")

        conn.execute(
            'UPDATE "articles" '
            'SET "title" = ?, "body" = ?, "marker" = ?, "revision" = "revision" + 1 '
            'WHERE "slug" = ?',
            (
                f"{domain} Home [{norm_marker}]",
                f"Business landing content for {domain} using template {template}; marker={norm_marker}.",
                norm_marker,
                "home",
            ),
        )
        conn.execute(
            'UPDATE "articles" '
            'SET "body" = ?, "marker" = ?, "revision" = "revision" + 1 '
            'WHERE "slug" != ?',
            (
                f"Site profile for {domain}; verified business marker={norm_marker}.",
                norm_marker,
                "home",
            ),
        )
        hero_digest = hashlib.sha256(
            f"{domain}|{template}|{norm_marker}|hero".encode("utf-8")
        ).hexdigest()
        conn.execute(
            'UPDATE "attachments" '
            'SET "size_bytes" = ?, "sha256" = ? '
            'WHERE "filename" = ?',
            (4096 + (len(norm_marker) * 16), hero_digest, "hero.png"),
        )

        summary = _validate_simulator_invariants(conn)
        conn.execute("COMMIT")
        return summary
    except SnapshotError:
        if conn is not None:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        raise
    except sqlite3.DatabaseError as exc:
        if conn is not None:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        raise SnapshotError("Failed to update marker in simulator database") from exc
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass


def dump_site(db: Path, dest: Path) -> SnapshotExportResult:
    """Create a file-backed single-transaction structured logical snapshot of ``db``."""
    db_path = _validate_path(db, role="db", must_exist=True)
    dest_path = _validate_path(dest, role="dest", allow_create_parent=True)
    _ensure_parent_dir(dest_path, role="dest")

    if db_path.resolve(strict=True) == dest_path.resolve():
        raise SnapshotPathError("dest must not resolve to the source database path")

    snapshot_id = secrets.token_hex(16)
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    fd, temp_name = tempfile.mkstemp(
        prefix=".anqidock-snap-",
        suffix=".ndjson.tmp",
        dir=str(dest_path.parent),
    )
    temp_path = Path(temp_name)
    _chmod_private(temp_path)

    conn: sqlite3.Connection | None = None
    out_file: BinaryIO | None = None
    try:
        out_file = os.fdopen(fd, "wb")
        fd = -1  # Ownership transferred to out_file.

        conn = _open_sqlite_readonly(db_path)
        conn.execute("BEGIN")
        _verify_simulator_sqlite_schema(conn)
        _validate_simulator_invariants(conn)

        hasher = hashlib.sha256()
        payload_bytes = 0
        total_rows = 0

        def _write_payload_record(record: dict[str, Any]) -> None:
            nonlocal payload_bytes
            raw = _canonical_json_line(record)
            if len(raw) > MAX_LINE_BYTES:
                raise SnapshotLimitError("Snapshot record exceeds maximum line length")
            hasher.update(raw)
            out_file.write(raw)
            payload_bytes += len(raw)

        _write_payload_record(
            {
                "type": "header",
                "format": SNAPSHOT_FORMAT,
                "engine": ENGINE_SQLITE_SIMULATOR,
                "schema_version": SIMULATOR_SCHEMA_VERSION,
                "snapshot_id": snapshot_id,
                "created_at": created_at,
                "consistent_tx": True,
                "tables": list(_SIMULATOR_TABLE_NAMES),
            }
        )

        for table_name in _SIMULATOR_TABLE_NAMES:
            spec = SIMULATOR_SCHEMA[table_name]
            _write_payload_record(
                {
                    "type": "table",
                    "name": table_name,
                    "columns": [col.to_snapshot_dict() for col in spec.columns],
                }
            )
            table_rows = 0
            cur = conn.execute(_SELECT_TABLE_SQL[table_name])
            try:
                while True:
                    batch = cur.fetchmany(_DEFAULT_BATCH_SIZE)
                    if not batch:
                        break
                    for row in batch:
                        values = list(row)
                        for col, val in zip(spec.columns, values):
                            _validate_simulator_cell(table_name, col, val)
                        _write_payload_record(
                            {
                                "type": "row",
                                "table": table_name,
                                "values": values,
                            }
                        )
                        table_rows += 1
                        total_rows += 1
                        if table_rows > spec.max_rows or total_rows > DEFAULT_MAX_SNAPSHOT_ROWS:
                            raise SnapshotLimitError("Snapshot row limit exceeded during dump")
            finally:
                cur.close()

            _write_payload_record(
                {
                    "type": "table_end",
                    "name": table_name,
                    "row_count": table_rows,
                }
            )

        digest_hex = hasher.hexdigest()
        footer_bytes = _canonical_json_line(
            {
                "type": "footer",
                "table_count": len(_SIMULATOR_TABLE_NAMES),
                "total_rows": total_rows,
                "payload_bytes": payload_bytes,
                "sha256": digest_hex,
            }
        )
        out_file.write(footer_bytes)
        out_file.flush()
        os.fsync(out_file.fileno())
        total_byte_size = payload_bytes + len(footer_bytes)
        out_file.close()
        out_file = None

        conn.execute("ROLLBACK")
        conn.close()
        conn = None

        os.replace(temp_path, dest_path)
        _chmod_private(dest_path)

        return SnapshotExportResult(
            dest=dest_path,
            engine=ENGINE_SQLITE_SIMULATOR,
            snapshot_id=snapshot_id,
            table_count=len(_SIMULATOR_TABLE_NAMES),
            total_rows=total_rows,
            byte_size=total_byte_size,
            payload_bytes=payload_bytes,
            sha256=digest_hex,
            consistent_tx=True,
        )
    except Exception:
        if out_file is not None:
            try:
                out_file.close()
            except OSError:
                pass
        elif fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if conn is not None:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            try:
                conn.close()
            except sqlite3.Error:
                pass
        try:
            temp_path.unlink()
        except OSError:
            pass
        raise


def restore_site(
    src: Path,
    db: Path,
    max_bytes: int,
    *,
    max_rows: int = DEFAULT_MAX_SNAPSHOT_ROWS,
) -> dict[str, Any]:
    """Strictly validate a structured snapshot and atomically create a brand-new SQLite DB.

    Never executes external SQL, never opens ``src`` as a SQLite database, and never
    overwrites an existing target database at ``db``.
    """
    src_path = _validate_path(src, role="src", must_exist=True)
    db_path = _validate_path(
        db,
        role="db",
        must_not_exist=True,
        allow_create_parent=True,
    )
    byte_limit = _validate_positive_int(max_bytes, "max_bytes")
    row_limit = _validate_positive_int(max_rows, "max_rows")

    _ensure_parent_dir(db_path, role="db")
    if src_path.resolve(strict=True) == db_path.resolve():
        raise SnapshotPathError("db target must not resolve to the source snapshot path")

    src_fd = _open_regular_file_readonly_fd(src_path, max_bytes=byte_limit)

    temp_fd, temp_name = tempfile.mkstemp(
        prefix=".anqidock-restore-",
        suffix=".db.tmp",
        dir=str(db_path.parent),
    )
    os.close(temp_fd)
    temp_db = Path(temp_name)
    _chmod_private(temp_db)

    conn: sqlite3.Connection | None = None
    try:
        conn = _open_sqlite_readwrite(temp_db)
        conn.execute("BEGIN IMMEDIATE")
        for table_name in _SIMULATOR_TABLE_NAMES:
            conn.execute(_CREATE_TABLE_SQL[table_name])

        _stream_validate_and_load_simulator(
            src_fd,
            conn=conn,
            max_bytes=byte_limit,
            max_rows=row_limit,
        )

        summary = _validate_simulator_invariants(conn)
        conn.execute("COMMIT")

        integrity_row = conn.execute("PRAGMA integrity_check").fetchone()
        if not integrity_row or integrity_row[0] != "ok":
            raise SnapshotError("Restored SQLite database failed integrity check")

        conn.close()
        conn = None

        _atomic_publish_new_file(temp_db, db_path)
        return summary
    except Exception:
        if conn is not None:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            try:
                conn.close()
            except sqlite3.Error:
                pass
        _cleanup_sqlite_temp(temp_db)
        raise
    finally:
        try:
            os.close(src_fd)
        except OSError:
            pass


def _stream_validate_and_load_simulator(
    src_fd: int,
    *,
    conn: sqlite3.Connection | None,
    max_bytes: int,
    max_rows: int,
) -> dict[str, Any]:
    """Streaming state machine validating a simulator snapshot (and optionally loading into ``conn``)."""
    state = "EXPECT_HEADER"
    hasher = hashlib.sha256()
    payload_bytes = 0
    total_rows = 0
    expected_tables: tuple[str, ...] = ()
    next_table_index = 0
    current_table: str | None = None
    current_spec: TableSpec | None = None
    current_table_rows = 0
    header_meta: dict[str, Any] = {}
    footer_meta: dict[str, Any] = {}

    for raw_line in _iter_bounded_ndjson_lines(src_fd, max_bytes=max_bytes):
        try:
            text_line = raw_line.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SnapshotFormatError("Snapshot contains invalid UTF-8 bytes") from exc

        record = _parse_json_strict(text_line)
        rec_type = record.get("type")

        if state == "DONE":
            raise SnapshotFormatError("Unexpected trailing data after snapshot footer")

        if state == "EXPECT_HEADER":
            if rec_type != "header":
                raise SnapshotFormatError("Snapshot must start with a header record")
            allowed_keys = {
                "type",
                "format",
                "engine",
                "schema_version",
                "snapshot_id",
                "created_at",
                "consistent_tx",
                "tables",
            }
            if set(record.keys()) != allowed_keys:
                raise SnapshotFormatError("Snapshot header contains unexpected or missing fields")
            if record["format"] != SNAPSHOT_FORMAT:
                raise SnapshotFormatError("Unsupported snapshot format")
            if record["engine"] != ENGINE_SQLITE_SIMULATOR:
                raise SnapshotFormatError(
                    "Snapshot engine is not compatible with SQLite simulator restore"
                )
            if record["schema_version"] != SIMULATOR_SCHEMA_VERSION or not _is_strict_int(
                record["schema_version"]
            ):
                raise SnapshotSchemaError("Unsupported simulator schema version")
            if record["consistent_tx"] is not True:
                raise SnapshotFormatError("Snapshot was not captured in a consistent transaction")
            snapshot_id = record["snapshot_id"]
            if not isinstance(snapshot_id, str) or not re.fullmatch(r"[0-9a-f]{16,64}", snapshot_id):
                raise SnapshotFormatError("Invalid snapshot_id in header")
            if not isinstance(record["created_at"], str) or len(record["created_at"]) > 64:
                raise SnapshotFormatError("Invalid created_at timestamp in header")
            tables = record["tables"]
            if not isinstance(tables, list) or tuple(tables) != _SIMULATOR_TABLE_NAMES:
                raise SnapshotSchemaError(
                    "Snapshot header table list does not match canonical simulator schema"
                )
            expected_tables = tuple(tables)
            header_meta = record
            hasher.update(raw_line)
            payload_bytes += len(raw_line)
            state = "EXPECT_TABLE_OR_FOOTER"
            continue

        if state == "EXPECT_TABLE_OR_FOOTER":
            if rec_type == "table":
                if next_table_index >= len(expected_tables):
                    raise SnapshotSchemaError("Snapshot contains more tables than declared")
                if set(record.keys()) != {"type", "name", "columns"}:
                    raise SnapshotFormatError("Malformed table record fields")
                table_name = record["name"]
                expected_name = expected_tables[next_table_index]
                if table_name != expected_name:
                    raise SnapshotSchemaError(
                        f"Unexpected or out-of-order table '{table_name}'"
                    )
                spec = SIMULATOR_SCHEMA[expected_name]
                expected_cols = [col.to_snapshot_dict() for col in spec.columns]
                if record["columns"] != expected_cols:
                    raise SnapshotSchemaError(
                        f"Table '{table_name}' column structure does not match canonical schema"
                    )
                current_table = table_name
                current_spec = spec
                current_table_rows = 0
                hasher.update(raw_line)
                payload_bytes += len(raw_line)
                state = "IN_TABLE"
                continue

            if rec_type == "footer":
                if next_table_index != len(expected_tables):
                    raise SnapshotSchemaError("Snapshot is missing one or more required tables")
                if set(record.keys()) != {
                    "type",
                    "table_count",
                    "total_rows",
                    "payload_bytes",
                    "sha256",
                }:
                    raise SnapshotFormatError("Malformed snapshot footer fields")
                declared_tables = record["table_count"]
                declared_rows = record["total_rows"]
                declared_bytes = record["payload_bytes"]
                declared_sha = record["sha256"]

                if not _is_strict_int(declared_tables) or declared_tables != len(expected_tables):
                    raise SnapshotLimitError("Footer table_count does not match streamed tables")
                if not _is_strict_int(declared_rows) or declared_rows != total_rows:
                    raise SnapshotLimitError("Footer total_rows does not match streamed rows")
                if declared_rows > max_rows:
                    raise SnapshotLimitError("Footer total_rows exceeds max_rows limit")
                if not _is_strict_int(declared_bytes) or declared_bytes != payload_bytes:
                    raise SnapshotLimitError("Footer payload_bytes does not match actual bytes")
                if declared_bytes > max_bytes:
                    raise SnapshotLimitError("Footer payload_bytes exceeds max_bytes limit")
                if not isinstance(declared_sha, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", declared_sha
                ):
                    raise SnapshotFormatError("Footer sha256 is malformed")
                if not hmac.compare_digest(declared_sha, hasher.hexdigest()):
                    raise SnapshotFormatError("Snapshot SHA-256 integrity verification failed")
                footer_meta = record
                state = "DONE"
                continue

            raise SnapshotFormatError(f"Unexpected record type '{rec_type}' between tables")

        if state == "IN_TABLE":
            assert current_table is not None and current_spec is not None
            if rec_type == "row":
                if set(record.keys()) != {"type", "table", "values"}:
                    raise SnapshotFormatError("Malformed row record fields")
                if record["table"] != current_table:
                    raise SnapshotSchemaError("Row table name does not match active table")
                values = record["values"]
                if not isinstance(values, list) or len(values) != len(current_spec.columns):
                    raise SnapshotSchemaError(
                        f"Row column count mismatch for table '{current_table}'"
                    )
                validated_values = [
                    _validate_simulator_cell(current_table, col, val)
                    for col, val in zip(current_spec.columns, values)
                ]
                current_table_rows += 1
                total_rows += 1
                if current_table_rows > current_spec.max_rows:
                    raise SnapshotLimitError(
                        f"Row limit exceeded for table '{current_table}'"
                    )
                if total_rows > max_rows:
                    raise SnapshotLimitError(
                        f"Total row count exceeds max_rows limit ({max_rows})"
                    )
                if conn is not None:
                    try:
                        conn.execute(_INSERT_TABLE_SQL[current_table], validated_values)
                    except sqlite3.IntegrityError as exc:
                        raise SnapshotSchemaError(
                            f"Constraint violation while loading table '{current_table}'"
                        ) from exc
                hasher.update(raw_line)
                payload_bytes += len(raw_line)
                continue

            if rec_type == "table_end":
                if set(record.keys()) != {"type", "name", "row_count"}:
                    raise SnapshotFormatError("Malformed table_end record fields")
                if record["name"] != current_table:
                    raise SnapshotSchemaError("table_end name does not match active table")
                declared_table_rows = record["row_count"]
                if not _is_strict_int(declared_table_rows) or declared_table_rows != current_table_rows:
                    raise SnapshotLimitError(
                        f"table_end row_count mismatch on table '{current_table}'"
                    )
                if declared_table_rows > current_spec.max_rows:
                    raise SnapshotLimitError(
                        f"table_end row_count exceeds table limit on '{current_table}'"
                    )
                hasher.update(raw_line)
                payload_bytes += len(raw_line)
                current_table = None
                current_spec = None
                current_table_rows = 0
                next_table_index += 1
                state = "EXPECT_TABLE_OR_FOOTER"
                continue

            raise SnapshotFormatError(f"Unexpected record type '{rec_type}' inside table")

    if state != "DONE":
        raise SnapshotFormatError("Snapshot file is truncated (missing footer)")

    return {
        "format": header_meta["format"],
        "engine": header_meta["engine"],
        "snapshot_id": header_meta["snapshot_id"],
        "tables": list(expected_tables),
        "table_count": footer_meta["table_count"],
        "total_rows": footer_meta["total_rows"],
        "payload_bytes": footer_meta["payload_bytes"],
        "sha256": footer_meta["sha256"],
    }


def validate_snapshot_file(
    src: Path,
    *,
    max_bytes: int = DEFAULT_MAX_SNAPSHOT_BYTES,
    max_rows: int = DEFAULT_MAX_SNAPSHOT_ROWS,
    expect_engine: str | None = None,
) -> dict[str, Any]:
    """Validate a structured snapshot file (simulator or MySQL readonly) without writing any DB."""
    src_path = _validate_path(src, role="src", must_exist=True)
    byte_limit = _validate_positive_int(max_bytes, "max_bytes")
    row_limit = _validate_positive_int(max_rows, "max_rows")

    src_fd = _open_regular_file_readonly_fd(src_path, max_bytes=byte_limit)
    try:
        state = "EXPECT_HEADER"
        hasher = hashlib.sha256()
        payload_bytes = 0
        total_rows = 0
        expected_tables: list[str] = []
        next_table_index = 0
        current_table: str | None = None
        current_col_count = 0
        current_table_rows = 0
        header_meta: dict[str, Any] = {}
        footer_meta: dict[str, Any] = {}

        for raw_line in _iter_bounded_ndjson_lines(src_fd, max_bytes=byte_limit):
            try:
                text_line = raw_line.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise SnapshotFormatError("Snapshot contains invalid UTF-8 bytes") from exc
            record = _parse_json_strict(text_line)
            rec_type = record.get("type")

            if state == "DONE":
                raise SnapshotFormatError("Unexpected trailing data after snapshot footer")

            if state == "EXPECT_HEADER":
                if rec_type != "header":
                    raise SnapshotFormatError("Snapshot must start with a header record")
                if record.get("format") != SNAPSHOT_FORMAT:
                    raise SnapshotFormatError("Unsupported snapshot format")
                engine = record.get("engine")
                if engine not in (ENGINE_SQLITE_SIMULATOR, ENGINE_MYSQL_READONLY):
                    raise SnapshotFormatError("Unsupported snapshot engine")
                if expect_engine is not None and engine != expect_engine:
                    raise SnapshotFormatError(f"Expected snapshot engine '{expect_engine}'")
                if record.get("consistent_tx") is not True:
                    raise SnapshotFormatError("Snapshot was not captured in a consistent transaction")
                tables = record.get("tables")
                if not isinstance(tables, list) or not tables:
                    raise SnapshotSchemaError("Snapshot header must list at least one table")
                if engine == ENGINE_SQLITE_SIMULATOR:
                    if tuple(tables) != _SIMULATOR_TABLE_NAMES:
                        raise SnapshotSchemaError("Simulator snapshot tables do not match schema")
                else:
                    for tname in tables:
                        _validate_mysql_identifier(tname, kind="table name")
                    if len(set(tables)) != len(tables):
                        raise SnapshotSchemaError("Duplicate table names in snapshot header")
                expected_tables = list(tables)
                header_meta = record
                hasher.update(raw_line)
                payload_bytes += len(raw_line)
                state = "EXPECT_TABLE_OR_FOOTER"
                continue

            if state == "EXPECT_TABLE_OR_FOOTER":
                if rec_type == "table":
                    if next_table_index >= len(expected_tables):
                        raise SnapshotSchemaError("Snapshot contains extra undeclared table")
                    table_name = record.get("name")
                    if table_name != expected_tables[next_table_index]:
                        raise SnapshotSchemaError("Unexpected or out-of-order table in snapshot")
                    cols = record.get("columns")
                    if not isinstance(cols, list) or not cols:
                        raise SnapshotSchemaError("Table record missing column definitions")
                    if header_meta["engine"] == ENGINE_SQLITE_SIMULATOR:
                        spec = SIMULATOR_SCHEMA[table_name]
                        if cols != [c.to_snapshot_dict() for c in spec.columns]:
                            raise SnapshotSchemaError("Simulator table columns mismatch")
                    else:
                        for col in cols:
                            if not isinstance(col, dict):
                                raise SnapshotSchemaError("Malformed column definition")
                            _validate_mysql_identifier(col.get("name"), kind="column name")
                    current_table = table_name
                    current_col_count = len(cols)
                    current_table_rows = 0
                    hasher.update(raw_line)
                    payload_bytes += len(raw_line)
                    state = "IN_TABLE"
                    continue

                if rec_type == "footer":
                    if next_table_index != len(expected_tables):
                        raise SnapshotSchemaError("Snapshot missing declared tables")
                    if (
                        not _is_strict_int(record.get("table_count"))
                        or record["table_count"] != len(expected_tables)
                    ):
                        raise SnapshotLimitError("Footer table_count mismatch")
                    if (
                        not _is_strict_int(record.get("total_rows"))
                        or record["total_rows"] != total_rows
                    ):
                        raise SnapshotLimitError("Footer total_rows mismatch")
                    if (
                        not _is_strict_int(record.get("payload_bytes"))
                        or record["payload_bytes"] != payload_bytes
                    ):
                        raise SnapshotLimitError("Footer payload_bytes mismatch")
                    sha_val = record.get("sha256")
                    if not isinstance(sha_val, str) or not re.fullmatch(r"[0-9a-f]{64}", sha_val):
                        raise SnapshotFormatError("Malformed footer sha256")
                    if not hmac.compare_digest(sha_val, hasher.hexdigest()):
                        raise SnapshotFormatError("Snapshot SHA-256 verification failed")
                    footer_meta = record
                    state = "DONE"
                    continue

                raise SnapshotFormatError("Unexpected record type between tables")

            if state == "IN_TABLE":
                if rec_type == "row":
                    if record.get("table") != current_table:
                        raise SnapshotSchemaError("Row table mismatch")
                    vals = record.get("values")
                    if not isinstance(vals, list) or len(vals) != current_col_count:
                        raise SnapshotSchemaError("Row width mismatch")
                    if header_meta["engine"] == ENGINE_SQLITE_SIMULATOR:
                        assert current_table is not None
                        spec = SIMULATOR_SCHEMA[current_table]
                        for col, val in zip(spec.columns, vals):
                            _validate_simulator_cell(current_table, col, val)
                    current_table_rows += 1
                    total_rows += 1
                    if total_rows > row_limit:
                        raise SnapshotLimitError("Total rows exceed max_rows limit")
                    hasher.update(raw_line)
                    payload_bytes += len(raw_line)
                    continue

                if rec_type == "table_end":
                    if record.get("name") != current_table:
                        raise SnapshotSchemaError("table_end name mismatch")
                    if (
                        not _is_strict_int(record.get("row_count"))
                        or record["row_count"] != current_table_rows
                    ):
                        raise SnapshotLimitError("table_end row_count mismatch")
                    hasher.update(raw_line)
                    payload_bytes += len(raw_line)
                    current_table = None
                    current_col_count = 0
                    current_table_rows = 0
                    next_table_index += 1
                    state = "EXPECT_TABLE_OR_FOOTER"
                    continue

                raise SnapshotFormatError("Unexpected record type inside table")

        if state != "DONE":
            raise SnapshotFormatError("Snapshot file is truncated")

        return {
            "format": header_meta["format"],
            "engine": header_meta["engine"],
            "snapshot_id": header_meta["snapshot_id"],
            "tables": expected_tables,
            "table_count": footer_meta["table_count"],
            "total_rows": footer_meta["total_rows"],
            "payload_bytes": footer_meta["payload_bytes"],
            "sha256": footer_meta["sha256"],
        }
    finally:
        try:
            os.close(src_fd)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Read-only MySQL preflight & consistent single-transaction streaming export
# ---------------------------------------------------------------------------

_MYSQL_TABLES_SQL_FMT = (
    "SELECT TABLE_NAME, ENGINE, TABLE_ROWS, DATA_LENGTH, INDEX_LENGTH "
    "FROM information_schema.TABLES "
    "WHERE TABLE_SCHEMA = {ph} AND TABLE_TYPE = 'BASE TABLE' "
    "ORDER BY TABLE_NAME ASC"
)
_MYSQL_COLUMNS_SQL_FMT = (
    "SELECT TABLE_NAME, COLUMN_NAME, DATA_TYPE, IS_NULLABLE, COLUMN_KEY "
    "FROM information_schema.COLUMNS "
    "WHERE TABLE_SCHEMA = {ph} "
    "ORDER BY TABLE_NAME ASC, ORDINAL_POSITION ASC"
)
_MYSQL_TRIGGERS_SQL_FMT = (
    "SELECT TRIGGER_NAME, EVENT_OBJECT_TABLE, ACTION_TIMING, EVENT_MANIPULATION, ACTION_STATEMENT "
    "FROM information_schema.TRIGGERS "
    "WHERE TRIGGER_SCHEMA = {ph} "
    "ORDER BY TRIGGER_NAME ASC"
)
_MYSQL_VIEWS_SQL_FMT = (
    "SELECT TABLE_NAME, SECURITY_TYPE, VIEW_DEFINITION "
    "FROM information_schema.VIEWS "
    "WHERE TABLE_SCHEMA = {ph} "
    "ORDER BY TABLE_NAME ASC"
)
_MYSQL_EVENTS_SQL_FMT = (
    "SELECT EVENT_NAME, STATUS, EVENT_TYPE "
    "FROM information_schema.EVENTS "
    "WHERE EVENT_SCHEMA = {ph} "
    "ORDER BY EVENT_NAME ASC"
)
_MYSQL_PROCESSLIST_SQL = (
    "SELECT ID, DB, COMMAND, STATE, INFO "
    "FROM information_schema.PROCESSLIST "
    "WHERE ID <> CONNECTION_ID()"
)


def _resolve_paramstyle(conn: Any, explicit: str | None) -> str:
    if explicit is not None:
        style = explicit
    else:
        style = getattr(conn, "paramstyle", None)
        if style is None:
            mod = sys.modules.get(type(conn).__module__)
            style = getattr(mod, "paramstyle", None)
        if style is None:
            style = "qmark" if isinstance(conn, sqlite3.Connection) else "format"

    if style in ("format", "pyformat"):
        return "%s"
    if style == "qmark":
        return "?"
    raise SnapshotPreflightError(f"Unsupported DB-API paramstyle: {style}")


def _validate_dbapi_connection(conn: Any) -> None:
    if conn is None or not callable(getattr(conn, "cursor", None)):
        raise SnapshotPreflightError("A valid DB-API 2.0 connection with cursor() is required")


def _detect_cross_schema_reference(sql_body: Any, database: str) -> bool:
    """Inspect SQL definition internally for cross-schema references without storing/leaking SQL."""
    if not isinstance(sql_body, str) or not sql_body:
        return False
    db_lower = database.lower()
    for match in _CROSS_SCHEMA_REF_RE.finditer(sql_body):
        ref_schema = (match.group(1) or match.group(2) or "").lower()
        if ref_schema and ref_schema != db_lower and ref_schema not in _CROSS_SCHEMA_IGNORED_PREFIXES:
            return True
    return False


def _encode_mysql_cell(value: Any) -> Any:
    """Encode DB-API values into strict, lossless JSON-compatible representations."""
    if value is None or isinstance(value, (bool, int, str)):
        if isinstance(value, str) and len(value) > MAX_TEXT_VALUE_CHARS:
            raise SnapshotLimitError("Exported text cell exceeds maximum allowed length")
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise SnapshotFormatError("Non-finite float value cannot be exported")
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if len(raw) > MAX_TEXT_VALUE_CHARS:
            raise SnapshotLimitError("Exported binary cell exceeds maximum allowed length")
        return {"__type__": "bytes", "b64": base64.b64encode(raw).decode("ascii")}
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise SnapshotFormatError("Non-finite Decimal value cannot be exported")
        return {"__type__": "decimal", "v": str(value)}
    if isinstance(value, datetime):
        return {"__type__": "datetime", "v": value.isoformat()}
    if isinstance(value, date):
        return {"__type__": "date", "v": value.isoformat()}
    if isinstance(value, time):
        return {"__type__": "time", "v": value.isoformat()}
    raise SnapshotFormatError(f"Unsupported DB-API value type: {type(value).__name__}")


def _query_mysql_tables_and_columns(
    cursor: Any,
    database: str,
    ph: str,
) -> tuple[list[MySQLTableInfo], list[str], list[PreflightFinding]]:
    findings: list[PreflightFinding] = []
    non_tx_tables: list[str] = []

    cursor.execute(_MYSQL_TABLES_SQL_FMT.format(ph=ph), (database,))
    table_rows = list(cursor.fetchall() or [])

    cursor.execute(_MYSQL_COLUMNS_SQL_FMT.format(ph=ph), (database,))
    column_rows = list(cursor.fetchall() or [])

    cols_by_table: dict[str, list[ColumnSpec]] = {}
    for row in column_rows:
        tname, cname, dtype, is_nullable, col_key = row[:5]
        if not isinstance(tname, str) or not _MYSQL_IDENT_RE.fullmatch(tname):
            findings.append(
                PreflightFinding(
                    code="INVALID_IDENTIFIER",
                    severity="blocker",
                    object_type="table",
                    object_name="<invalid>",
                    message="Table name in information_schema.COLUMNS failed strict identifier check",
                )
            )
            continue
        if not isinstance(cname, str) or not _MYSQL_IDENT_RE.fullmatch(cname):
            findings.append(
                PreflightFinding(
                    code="INVALID_IDENTIFIER",
                    severity="blocker",
                    object_type="column",
                    object_name=tname,
                    message="Column name in information_schema.COLUMNS failed strict identifier check",
                )
            )
            continue
        cols_by_table.setdefault(tname, []).append(
            ColumnSpec(
                name=cname,
                col_type=str(dtype or "UNKNOWN").upper(),
                not_null=str(is_nullable or "").upper() != "YES",
                primary_key=str(col_key or "").upper() == "PRI",
            )
        )

    tables: list[MySQLTableInfo] = []
    for row in table_rows:
        tname, engine, est_rows, data_len, idx_len = row[:5]
        if not isinstance(tname, str) or not _MYSQL_IDENT_RE.fullmatch(tname):
            findings.append(
                PreflightFinding(
                    code="INVALID_IDENTIFIER",
                    severity="blocker",
                    object_type="table",
                    object_name="<invalid>",
                    message="Table name in information_schema.TABLES failed strict identifier check",
                )
            )
            continue
        engine_str = str(engine or "UNKNOWN")
        table_cols = tuple(cols_by_table.get(tname, ()))
        if not table_cols:
            findings.append(
                PreflightFinding(
                    code="MISSING_TABLE_COLUMNS",
                    severity="blocker",
                    object_type="table",
                    object_name=tname,
                    message=f"Table '{tname}' has no readable column metadata",
                )
            )
        if engine_str.upper() != "INNODB":
            non_tx_tables.append(tname)
            findings.append(
                PreflightFinding(
                    code="NON_TRANSACTIONAL_ENGINE",
                    severity="blocker",
                    object_type="table",
                    object_name=tname,
                    message=(
                        f"Table '{tname}' uses engine '{engine_str}' instead of InnoDB; "
                        "consistent single-transaction snapshot is blocked by default"
                    ),
                )
            )
        tables.append(
            MySQLTableInfo(
                name=tname,
                engine=engine_str,
                estimated_rows=max(0, int(est_rows or 0)),
                data_bytes=max(0, int(data_len or 0)),
                index_bytes=max(0, int(idx_len or 0)),
                columns=table_cols,
            )
        )

    if not tables:
        findings.append(
            PreflightFinding(
                code="EMPTY_DATABASE",
                severity="blocker",
                object_type="database",
                object_name=database,
                message="Target database contains zero base tables",
            )
        )

    return tables, non_tx_tables, findings


def preflight_mysql_database(
    conn: Any,
    database: str,
    *,
    paramstyle: str | None = None,
) -> MySQLPreflightReport:
    """Run read-only MySQL preflight checks via an injectable DB-API 2.0 connection.

    Inspects table engines, triggers, views, scheduled events, and active DDL /
    metadata-lock risks. Fails closed (default-block) on any query error or risk.
    """
    _validate_dbapi_connection(conn)
    db_name = _validate_mysql_identifier(database, kind="database name")
    ph = _resolve_paramstyle(conn, paramstyle)

    findings: list[PreflightFinding] = []
    tables: list[MySQLTableInfo] = []
    non_tx_tables: list[str] = []
    triggers: list[dict[str, Any]] = []
    views: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    ddl_risks: list[dict[str, Any]] = []

    cursor = conn.cursor()
    try:
        # 1. Tables & columns
        try:
            tables, non_tx_tables, tbl_findings = _query_mysql_tables_and_columns(
                cursor, db_name, ph
            )
            findings.extend(tbl_findings)
        except Exception as exc:
            findings.append(
                PreflightFinding(
                    code="PREFLIGHT_QUERY_FAILED",
                    severity="blocker",
                    object_type="database",
                    object_name=db_name,
                    message=f"Failed to query table/column metadata ({type(exc).__name__})",
                )
            )

        # 2. Triggers (never retain ACTION_STATEMENT SQL text)
        try:
            cursor.execute(_MYSQL_TRIGGERS_SQL_FMT.format(ph=ph), (db_name,))
            for row in cursor.fetchall() or []:
                trig_name, obj_table, timing, event_manip, action_stmt = row[:5]
                cross_schema = _detect_cross_schema_reference(action_stmt, db_name)
                triggers.append(
                    {
                        "name": str(trig_name),
                        "table": str(obj_table),
                        "timing": str(timing),
                        "event": str(event_manip),
                        "cross_schema_risk": cross_schema,
                    }
                )
                findings.append(
                    PreflightFinding(
                        code="CROSS_DB_TRIGGER" if cross_schema else "TRIGGERS_PRESENT",
                        severity="blocker",
                        object_type="trigger",
                        object_name=str(trig_name),
                        message=(
                            f"Trigger '{trig_name}' on table '{obj_table}' blocks automatic snapshot"
                        ),
                    )
                )
        except Exception as exc:
            findings.append(
                PreflightFinding(
                    code="PREFLIGHT_QUERY_FAILED",
                    severity="blocker",
                    object_type="trigger",
                    object_name=db_name,
                    message=f"Failed to inspect triggers ({type(exc).__name__})",
                )
            )

        # 3. Views (never retain VIEW_DEFINITION SQL text)
        try:
            cursor.execute(_MYSQL_VIEWS_SQL_FMT.format(ph=ph), (db_name,))
            for row in cursor.fetchall() or []:
                view_name, sec_type, view_def = row[:3]
                cross_schema = _detect_cross_schema_reference(view_def, db_name)
                views.append(
                    {
                        "name": str(view_name),
                        "security_type": str(sec_type or ""),
                        "cross_schema_risk": cross_schema,
                    }
                )
                findings.append(
                    PreflightFinding(
                        code="CROSS_DB_VIEW" if cross_schema else "VIEWS_PRESENT",
                        severity="blocker",
                        object_type="view",
                        object_name=str(view_name),
                        message=f"View '{view_name}' blocks automatic table-only snapshot",
                    )
                )
        except Exception as exc:
            findings.append(
                PreflightFinding(
                    code="PREFLIGHT_QUERY_FAILED",
                    severity="blocker",
                    object_type="view",
                    object_name=db_name,
                    message=f"Failed to inspect views ({type(exc).__name__})",
                )
            )

        # 4. Scheduled events
        try:
            cursor.execute(_MYSQL_EVENTS_SQL_FMT.format(ph=ph), (db_name,))
            for row in cursor.fetchall() or []:
                ev_name, status, ev_type = row[:3]
                events.append(
                    {
                        "name": str(ev_name),
                        "status": str(status or ""),
                        "event_type": str(ev_type or ""),
                    }
                )
                findings.append(
                    PreflightFinding(
                        code="EVENTS_PRESENT",
                        severity="blocker",
                        object_type="event",
                        object_name=str(ev_name),
                        message=(
                            f"Scheduled event '{ev_name}' ({status}) blocks snapshot until isolated"
                        ),
                    )
                )
        except Exception as exc:
            findings.append(
                PreflightFinding(
                    code="PREFLIGHT_QUERY_FAILED",
                    severity="blocker",
                    object_type="event",
                    object_name=db_name,
                    message=f"Failed to inspect scheduled events ({type(exc).__name__})",
                )
            )

        # 5. Active DDL / metadata-lock risk via PROCESSLIST (never retain raw SQL INFO)
        try:
            cursor.execute(_MYSQL_PROCESSLIST_SQL)
            for row in cursor.fetchall() or []:
                proc_id, proc_db, command, state_text, info = row[:5]
                state_str = str(state_text or "")
                info_str = str(info or "")
                state_lower = state_str.lower()
                ddl_match = _DDL_STATEMENT_RE.search(info_str)
                is_mdl_wait = "metadata lock" in state_lower
                same_db = (proc_db is not None and str(proc_db).lower() == db_name.lower())
                mentions_db = bool(
                    re.search(
                        rf"(?:`{re.escape(db_name)}`|\b{re.escape(db_name)}\b)\s*\.",
                        info_str,
                        re.IGNORECASE,
                    )
                )

                if (ddl_match and (same_db or mentions_db or proc_db is None)) or (
                    is_mdl_wait and (same_db or mentions_db or proc_db is None)
                ):
                    risk_entry = {
                        "process_id": int(proc_id) if _is_strict_int(proc_id) else 0,
                        "command": str(command or ""),
                        "state": state_str[:120],
                        "ddl_keyword": ddl_match.group(1).upper() if ddl_match else "",
                        "metadata_lock_wait": is_mdl_wait,
                    }
                    ddl_risks.append(risk_entry)
                    findings.append(
                        PreflightFinding(
                            code="ACTIVE_DDL_RISK",
                            severity="blocker",
                            object_type="process",
                            object_name=str(risk_entry["process_id"]),
                            message=(
                                "Active DDL or metadata-lock contention detected; "
                                "snapshot blocked to preserve transaction consistency"
                            ),
                        )
                    )
        except Exception as exc:
            findings.append(
                PreflightFinding(
                    code="PREFLIGHT_QUERY_FAILED",
                    severity="blocker",
                    object_type="process",
                    object_name=db_name,
                    message=f"Failed to inspect active DDL processes ({type(exc).__name__})",
                )
            )
    finally:
        try:
            cursor.close()
        except Exception:
            pass

    passed = not any(f.severity == "blocker" for f in findings)
    return MySQLPreflightReport(
        database=db_name,
        passed=passed,
        tables=tuple(tables),
        non_transactional_tables=tuple(non_tx_tables),
        triggers=tuple(triggers),
        views=tuple(views),
        events=tuple(events),
        ddl_risks=tuple(ddl_risks),
        findings=tuple(findings),
    )


def _table_schema_fingerprint(tables: Sequence[MySQLTableInfo]) -> list[tuple[Any, ...]]:
    return [
        (
            t.name,
            t.engine.upper(),
            tuple((c.name, c.col_type, c.not_null, c.primary_key) for c in t.columns),
        )
        for t in tables
    ]


def export_mysql_snapshot(
    conn: Any,
    database: str,
    dest: Path,
    *,
    max_bytes: int = DEFAULT_MAX_SNAPSHOT_BYTES,
    max_rows: int = DEFAULT_MAX_SNAPSHOT_ROWS,
    batch_size: int = _DEFAULT_BATCH_SIZE,
    paramstyle: str | None = None,
    preflight_report: MySQLPreflightReport | None = None,
) -> SnapshotExportResult:
    """Stream a single-transaction consistent logical snapshot from a read-only MySQL DB-API conn.

    Fails closed (default-block) if preflight reports any blocker, if consistent read-only
    transaction setup fails, or if DDL schema drift is detected inside the snapshot transaction.
    """
    _validate_dbapi_connection(conn)
    db_name = _validate_mysql_identifier(database, kind="database name")
    dest_path = _validate_path(dest, role="dest", allow_create_parent=True)
    byte_limit = _validate_positive_int(max_bytes, "max_bytes")
    row_limit = _validate_positive_int(max_rows, "max_rows")
    fetch_batch = _validate_positive_int(batch_size, "batch_size")
    ph = _resolve_paramstyle(conn, paramstyle)

    if preflight_report is None:
        report = preflight_mysql_database(conn, db_name, paramstyle=paramstyle)
    else:
        if not isinstance(preflight_report, MySQLPreflightReport):
            raise SnapshotPreflightError("preflight_report must be a MySQLPreflightReport")
        if preflight_report.database != db_name:
            raise SnapshotPreflightError("preflight_report database does not match export target")
        report = preflight_report

    if report.blocked:
        codes = ", ".join(sorted({b.code for b in report.blockers})) or "PREFLIGHT_BLOCKED"
        raise SnapshotPreflightError(
            f"MySQL snapshot export blocked by preflight ({codes})"
        )

    # Re-validate every table & column identifier before constructing any SELECT query.
    for tbl in report.tables:
        _validate_mysql_identifier(tbl.name, kind="table name")
        for col in tbl.columns:
            _validate_mysql_identifier(col.name, kind="column name")

    _ensure_parent_dir(dest_path, role="dest")
    snapshot_id = secrets.token_hex(16)
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    fd, temp_name = tempfile.mkstemp(
        prefix=".anqidock-mysql-snap-",
        suffix=".ndjson.tmp",
        dir=str(dest_path.parent),
    )
    temp_path = Path(temp_name)
    _chmod_private(temp_path)

    out_file: BinaryIO | None = None
    cursor: Any = None
    tx_started = False
    try:
        out_file = os.fdopen(fd, "wb")
        fd = -1

        cursor = conn.cursor()
        try:
            cursor.execute("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            cursor.execute("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            tx_started = True
        except Exception as exc:
            raise SnapshotExportError(
                f"Failed to start consistent read-only MySQL transaction ({type(exc).__name__})"
            ) from exc

        # Re-check table & column metadata inside the snapshot transaction to catch DDL drift.
        try:
            live_tables, live_non_tx, live_findings = _query_mysql_tables_and_columns(
                cursor, db_name, ph
            )
        except Exception as exc:
            raise SnapshotExportError(
                f"Failed to verify schema inside snapshot transaction ({type(exc).__name__})"
            ) from exc

        if live_non_tx or any(f.severity == "blocker" for f in live_findings):
            raise SnapshotDDLRiskError(
                "Schema risk detected inside snapshot transaction; export aborted"
            )
        if _table_schema_fingerprint(live_tables) != _table_schema_fingerprint(report.tables):
            raise SnapshotDDLRiskError(
                "Concurrent DDL schema drift detected between preflight and snapshot transaction"
            )

        hasher = hashlib.sha256()
        payload_bytes = 0
        total_rows = 0

        def _write_payload_record(record: dict[str, Any]) -> None:
            nonlocal payload_bytes
            raw = _canonical_json_line(record)
            if len(raw) > MAX_LINE_BYTES:
                raise SnapshotLimitError("Exported snapshot record exceeds line byte limit")
            if payload_bytes + len(raw) > byte_limit:
                raise SnapshotLimitError(
                    f"Exported snapshot exceeds max_bytes limit ({byte_limit} bytes)"
                )
            hasher.update(raw)
            out_file.write(raw)
            payload_bytes += len(raw)

        _write_payload_record(
            {
                "type": "header",
                "format": SNAPSHOT_FORMAT,
                "engine": ENGINE_MYSQL_READONLY,
                "database": db_name,
                "tx_isolation": "REPEATABLE READ",
                "snapshot_id": snapshot_id,
                "created_at": created_at,
                "consistent_tx": True,
                "tables": [tbl.name for tbl in report.tables],
            }
        )

        for tbl in report.tables:
            _write_payload_record(
                {
                    "type": "table",
                    "name": tbl.name,
                    "engine": tbl.engine,
                    "columns": [col.to_snapshot_dict() for col in tbl.columns],
                }
            )
            # Identifiers are strictly validated against ^[A-Za-z0-9_$]{1,64}$ above.
            col_list_sql = ", ".join(f"`{col.name}`" for col in tbl.columns)
            pk_cols = [col.name for col in tbl.columns if col.primary_key]
            order_clause = (
                " ORDER BY " + ", ".join(f"`{pk}` ASC" for pk in pk_cols)
                if pk_cols
                else ""
            )
            select_sql = f"SELECT {col_list_sql} FROM `{db_name}`.`{tbl.name}`{order_clause}"

            try:
                cursor.execute(select_sql)
            except Exception as exc:
                raise SnapshotExportError(
                    f"Failed reading table '{tbl.name}' in consistent transaction ({type(exc).__name__})"
                ) from exc

            table_rows = 0
            while True:
                batch = cursor.fetchmany(fetch_batch)
                if not batch:
                    break
                for row in batch:
                    row_seq = list(row)
                    if len(row_seq) != len(tbl.columns):
                        raise SnapshotDDLRiskError(
                            f"Column count changed while streaming table '{tbl.name}'"
                        )
                    encoded_values = [_encode_mysql_cell(v) for v in row_seq]
                    _write_payload_record(
                        {
                            "type": "row",
                            "table": tbl.name,
                            "values": encoded_values,
                        }
                    )
                    table_rows += 1
                    total_rows += 1
                    if total_rows > row_limit:
                        raise SnapshotLimitError(
                            f"Exported row count exceeds max_rows limit ({row_limit})"
                        )

            _write_payload_record(
                {
                    "type": "table_end",
                    "name": tbl.name,
                    "row_count": table_rows,
                }
            )

        digest_hex = hasher.hexdigest()
        footer_bytes = _canonical_json_line(
            {
                "type": "footer",
                "table_count": len(report.tables),
                "total_rows": total_rows,
                "payload_bytes": payload_bytes,
                "sha256": digest_hex,
            }
        )
        total_byte_size = payload_bytes + len(footer_bytes)
        if total_byte_size > byte_limit:
            raise SnapshotLimitError(
                f"Exported snapshot total size exceeds max_bytes limit ({byte_limit} bytes)"
            )
        out_file.write(footer_bytes)
        out_file.flush()
        os.fsync(out_file.fileno())
        out_file.close()
        out_file = None

        os.replace(temp_path, dest_path)
        _chmod_private(dest_path)

        return SnapshotExportResult(
            dest=dest_path,
            engine=ENGINE_MYSQL_READONLY,
            snapshot_id=snapshot_id,
            table_count=len(report.tables),
            total_rows=total_rows,
            byte_size=total_byte_size,
            payload_bytes=payload_bytes,
            sha256=digest_hex,
            consistent_tx=True,
        )
    except Exception:
        if out_file is not None:
            try:
                out_file.close()
            except OSError:
                pass
        elif fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            temp_path.unlink()
        except OSError:
            pass
        raise
    finally:
        if cursor is not None:
            try:
                cursor.close()
            except Exception:
                pass
        if tx_started and callable(getattr(conn, "rollback", None)):
            try:
                conn.rollback()
            except Exception:
                pass


def restore_mysql_snapshot(*args: Any, **kwargs: Any) -> NoReturn:
    """Hard-locked placeholder: live MySQL writes/imports are disabled pending host verification."""
    raise MySQLWriteLockedError(
        "Live MySQL snapshot import/write is hard-locked pending authorized target-host verification."
    )


import_mysql_snapshot = restore_mysql_snapshot
