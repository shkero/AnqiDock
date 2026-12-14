"""Zero-dependency archive preflight, sanitization, chunked upload, and SQL security scanner.

Compatible with Python 3.7 through Python 3.13+ (stdlib only, no 3.8+ syntax/APIs).
"""

import gzip
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tarfile
import threading
import time
import zipfile

from .reconcile import Denied, require
from .state import _write_atomic_0600, private_dir

CHUNK_SIZE = 2 * 1024 * 1024
MAX_CHUNK_BYTES = 4 * 1024 * 1024
MAX_SESSION_BYTES = 512 * 1024 * 1024
MAX_EXTRACTED_BYTES = 1024 * 1024 * 1024
MAX_EXTRACTED_FILES = 25000
MAX_SQL_BYTES = 256 * 1024 * 1024
SESSION_TTL = 7200
_COPY_BUF = 256 * 1024

_ARCHIVE_EXTS = (".tar.gz", ".tgz", ".tar", ".zip")
_SQL_EXTS = (".sql.gz", ".sql")

_IGNORED_NOISE_DIRS = frozenset({
    "__macosx", ".git", ".svn", ".hg", ".vscode", ".idea", "node_modules",
    "cache", "runtime", "logs", "proxy_cache_dir", ".well-known",
})
_IGNORED_ROOT_ONLY_FILES = frozenset({"config.json", "index.html", "404.html", "502.html"})
_IGNORED_ANYWHERE_FILES = frozenset({
    "anqicms", "anqicms.exe", ".user.ini", ".htaccess", ".ds_store", "thumbs.db", "desktop.ini",
})
_DANGEROUS_EXTS = frozenset({
    ".sql", ".gz", ".zip", ".tar", ".tgz", ".rar", ".7z",
    ".exe", ".dll", ".so", ".dylib", ".bat", ".cmd", ".sh", ".ps1", ".vbs",
    ".php", ".py", ".go", ".mod", ".sum", ".db", ".sqlite", ".sqlite3", ".log", ".bak",
})
_ALLOWED_ROOT_STATIC_EXTS = frozenset({".txt", ".xml", ".ico", ".html", ".htm", ".png", ".svg"})
_EXEC_MAGICS = (b"\x7fELF", b"MZ", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe")
_UPLOAD_ID_RE = re.compile(r"^[0-9a-f]{32}$")

_FORBIDDEN_SQL_STMT_HEADS = frozenset({
    "use", "grant", "revoke", "shutdown", "restart", "flush", "reset", "purge",
    "install", "uninstall", "load", "handler", "system", "source", "delimiter",
    "rename", "backup", "restore",
})
_FORBIDDEN_DB_OR_USER_DDL = frozenset({"database", "schema", "user", "event", "trigger", "procedure", "function", "plugin", "server", "logfile"})
_FORBIDDEN_ANYWHERE_KW = frozenset({"definer", "outfile", "dumpfile", "soname", "load_file"})


def _write_all(fd, data):
    view = memoryview(data)
    pos = 0
    total = len(view)
    while pos < total:
        n = os.write(fd, view[pos:])
        if n <= 0:
            raise OSError("short write")
        pos += n


def _rmtree_safe(target):
    target = Path(target)
    if not target.exists() and not target.is_symlink():
        return
    if target.is_symlink() or target.is_file():
        os.unlink(str(target))
        return
    for root, dirs, files in os.walk(str(target), topdown=False, followlinks=False):
        for fn in files:
            p = os.path.join(root, fn)
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass
            os.unlink(p)
        for dn in dirs:
            dp = os.path.join(root, dn)
            if os.path.islink(dp):
                os.unlink(dp)
            else:
                try:
                    os.chmod(dp, 0o700)
                except OSError:
                    pass
                os.rmdir(dp)
    if os.path.islink(str(target)):
        os.unlink(str(target))
    else:
        os.rmdir(str(target))


def _ends_with_any(lower_name, suffixes):
    for suf in suffixes:
        if lower_name.endswith(suf):
            return suf
    return ""


def _decode_zip_name(info):
    if info.flag_bits & 0x800:
        return info.filename
    raw_bytes = info.filename.encode("cp437", errors="replace")
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return raw_bytes.decode("gbk")
        except UnicodeDecodeError:
            return raw_bytes.decode("utf-8", errors="replace")


def _normalize_archive_path(raw_name, is_dir=False):
    text = str(raw_name or "").replace("\\", "/")
    require("\x00" not in text, "压缩包内包含非法空字符路径")
    require(not text.startswith("/"), "压缩包内禁止包含绝对路径：" + text)
    if len(text) >= 2 and text[1] == ":" and text[0].isalpha():
        raise Denied("压缩包内禁止包含盘符路径：" + text)
    stripped = text.rstrip("/")
    if not stripped or stripped == ".":
        return (), True
    raw_parts = stripped.split("/")
    parts = []
    for seg in raw_parts:
        if seg == "..":
            raise Denied("压缩包内包含路径穿越 (..) 条目：" + text)
        if not seg or seg == ".":
            continue
        parts.append(seg)
    if not parts:
        return (), True
    if raw_parts[0] == "" or (len(parts[0]) >= 2 and parts[0][1] == ":"):
        raise Denied("压缩包内包含非法根路径：" + text)
    return tuple(parts), bool(is_dir or text.endswith("/"))


def _archive_kind(path, orig_name=""):
    with open(str(path), "rb") as fh:
        head = fh.read(520)
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x01\x02")):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "tar"
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar"
    lower = str(orig_name or "").lower()
    if lower.endswith(".zip"):
        return "zip"
    if _ends_with_any(lower, (".tar.gz", ".tgz", ".tar")):
        return "tar"
    raise Denied("不支持的压缩包格式，请上传 .zip、.tar.gz、.tgz 或 .tar")


def _iter_archive_entries(archive_path, orig_name=""):
    """Yield `(raw_obj, parts, is_dir, declared_size)` safely for zip or tar archives."""
    kind = _archive_kind(archive_path, orig_name)
    entries = []
    if kind == "zip":
        try:
            with zipfile.ZipFile(str(archive_path), "r") as zf:
                for info in zf.infolist():
                    mode = (info.external_attr >> 16) & 0o170000
                    if mode and (
                        stat.S_ISLNK(mode)
                        or stat.S_ISFIFO(mode)
                        or stat.S_ISCHR(mode)
                        or stat.S_ISBLK(mode)
                        or stat.S_ISSOCK(mode)
                    ):
                        raise Denied("压缩包内包含软链接或特殊文件，出于安全策略已拒绝")
                    is_dir = info.is_dir() or stat.S_ISDIR(mode)
                    decoded = _decode_zip_name(info)
                    parts, is_dir = _normalize_archive_path(decoded, is_dir=is_dir)
                    if not parts:
                        continue
                    entries.append({
                        "kind": "zip",
                        "raw_name": info.filename,
                        "display_name": "/".join(parts),
                        "parts": parts,
                        "is_dir": is_dir,
                        "size": 0 if is_dir else int(info.file_size or 0),
                    })
        except (zipfile.BadZipFile, OSError, EOFError) as exc:
            raise Denied("ZIP 压缩包已损坏或无法解析") from exc
    else:
        try:
            with tarfile.open(str(archive_path), "r:*") as tf:
                for member in tf.getmembers():
                    if member.issym() or member.islnk():
                        raise Denied("压缩包内包含软链接或硬链接，出于安全策略已拒绝")
                    if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                        raise Denied("压缩包内包含特殊设备文件，出于安全策略已拒绝")
                    if not (member.isdir() or member.isreg()):
                        raise Denied("压缩包内包含非标准文件条目，已拒绝")
                    parts, is_dir = _normalize_archive_path(member.name, is_dir=member.isdir())
                    if not parts:
                        continue
                    entries.append({
                        "kind": "tar",
                        "raw_name": member.name,
                        "display_name": "/".join(parts),
                        "parts": parts,
                        "is_dir": is_dir,
                        "size": 0 if is_dir else int(member.size or 0),
                    })
        except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
            raise Denied("TAR 压缩包已损坏或无法解析") from exc
    return kind, entries


def _detect_strip_prefix(entries):
    """Locate the anchor directory containing both `public/` and `template/` (max 3 outer levels)."""
    dir_children = {}
    for item in entries:
        parts = item["parts"]
        if parts[0].lower() == "__macosx":
            continue
        limit = min(len(parts) if item["is_dir"] else len(parts) - 1, 4)
        for depth in range(limit):
            parent = parts[:depth]
            child = parts[depth].lower()
            dir_children.setdefault(parent, set()).add(child)

    candidates = [
        parent for parent, children in dir_children.items()
        if "public" in children and "template" in children
    ]
    if not candidates:
        raise Denied("压缩包内未同时检测到 public/ 与 template/ 目录，请确认站点结构")

    min_depth = min(len(c) for c in candidates)
    require(min_depth <= 3, "压缩包外层嵌套目录超过 3 层，请调整目录结构后重新打包")
    shallowest = [c for c in candidates if len(c) == min_depth]
    if len(shallowest) > 1:
        raise Denied("压缩包内存在多个并列的站点根目录，请只打包单个分站")
    return shallowest[0]


def _classify_member(rel_parts, is_dir):
    """Return ('extract'|'filter', tag_for_report) for a prefix-stripped path."""
    if not rel_parts:
        return "filter", ""
    lower_parts = [p.lower() for p in rel_parts]
    if lower_parts[0] in _IGNORED_NOISE_DIRS:
        return "filter", rel_parts[0] + "/"
    for seg in lower_parts[:-1]:
        if seg in _IGNORED_NOISE_DIRS:
            return "filter", seg + "/"

    leaf = lower_parts[-1]
    if leaf in _IGNORED_ANYWHERE_FILES:
        return "filter", rel_parts[-1]
    if len(rel_parts) == 1 and leaf in _IGNORED_ROOT_ONLY_FILES:
        return "filter", rel_parts[-1]
    if leaf.startswith(".env") or leaf.startswith(".user.ini"):
        return "filter", rel_parts[-1]

    if not is_dir:
        ext_sql = _ends_with_any(leaf, _SQL_EXTS)
        if ext_sql:
            return "filter", rel_parts[-1]
        _, ext = os.path.splitext(leaf)
        if ext in _DANGEROUS_EXTS:
            return "filter", rel_parts[-1]

    head = lower_parts[0]
    if head in ("public", "template"):
        if not is_dir and leaf.startswith(".") and head == "template" and leaf in (".ds_store",):
            return "filter", rel_parts[-1]
        return "extract", ""

    if len(rel_parts) == 1 and not is_dir:
        _, ext = os.path.splitext(leaf)
        if ext in _ALLOWED_ROOT_STATIC_EXTS:
            return "extract", ""
    return "filter", rel_parts[0] + ("/" if len(rel_parts) > 1 or is_dir else "")


def inspect_archive(archive_path, has_external_sql=False, orig_name=""):
    """Read-only TOC inspection: detect stripping prefix, templates, embedded SQL, and filtered junk."""
    kind, entries = _iter_archive_entries(archive_path, orig_name=orig_name)
    require(bool(entries), "压缩包为空")
    prefix = _detect_strip_prefix(entries)
    plen = len(prefix)

    sql_candidates = []
    templates_seen = set()
    templates_with_index = set()
    extract_files = 0
    extract_bytes = 0
    filtered = []
    filtered_seen = set()

    def note_filter(tag):
        if tag and tag not in filtered_seen:
            filtered_seen.add(tag)
            if len(filtered) < 24:
                filtered.append(tag)

    for item in entries:
        parts = item["parts"]
        lower_parts = [p.lower() for p in parts]
        if lower_parts[0] == "__macosx":
            note_filter("__MACOSX/")
            continue

        is_junk_ancestor = any(seg in {".git", ".svn", ".hg"} for seg in lower_parts[:-1])
        if not item["is_dir"] and not is_junk_ancestor and _ends_with_any(lower_parts[-1], _SQL_EXTS):
            sql_candidates.append(item)

        if plen and parts[:plen] != prefix:
            rel = parts
            if not (not item["is_dir"] and _ends_with_any(lower_parts[-1], _SQL_EXTS)):
                note_filter(rel[0] + ("/" if len(rel) > 1 or item["is_dir"] else ""))
            continue

        rel = parts[plen:]
        if not rel:
            continue
        decision, ftag = _classify_member(rel, item["is_dir"])
        if decision != "extract":
            note_filter(ftag)
            continue

        if not item["is_dir"]:
            extract_files += 1
            extract_bytes += item["size"]
            require(extract_files <= MAX_EXTRACTED_FILES, "压缩包文件数量超过上限（" + str(MAX_EXTRACTED_FILES) + "）")
            require(extract_bytes <= MAX_EXTRACTED_BYTES, "压缩包解压后体积超过 1 GB 上限")

            if len(rel) >= 3 and rel[0].lower() == "template":
                tpl_name = rel[1]
                templates_seen.add(tpl_name)
                sub = "/".join(x.lower() for x in rel[2:])
                if sub in ("index.html", "index/index.html"):
                    templates_with_index.add(tpl_name)
        elif len(rel) == 2 and rel[0].lower() == "template":
            templates_seen.add(rel[1])

    require(extract_files > 0, "压缩包未包含可部署的模板或静态资源文件")
    require(bool(templates_with_index), "未检测到包含 index.html 的可用模板目录（template/<模板名>/index.html）")

    embedded_sql = None
    if not has_external_sql:
        if len(sql_candidates) == 0:
            raise Denied("未上传独立 SQL 文件，且压缩包内未找到 .sql / .sql.gz 数据库文件")
        if len(sql_candidates) > 1:
            names = "、".join(c["display_name"] for c in sql_candidates[:4])
            raise Denied("压缩包内存在多个 SQL 文件（" + names + "），请只保留一个或单独上传 SQL")
        embedded_sql = sql_candidates[0]
        if embedded_sql["display_name"].lower().endswith(".sql") and embedded_sql["size"] > MAX_SQL_BYTES:
            raise Denied("SQL 文件体积超过 256 MB 上限")

    return {
        "kind": kind,
        "mode": "dual" if has_external_sql else "single_bundle",
        "strip_prefix": "/".join(prefix),
        "strip_parts": list(prefix),
        "file_count": extract_files,
        "extracted_bytes": extract_bytes,
        "templates": sorted(templates_with_index),
        "templates_all": sorted(templates_seen),
        "filtered": filtered,
        "embedded_sql_name": embedded_sql["display_name"] if embedded_sql else "",
        "embedded_sql_raw": embedded_sql["raw_name"] if embedded_sql else "",
    }


def _open_member_stream(archive_path, kind, raw_name, tf_or_zf):
    if kind == "zip":
        return tf_or_zf.open(raw_name, "r")
    member = tf_or_zf.getmember(raw_name)
    fh = tf_or_zf.extractfile(member)
    if fh is None:
        raise Denied("无法读取压缩包条目：" + raw_name)
    return fh


def _copy_limited(src_stream, dst_path, max_bytes, total_counter=None, check_root_exec=False, chmod_mode=0o644):
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(dst_path), flags, chmod_mode)
    written = 0
    first_chunk = True
    try:
        while True:
            buf = src_stream.read(_COPY_BUF)
            if not buf:
                break
            if first_chunk and check_root_exec:
                first_chunk = False
                for magic in _EXEC_MAGICS:
                    if buf.startswith(magic):
                        raise Denied("站点根目录禁止放入可执行二进制文件：" + os.path.basename(str(dst_path)))
            written += len(buf)
            if total_counter is not None:
                total_counter[0] += len(buf)
                require(total_counter[0] <= MAX_EXTRACTED_BYTES, "实际解压总体积超过 1 GB 安全上限（疑似压缩炸弹）")
            require(written <= max_bytes, "单个文件解压体积超过安全上限")
            _write_all(fd, buf)
    finally:
        os.close(fd)
    if os.name == "posix":
        os.chmod(str(dst_path), chmod_mode)
    return written


def _chown_tree(path, uid_gid):
    if os.name != "posix" or not uid_gid:
        return
    uid, gid = uid_gid
    for root, dirs, files in os.walk(str(path), followlinks=False):
        try:
            os.chown(root, uid, gid)
        except OSError:
            pass
        for dn in dirs:
            dp = os.path.join(root, dn)
            if not os.path.islink(dp):
                try:
                    os.chown(dp, uid, gid)
                except OSError:
                    pass
        for fn in files:
            fp = os.path.join(root, fn)
            if not os.path.islink(fp):
                try:
                    os.chown(fp, uid, gid)
                except OSError:
                    pass


def extract_archive_to_staging(archive_path, strip_parts, stage_dir, orig_name="", chown_uid_gid=None):
    """Extract allowlisted `public/`, `template/`, and root verification files into `stage_dir`."""
    kind, entries = _iter_archive_entries(archive_path, orig_name=orig_name)
    prefix = tuple(strip_parts or ())
    plen = len(prefix)
    stage = Path(stage_dir)
    require(not stage.is_symlink() and stage.is_dir(), "暂存目录状态异常")

    total_counter = [0]
    extracted_files = 0
    created_dirs = set()

    def ensure_dir(rel_dir_parts):
        cur = stage
        for part in rel_dir_parts:
            cur = cur / part
            key = str(cur)
            if key not in created_dirs:
                if cur.is_symlink():
                    raise Denied("目标路径存在异常软链接")
                cur.mkdir(mode=0o755, exist_ok=True)
                if os.name == "posix":
                    os.chmod(key, 0o755)
                created_dirs.add(key)
        return cur

    opener = zipfile.ZipFile(str(archive_path), "r") if kind == "zip" else tarfile.open(str(archive_path), "r:*")
    try:
        with opener as arc:
            for item in entries:
                parts = item["parts"]
                if plen and parts[:plen] != prefix:
                    continue
                rel = parts[plen:]
                if not rel:
                    continue
                decision, _ = _classify_member(rel, item["is_dir"])
                if decision != "extract":
                    continue
                if item["is_dir"]:
                    ensure_dir(rel)
                    continue

                extracted_files += 1
                require(extracted_files <= MAX_EXTRACTED_FILES, "解压文件数量超过上限")
                parent_dir = ensure_dir(rel[:-1])
                dst = parent_dir / rel[-1]
                require(not dst.is_symlink(), "禁止覆盖软链接目标")
                stream = _open_member_stream(archive_path, kind, item["raw_name"], arc)
                try:
                    _copy_limited(
                        stream,
                        dst,
                        MAX_EXTRACTED_BYTES,
                        total_counter=total_counter,
                        check_root_exec=(len(rel) == 1),
                        chmod_mode=0o644,
                    )
                finally:
                    stream.close()
        if os.name == "posix" and chown_uid_gid:
            _chown_tree(stage, chown_uid_gid)
    except Exception:
        _rmtree_safe(stage)
        raise

    return {"files": extracted_files, "bytes": total_counter[0]}


def _decompress_gzip_limited(src_stream, dst_path):
    gz = gzip.GzipFile(fileobj=src_stream, mode="rb")
    try:
        return _copy_limited(gz, dst_path, MAX_SQL_BYTES, total_counter=None, check_root_exec=False, chmod_mode=0o600)
    except (OSError, EOFError, ValueError) as exc:
        raise Denied("GZIP 压缩 SQL 损坏或超过大小限制") from exc
    finally:
        gz.close()


def extract_embedded_sql(archive_path, kind, raw_name, dest_sql_path):
    """Extract embedded `.sql` or `.sql.gz` from single-bundle archive to `dest_sql_path`."""
    is_gz = str(raw_name or "").lower().endswith(".gz")
    opener = zipfile.ZipFile(str(archive_path), "r") if kind == "zip" else tarfile.open(str(archive_path), "r:*")
    with opener as arc:
        stream = _open_member_stream(archive_path, kind, raw_name, arc)
        try:
            if is_gz:
                _decompress_gzip_limited(stream, dest_sql_path)
            else:
                _copy_limited(stream, dest_sql_path, MAX_SQL_BYTES, chmod_mode=0o600)
        finally:
            stream.close()
    return Path(dest_sql_path)


def materialize_sql_file(src_path, orig_name, dest_sql_path):
    """Prepare uploaded external `.sql` or `.sql.gz` into a plain `0o600` `.sql` file."""
    src = Path(src_path)
    with open(str(src), "rb") as fh:
        magic = fh.read(2)
    if magic == b"\x1f\x8b" or str(orig_name or "").lower().endswith(".gz"):
        with open(str(src), "rb") as fh:
            _decompress_gzip_limited(fh, dest_sql_path)
        return Path(dest_sql_path)
    size = os.path.getsize(str(src))
    require(0 < size <= MAX_SQL_BYTES, "SQL 文件为空或超过 256 MB 上限")
    with open(str(src), "rb") as fh:
        _copy_limited(fh, dest_sql_path, MAX_SQL_BYTES, chmod_mode=0o600)
    return Path(dest_sql_path)


def _unescape_mysql_string(raw):
    if "\\" not in raw and "''" not in raw:
        return raw
    out = []
    i = 0
    n = len(raw)
    escapes = {
        "0": "\x00", "'": "'", '"': '"', "b": "\b", "n": "\n",
        "r": "\r", "t": "\t", "Z": "\x1a", "\\": "\\",
    }
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            out.append(escapes.get(nxt, nxt))
            i += 2
        elif ch == "'" and i + 1 < n and raw[i + 1] == "'":
            out.append("'")
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _extract_settings_from_stmt(tokens, values_raw_literals, db_target):
    """Inspect captured single-quoted values inside `INSERT INTO settings` for `key='system'`."""
    lower_toks = [t.lower() for t in tokens]
    cols = []
    if "(" in lower_toks and "values" in lower_toks:
        val_idx = lower_toks.index("values")
        lp = -1
        rp = -1
        for idx in range(val_idx):
            if lower_toks[idx] == "(" and lp == -1:
                lp = idx
            elif lower_toks[idx] == ")":
                rp = idx
        if lp != -1 and rp > lp:
            cols = [c.strip("`").lower() for c in lower_toks[lp + 1:rp] if c != ","]

    for row_vals in values_raw_literals:
        val_json = None
        if cols and "key" in cols and "value" in cols:
            ki = cols.index("key")
            vi = cols.index("value")
            if ki < len(row_vals) and vi < len(row_vals) and row_vals[ki] == "system":
                val_json = row_vals[vi]
        else:
            for idx, item in enumerate(row_vals):
                if item == "system" and idx + 1 < len(row_vals):
                    cand = row_vals[idx + 1]
                    if cand is not None and cand.lstrip().startswith("{"):
                        val_json = cand
                        break
        if val_json:
            try:
                cfg = json.loads(val_json)
                if isinstance(cfg, dict):
                    return {
                        "base_url": str(cfg.get("base_url") or "").strip(),
                        "template_name": str(cfg.get("template_name") or "").strip() or "default",
                        "extra_urls": {
                            k: str(cfg.get(k) or "").strip()
                            for k in ("front_url", "mobile_url", "admin_url")
                            if str(cfg.get(k) or "").strip()
                        },
                        "raw_system": cfg,
                    }
            except ValueError:
                pass
    return None


def inspect_sql_file(sql_path, target_db):
    """Streaming security & schema check of a subsite `.sql` dump."""
    size = os.path.getsize(str(sql_path))
    require(0 < size <= MAX_SQL_BYTES, "SQL 文件为空或超过 256 MB 上限")

    target_lower = str(target_db or "").strip().lower()
    tables_created = set()
    tables_inserted = set()
    settings_system = None

    stmt_tokens = []
    stmt_kind = ""
    stmt_table = ""
    in_settings_insert = False
    settings_header_tokens = []
    settings_rows = []
    cur_row = []
    paren_depth = 0
    saw_values = False
    capture_flag = [False]

    STATE_NORMAL = 0
    STATE_COND = 1
    STATE_LINE_COMMENT = 2
    STATE_BLOCK_COMMENT = 3
    STATE_SQUOTE = 4
    STATE_DQUOTE = 5
    STATE_BQUOTE = 6

    state = STATE_NORMAL
    prev_state = STATE_NORMAL
    at_line_start = True
    squote_buf = []
    bquote_buf = []
    capture_str = False
    prev_tok = None
    prev2_tok = None
    prev3_tok = None

    def handle_token(tok_type, tok_val):
        nonlocal stmt_kind, stmt_table, in_settings_insert, settings_header_tokens
        nonlocal settings_rows, cur_row, paren_depth, saw_values, settings_system
        nonlocal prev_tok, prev2_tok, prev3_tok

        cur_tok = (tok_type, tok_val)

        if tok_type == ";" and tok_val == ";":
            if in_settings_insert and settings_system is None:
                found = _extract_settings_from_stmt(settings_header_tokens, settings_rows, target_lower)
                if found:
                    settings_system = found
            stmt_tokens.clear()
            stmt_kind = ""
            stmt_table = ""
            in_settings_insert = False
            settings_header_tokens = []
            settings_rows = []
            cur_row = []
            paren_depth = 0
            saw_values = False
            capture_flag[0] = False
            prev_tok = None
            prev2_tok = None
            prev3_tok = None
            return

        if tok_type in ("WORD", "IDENT") and prev_tok == (".", ".") and prev2_tok and prev2_tok[0] in ("WORD", "IDENT"):
            db_ref = prev2_tok[1].lower()
            is_session_var = prev3_tok == ("SYM", "@") and db_ref in ("session", "local")
            if not is_session_var and db_ref != target_lower:
                raise Denied("SQL 包含指向其他数据库的跨库引用（" + prev2_tok[1] + "." + tok_val + "），请导出纯单库 SQL")

        if tok_type == "WORD":
            low = tok_val.lower()
            if low in _FORBIDDEN_ANYWHERE_KW:
                raise Denied("SQL 包含禁止的高危关键字：" + tok_val.upper())
            if not stmt_tokens and low in _FORBIDDEN_SQL_STMT_HEADS:
                raise Denied("SQL 包含禁止的跨库或控制语句：" + tok_val.upper())
            if len(stmt_tokens) >= 1 and stmt_tokens[0][0] == "WORD":
                head = stmt_tokens[0][1].lower()
                if head in ("create", "drop", "alter") and len(stmt_tokens) <= 4:
                    prior_words = {tv.lower() for tt, tv in stmt_tokens[1:] if tt == "WORD"}
                    if "table" not in prior_words and "index" not in prior_words and low in _FORBIDDEN_DB_OR_USER_DDL:
                        raise Denied("SQL 包含禁止的跨库或高权限定义：" + head.upper() + " " + tok_val.upper())
                    if head == "create" and "table" not in prior_words and "index" not in prior_words and low == "view":
                        raise Denied("出于安全策略，分站导入不支持 VIEW 定义")
                if head == "set" and low == "password":
                    raise Denied("SQL 包含禁止的账户密码修改语句")
            if len(stmt_tokens) >= 1 and stmt_tokens[0][1].lower() == "set" and low in ("global", "persist", "persist_only"):
                raise Denied("SQL 包含禁止的全局系统变量修改 (SET " + tok_val.upper() + ")")

        prev3_tok = prev2_tok
        prev2_tok = prev_tok
        prev_tok = cur_tok

        if in_settings_insert:
            if not saw_values:
                if tok_type == "WORD" and tok_val.lower() == "values":
                    saw_values = True
                    capture_flag[0] = True
                elif len(settings_header_tokens) < 40:
                    settings_header_tokens.append(tok_val)
            else:
                if tok_val == "(":
                    paren_depth += 1
                    if paren_depth == 1:
                        cur_row = []
                elif tok_val == ")":
                    if paren_depth == 1:
                        if len(settings_rows) < 512:
                            settings_rows.append(cur_row)
                        cur_row = []
                    paren_depth = max(0, paren_depth - 1)
                elif paren_depth == 1 and tok_type != ",":
                    if len(cur_row) < 16:
                        if tok_type == "STR":
                            cur_row.append(tok_val)
                        elif tok_type in ("WORD", "NUM"):
                            cur_row.append(None if tok_val.lower() == "null" else tok_val)
                        else:
                            cur_row.append(None)
            return

        if len(stmt_tokens) < 16:
            stmt_tokens.append(cur_tok)

            # Identify table targets for CREATE TABLE and INSERT/REPLACE
            if len(stmt_tokens) >= 2 and stmt_tokens[0][0] == "WORD":
                h = stmt_tokens[0][1].lower()
                if h == "create":
                    # CREATE [TEMPORARY] TABLE [IF NOT EXISTS] [db.]tbl
                    words_and_idents = [tv for tt, tv in stmt_tokens if tt in ("WORD", "IDENT", ".", "(")]
                    if "(" in words_and_idents:
                        words_and_idents = words_and_idents[:words_and_idents.index("(")]
                    if "table" in [x.lower() for x in words_and_idents] and len(stmt_tokens) <= 10:
                        if words_and_idents[-1] == ".":
                            pass
                        elif len(words_and_idents) >= 2:
                            t_cand = words_and_idents[-1].lower()
                            if t_cand not in ("table", "if", "not", "exists", "temporary"):
                                if "." in words_and_idents:
                                    dot_i = len(words_and_idents) - 2
                                    if dot_i >= 1 and words_and_idents[dot_i] == ".":
                                        if words_and_idents[dot_i - 1].lower() != target_lower:
                                            raise Denied("SQL 包含跨库建表前缀")
                                tables_created.add(t_cand)
                elif h in ("insert", "replace"):
                    # Wait until we hit `VALUES` or `(` after table name
                    vals = [tv for tt, tv in stmt_tokens]
                    low_vals = [x.lower() for x in vals]
                    if "select" in low_vals:
                        # INSERT ... SELECT from another db would still trigger dot check below
                        pass
                    if not stmt_table and ("(" in vals or (tok_type == "WORD" and tok_val.lower() in ("values", "value", "set"))):
                        # Find identifier immediately preceding `(` or `values` or `set`
                        idx_end = len(vals) - 1
                        if idx_end >= 1:
                            tname = ""
                            if "." in vals[:idx_end]:
                                dot_pos = vals.index(".")
                                if dot_pos >= 1 and dot_pos + 1 < idx_end:
                                    if vals[dot_pos - 1].lower() != target_lower:
                                        raise Denied("SQL 包含跨库写入前缀：" + vals[dot_pos - 1])
                                    tname = vals[dot_pos + 1].lower()
                            else:
                                cand = vals[idx_end - 1].lower()
                                if cand not in ("into", "ignore", "low_priority", "delayed", "high_priority"):
                                    tname = cand
                            if tname:
                                stmt_table = tname
                                tables_inserted.add(tname)
                                if tname == "settings":
                                    in_settings_insert = True
                                    settings_header_tokens = list(vals)
                                    if tok_type == "WORD" and tok_val.lower() in ("values", "value"):
                                        saw_values = True
                                        capture_flag[0] = True
        else:
            # Beyond 16 tokens of a statement, still detect `other_db.table` in statements like LOCK TABLES or UPDATE
            if tok_type in ("WORD", "IDENT"):
                pass

    with open(str(sql_path), "r", encoding="utf-8-sig", errors="replace") as fh:
        buf = ""
        eof = False
        while True:
            if not eof and len(buf) < 65536:
                more = fh.read(_COPY_BUF)
                if more:
                    buf += more
                else:
                    eof = True
            if not buf:
                break

            i = 0
            n = len(buf)
            while i < n:
                if not eof and n - i < 128:
                    buf = buf[i:]
                    break

                ch = buf[i]
                if state == STATE_LINE_COMMENT:
                    nl = buf.find("\n", i)
                    if nl == -1:
                        i = n
                        break
                    state = prev_state
                    at_line_start = True
                    i = nl + 1
                    continue

                if state == STATE_BLOCK_COMMENT:
                    end = buf.find("*/", i)
                    if end == -1:
                        if n - i > 1:
                            buf = buf[n - 1:]
                            break
                        i = n
                        break
                    state = prev_state
                    i = end + 2
                    continue

                if state == STATE_SQUOTE:
                    j = i
                    while j < n:
                        q = buf.find("'", j)
                        bs = buf.find("\\", j)
                        if q == -1 and bs == -1:
                            if capture_str:
                                squote_buf.append(buf[j:])
                            j = n
                            break
                        hit = bs if (q == -1 or (bs != -1 and bs < q)) else q
                        if capture_str and hit > j:
                            squote_buf.append(buf[j:hit])
                        if buf[hit] == "\\":
                            if hit + 1 >= n:
                                buf = buf[hit:]
                                j = -1
                                break
                            if capture_str:
                                squote_buf.append(buf[hit:hit + 2])
                            j = hit + 2
                        else:
                            if hit + 1 >= n and not eof:
                                buf = buf[hit:]
                                j = -1
                                break
                            if hit + 1 < n and buf[hit + 1] == "'":
                                if capture_str:
                                    squote_buf.append("''")
                                j = hit + 2
                            else:
                                state = prev_state
                                if capture_str:
                                    raw_s = "".join(squote_buf)
                                    squote_buf = []
                                    capture_str = False
                                    handle_token("STR", _unescape_mysql_string(raw_s))
                                else:
                                    handle_token("STR_ANY", "")
                                j = hit + 1
                                break
                    if j == -1:
                        break
                    i = j
                    continue

                if state == STATE_DQUOTE:
                    j = i
                    while j < n:
                        q = buf.find('"', j)
                        bs = buf.find("\\", j)
                        if q == -1 and bs == -1:
                            j = n
                            break
                        hit = bs if (q == -1 or (bs != -1 and bs < q)) else q
                        if buf[hit] == "\\":
                            if hit + 1 >= n:
                                buf = buf[hit:]
                                j = -1
                                break
                            j = hit + 2
                        else:
                            if hit + 1 >= n and not eof:
                                buf = buf[hit:]
                                j = -1
                                break
                            if hit + 1 < n and buf[hit + 1] == '"':
                                j = hit + 2
                            else:
                                state = prev_state
                                handle_token("DSTR", "")
                                j = hit + 1
                                break
                    if j == -1:
                        break
                    i = j
                    continue

                if state == STATE_BQUOTE:
                    q = buf.find("`", i)
                    if q == -1:
                        bquote_buf.append(buf[i:])
                        i = n
                        break
                    bquote_buf.append(buf[i:q])
                    if q + 1 >= n and not eof:
                        buf = buf[q:]
                        break
                    if q + 1 < n and buf[q + 1] == "`":
                        bquote_buf.append("`")
                        i = q + 2
                        continue
                    ident = "".join(bquote_buf)
                    bquote_buf = []
                    state = prev_state
                    handle_token("IDENT", ident)
                    i = q + 1
                    continue

                if ch in " \t\r\n":
                    if ch == "\n":
                        at_line_start = True
                    elif ch not in " \t\r":
                        at_line_start = False
                    i += 1
                    continue

                if at_line_start and ch == "\\" and i + 1 < n and buf[i + 1] in ("!", "."):
                    raise Denied("SQL 包含禁止的客户端指令（\\" + buf[i + 1] + "）")
                if ch == "\\" and i + 1 < n and buf[i + 1] == "!":
                    raise Denied("SQL 包含禁止的客户端逃逸指令 (\\!)")

                if ch == "#":
                    prev_state = state
                    state = STATE_LINE_COMMENT
                    i += 1
                    continue

                if ch == "-" and i + 1 < n and buf[i + 1] == "-":
                    if i + 2 >= n or buf[i + 2] in " \t\r\n":
                        prev_state = state
                        state = STATE_LINE_COMMENT
                        i += 2
                        continue

                if state == STATE_COND and ch == "*" and i + 1 < n and buf[i + 1] == "/":
                    state = STATE_NORMAL
                    i += 2
                    continue

                if ch == "/" and i + 1 < n and buf[i + 1] == "*":
                    if i + 2 < n and buf[i + 2] == "!" and state == STATE_NORMAL:
                        state = STATE_COND
                        i += 3
                        while i < n and buf[i].isdigit():
                            i += 1
                        at_line_start = False
                        continue
                    prev_state = state
                    state = STATE_BLOCK_COMMENT
                    i += 2
                    continue

                at_line_start = False

                if ch == "'":
                    prev_state = state
                    state = STATE_SQUOTE
                    squote_buf = []
                    capture_str = bool(capture_flag[0])
                    i += 1
                    continue

                if ch == '"':
                    prev_state = state
                    state = STATE_DQUOTE
                    i += 1
                    continue

                if ch == "`":
                    prev_state = state
                    state = STATE_BQUOTE
                    bquote_buf = []
                    i += 1
                    continue

                if ch in "();,.=":
                    handle_token(ch, ch)
                    i += 1
                    continue

                if ch.isdigit():
                    j = i
                    while j < n and (buf[j].isalnum() or buf[j] == "."):
                        j += 1
                    handle_token("NUM", buf[i:j])
                    i = j
                    continue

                if ch.isalpha() or ch == "_":
                    j = i
                    while j < n and (buf[j].isalnum() or buf[j] in "_$"):
                        j += 1
                    handle_token("WORD", buf[i:j])
                    i = j
                    continue

                handle_token("SYM", ch)
                i += 1
            else:
                buf = ""
            if eof and not buf:
                break

    handle_token(";", ";")

    require("admins" in tables_created and "settings" in tables_created, "SQL 缺少 admins 或 settings 核心建表语句")
    require("admins" in tables_inserted and "settings" in tables_inserted, "SQL 缺少 admins 或 settings 初始数据（空白库无法启用）")

    return {
        "table_count": len(tables_created),
        "tables": sorted(tables_created),
        "source_url": settings_system["base_url"] if settings_system else "",
        "active_template": settings_system["template_name"] if settings_system else "",
        "extra_urls": settings_system["extra_urls"] if settings_system else {},
        "raw_system": settings_system["raw_system"] if settings_system else None,
    }


class UploadManager(object):
    """Chunked upload staging manager inside `0o700` private dir with orphan TTL GC."""

    def __init__(self, base_dir, clock=time.time, ttl=SESSION_TTL):
        self.base = private_dir(base_dir)
        self.clock = clock
        self.ttl = int(ttl)
        self._guard = threading.RLock()

    def sweep_expired(self):
        now = int(self.clock())
        with self._guard:
            if not self.base.is_dir():
                return
            with os.scandir(str(self.base)) as entries_it:
                entries = list(entries_it)
            for entry in entries:
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    continue
                meta_p = Path(entry.path) / "meta.json"
                ts = None
                try:
                    if meta_p.is_file() and not meta_p.is_symlink():
                        meta = json.loads(meta_p.read_text("utf-8"))
                        ts = int(meta.get("updated_at") or meta.get("created_at") or 0)
                    else:
                        ts = int(os.lstat(entry.path).st_mtime)
                except (OSError, ValueError, TypeError):
                    ts = 0
                if ts <= 0 or (now - ts) > self.ttl:
                    try:
                        _rmtree_safe(entry.path)
                    except OSError:
                        pass

    def _session_dir(self, upload_id):
        require(
            isinstance(upload_id, str) and bool(_UPLOAD_ID_RE.match(upload_id)),
            "上传会话标识无效",
        )
        d = (self.base / upload_id).absolute()
        require(not d.is_symlink(), "上传暂存目录异常")
        return d

    def load_session(self, uid, site_id, upload_id):
        sess_dir = self._session_dir(upload_id)
        meta_p = sess_dir / "meta.json"
        require(meta_p.is_file() and not meta_p.is_symlink(), "上传会话不存在或已过期")
        meta = json.loads(meta_p.read_text("utf-8"))
        require(
            meta.get("uid") == uid and int(meta.get("site_id", 0)) == int(site_id),
            "上传会话与当前站点不匹配",
        )
        return sess_dir, meta

    def save_session(self, sess_dir, meta):
        meta["updated_at"] = int(self.clock())
        _write_atomic_0600(Path(sess_dir) / "meta.json", meta)

    def remove_session(self, uid, site_id, upload_id):
        with self._guard:
            sess_dir = self._session_dir(upload_id)
            meta_p = sess_dir / "meta.json"
            if meta_p.is_file() and not meta_p.is_symlink():
                meta = json.loads(meta_p.read_text("utf-8"))
                require(
                    meta.get("uid") == uid and int(meta.get("site_id", 0)) == int(site_id),
                    "上传会话与当前站点不匹配",
                )
            _rmtree_safe(sess_dir)
        return {"cancelled": True, "upload_id": upload_id}

    def purge_site_sessions(self, uid, site_id):
        removed = 0
        with self._guard:
            if not self.base.is_dir():
                return 0
            with os.scandir(str(self.base)) as it:
                entries = list(it)
            for entry in entries:
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    continue
                meta_p = Path(entry.path) / "meta.json"
                try:
                    if not meta_p.is_file() or meta_p.is_symlink():
                        continue
                    meta = json.loads(meta_p.read_text("utf-8"))
                    if meta.get("uid") == uid and int(meta.get("site_id", 0)) == int(site_id):
                        _rmtree_safe(entry.path)
                        removed += 1
                except (OSError, ValueError, TypeError):
                    pass
        return removed

    def create_session(self, uid, site_id, files_spec):
        self.sweep_expired()
        require(isinstance(uid, str) and bool(uid.strip()), "实例标识无效")
        require(type(site_id) is int and site_id > 1, "分站标识无效")
        require(isinstance(files_spec, list) and 1 <= len(files_spec) <= 2, "请提供 1 至 2 个导入文件")

        slots = {}
        total_size = 0
        for item in files_spec:
            require(isinstance(item, dict), "文件清单格式无效")
            slot = item.get("slot")
            require(slot in ("archive", "sql"), "仅支持 archive 或 sql 文件槽位")
            require(slot not in slots, "存在重复的文件槽位")
            raw_name = str(item.get("name") or "").strip()
            base_name = os.path.basename(raw_name.replace("\\", "/"))
            require(bool(base_name) and len(base_name) <= 255, "文件名无效")
            lower = base_name.lower()
            if slot == "archive":
                require(bool(_ends_with_any(lower, _ARCHIVE_EXTS)), "程序压缩包仅支持 .zip、.tar.gz、.tgz 或 .tar")
            else:
                require(bool(_ends_with_any(lower, _SQL_EXTS)), "数据库文件仅支持 .sql 或 .sql.gz")
            size = item.get("size")
            require(type(size) is int and size >= 1, "文件大小无效（不能是空文件）")
            if slot == "sql" and lower.endswith(".sql"):
                require(size <= MAX_SQL_BYTES, "SQL 文件超过 256 MB 上限")
            total_size += size
            require(total_size <= MAX_SESSION_BYTES, "单次上传总大小不能超过 512 MB")
            slots[slot] = {"name": base_name, "size": size, "offset": 0, "done": False}

        require("archive" in slots, "必须包含网站程序压缩包")
        now = int(self.clock())
        upload_id = secrets.token_hex(16)
        with self._guard:
            sess_dir = private_dir(self.base / upload_id)
            meta = {
                "upload_id": upload_id,
                "uid": uid,
                "site_id": int(site_id),
                "created_at": now,
                "updated_at": now,
                "chunk_size": CHUNK_SIZE,
                "slots": slots,
                "preflight": None,
            }
            _write_atomic_0600(sess_dir / "meta.json", meta)
        return {
            "upload_id": upload_id,
            "chunk_size": CHUNK_SIZE,
            "max_session_bytes": MAX_SESSION_BYTES,
            "slots": slots,
        }

    def append_chunk(self, uid, site_id, upload_id, slot, offset, chunk_bytes):
        require(type(offset) is int and offset >= 0, "分片偏移量无效")
        require(isinstance(chunk_bytes, (bytes, bytearray)), "分片数据无效")
        clen = len(chunk_bytes)
        require(1 <= clen <= MAX_CHUNK_BYTES, "单个分片大小超过 4 MB 限制")

        with self._guard:
            sess_dir, meta = self.load_session(uid, site_id, upload_id)
            slots = meta.get("slots") or {}
            require(slot in slots, "文件槽位不存在")
            s_info = slots[slot]
            cur_offset = int(s_info.get("offset") or 0)
            total = int(s_info.get("size") or 0)
            require(offset == cur_offset, "分片偏移量不匹配（期望 " + str(cur_offset) + "，收到 " + str(offset) + "）")
            require(offset + clen <= total, "分片字节超出文件声明大小")

            bin_path = sess_dir / (slot + ".bin")
            flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            fd = os.open(str(bin_path), flags, 0o600)
            try:
                if os.name == "posix":
                    os.fchmod(fd, 0o600)
                os.lseek(fd, offset, os.SEEK_SET)
                _write_all(fd, chunk_bytes)
                os.ftruncate(fd, offset + clen)
                os.fsync(fd)
            finally:
                os.close(fd)

            new_offset = offset + clen
            s_info["offset"] = new_offset
            s_info["done"] = (new_offset == total)
            meta["preflight"] = None
            self.save_session(sess_dir, meta)

            return {
                "upload_id": upload_id,
                "slot": slot,
                "offset": new_offset,
                "size": total,
                "done": s_info["done"],
            }
