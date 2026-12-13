"""Production single-host Baota Panel adapter for AnqiCMS finished-site preparation and activation.

Invariants:
- Never executes shell commands (`subprocess`, `os.system`, `public.ExecShell`).
- Never writes, alters, seeds, or drops any subsite MySQL database (subsite DBs are 100% read-only).
- Never mutates `sys.path` at import time; all Baota panel modules are lazy-loaded on demand.
- Writes disabled `websites` rows (`status=0`, `mysql.password=""`) while sealing the generated
  subsite MySQL password in the 0600 `Ledger` until explicit activation, preventing AnqiCMS
  `InitWebsites()` from auto-migrating an empty subsite database before manual SQL import.
- All numeric parameters passed to `mod.project.proxy.comMod` (`site_id`, `site_status`, `id`)
  are encoded as strings matching Baota's HTTP form validators.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import string
import sys
import time
from typing import Any, Callable, Iterable, Optional
from urllib.parse import urlsplit

from . import live, probe
from .guard import Denied, canonical, digest, folder, identifier, require

_ALLOWED_SCAN_DIRS = frozenset({"template", "public", ".well-known", "proxy_cache_dir", "cache", "logs", "data"})


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _scan_site_tree(root: Path) -> dict[str, Any]:
    manifest: dict[str, str] = {}
    exceptions: list[str] = []
    root_real = os.path.realpath(root)
    for entry in sorted(os.scandir(root), key=lambda e: e.name):
        if entry.is_symlink():
            exceptions.append(entry.name)
            continue
        if entry.is_dir(follow_symlinks=False):
            if entry.name in {"template", "public"}:
                stack = [Path(entry.path)]
                while stack:
                    cur = stack.pop()
                    for sub in sorted(os.scandir(cur), key=lambda e: e.name):
                        if sub.is_symlink():
                            exceptions.append(sub.name)
                            continue
                        if sub.is_dir(follow_symlinks=False):
                            stack.append(Path(sub.path))
                        elif sub.is_file(follow_symlinks=False):
                            st = os.lstat(sub.path)
                            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                                exceptions.append(sub.name)
                                continue
                            if not live._is_within_root(os.path.realpath(sub.path), root_real, allow_equal=False):
                                exceptions.append(sub.name)
                                continue
                            rel = Path(sub.path).relative_to(root).as_posix()
                            manifest[rel] = _sha256_file(Path(sub.path))
            elif entry.name not in _ALLOWED_SCAN_DIRS:
                exceptions.append(entry.name)
    return {"manifest": manifest, "exceptions": exceptions}

try:
    import grp
    import pwd
except ImportError:  # Windows
    grp = None
    pwd = None

_BOILERPLATE_STUBS = frozenset({"index.html", "404.html", "502.html", ".htaccess"})
_DISALLOWED_ASSET_RE = re.compile(r"^(?:archive|tag|category).*\.(?:xml|txt)$", re.IGNORECASE)
_ALNUM = string.ascii_letters + string.digits
_MAX_PROBE_ASSET_BYTES = 8 * 1024 * 1024
_DEFAULT_WWWROOT = "/www/wwwroot"


class _AttrDict(dict):
    """Fallback dict_obj container when `public.dict_obj` is unavailable."""

    def __getattr__(self, name: str) -> Any:
        return self.get(name)

    def __setattr__(self, name: str, value: Any) -> None:
        self[name] = value


def _bt_args(public_mod: Any, data: dict[str, Any]) -> Any:
    if public_mod is not None and hasattr(public_mod, "to_dict_obj"):
        return public_mod.to_dict_obj(dict(data))
    if public_mod is not None and hasattr(public_mod, "dict_obj"):
        obj = public_mod.dict_obj()
        for key, value in data.items():
            setattr(obj, key, value)
        return obj
    obj = _AttrDict()
    for key, value in data.items():
        setattr(obj, key, value)
    return obj


def _bt_ok(res: Any, label: str, redactor: Optional[live._Redactor] = None) -> dict[str, Any]:
    """Validate a Baota panel module response without leaking raw credentials."""
    clean = redactor.sanitize if redactor is not None else live.sanitize_text
    if isinstance(res, str):
        text = res.strip()
        if text.startswith("{"):
            try:
                res = json.loads(text)
            except ValueError:
                raise Denied(f"{label}失败：{clean(text)}") from None
        elif text.lower().startswith("error:") or not text:
            raise Denied(f"{label}失败：{clean(text or '面板返回空响应')}")
        else:
            return {"status": True, "msg": clean(text)}
    if res is False or res is None:
        raise Denied(f"{label}失败：面板未返回成功回执")
    if isinstance(res, dict):
        if res.get("status") is False:
            msg = clean(str(res.get("msg") or "面板拒绝执行"))
            raise Denied(f"{label}失败：{msg}")
        return res
    return {"status": True}


def _generate_password(length: int = 20) -> str:
    """Generate a strong alphanumeric password safe for MySQL, JSON, and Baota validators."""
    required = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
    ]
    rest = [secrets.choice(_ALNUM) for _ in range(max(0, length - len(required)))]
    chars = required + rest
    # Fisher-Yates shuffle with cryptographic randomness.
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


def _mapping_digest(row: dict[str, Any]) -> str:
    return digest([row["domain"], row["scheme"], list(row["hosts"]), row["dir"], row["db"]])


def _sorted_hosts(hosts: Iterable[str]) -> list[str]:
    return sorted(live._canonical_host_key(h) for h in hosts if h)


def _proxy_rules_match(proxy: dict[str, Any], hosts: list[str], port: int, proxy_host: str) -> bool:
    p_hosts = _sorted_hosts(proxy.get("domains") or [])
    if p_hosts != _sorted_hosts(hosts):
        return False
    rules = proxy.get("rules") or []
    root_rules = [r for r in rules if r.get("location") in {"", "/"}]
    chosen = root_rules[0] if root_rules else (rules[0] if rules else None)
    if chosen is None:
        return False
    u_host = chosen.get("upstream_host") or ""
    u_port = chosen.get("upstream_port")
    p_hdr = str(chosen.get("proxy_host") or "").strip()
    return (
        live._is_local_host(u_host)
        and u_port == port
        and live._canonical_host_key(p_hdr) == live._canonical_host_key(proxy_host)
    )


def _proxy_stopped_ok(proxy: Optional[dict[str, Any]], port: int) -> bool:
    if not proxy or proxy.get("enabled", True):
        return False
    v_state = proxy.get("vhost_state")
    if v_state == "unknown":
        return False
    v_info = proxy.get("vhost_info")
    if v_state == "ok" and isinstance(v_info, dict):
        u_host = v_info.get("upstream_host") or ""
        if v_info.get("upstream_port") == port and live._is_local_host(u_host):
            return False
    return True


def _proxy_active_ok(proxy: Optional[dict[str, Any]], port: int, *, require_vhost: bool = True) -> bool:
    if not proxy or not proxy.get("enabled"):
        return False
    v_state = proxy.get("vhost_state")
    if v_state == "unknown":
        return False
    if v_state in {"missing", "bad"}:
        return False
    if require_vhost and v_state != "ok":
        return False
    v_info = proxy.get("vhost_info")
    if v_state == "ok" and isinstance(v_info, dict):
        u_host = v_info.get("upstream_host") or ""
        if v_info.get("upstream_port") != port or not live._is_local_host(u_host):
            return False
    return True


def _normalize_db_rows(cursor: Any, fetched: Any, fallback_cols: tuple[str, ...]) -> list[dict[str, Any]]:
    return live._rows_to_dicts(cursor, fetched, fallback_cols)


def _find_probe_asset(root: Path) -> Optional[tuple[str, str]]:
    """Select a deterministic non-favicon public asset and its SHA-256."""
    pub = root / "public"
    if not pub.is_dir() or pub.is_symlink():
        return None
    pub_real = pub.resolve()
    candidates: list[tuple[int, int, str, Path]] = []
    stack = [pub]
    while stack:
        cur = stack.pop()
        try:
            entries = sorted(os.scandir(cur), key=lambda e: e.name)
        except OSError:
            return None
        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    stack.append(Path(entry.path))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                st = os.lstat(entry.path)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    continue
                if st.st_size <= 0 or st.st_size > _MAX_PROBE_ASSET_BYTES:
                    continue
                fpath = Path(entry.path)
                rel = fpath.relative_to(pub).as_posix()
                if any(ch.isspace() or ord(ch) < 32 or ch in "?#" for ch in rel):
                    continue
                base_low = entry.name.lower()
                if base_low == "favicon.ico":
                    continue
                if _DISALLOWED_ASSET_RE.match(rel):
                    continue
                tier = 0 if rel.startswith("static/") else (1 if rel.startswith("uploads/") else 2)
                candidates.append((tier, len(rel), rel, fpath))
            except OSError:
                continue
    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1], item[2]))
    _, _, rel, chosen = candidates[0]
    if not live._is_within_root(str(chosen.resolve()), str(pub_real), allow_equal=False):
        return None
    sha = _sha256_file(chosen)
    return ("/" + rel, sha)


def _strip_trail(path_str: str) -> str:
    norm = live._norm_display_path(path_str)
    return norm.rstrip("/\\") if len(norm) > 1 else norm


class BtRuntime:
    """Lazy loader for Baota Panel internal Python controllers and PyMySQL."""

    def __init__(
        self,
        *,
        panel_dir: str = live.DEFAULT_PANEL_DIR,
        public_mod: Any = None,
        pymysql_mod: Any = None,
        database_cls: Any = None,
        proxy_cls: Any = None,
        go_cls: Any = None,
    ) -> None:
        self.panel_dir = panel_dir
        self._explicit = any(x is not None for x in (public_mod, pymysql_mod, database_cls, proxy_cls, go_cls))
        self._public = public_mod
        self._pymysql = pymysql_mod
        self._database_cls = database_cls
        self._proxy_cls = proxy_cls
        self._go_cls = go_cls
        self._checked = False
        self._available = False
        self._missing_reason = ""

    def _ensure_loaded(self) -> None:
        if self._checked:
            return
        self._checked = True
        if self._explicit:
            missing = []
            if self._public is None:
                missing.append("public")
            if self._pymysql is None:
                missing.append("pymysql")
            if self._database_cls is None:
                missing.append("database")
            if self._proxy_cls is None:
                missing.append("proxy")
            if self._go_cls is None:
                missing.append("goModel")
            self._available = not missing
            self._missing_reason = ("缺少面板运行时模块：" + ", ".join(missing)) if missing else ""
            return

        if os.name == "nt" or not os.path.isdir(self.panel_dir):
            self._available = False
            self._missing_reason = "当前不在宝塔 Linux 面板环境。"
            return

        for sub in ("", "class", "class_v2"):
            cand = os.path.join(self.panel_dir, sub) if sub else self.panel_dir
            if os.path.isdir(cand) and cand not in sys.path:
                sys.path.insert(0, cand)

        missing: list[str] = []
        try:
            self._public = live._load_bt_public()
        except Exception:
            missing.append("public")
        try:
            self._pymysql = live._load_pymysql()
        except Exception:
            missing.append("pymysql")
        try:
            import database as bt_database  # type: ignore[import-not-found]

            self._database_cls = getattr(bt_database, "database", bt_database)
        except Exception:
            missing.append("database")

        for mod_name in ("mod.project.proxy.comMod", "projectModel.proxyModel"):
            try:
                mod = __import__(mod_name, fromlist=["main"])
                self._proxy_cls = getattr(mod, "main")
                break
            except Exception:
                continue
        if self._proxy_cls is None:
            missing.append("mod.project.proxy.comMod")

        for mod_name in (
            "projectModel.goModel",
            "class_v2.projectModelV2.goModel",
            "mod.project.go.comMod",
        ):
            try:
                mod = __import__(mod_name, fromlist=["main"])
                self._go_cls = getattr(mod, "main")
                break
            except Exception:
                continue
        if self._go_cls is None:
            missing.append("projectModel.goModel")

        self._available = not missing
        self._missing_reason = ("面板模块未就绪：" + ", ".join(missing)) if missing else ""

    @property
    def available(self) -> bool:
        self._ensure_loaded()
        return self._available

    @property
    def missing_reason(self) -> str:
        self._ensure_loaded()
        return self._missing_reason

    def public(self) -> Any:
        self._ensure_loaded()
        return self._public

    def mysql_connect(self) -> Optional[Callable[..., Any]]:
        self._ensure_loaded()
        if self._pymysql is None:
            return None
        return getattr(self._pymysql, "connect", None)

    def add_database(self, db_name: str, password: str, comment: str) -> None:
        self._ensure_loaded()
        require(self._available and self._database_cls is not None, "宝塔数据库管理模块不可用")
        pub = self._public
        payload = {
            "name": db_name,
            "db_user": db_name,
            "datauser": db_name,
            "password": password,
            "address": "127.0.0.1",
            "dataAccess": "127.0.0.1",
            "codeing": "utf8mb4",
            "dtype": "MySQL",
            "sid": 0,
            "ps": comment,
        }
        try:
            res = self._database_cls().AddDatabase(_bt_args(pub, payload))
        except Denied:
            raise
        except Exception as exc:
            raise Denied("调用宝塔创建数据库失败：" + live.sanitize_text(str(exc), [password])) from None
        _bt_ok(res, "宝塔创建数据库")

    def create_proxy(self, domains: list[str], upstream_url: str, proxy_host: str, remark: str) -> None:
        self._ensure_loaded()
        require(self._available and self._proxy_cls is not None, "宝塔反代模块不可用")
        pub = self._public
        payload = {
            "domains": "\n".join(domains),
            "proxy_pass": upstream_url,
            "proxy_path": "/",
            "proxy_host": proxy_host,
            "proxy_type": "http",
            "remark": remark,
        }
        try:
            res = self._proxy_cls().create(_bt_args(pub, payload))
        except Denied:
            raise
        except Exception as exc:
            raise Denied("调用宝塔创建反代失败：" + live.sanitize_text(str(exc))) from None
        _bt_ok(res, "宝塔创建反代")

    def set_proxy_status(self, proxy_id: int, site_name: str, enabled: bool) -> None:
        self._ensure_loaded()
        require(self._available and self._proxy_cls is not None, "宝塔反代模块不可用")
        pub = self._public
        payload = {
            "site_id": str(proxy_id),
            "site_name": str(site_name),
            "site_status": "1" if enabled else "0",
        }
        try:
            res = self._proxy_cls().set_site_stop(_bt_args(pub, payload))
        except Denied:
            raise
        except Exception as exc:
            raise Denied("切换宝塔反代状态失败：" + live.sanitize_text(str(exc))) from None
        _bt_ok(res, "切换宝塔反代状态")

    def restart_go(self, project_name: str) -> None:
        self._ensure_loaded()
        require(self._available and self._go_cls is not None, "宝塔 Go 项目管理模块不可用")
        pub = self._public
        go = self._go_cls()
        args = _bt_args(pub, {"project_name": str(project_name)})
        try:
            if hasattr(go, "restart_project"):
                _bt_ok(go.restart_project(args), "重启 Go 项目")
                return
            if hasattr(go, "stop_project"):
                try:
                    go.stop_project(_bt_args(pub, {"project_name": str(project_name)}))
                except Exception:
                    pass
            require(hasattr(go, "start_project"), "宝塔 Go 项目模块缺少重启方法")
            _bt_ok(go.start_project(_bt_args(pub, {"project_name": str(project_name)})), "启动 Go 项目")
        except Denied:
            raise
        except Exception as exc:
            raise Denied("重启 Go 项目失败：" + live.sanitize_text(str(exc))) from None


class PanelNode:
    """Baota Linux single-host execution node for `LocalPlans` and `anqidock_main`."""

    def __init__(
        self,
        store: Any,
        *,
        runtime: Optional[BtRuntime] = None,
        wwwroot_dir: str = _DEFAULT_WWWROOT,
        allowed_roots: Optional[Iterable[str]] = None,
        backup_roots: Optional[Iterable[str]] = None,
        vhost_dir: Optional[str] = live.DEFAULT_VHOST_NGINX_DIR,
        proxy_meta_dir: Optional[str] = live.DEFAULT_PROXY_META_DIR,
        probe_runtime: Optional[Callable[[int, Optional[str]], tuple[bool, Optional[str], Optional[str]]]] = None,
        fetch: Optional[probe.FetchFunc] = None,
        machine_id: Optional[str] = None,
        nginx_http_port: int = 80,
        nginx_https_port: int = 443,
        restart_timeout: float = 30.0,
        poll_interval: float = 0.25,
        probe_retries: int = 4,
        probe_retry_interval: float = 0.25,
    ) -> None:
        self.store = store
        self.runtime = runtime if runtime is not None else BtRuntime()
        self.wwwroot_dir = _strip_trail(wwwroot_dir)
        self.allowed_roots = tuple(allowed_roots) if allowed_roots is not None else None
        self.backup_roots = tuple(backup_roots) if backup_roots is not None else None
        self.vhost_dir = vhost_dir
        self.proxy_meta_dir = proxy_meta_dir
        self.probe_runtime = probe_runtime
        self.fetch = fetch
        self.machine_id = machine_id
        self.nginx_http_port = nginx_http_port
        self.nginx_https_port = nginx_https_port
        self.restart_timeout = restart_timeout
        self.poll_interval = poll_interval
        self.probe_retries = probe_retries
        self.probe_retry_interval = probe_retry_interval

        seed = machine_id if (isinstance(machine_id, str) and machine_id.strip()) else live._compute_machine_seed()
        self.id = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]

        self._resuming_uid: Optional[str] = None
        self._resuming_job: Optional[str] = None
        self._staged_uid: Optional[str] = None
        self._staged_ids: set[int] = set()
        self._verified_markers: dict[tuple[str, int], bytes] = {}
        self._repaired_proxies: dict[tuple[str, int], tuple[int, str]] = {}

    @property
    def writable(self) -> bool:
        return self.runtime.available

    @contextmanager
    def resuming(self, uid: str, job: str):
        prev = (self._resuming_uid, self._resuming_job)
        self._resuming_uid, self._resuming_job = uid, job
        try:
            yield
        finally:
            self._resuming_uid, self._resuming_job = prev

    def _effective_allowed_roots(self, panel_snap: dict[str, Any]) -> tuple[str, ...]:
        if self.allowed_roots is not None:
            return live._resolve_effective_allowed_roots(self.allowed_roots, None, ())
        panel_paths = [str(g.get("path") or "") for g in panel_snap.get("go_projects", []) if g.get("path")]
        extra = [self.wwwroot_dir]
        if panel_snap.get("sites_path"):
            extra.append(str(panel_snap["sites_path"]))
        roots = live._resolve_effective_allowed_roots(None, self.wwwroot_dir, panel_paths)
        return tuple(dict.fromkeys([os.path.realpath(self.wwwroot_dir), *roots]))

    def _physical_root(self, dir_name: str) -> str:
        folder(dir_name)
        base = os.path.normpath(self.wwwroot_dir)
        joined = os.path.normpath(os.path.join(base, dir_name))
        if os.name == "nt" and base.startswith("/") and not base.startswith("//") and not os.path.exists(base):
            return base.replace("\\", "/").rstrip("/") + "/" + dir_name
        return joined

    def _reservations(self, uid: Optional[str] = None) -> dict[str, dict[str, Any]]:
        prefix = f"reservation/{uid}/" if uid else "reservation/"
        out: dict[str, dict[str, Any]] = {}
        for item in self.store.listing(prefix):
            if isinstance(item, dict) and "id" in item:
                key = str(item["id"]) if uid else f"{item.get('uid')}/{item['id']}"
                out[key] = item
        return out

    def _read_panel_snap(self, redactor: Optional[live._Redactor] = None) -> dict[str, Any]:
        return live._read_panel_snapshot(
            self.runtime.public(),
            redactor if redactor is not None else live._Redactor(),
            vhost_dir=self.vhost_dir,
            proxy_meta_dir=self.proxy_meta_dir,
        )

    def _connect_main_writable(
        self,
        mysql_sec: dict[str, Any],
        redactor: live._Redactor,
    ) -> Any:
        db_name = str(mysql_sec.get("database") or "").strip()
        user = str(mysql_sec.get("user") or "").strip()
        password = str(mysql_sec.get("password") or "")
        host = str(mysql_sec.get("host") or "127.0.0.1").strip() or "127.0.0.1"
        raw_port = mysql_sec.get("port") or live.DEFAULT_MYSQL_PORT
        redactor.register(password)

        require(bool(db_name), "主库名称为空")
        require(live._is_local_host(host), "主库地址非本机回环，已拒绝写入")
        try:
            port = int(raw_port)
            require(1 <= port <= 65535, "主库端口无效")
        except (TypeError, ValueError):
            raise Denied("主库端口配置无效") from None

        connect_fn = self.runtime.mysql_connect()
        require(connect_fn is not None, "缺少 pymysql 驱动，无法连接主库")
        connect_host = "127.0.0.1" if host.lower() in {"", "localhost"} else host.strip("[]")
        try:
            return connect_fn(
                host=connect_host,
                port=port,
                user=user,
                password=password,
                database=db_name,
                charset="utf8mb4",
                connect_timeout=live.DEFAULT_DB_TIMEOUT,
                read_timeout=live.DEFAULT_DB_TIMEOUT,
                write_timeout=live.DEFAULT_DB_TIMEOUT,
                autocommit=False,
                local_infile=False,
            )
        except Exception as exc:
            _, reason = live._classify_mysql_exception(exc, db_name, redactor)
            raise Denied(reason) from None

    def _read_raw_websites(self, mysql_sec: dict[str, Any], redactor: live._Redactor) -> list[dict[str, Any]]:
        w_state, rows, w_err = live._query_main_websites(
            mysql_sec, redactor, connect_fn=self.runtime.mysql_connect()
        )
        require(w_state == "ok", f"主库 websites 无法读取：{w_err or '未知错误'}")
        parsed: list[dict[str, Any]] = []
        for row in rows:
            try:
                sid = int(row.get("id"))  # type: ignore[arg-type]
            except (TypeError, ValueError):
                continue
            if sid <= 0:
                continue
            site_mysql: dict[str, Any] = {}
            mysql_valid = True
            if sid == 1:
                site_mysql = dict(mysql_sec)
            else:
                raw_m = row.get("mysql")
                if isinstance(raw_m, dict):
                    site_mysql = dict(raw_m)
                elif isinstance(raw_m, str) and raw_m.strip():
                    try:
                        loaded = json.loads(raw_m)
                        if isinstance(loaded, dict):
                            site_mysql = loaded
                        else:
                            mysql_valid = False
                    except ValueError:
                        mysql_valid = False
                else:
                    mysql_valid = False
                redactor.register(site_mysql.get("password"))
                if site_mysql.get("use_default"):
                    site_mysql["user"] = mysql_sec.get("user", "")
                    site_mysql["password"] = mysql_sec.get("password", "")
                    site_mysql["host"] = mysql_sec.get("host", "127.0.0.1")
                    site_mysql["port"] = mysql_sec.get("port", live.DEFAULT_MYSQL_PORT)

            try:
                status = int(row.get("status") if row.get("status") is not None else 1)
            except (TypeError, ValueError):
                status = 0
            try:
                parent = int(row.get("parent_id") or 0)
            except (TypeError, ValueError):
                parent = 0

            parsed.append(
                {
                    "id": sid,
                    "name": str(row.get("name") or "").strip(),
                    "status": status,
                    "parent": parent,
                    "raw_root": str(row.get("root_path") or "").strip(),
                    "mysql_valid": mysql_valid,
                    "site_mysql": site_mysql,
                    "use_default": bool(site_mysql.get("use_default")),
                    "db": str(site_mysql.get("database") or "").strip(),
                    "db_user": str(site_mysql.get("user") or "").strip(),
                    "db_host": str(site_mysql.get("host") or "127.0.0.1").strip() or "127.0.0.1",
                }
            )
        return parsed

    def _discover_base(self, path: Optional[str] = None, port: Optional[int] = None) -> dict[str, Any]:
        disc = live.discover(
            path,
            port,
            allowed_roots=self.allowed_roots,
            backup_roots=self.backup_roots,
            vhost_dir=self.vhost_dir,
            proxy_meta_dir=self.proxy_meta_dir,
            panel_module=self.runtime.public(),
            mysql_connect=self.runtime.mysql_connect(),
            probe_runtime=self.probe_runtime,
            machine_id=self.machine_id,
        )
        instances = list(disc.get("instances") or [])
        evidence = list(disc.get("evidence") or [])
        if path is None:
            seen_ids = {i["id"] for i in instances}
            seen_keys = {(live._canon_key(i.get("path") or ""), i["port"]) for i in instances}
            for entry in self.store.listing("manual/"):
                if not isinstance(entry, dict) or not entry.get("path"):
                    continue
                if port is not None and entry.get("port") != port:
                    continue
                sub = live.discover(
                    entry["path"],
                    entry.get("port"),
                    allowed_roots=self.allowed_roots,
                    backup_roots=self.backup_roots,
                    vhost_dir=self.vhost_dir,
                    proxy_meta_dir=self.proxy_meta_dir,
                    panel_module=self.runtime.public(),
                    mysql_connect=self.runtime.mysql_connect(),
                    probe_runtime=self.probe_runtime,
                    machine_id=self.machine_id,
                )
                for inst in sub.get("instances") or []:
                    key = (live._canon_key(inst.get("path") or ""), inst["port"])
                    if inst["id"] not in seen_ids and key not in seen_keys:
                        seen_ids.add(inst["id"])
                        seen_keys.add(key)
                        instances.append(inst)
                for ev in sub.get("evidence") or []:
                    if ev not in evidence:
                        evidence.append(ev)
        instances.sort(key=lambda item: (int(item["port"]), str(item["name"]), str(item["id"])))
        return {"instances": instances, "evidence": evidence}

    def remember_manual(self, uid: str, path: str, port: int) -> None:
        if path and isinstance(port, int) and 1 <= port <= 65535:
            self.store.put("manual/" + uid, {"uid": uid, "path": str(path), "port": int(port)})

    def _instance_context(
        self,
        uid: str,
        *,
        inst: Optional[dict[str, Any]] = None,
        snap: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        if inst is None:
            disc = self._discover_base()
            inst = next((x for x in disc["instances"] if x["id"] == uid), None)
        require(inst is not None, "所选实例不再可用")
        redactor = live._Redactor()
        if snap is None:
            snap = self._read_panel_snap(redactor)
        roots = self._effective_allowed_roots(snap)
        v_state, real_dir, _, v_err = live._resolve_project_path(inst["path"], roots)
        require(v_state == "ok" and real_dir, v_err or "实例目录核验失败")
        panel_go = next(
            (g for g in snap.get("go_projects", []) if g.get("id") == inst.get("panel_site_id")),
            None,
        )
        own_state, _, own_msg = live._verify_instance_ownership(real_dir, panel_go)
        require(own_state == "ok", own_msg)
        cfg, cfg_err = live._read_instance_config(real_dir, panel_go, redactor)
        require(cfg is not None and not cfg_err, cfg_err or "实例 config.json 读取失败")
        raw_rows = self._read_raw_websites(cfg["mysql"], redactor)
        return {
            "inst": inst,
            "real_dir": real_dir,
            "panel_go": panel_go,
            "mysql": cfg["mysql"],
            "port": cfg["port"],
            "snap": snap,
            "raw_rows": raw_rows,
            "redactor": redactor,
        }

    def _is_staged(self, uid: str, sid: int) -> bool:
        return self._staged_uid == uid and sid in self._staged_ids

    def _reserved_check(
        self,
        ctx: dict[str, Any],
        raw_row: Optional[dict[str, Any]],
        ref: dict[str, Any],
        *,
        allow_staged: bool = False,
    ) -> tuple[str, Optional[str], Optional[int]]:
        snap = ctx["snap"]
        if snap.get("sites_state") != "ok" or snap.get("domains_state") != "ok":
            return ("unknown", "宝塔站点或域名表不可读，预留资源状态未知。", 0)
        if snap.get("databases_state") != "ok":
            return ("unknown", "宝塔数据库表不可读，预留资源状态未知。", 1)

        inst = ctx["inst"]
        sid = int(ref["id"])
        if ref.get("uid") != inst["id"] or ref.get("port") != inst["port"] or raw_row is None:
            return ("bad", "主库登记已变更或被删除，请核对资源。", 0)

        exp_root = self._physical_root(ref["dir"])
        if (
            raw_row["parent"] != 0
            or live._canon_key(_strip_trail(raw_row["raw_root"])) != live._canon_key(_strip_trail(exp_root))
            or not raw_row["mysql_valid"]
            or raw_row["use_default"]
            or raw_row["db"] != ref["db"]
            or raw_row["db_user"] != ref["db"]
            or not live._is_local_host(raw_row["db_host"])
        ):
            return ("bad", "主库登记、目录或账号映射已变化，请核对资源。", 0)

        staged = allow_staged and self._is_staged(inst["id"], sid)
        row_pwd = str(raw_row["site_mysql"].get("password") or "")
        if staged:
            if raw_row["status"] != 1 or row_pwd != ref["password"]:
                return ("bad", "主库启用暂存状态不一致，请重新检查。", 0)
        else:
            if raw_row["status"] != 0 or row_pwd != "":
                return ("bad", "主库停用登记或密码状态已变化，请核对资源。", 0)

        db_matches = [
            d
            for d in snap.get("databases", [])
            if str(d.get("name") or "").strip().lower() == ref["db"].lower()
            and str(d.get("type") or "MySQL").strip().lower() in {"", "mysql"}
        ]
        if len(db_matches) != 1 or str(db_matches[0].get("username") or "").strip() != ref["db"]:
            return ("bad", "宝塔数据库登记或账号已变化，请核对资源。", 1)

        proxies = [p for p in snap.get("proxies", []) if p.get("id") == ref.get("proxy")]
        if len(proxies) != 1:
            return ("bad", "预留的宝塔反代项目不存在或已变动，请核对资源。", 2)
        proxy = proxies[0]
        if proxy.get("vhost_state") == "unknown":
            return ("unknown", "Nginx 反代配置无读取权限，状态未知。", 2)
        if not _proxy_rules_match(proxy, ref["hosts"], inst["port"], ref["domain"]):
            return ("bad", "预留反代的域名绑定、端口或 Host 已变化，请核对资源。", 2)
        if not _proxy_stopped_ok(proxy, inst["port"]):
            return ("bad", "待启用分站的反代尚未保持停用，请先核对入口状态。", 2)
        return ("ok", None, None)

    def _read_subsite_readonly(
        self,
        mysql_sec: dict[str, Any],
        db_name: str,
        user: str,
        password: str,
        redactor: live._Redactor,
    ) -> tuple[str, dict[str, Any], Optional[str]]:
        """Inspect a subsite MySQL database strictly read-only (`SHOW TABLES` & `SELECT`)."""
        sub_cfg = {
            "database": db_name,
            "user": user,
            "password": password,
            "host": str(mysql_sec.get("host") or "127.0.0.1"),
            "port": mysql_sec.get("port") or live.DEFAULT_MYSQL_PORT,
        }
        state, conn, err = live._connect_mysql_readonly(
            sub_cfg, redactor, connect_fn=self.runtime.mysql_connect()
        )
        if state != "ok" or conn is None:
            return (state, {}, err or f"无法连接分站数据库 {db_name}")

        cursor = None
        try:
            cursor = conn.cursor()
            cursor.execute("SHOW TABLES")
            raw_tables = cursor.fetchall() or []
            tables: set[str] = set()
            for item in raw_tables:
                if isinstance(item, dict) and item:
                    tables.add(str(next(iter(item.values()))).strip().lower())
                elif isinstance(item, (list, tuple)) and item:
                    tables.add(str(item[0]).strip().lower())
            if not tables:
                return ("ok", {"tables": tables, "empty": True}, None)
            if "settings" not in tables or "admins" not in tables:
                return ("ok", {"tables": tables, "empty": False, "missing_core": True}, None)

            cursor.execute("SELECT COUNT(*) AS cnt FROM `admins`")
            adm_row = cursor.fetchone()
            admin_count = 0
            if isinstance(adm_row, dict):
                admin_count = int(next(iter(adm_row.values())) or 0)
            elif isinstance(adm_row, (list, tuple)) and adm_row:
                admin_count = int(adm_row[0] or 0)

            cursor.execute(
                "SELECT `key`, `value` FROM `settings` WHERE `key` IN ('system', 'index', 'storage', 'multi_lang')"
            )
            rows = _normalize_db_rows(cursor, cursor.fetchall(), ("key", "value"))
        except Exception as exc:
            e_state, reason = live._classify_mysql_exception(exc, db_name, redactor)
            return (e_state, {}, reason)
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

        sys_cfg: dict[str, Any] = {}
        raw_sys = kv.get("system") or ""
        if raw_sys.strip():
            try:
                loaded = json.loads(raw_sys)
                if isinstance(loaded, dict):
                    sys_cfg = loaded
                else:
                    return ("bad", {"tables": tables}, f"子库 {db_name} 的 settings.system 格式无效")
            except ValueError:
                return ("bad", {"tables": tables}, f"子库 {db_name} 的 settings.system JSON 格式损坏")
        else:
            return ("ok", {"tables": tables, "empty": False, "missing_system": True}, None)

        idx_cfg: dict[str, Any] = {}
        raw_idx = kv.get("index") or ""
        if raw_idx.strip():
            try:
                loaded_idx = json.loads(raw_idx)
                if isinstance(loaded_idx, dict):
                    idx_cfg = loaded_idx
            except ValueError:
                pass

        raw_storage = kv.get("storage") or ""
        if raw_storage.strip():
            try:
                st_cfg = json.loads(raw_storage)
                if isinstance(st_cfg, dict):
                    for sk in ("access_key", "secret_key", "secret", "password", "ftp_password", "token"):
                        if sk in st_cfg:
                            redactor.register(st_cfg.get(sk))
            except ValueError:
                pass

        tpl_raw = sys_cfg.get("template_name")
        template = str(tpl_raw).strip() if isinstance(tpl_raw, str) and tpl_raw.strip() else "default"
        return (
            "ok",
            {
                "tables": tables,
                "empty": False,
                "admin_count": admin_count,
                "base_url": str(sys_cfg.get("base_url") or "").strip(),
                "site_name": str(sys_cfg.get("site_name") or "").strip(),
                "seo_title": str(idx_cfg.get("seo_title") or "").strip(),
                "template": template,
                "raw_system": raw_sys,
                "raw_index": raw_idx,
            },
            None,
        )

    def _inspect_pending(
        self,
        ctx: dict[str, Any],
        raw_row: Optional[dict[str, Any]],
        ref: dict[str, Any],
    ) -> dict[str, Any]:
        inst = ctx["inst"]
        sid = int(ref["id"])
        phys_root = self._physical_root(ref["dir"])
        target = ref["scheme"] + "://" + ref["domain"]
        site: dict[str, Any] = {
            "id": sid,
            "domain": ref["domain"],
            "hosts": list(ref["hosts"]),
            "root": phys_root,
            "scheme": ref["scheme"],
            "parent": 0,
            "db": ref["db"],
            "template": "",
            "proxy_id": ref["proxy"],
            "proxy_host": ref["domain"],
            "upstream_port": inst["port"],
            "target_url": target,
            "actual_url": "",
            "checks": ["ok"] * 4,
            "issues": [],
            "protected": True,
            "protect_reasons": [],
            "backup": {"status": "uncovered", "db_status": "uncovered", "site_status": "uncovered",
                       "last_time": None, "detail": "待启用分站"},
            "db_registered": "ok",
            "db_user": ref["db"],
            "use_default_db_auth": False,
            "shared_db_user": False,
            "shared_db": False,
            "shared_root": False,
            "external_storage": False,
            "non_empty_data": False,
            "extra_files": False,
            "unexpected_dirs": [],
            "excluded_entries": [],
            "custom_proxy_rules": False,
            "cleanup_guards": [],
        }

        def result(
            stage: str,
            progress: str,
            index: Optional[int] = None,
            status: str = "bad",
        ) -> dict[str, Any]:
            if index is not None:
                site["checks"][index] = status
                site["issues"].append(progress)
                if status == "unknown":
                    site["protect_reasons"].append(progress)
            return dict(site, stage=stage, progress=progress)

        r_status, r_msg, r_idx = self._reserved_check(ctx, raw_row, ref, allow_staged=True)
        if r_status != "ok":
            return result("incomplete", r_msg or "预留资源归属已变化，请核对资源。", r_idx, r_status)

        root_path = Path(phys_root)
        try:
            st = os.lstat(root_path)
        except FileNotFoundError:
            return result("incomplete", "网站目录不存在或已被移除。", 3)
        except PermissionError:
            return result("incomplete", "网站目录无读取权限。", 3, "unknown")
        except OSError:
            return result("incomplete", "网站目录状态读取失败。", 3, "unknown")

        if (
            stat.S_ISLNK(st.st_mode)
            or not stat.S_ISDIR(st.st_mode)
            or os.path.ismount(root_path)
            or [st.st_dev, st.st_ino] != ref["inode"]
        ):
            return result("incomplete", "网站目录缺失、含链接或已被替换。", 3)

        base_real = os.path.realpath(self.wwwroot_dir)
        root_real = os.path.realpath(root_path)
        if not live._is_within_root(root_real, base_real, allow_equal=False):
            return result("incomplete", "网站目录真实路径越界。", 3)

        try:
            files_ok = all(
                (root_path / sub).is_dir() and not (root_path / sub).is_symlink()
                for sub in ("template", "public")
            )
        except OSError:
            return result("incomplete", "网站目录读取失败。", 3, "unknown")

        db_state, info, db_err = self._read_subsite_readonly(
            ctx["mysql"], ref["db"], ref["db"], ref["password"], ctx["redactor"]
        )
        if db_state == "unknown":
            return result("incomplete", db_err or "无法读取数据库，请检查连接和权限。", 1, "unknown")
        if db_state == "bad":
            return result("incomplete", db_err or "分站数据库异常，请核对资源。", 1, "bad")

        if info.get("empty"):
            return result(
                "waiting",
                "已检测到网站文件，数据库还没有业务表。" if files_ok else "文件和 SQL 待导入。",
            )
        if info.get("missing_core") or info.get("missing_system"):
            return result("waiting", "数据库尚未导入完整（缺少 settings/admins 核心表），请导入后再检查。")
        if info.get("admin_count", 0) <= 0:
            return result("waiting", "数据库 admins 表尚无管理员记录，请确认成品 SQL 已完整导入。")

        tpl = info["template"]
        site["template"] = tpl
        actual = info["base_url"]
        site["actual_url"] = actual
        try:
            parsed = urlsplit(actual)
            parsed_port = parsed.port
        except ValueError:
            parsed = None
            parsed_port = None

        if (
            parsed is None
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or not parsed.hostname
            or parsed.scheme.lower() not in {"http", "https"}
            or (parsed.path or "/") != "/"
            or (parsed_port is not None and parsed_port != (443 if parsed.scheme.lower() == "https" else 80))
        ):
            return result("mismatch", "库内地址含无效字段，请在外部核对。")

        if (
            parsed.scheme.lower() != ref["scheme"]
            or live._canonical_host_key(parsed.hostname) != live._canonical_host_key(ref["domain"])
        ):
            return result("mismatch", "地址不一致，已暂停启用。请在外部核对后重新检查。")

        if not files_ok:
            return result("waiting", "已检测到业务表，请检查 template/ 和 public/ 的解压层级。")

        if live._has_raw_traversal(tpl) or "/" in tpl or "\\" in tpl:
            return result("incomplete", "子库配置的模板包名包含非法路径字符。", 3)

        try:
            content = _scan_site_tree(root_path)
        except (OSError, ValueError):
            return result("incomplete", "无法扫描网站目录内容，请核对权限和链接后重试。", 3, "unknown")

        if content["exceptions"]:
            return result("incomplete", "目录含链接或未核实内容，请核对后重试。", 3, "unknown")

        manifest = content["manifest"]
        tpl_folder_index = f"template/{tpl}/index/index.html"
        tpl_flat_index = f"template/{tpl}/index.html"
        if tpl_folder_index not in manifest and tpl_flat_index not in manifest:
            return result("waiting", f"未找到启用模板 template/{tpl} 的首页文件，请检查解压层级。")

        asset_info = _find_probe_asset(root_path)
        if asset_info is None:
            return result("waiting", "缺少可用于验站的静态资源。")

        if ref.get("failed"):
            return result("failed", "验站未通过，反代仍停用。请核对入口和站点内容。")

        return result("ready", "文件、业务表和地址已核对。")

    def discover(self, path: Optional[str] = None, port: Optional[int] = None) -> dict[str, Any]:
        disc = self._discover_base(path, port)
        instances = disc["instances"]
        if not instances:
            return disc
        redactor = live._Redactor()
        snap = self._read_panel_snap(redactor)
        for inst in instances:
            reservations = self._reservations(inst["id"])
            if not reservations:
                continue
            try:
                ctx = self._instance_context(inst["id"], inst=inst, snap=snap)
            except Denied:
                continue
            raw_by_id = {str(r["id"]): r for r in ctx["raw_rows"]}
            by_id = {str(s["id"]): s for s in inst["sites"]}
            for sid_str, ref in reservations.items():
                if sid_str not in by_id:
                    continue
                pending = self._inspect_pending(ctx, raw_by_id.get(sid_str), ref)
                by_id[sid_str] = pending
            inst["sites"] = [by_id[str(s["id"])] for s in inst["sites"]]
        return live._Redactor().sanitize_result({"instances": instances, "evidence": disc["evidence"]})

    def state(self) -> dict[str, Any]:
        disc = self.discover()
        snap = self._read_panel_snap()
        instances: dict[str, Any] = {}
        for inst in disc["instances"]:
            records: dict[str, Any] = {}
            reservations = self._reservations(inst["id"])
            for s in inst["sites"]:
                sid_str = str(s["id"])
                is_reserved = sid_str in reservations
                records[sid_str] = {
                    "id": s["id"],
                    "domain": s["domain"],
                    "hosts": list(s["hosts"]),
                    "db": s["db"],
                    "root": s["root"],
                    "scheme": s.get("scheme") or "https",
                    "enabled": False if is_reserved else (s["checks"][0] == "ok"),
                    "site": s,
                }
            instances[inst["id"]] = dict(inst, records=records)
        proxies = {str(p["id"]): p for p in snap.get("proxies", [])}
        return {"instances": instances, "proxies": proxies, "snap": snap, "evidence": disc["evidence"]}

    def instance(self, uid: str) -> dict[str, Any]:
        inst = self.state()["instances"].get(uid)
        require(inst is not None, "所选实例不再可用")
        return inst

    def inspect(self, state: dict[str, Any], inst: dict[str, Any], row: dict[str, Any]) -> dict[str, Any]:
        if isinstance(row, dict) and "site" in row:
            return row["site"]
        return row

    def inventory(self) -> dict[str, set[str]]:
        redactor = live._Redactor()
        snap = self._read_panel_snap(redactor)
        require(
            snap.get("sites_state") == "ok"
            and snap.get("domains_state") == "ok"
            and snap.get("databases_state") == "ok",
            "宝塔站点或数据库列表不可读，已拒绝建站写入",
        )

        hosts: set[str] = set()
        dbs: set[str] = set()
        accounts: set[str] = set()
        roots: set[str] = set()

        # 1. All Baota panel sites, proxies, and Go projects.
        for group in ("go_projects", "proxies", "other_sites"):
            for site in snap.get(group, []):
                for h in site.get("domains") or []:
                    nh = live._canonical_host_key(h)
                    if nh:
                        hosts.add(nh)
                spath = _strip_trail(str(site.get("path") or ""))
                if spath:
                    roots.add(spath.casefold())
                    leaf = os.path.basename(spath)
                    if leaf:
                        roots.add((_DEFAULT_WWWROOT + "/" + leaf).casefold())

        # 2. All Nginx vhost server_name directives.
        if self.vhost_dir and os.path.isdir(self.vhost_dir):
            vhost_real = os.path.realpath(self.vhost_dir)
            try:
                for entry in os.scandir(vhost_real):
                    if not entry.name.lower().endswith(".conf") or entry.is_symlink():
                        continue
                    v_state, raw_bytes, _ = live._read_regular_file_bounded(
                        entry.path, vhost_real, max_bytes=live.MAX_CONFIG_BYTES
                    )
                    if v_state == "ok" and raw_bytes is not None:
                        active = "\n".join(
                            line
                            for line in raw_bytes.decode("utf-8", errors="replace").splitlines()
                            if not line.lstrip().startswith("#")
                        )
                        for m in live._NGINX_SERVER_NAME_RE.finditer(active):
                            for tok in m.group(1).split():
                                nh = live._canonical_host_key(tok)
                                if nh and nh != "_":
                                    hosts.add(nh)
            except OSError:
                raise Denied("Nginx vhost 配置目录扫描失败，已拒绝建站写入") from None

        # 3. All Baota registered databases and usernames.
        for db in snap.get("databases", []):
            dname = str(db.get("name") or "").strip().casefold()
            uname = str(db.get("username") or "").strip().casefold()
            if dname:
                dbs.add(dname)
            if uname:
                accounts.add(uname)

        # 4. Existing folders under wwwroot_dir.
        if os.path.isdir(self.wwwroot_dir):
            try:
                for entry in os.scandir(self.wwwroot_dir):
                    leaf = entry.name.casefold()
                    roots.add((_DEFAULT_WWWROOT + "/" + entry.name).casefold())
                    roots.add(_strip_trail(entry.path).casefold())
                    if leaf:
                        roots.add((_DEFAULT_WWWROOT + "/" + leaf).casefold())
            except OSError:
                raise Denied("网站根目录扫描失败，已拒绝建站写入") from None

        # 5. All discovered AnqiCMS instances (websites rows + actual MySQL schemas/users if permitted).
        disc = self._discover_base()
        for inst in disc.get("instances", []):
            for s in inst.get("sites", []):
                for h in s.get("hosts") or []:
                    nh = live._canonical_host_key(h)
                    if nh:
                        hosts.add(nh)
                if s.get("domain") and not live._is_local_host(s["domain"]):
                    hosts.add(live._canonical_host_key(s["domain"]))
                if s.get("db"):
                    dbs.add(str(s["db"]).casefold())
                if s.get("db_user"):
                    accounts.add(str(s["db_user"]).casefold())
                if s.get("root"):
                    rpath = _strip_trail(str(s["root"]))
                    roots.add(rpath.casefold())
                    leaf = os.path.basename(rpath)
                    if leaf:
                        roots.add((_DEFAULT_WWWROOT + "/" + leaf).casefold())
            try:
                ctx = self._instance_context(inst["id"], inst=inst, snap=snap)
                self._collect_mysql_inventory(ctx["mysql"], redactor, dbs, accounts)
            except Exception:
                pass

        # 6. Pending reservations & in-flight claims in Ledger.
        excluded_claim_keys: set[str] = set()
        if self._resuming_job and self._resuming_uid:
            for item in self.store.listing("claim/" + self._resuming_job + "/"):
                if not isinstance(item, dict) or item.get("uid") != self._resuming_uid:
                    continue
                claim_key = f"{item.get('job')}:{item.get('index')}"
                excluded_claim_keys.add(claim_key)
                self._exclude_resumed_claim(item, snap, hosts, dbs, accounts, roots)

        for prefix in ("reservation/", "claim/"):
            for item in self.store.listing(prefix):
                if not isinstance(item, dict):
                    continue
                if prefix == "claim/" and f"{item.get('job')}:{item.get('index')}" in excluded_claim_keys:
                    continue
                for h in item.get("hosts") or []:
                    nh = live._canonical_host_key(h)
                    if nh:
                        hosts.add(nh)
                if item.get("db"):
                    dbs.add(str(item["db"]).casefold())
                    accounts.add(str(item["db"]).casefold())
                if item.get("dir"):
                    roots.add((_DEFAULT_WWWROOT + "/" + item["dir"]).casefold())
                    roots.add(_strip_trail(self._physical_root(item["dir"])).casefold())

        return {"hosts": hosts, "db": dbs, "accounts": accounts, "roots": roots}

    def _collect_mysql_inventory(
        self,
        mysql_sec: dict[str, Any],
        redactor: live._Redactor,
        dbs: set[str],
        accounts: set[str],
    ) -> None:
        state, conn, _ = live._connect_mysql_readonly(
            mysql_sec, redactor, connect_fn=self.runtime.mysql_connect()
        )
        if state != "ok" or conn is None:
            return
        cursor = None
        try:
            cursor = conn.cursor()
            try:
                cursor.execute("SELECT SCHEMA_NAME FROM information_schema.SCHEMATA")
                for row in cursor.fetchall() or []:
                    name = str(next(iter(row.values())) if isinstance(row, dict) else row[0]).strip().lower()
                    if name and name not in {"information_schema", "mysql", "performance_schema", "sys"}:
                        dbs.add(name)
            except Exception:
                pass
            try:
                cursor.execute("SELECT User FROM mysql.user")
                for row in cursor.fetchall() or []:
                    uname = str(next(iter(row.values())) if isinstance(row, dict) else row[0]).strip().lower()
                    if uname:
                        accounts.add(uname)
            except Exception:
                pass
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

    def _exclude_resumed_claim(
        self,
        claim: dict[str, Any],
        snap: dict[str, Any],
        hosts: set[str],
        dbs: set[str],
        accounts: set[str],
        roots: set[str],
    ) -> None:
        """Exclude ONLY resources verifiably owned by this interrupted `claim` during resume."""
        dir_name = claim.get("dir")
        if dir_name and claim.get("dir_created") and claim.get("inode"):
            phys = self._physical_root(dir_name)
            try:
                st = os.lstat(phys)
                if not stat.S_ISLNK(st.st_mode) and [st.st_dev, st.st_ino] == claim["inode"]:
                    roots.discard((_DEFAULT_WWWROOT + "/" + dir_name).casefold())
                    roots.discard(_strip_trail(phys).casefold())
            except OSError:
                pass

        db_name = claim.get("db")
        pwd = claim.get("password")
        mysql_port = int(claim.get("mysql_port") or live.DEFAULT_MYSQL_PORT)
        if db_name and pwd and (claim.get("db_created") or self._verify_empty_owned_db(db_name, pwd, mysql_port)):
            dbs.discard(db_name.casefold())
            accounts.discard(db_name.casefold())

        proxy = None
        if claim.get("proxy_created") and claim.get("proxy_id"):
            proxy = next((p for p in snap.get("proxies", []) if p.get("id") == claim["proxy_id"]), None)
        elif claim.get("before_proxy_ids") is not None:
            before_set = set(claim["before_proxy_ids"])
            target_hosts = {live._canonical_host_key(h) for h in (claim.get("hosts") or [])}
            matches = [
                p for p in snap.get("proxies", [])
                if p.get("id") not in before_set
                and {live._canonical_host_key(h) for h in (p.get("domains") or [])} & target_hosts
            ]
            if len(matches) == 1:
                proxy = matches[0]
        if proxy and _sorted_hosts(proxy.get("domains") or []) == _sorted_hosts(claim.get("hosts") or []):
            for h in claim.get("hosts") or []:
                hosts.discard(live._canonical_host_key(h))
                # If Baota created the proxy folder with the same dir name, allow it via inode check above.

    def _verify_empty_owned_db(self, db_name: str, password: str, mysql_port: int = live.DEFAULT_MYSQL_PORT) -> bool:
        connect_fn = self.runtime.mysql_connect()
        if connect_fn is None:
            return False
        cfg = {"database": db_name, "user": db_name, "password": password, "host": "127.0.0.1",
               "port": mysql_port}
        redactor = live._Redactor()
        state, conn, _ = live._connect_mysql_readonly(cfg, redactor, connect_fn=connect_fn)
        if state != "ok" or conn is None:
            return False
        cursor = None
        try:
            cursor = conn.cursor()
            cursor.execute("SHOW TABLES")
            return len(cursor.fetchall() or []) == 0
        except Exception:
            return False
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

    def prepared(self, uid: str, job: str, index: int, mapping: dict[str, Any]) -> Optional[dict[str, Any]]:
        reservations = self._reservations(uid)
        match = next(
            (r for r in reservations.values() if r.get("job") == job and r.get("index") == index),
            None,
        )
        if match is None:
            return None
        require(match.get("mapping") == _mapping_digest(mapping), "待导入站点归属已变化")
        ctx = self._instance_context(uid)
        raw_row = next((r for r in ctx["raw_rows"] if r["id"] == match["id"]), None)
        r_status, r_msg, _ = self._reserved_check(ctx, raw_row, match, allow_staged=False)
        require(r_status == "ok", r_msg or "待导入站点归属已变化")
        return {"id": match["id"], "domain": match["domain"], "proxy_id": match["proxy"]}

    def _ensure_site_dir(self, dir_name: str, claim: dict[str, Any], claim_key: str) -> str:
        folder(dir_name)
        phys = self._physical_root(dir_name)
        if os.name == "posix" or os.path.exists(self.wwwroot_dir):
            base_st = os.lstat(self.wwwroot_dir)
            require(
                not stat.S_ISLNK(base_st.st_mode) and stat.S_ISDIR(base_st.st_mode),
                "站点根目录异常",
            )
        if claim.get("dir_created") and claim.get("inode"):
            try:
                st = os.lstat(phys)
            except FileNotFoundError:
                raise Denied("已预留的网站目录丢失，请核对后重试") from None
            require(
                not stat.S_ISLNK(st.st_mode)
                and stat.S_ISDIR(st.st_mode)
                and not os.path.ismount(phys)
                and [st.st_dev, st.st_ino] == claim["inode"],
                "网站目录归属已变化",
            )
            return phys

        require(not os.path.lexists(phys), "网站目录已存在，拒绝覆盖")
        os.mkdir(phys, 0o755)
        if os.name == "posix" and pwd is not None and grp is not None:
            try:
                os.chown(phys, pwd.getpwnam("www").pw_uid, grp.getgrnam("www").gr_gid)
            except (KeyError, PermissionError, OSError):
                pass
        st = os.lstat(phys)
        require(not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode), "目录创建校验失败")
        claim["dir_created"] = True
        claim["inode"] = [st.st_dev, st.st_ino]
        self.store.put(claim_key, claim)
        return phys

    def _clean_boilerplate_stubs(self, phys_dir: str) -> None:
        root_real = os.path.realpath(phys_dir)
        for entry in list(os.scandir(root_real)):
            if entry.name == ".user.ini":
                continue
            if entry.name.lower() in _BOILERPLATE_STUBS and not entry.is_symlink() and entry.is_file(follow_symlinks=False):
                os.unlink(entry.path)
        for entry in os.scandir(root_real):
            if entry.name == ".user.ini":
                continue
            raise Denied("新站目录出现未预期文件：" + entry.name)

    def _ensure_empty_db(
        self,
        mysql_sec: dict[str, Any],
        db_name: str,
        domain: str,
        claim: dict[str, Any],
        claim_key: str,
    ) -> tuple[int, str]:
        redactor = live._Redactor()
        snap = self._read_panel_snap(redactor)
        require(snap.get("databases_state") == "ok", "宝塔数据库列表不可读")
        existing = [
            d for d in snap.get("databases", [])
            if str(d.get("name") or "").strip().lower() == db_name.lower()
        ]
        pwd_val = claim.get("password")
        if not pwd_val:
            require(not existing, "数据库已在面板登记，拒绝复用")
            pwd_val = _generate_password()
            claim["password"] = pwd_val
            self.store.put(claim_key, claim)
        redactor.register(pwd_val)

        if not existing:
            self.runtime.add_database(db_name, pwd_val, "AnqiDock:" + domain)
            snap = self._read_panel_snap(redactor)
            existing = [
                d for d in snap.get("databases", [])
                if str(d.get("name") or "").strip().lower() == db_name.lower()
            ]
        require(
            len(existing) == 1 and str(existing[0].get("username") or "").strip() == db_name,
            "创建后未能确认宝塔数据库登记与同名账号",
        )
        panel_db_id = int(existing[0]["id"])
        sub_cfg = {
            "database": db_name,
            "user": db_name,
            "password": pwd_val,
            "host": str(mysql_sec.get("host") or "127.0.0.1"),
            "port": mysql_sec.get("port") or live.DEFAULT_MYSQL_PORT,
        }
        state, conn, err = live._connect_mysql_readonly(
            sub_cfg, redactor, connect_fn=self.runtime.mysql_connect()
        )
        require(state == "ok" and conn is not None, err or "无法使用新建账号连接空库")
        cursor = None
        try:
            cursor = conn.cursor()
            cursor.execute("SHOW TABLES")
            tables = cursor.fetchall() or []
            require(len(tables) == 0, "目标数据库非空，拒绝接管既有数据库")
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
        claim["db_created"] = True
        claim["panel_db_id"] = panel_db_id
        self.store.put(claim_key, claim)
        return panel_db_id, pwd_val

    def _ensure_stopped_proxy(
        self,
        port: int,
        mapping: dict[str, Any],
        claim: dict[str, Any],
        claim_key: str,
    ) -> tuple[int, str]:
        snap = self._read_panel_snap()
        require(snap.get("sites_state") == "ok" and snap.get("domains_state") == "ok", "宝塔反代列表不可读")
        proxy: Optional[dict[str, Any]] = None
        if claim.get("proxy_id") is not None:
            proxy = next((p for p in snap.get("proxies", []) if p.get("id") == claim["proxy_id"]), None)
            require(proxy is not None, "已预留的宝塔反代项目消失")
        elif claim.get("before_proxy_ids") is not None:
            before_set = set(claim["before_proxy_ids"])
            target_hosts = {live._canonical_host_key(h) for h in mapping["hosts"]}
            candidates = [
                p for p in snap.get("proxies", [])
                if p.get("id") not in before_set
                and {live._canonical_host_key(h) for h in (p.get("domains") or [])} & target_hosts
            ]
            if len(candidates) == 1:
                proxy = candidates[0]
            elif len(candidates) > 1:
                raise Denied("检测到多个新反代冲突，已中止认领")

        if proxy is None:
            conflict = [
                p for p in snap.get("proxies", [])
                if {live._canonical_host_key(h) for h in (p.get("domains") or [])}
                & {live._canonical_host_key(h) for h in mapping["hosts"]}
            ]
            require(not conflict, "域名已被其他宝塔反代绑定")
            before_ids = sorted(int(p["id"]) for p in snap.get("proxies", []))
            claim["before_proxy_ids"] = before_ids
            self.store.put(claim_key, claim)

            ordered = list(mapping["hosts"])
            if mapping["dir"] in ordered:
                ordered = [mapping["dir"]] + [h for h in ordered if h != mapping["dir"]]
            self.runtime.create_proxy(
                ordered,
                f"http://127.0.0.1:{port}",
                mapping["domain"],
                "AnqiDock:" + mapping["domain"],
            )
            snap = self._read_panel_snap()
            before_set = set(before_ids)
            matches = [
                p for p in snap.get("proxies", [])
                if p.get("id") not in before_set
                and {live._canonical_host_key(h) for h in (p.get("domains") or [])}
                & {live._canonical_host_key(h) for h in mapping["hosts"]}
            ]
            require(len(matches) == 1, "创建反代后未能唯一锁定反代项目 ID")
            proxy = matches[0]

        require(
            _proxy_rules_match(proxy, mapping["hosts"], port, mapping["domain"]),
            "创建的反代域名、端口或 Host 与计划不一致",
        )
        proxy_id = int(proxy["id"])
        proxy_name = str(proxy["name"])
        claim["proxy_created"] = True
        claim["proxy_id"] = proxy_id
        claim["proxy_name"] = proxy_name
        self.store.put(claim_key, claim)

        if not _proxy_stopped_ok(proxy, port):
            self.runtime.set_proxy_status(proxy_id, proxy_name, False)
            snap = self._read_panel_snap()
            proxy = next((p for p in snap.get("proxies", []) if p.get("id") == proxy_id), None)
            require(_proxy_stopped_ok(proxy, port), "反代创建后未能确认停用状态")

        return proxy_id, proxy_name

    def _insert_disabled_website(
        self,
        ctx: dict[str, Any],
        mapping: dict[str, Any],
        phys_root: str,
    ) -> int:
        redactor = ctx["redactor"]
        mysql_sec = ctx["mysql"]
        now = self.store.now()
        mysql_port = int(mysql_sec.get("port") or live.DEFAULT_MYSQL_PORT)
        # Keep password empty while disabled so AnqiCMS InitWebsites() cannot initialize the empty DB.
        mysql_json = json.dumps(
            {
                "database": mapping["db"],
                "user": mapping["db"],
                "password": "",
                "host": "127.0.0.1",
                "port": mysql_port,
                "use_default": False,
            },
            separators=(",", ":"),
            ensure_ascii=False,
        )
        conn = self._connect_main_writable(mysql_sec, redactor)
        cursor = None
        try:
            cursor = conn.cursor()
            cursor.execute("SHOW COLUMNS FROM websites")
            col_rows = _normalize_db_rows(cursor, cursor.fetchall(), ("Field",))
            cols = {str(r.get("Field") or "").strip().lower() for r in col_rows if r.get("Field")}
            require(
                {"id", "name", "root_path", "mysql", "status", "parent_id"} <= cols,
                "主库 websites 表结构不符合预期",
            )

            cursor.execute("SELECT id, root_path, mysql, status, parent_id FROM websites ORDER BY id ASC")
            existing = _normalize_db_rows(
                cursor, cursor.fetchall(), ("id", "root_path", "mysql", "status", "parent_id")
            )
            adopted_id: Optional[int] = None
            for row in existing:
                try:
                    rm = json.loads(row["mysql"]) if isinstance(row.get("mysql"), str) else (row.get("mysql") or {})
                except ValueError:
                    rm = {}
                r_db = str(rm.get("database") or "").strip().lower() if isinstance(rm, dict) else ""
                r_root = live._canon_key(_strip_trail(str(row.get("root_path") or "")))
                same_db = r_db == mapping["db"].lower()
                same_root = r_root == live._canon_key(_strip_trail(phys_root))
                if same_db and same_root:
                    if (
                        int(row.get("status") or 0) == 0
                        and int(row.get("parent_id") or 0) == 0
                        and isinstance(rm, dict)
                        and str(rm.get("password") or "") == ""
                    ):
                        adopted_id = int(row["id"])
                        break
                    raise Denied("主库 websites 已存在同名或同目录站点，拒绝覆盖")
                if same_db or same_root:
                    raise Denied("主库 websites 已存在同名或同目录站点")

            if adopted_id is not None:
                conn.rollback()
                return adopted_id

            values_map: dict[str, Any] = {
                "name": mapping["domain"],
                "root_path": phys_root,
                "mysql": mysql_json,
                "status": 0,
                "parent_id": 0,
            }
            if "token_secret" in cols:
                values_map["token_secret"] = _generate_password(32)
            if "created_time" in cols:
                values_map["created_time"] = now
            if "updated_time" in cols:
                values_map["updated_time"] = now
            if "sync_time" in cols:
                values_map["sync_time"] = 0
            if "language_icon" in cols:
                values_map["language_icon"] = ""

            col_names = list(values_map.keys())
            sql = "INSERT INTO websites ({}) VALUES ({})".format(
                ", ".join("`" + c + "`" for c in col_names),
                ", ".join(["%s"] * len(col_names)),
            )
            cursor.execute(sql, tuple(values_map[c] for c in col_names))
            sid = int(getattr(cursor, "lastrowid", 0) or 0)
            if sid <= 1:
                cursor.execute("SELECT id FROM websites WHERE root_path = %s ORDER BY id DESC LIMIT 1", (phys_root,))
                fetched = cursor.fetchone()
                if isinstance(fetched, dict):
                    sid = int(fetched.get("id") or 0)
                elif isinstance(fetched, (list, tuple)) and fetched:
                    sid = int(fetched[0] or 0)
            require(sid > 1, "写入主库 websites 后未能获取新站点 ID")
            conn.commit()
            return sid
        except Denied:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            raise Denied("写入主库 websites 失败：" + redactor.sanitize(str(exc))) from None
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

    def prepare(self, uid: str, job: str, index: int, mapping: dict[str, Any]) -> None:
        ctx = self._instance_context(uid)
        require(ctx["inst"]["running"], "实例没有运行")
        identifier(mapping["db"])
        folder(mapping["dir"])
        claim_key = f"claim/{job}/{index}"
        claim = self.store.get(claim_key)
        if claim is not None:
            require(
                claim.get("uid") == uid and claim.get("mapping") == _mapping_digest(mapping),
                "预留任务参数与中断记录不一致",
            )
        else:
            claim = {
                "job": job,
                "index": index,
                "uid": uid,
                "port": ctx["port"],
                "mysql_port": int(ctx["mysql"].get("port") or live.DEFAULT_MYSQL_PORT),
                "mapping": _mapping_digest(mapping),
                "domain": mapping["domain"],
                "scheme": mapping["scheme"],
                "hosts": list(mapping["hosts"]),
                "db": mapping["db"],
                "dir": mapping["dir"],
                "dir_created": False,
                "inode": None,
                "db_created": False,
                "panel_db_id": None,
                "password": None,
                "proxy_created": False,
                "proxy_id": None,
                "proxy_name": None,
                "before_proxy_ids": None,
            }
            self.store.put(claim_key, claim)

        phys_root = self._ensure_site_dir(mapping["dir"], claim, claim_key)
        panel_db_id, pwd_val = self._ensure_empty_db(
            ctx["mysql"], mapping["db"], mapping["domain"], claim, claim_key
        )
        proxy_id, proxy_name = self._ensure_stopped_proxy(ctx["port"], mapping, claim, claim_key)
        self._clean_boilerplate_stubs(phys_root)
        sid = self._insert_disabled_website(ctx, mapping, phys_root)

        ref = {
            "uid": uid,
            "id": sid,
            "job": job,
            "index": index,
            "port": ctx["port"],
            "domain": mapping["domain"],
            "scheme": mapping["scheme"],
            "hosts": list(mapping["hosts"]),
            "db": mapping["db"],
            "dir": mapping["dir"],
            "root": phys_root,
            "proxy": proxy_id,
            "proxy_name": proxy_name,
            "panel_db_id": panel_db_id,
            "password": pwd_val,
            "inode": claim["inode"],
            "mapping": _mapping_digest(mapping),
        }
        self.store.put(f"reservation/{uid}/{sid}", ref)
        # Verify complete four-way reservation readback before deleting the in-flight claim.
        fresh_ctx = self._instance_context(uid)
        raw_row = next((r for r in fresh_ctx["raw_rows"] if r["id"] == sid), None)
        r_status, r_msg, _ = self._reserved_check(fresh_ctx, raw_row, ref, allow_staged=False)
        require(r_status == "ok", r_msg or "建站后四端回读校验失败")
        self.store.delete(claim_key)

    def _update_website_activation(
        self,
        ctx: dict[str, Any],
        sid: int,
        ref: dict[str, Any],
        *,
        enabled: bool,
    ) -> None:
        redactor = ctx["redactor"]
        mysql_sec = ctx["mysql"]
        redactor.register(ref.get("password"))
        mysql_port = int(mysql_sec.get("port") or live.DEFAULT_MYSQL_PORT)
        new_mysql = json.dumps(
            {
                "database": ref["db"],
                "user": ref["db"],
                "password": ref["password"] if enabled else "",
                "host": "127.0.0.1",
                "port": mysql_port,
                "use_default": False,
            },
            separators=(",", ":"),
            ensure_ascii=False,
        )
        conn = self._connect_main_writable(mysql_sec, redactor)
        cursor = None
        try:
            cursor = conn.cursor()
            cursor.execute("SHOW COLUMNS FROM websites")
            col_rows = _normalize_db_rows(cursor, cursor.fetchall(), ("Field",))
            cols = {str(r.get("Field") or "").strip().lower() for r in col_rows if r.get("Field")}

            cursor.execute("SELECT id, root_path, mysql FROM websites WHERE id = %s", (sid,))
            rows = _normalize_db_rows(cursor, cursor.fetchall(), ("id", "root_path", "mysql"))
            require(len(rows) == 1, "主库站点记录不存在")
            row = rows[0]
            try:
                cur_m = json.loads(row["mysql"]) if isinstance(row.get("mysql"), str) else (row.get("mysql") or {})
            except ValueError:
                cur_m = {}
            exp_root = self._physical_root(ref["dir"])
            require(
                isinstance(cur_m, dict)
                and str(cur_m.get("database") or "").strip() == ref["db"]
                and live._canon_key(_strip_trail(str(row.get("root_path") or "")))
                == live._canon_key(_strip_trail(exp_root)),
                "主库站点归属已变化，拒绝写入",
            )
            if "updated_time" in cols:
                cursor.execute(
                    "UPDATE websites SET status = %s, mysql = %s, updated_time = %s WHERE id = %s",
                    (1 if enabled else 0, new_mysql, self.store.now(), sid),
                )
            else:
                cursor.execute(
                    "UPDATE websites SET status = %s, mysql = %s WHERE id = %s",
                    (1 if enabled else 0, new_mysql, sid),
                )
            conn.commit()
        except Denied:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            raise Denied("更新主库启用状态失败：" + redactor.sanitize(str(exc))) from None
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

    def _primary_tokens(self, ctx: dict[str, Any]) -> set[str]:
        tokens: set[str] = {"127.0.0.1"}
        main_row = next((r for r in ctx["raw_rows"] if r["id"] == 1), None)
        if main_row is None:
            return tokens
        m_cfg = main_row["site_mysql"]
        st, info, _ = self._read_subsite_readonly(
            ctx["mysql"],
            str(m_cfg.get("database") or ctx["mysql"].get("database") or ""),
            str(m_cfg.get("user") or ctx["mysql"].get("user") or ""),
            str(m_cfg.get("password") or ctx["mysql"].get("password") or ""),
            ctx["redactor"],
        )
        if st == "ok" and info:
            for key in ("seo_title", "site_name", "base_url"):
                val = str(info.get(key) or "").strip()
                if val:
                    tokens.add(val)
            if info.get("base_url"):
                h = live._normalize_hostname(info["base_url"])
                if h:
                    tokens.add(h)
        return tokens

    def _site_probe_spec(self, ctx: dict[str, Any], sid: int) -> dict[str, Any]:
        ref = self.store.get(f"reservation/{ctx['inst']['id']}/{sid}")
        if ref is not None:
            phys_root = self._physical_root(ref["dir"])
            db_name = ref["db"]
            db_user = ref["db"]
            db_pwd = ref["password"]
            domain = ref["domain"]
            hosts = list(ref["hosts"])
            proxy_id = ref["proxy"]
            scheme = ref["scheme"]
        else:
            raw_row = next((r for r in ctx["raw_rows"] if r["id"] == sid), None)
            require(raw_row is not None, "站点不存在")
            site = next((s for s in ctx["inst"]["sites"] if s["id"] == sid), None)
            require(site is not None, "站点不在实例发现结果中")
            phys_root = site["root"]
            db_name = raw_row["db"]
            db_user = raw_row["db_user"]
            db_pwd = str(raw_row["site_mysql"].get("password") or "")
            domain = site["domain"] or "127.0.0.1"
            hosts = list(site.get("hosts") or [domain])
            proxy_id = site.get("proxy_id")
            scheme = site.get("scheme") or "http"

        db_state, info, db_err = self._read_subsite_readonly(
            ctx["mysql"], db_name, db_user, db_pwd, ctx["redactor"]
        )
        require(db_state == "ok", db_err or "无法读取分站配置")
        asset_info = _find_probe_asset(Path(phys_root))
        scan = _scan_site_tree(Path(phys_root))
        proxy = next((p for p in ctx["snap"].get("proxies", []) if p.get("id") == proxy_id), None)

        candidates: list[str] = []
        primary_tokens = self._primary_tokens(ctx) if sid != 1 else set()
        for raw_val in (
            info.get("seo_title"),
            info.get("site_name"),
            info.get("base_url"),
            domain,
        ):
            val = str(raw_val or "").strip()
            if val and val not in primary_tokens and val not in candidates:
                candidates.append(val)

        return {
            "sid": sid,
            "domain": domain,
            "hosts": hosts,
            "scheme": scheme,
            "root": phys_root,
            "proxy": proxy,
            "proxy_id": proxy_id,
            "ssl_enabled": bool(proxy and proxy.get("ssl_enabled")),
            "asset": asset_info,
            "candidates": candidates,
            "info": info,
            "files_hash": digest(scan["manifest"]),
            "inode": [os.lstat(phys_root).st_dev, os.lstat(phys_root).st_ino],
        }

    def resources(self, uid: str, sid: int) -> dict[str, Any]:
        ctx = self._instance_context(uid)
        spec = self._site_probe_spec(ctx, sid)
        info = spec["info"]
        asset_path, asset_sha = spec["asset"] if spec["asset"] else ("", "")
        return {
            "db_hash": digest([info.get("raw_system"), info.get("raw_index"), info.get("template")]),
            "files_hash": spec["files_hash"],
            "template": info.get("template") or "",
            "asset_path": asset_path,
            "asset": asset_sha,
            "inode": spec["inode"],
            "proxy_id": spec["proxy_id"],
        }

    def _probe_app_marker(self, port: int, domain: str, candidates: list[str], asset_info: Optional[tuple[str, str]]) -> bytes:
        transport = self.fetch if self.fetch is not None else probe.make_loopback_fetch(timeout=live.DEFAULT_PROBE_TIMEOUT + 2.5)
        entry = f"app:http://127.0.0.1:{port} (Host: {domain}) /"
        status, headers, body = probe._call_fetch(
            transport,
            layer="app",
            port=port,
            host=domain,
            path="/",
            tls=False,
            retries=self.probe_retries,
            retry_interval=self.probe_retry_interval,
            sleeper=time.sleep,
        )
        if status in probe._REDIRECT_STATUSES:
            loc = headers.get("location", "")
            raise probe.ProbeRedirectError(
                f"direct app loopback must not redirect (HTTP {status} -> {loc!r}) at {entry}",
                entry=entry, port=port, host=domain, path="/", tls=False, status=status, detail=f"location={loc}",
            )
        probe._assert_payload(entry=entry, port=port, host=domain, path="/", tls=False, status=status, body=body)
        chosen_marker: Optional[bytes] = None
        for cand in candidates:
            encoded = cand.encode("utf-8")
            if encoded in body:
                chosen_marker = encoded
                break
        if chosen_marker is None:
            raise probe.ProbeContentError(
                f"page marker missing at {entry} (possible fallback to default or neighbor site)",
                entry=entry, port=port, host=domain, path="/", tls=False, status=status, detail="marker_not_found",
            )
        if asset_info is not None:
            asset_path, asset_sha = asset_info
            a_entry = f"app:http://127.0.0.1:{port} (Host: {domain}) {asset_path}"
            a_status, a_headers, a_body = probe._call_fetch(
                transport,
                layer="app",
                port=port,
                host=domain,
                path=asset_path,
                tls=False,
                retries=self.probe_retries,
                retry_interval=self.probe_retry_interval,
                sleeper=time.sleep,
            )
            if a_status in probe._REDIRECT_STATUSES:
                loc = a_headers.get("location", "")
                raise probe.ProbeRedirectError(
                    f"direct app loopback must not redirect (HTTP {a_status} -> {loc!r}) at {a_entry}",
                    entry=a_entry, port=port, host=domain, path=asset_path, tls=False, status=a_status,
                )
            probe._assert_payload(
                entry=a_entry, port=port, host=domain, path=asset_path, tls=False,
                status=a_status, body=a_body, expected_sha256=asset_sha,
            )
        return chosen_marker

    def stage_activation(self, uid: str, ids: list[int]) -> None:
        ctx = self._instance_context(uid)
        self._staged_uid = uid
        self._staged_ids = set()
        self._verified_markers.clear()
        for sid in ids:
            ref = self.store.get(f"reservation/{uid}/{sid}")
            require(ref is not None, "待启用预留记录不存在")
            raw_row = next((r for r in ctx["raw_rows"] if r["id"] == sid), None)
            r_status, r_msg, _ = self._reserved_check(ctx, raw_row, ref, allow_staged=False)
            require(r_status == "ok", r_msg or "启用前资源检查未通过")
            self._update_website_activation(ctx, sid, ref, enabled=True)
            self._staged_ids.add(sid)

    def abort_activation(self, uid: str, ids: list[int], job: str) -> None:
        try:
            ctx = self._instance_context(uid)
        except Exception:
            self._staged_uid = None
            self._staged_ids.clear()
            return
        for sid in ids:
            ref = self.store.get(f"reservation/{uid}/{sid}")
            if ref is None:
                continue
            try:
                self._update_website_activation(ctx, sid, ref, enabled=False)
            except Exception:
                pass
            try:
                proxy = next((p for p in ctx["snap"].get("proxies", []) if p.get("id") == ref.get("proxy")), None)
                if proxy and not _proxy_stopped_ok(proxy, ctx["port"]):
                    self.runtime.set_proxy_status(ref["proxy"], proxy["name"], False)
            except Exception:
                pass
        self._staged_uid = None
        self._staged_ids.clear()

    def restart(self, uid: str, job: str) -> None:
        ctx = self._instance_context(uid)
        panel_go = ctx["panel_go"]
        require(panel_go is not None and panel_go.get("name"), "实例未在宝塔 Go 项目中登记，无法执行自动刷新")
        self.runtime.restart_go(str(panel_go["name"]))
        deadline = time.monotonic() + self.restart_timeout
        while True:
            running, phase, _ = live._probe_instance_runtime(
                ctx["port"],
                panel_go.get("registered_binary"),
                self.runtime.public(),
                probe_fn=self.probe_runtime,
            )
            if phase == "failed":
                raise Denied("实例重启后启动状态异常 (/__startup phase=failed)")
            if running and phase != "running":
                break
            if time.monotonic() >= deadline:
                raise Denied("实例重启后在超时时间内未就绪")
            time.sleep(self.poll_interval)
        self.store.put(f"restart/{uid}/{job}", self.store.now())

    def verify_isolated(self, uid: str, sid: int) -> str:
        ctx = self._instance_context(uid)
        ref = self.store.get(f"reservation/{uid}/{sid}")
        require(ref is not None, "待启用预留记录不存在")
        raw_row = next((r for r in ctx["raw_rows"] if r["id"] == sid), None)
        r_status, r_msg, _ = self._reserved_check(ctx, raw_row, ref, allow_staged=True)
        require(r_status == "ok", r_msg or "验站前资源状态异常")

        spec = self._site_probe_spec(ctx, sid)
        require(spec["asset"] is not None, "缺少可用于验站的静态资源")
        marker = self._probe_app_marker(ctx["port"], spec["domain"], spec["candidates"], spec["asset"])
        self._verified_markers[(uid, sid)] = marker
        return digest([self.id, uid, sid, spec["files_hash"], spec["proxy_id"]])

    def verify(self, uid: str, sid: int) -> str:
        ctx = self._instance_context(uid)
        spec = self._site_probe_spec(ctx, sid)
        if sid == 1 and spec["proxy_id"] is None:
            self._probe_app_marker(ctx["port"], spec["domain"], spec["candidates"], spec["asset"])
            return digest([self.id, uid, sid, spec["files_hash"], None])

        require(spec["asset"] is not None, "缺少可用于验站的静态资源")
        asset_path, asset_sha = spec["asset"]
        marker = self._verified_markers.get((uid, sid))
        if marker is None:
            marker = self._probe_app_marker(ctx["port"], spec["domain"], spec["candidates"], spec["asset"])
        try:
            probe.verify(
                ctx["port"],
                spec["hosts"],
                spec["domain"],
                marker,
                asset_path,
                asset_sha,
                fetch=self.fetch,
                nginx_http_port=self.nginx_http_port,
                nginx_https_port=self.nginx_https_port,
                allow_https_redirect=True,
                require_https=spec["ssl_enabled"],
                retries=self.probe_retries,
                retry_interval=self.probe_retry_interval,
            )
        except Exception:
            repaired = self._repaired_proxies.pop((uid, sid), None)
            if repaired is not None:
                try:
                    self.runtime.set_proxy_status(repaired[0], repaired[1], False)
                except Exception:
                    pass
            raise
        self._repaired_proxies.pop((uid, sid), None)
        return digest([self.id, uid, sid, spec["files_hash"], spec["proxy_id"]])

    def sample_neighbors(self, uid: str, excluded: list[int]) -> list[int]:
        ctx = self._instance_context(uid)
        inst = ctx["inst"]
        reservations = self._reservations(uid)
        others = [
            s for s in inst["sites"]
            if s["id"] not in excluded and s["id"] != 1 and str(s["id"]) not in reservations
            and s["checks"] == ["ok"] * 4
        ]
        healthy_ids: list[int] = []
        for s in others:
            try:
                spec = self._site_probe_spec(ctx, s["id"])
                if spec["asset"] is not None and spec["candidates"]:
                    healthy_ids.append(s["id"])
                    break
            except Exception:
                continue
        sample = ([1] if any(s["id"] == 1 for s in inst["sites"]) else []) + healthy_ids[:1]
        self.neighbors(uid, sample)
        return sample

    def neighbors(self, uid: str, sample: list[int]) -> bool:
        ctx = self._instance_context(uid)
        known_ids = {s["id"] for s in ctx["inst"]["sites"]}
        for sid in sample:
            require(sid in known_ids, "预检选定的邻站不再存在")
            self.verify(uid, sid)
        return True

    def commit_activation(
        self,
        uid: str,
        passed: list[int],
        failed: list[int],
        sample: list[int],
    ) -> dict[str, list[int]]:
        ctx = self._instance_context(uid)
        final_passed: list[int] = []
        final_failed: list[int] = list(failed)

        for sid in failed:
            ref = self.store.get(f"reservation/{uid}/{sid}")
            if ref is not None:
                self._update_website_activation(ctx, sid, ref, enabled=False)
                ref["failed"] = True
                self.store.put(f"reservation/{uid}/{sid}", ref)

        opened_proxies: list[tuple[int, int, str, dict[str, Any]]] = []
        for sid in passed:
            ref = self.store.get(f"reservation/{uid}/{sid}")
            require(ref is not None, "待启用预留记录不存在")
            proxy_id = int(ref["proxy"])
            proxy = next((p for p in ctx["snap"].get("proxies", []) if p.get("id") == proxy_id), None)
            require(proxy is not None, "待启用的宝塔反代项目不存在")
            proxy_name = str(proxy["name"])
            try:
                self.runtime.set_proxy_status(proxy_id, proxy_name, True)
                snap_after = self._read_panel_snap(ctx["redactor"])
                proxy_after = next((p for p in snap_after.get("proxies", []) if p.get("id") == proxy_id), None)
                require(
                    _proxy_active_ok(proxy_after, ctx["port"], require_vhost=bool(self.vhost_dir)),
                    "反代启用后回读未生效",
                )
                self.verify(uid, sid)
                final_passed.append(sid)
                opened_proxies.append((sid, proxy_id, proxy_name, ref))
            except Exception:
                try:
                    self.runtime.set_proxy_status(proxy_id, proxy_name, False)
                except Exception:
                    pass
                self._update_website_activation(ctx, sid, ref, enabled=False)
                ref["failed"] = True
                self.store.put(f"reservation/{uid}/{sid}", ref)
                final_failed.append(sid)

        if opened_proxies and sample:
            try:
                self.neighbors(uid, sample)
            except Exception:
                for sid, proxy_id, proxy_name, ref in opened_proxies:
                    try:
                        self.runtime.set_proxy_status(proxy_id, proxy_name, False)
                    except Exception:
                        pass
                    try:
                        self._update_website_activation(ctx, sid, ref, enabled=False)
                    except Exception:
                        pass
                raise

        for sid, _, _, _ in opened_proxies:
            self.store.delete(f"reservation/{uid}/{sid}")
            self._verified_markers.pop((uid, sid), None)

        self._staged_uid = None
        self._staged_ids.clear()
        return {"enabled": final_passed, "failed": final_failed}

    def recheck(self, uid: str, sid: int) -> None:
        with self.store.lock(uid):
            key = f"reservation/{uid}/{sid}"
            ref = self.store.get(key)
            require(ref is not None, "站点不存在")
            ref.pop("failed", None)
            try:
                ctx = self._instance_context(uid)
                raw_row = next((r for r in ctx["raw_rows"] if r["id"] == sid), None)
                proxy = next((p for p in ctx["snap"].get("proxies", []) if p.get("id") == ref.get("proxy")), None)
                if raw_row is not None and raw_row["status"] == 1 and _proxy_stopped_ok(proxy, ctx["port"]):
                    self._update_website_activation(ctx, sid, ref, enabled=False)
            except Exception:
                pass
            self.store.put(key, ref)

    def ensure_proxy(self, uid: str, row: dict[str, Any], before: list[int]) -> int:
        ctx = self._instance_context(uid)
        snap = ctx["snap"]
        require(snap.get("sites_state") == "ok" and snap.get("domains_state") == "ok", "宝塔反代列表不可读")
        target_hosts = {live._canonical_host_key(h) for h in row["hosts"]}
        before_set = set(int(x) for x in before)

        existing = [
            p for p in snap.get("proxies", [])
            if {live._canonical_host_key(h) for h in (p.get("domains") or [])} & target_hosts
        ]
        if not existing:
            self.runtime.create_proxy(
                list(row["hosts"]),
                f"http://127.0.0.1:{ctx['port']}",
                row["proxy_host"],
                "AnqiDock:" + row["domain"],
            )
            snap = self._read_panel_snap(ctx["redactor"])
            existing = [
                p for p in snap.get("proxies", [])
                if {live._canonical_host_key(h) for h in (p.get("domains") or [])} & target_hosts
            ]

        require(len(existing) == 1, "反代属性或项目归属不唯一")
        proxy = existing[0]
        pid = int(proxy["id"])
        require(pid not in before_set, "不可认领既有反代项目")
        require(
            _proxy_rules_match(proxy, row["hosts"], ctx["port"], row["proxy_host"])
            and _proxy_active_ok(proxy, ctx["port"], require_vhost=bool(self.vhost_dir)),
            "补建反代后回读不一致",
        )
        sid_candidates = [
            s["id"] for s in ctx["inst"]["sites"]
            if live._canonical_host_key(s["domain"]) == live._canonical_host_key(row["domain"])
        ]
        if len(sid_candidates) == 1:
            self._repaired_proxies[(uid, sid_candidates[0])] = (pid, str(proxy["name"]))
        return pid
