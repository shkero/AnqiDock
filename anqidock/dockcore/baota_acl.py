"""Single thin Baota Panel Anti-Corruption Layer (ACL) and Imperative Shell.

Unifies read-only host discovery and single-host site preparation/activation across
Baota 10.0.2 (Python 3.7.16) and Baota 13.2.0 (Python 3.13.14) via capability
detection, level-triggered idempotent convergence, and deferred `websites` writes.
"""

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
from urllib.parse import urlsplit

from . import domains, probe, reconcile
from .guard import Denied, digest, folder, identifier, number, require

try:
    import grp
    import pwd
except ImportError:
    grp = None
    pwd = None

DEFAULT_PANEL_DIR = "/www/server/panel"
DEFAULT_WWWROOT = "/www/wwwroot"
DEFAULT_PROXY_META_DIR = "/www/server/proxy_project/sites"
DEFAULT_ALLOWED_ROOTS = ("/www/wwwroot", "/www/server/go_project", "/www/dk_project")
DEFAULT_BACKUP_ROOTS = ("/www/backup",)
DEFAULT_ANQI_PORT = 8001
DEFAULT_MYSQL_PORT = 3306
DEFAULT_DB_TIMEOUT = 3

_BOILERPLATE_STUBS = frozenset({"index.html", "404.html", "502.html", ".htaccess"})
_BENIGN_NEW_ENTRIES = frozenset({".user.ini", "proxy_cache_dir", ".well-known"})
_ALNUM = string.ascii_letters + string.digits
_MYSQL_MISSING_ERRNOS = frozenset({1049, 1146})
_MYSQL_AUTH_ERRNOS = frozenset({1044, 1045, 1142, 1143, 1227, 1698})


class _AttrDict(dict):
    """Fallback `dict_obj` supporting attribute access and Baota `key/d` typed `.get()`."""

    def __getattr__(self, name):
        return dict.get(self, name)

    def __setattr__(self, name, value):
        self[name] = value

    def get(self, key, default=None):
        if isinstance(key, str) and "/" in key:
            base, kind = key.rsplit("/", 1)
            if not dict.__contains__(self, base):
                return default
            val = dict.get(self, base)
            if kind == "d":
                try:
                    return int(val)
                except (TypeError, ValueError):
                    return default
            if kind == "s":
                return "" if val is None else str(val)
            return val
        return dict.get(self, key, default)


def bt_args(public_mod, data):
    if public_mod is not None and hasattr(public_mod, "to_dict_obj"):
        return public_mod.to_dict_obj(dict(data))
    if public_mod is not None and hasattr(public_mod, "dict_obj"):
        obj = public_mod.dict_obj()
        for k, v in data.items():
            setattr(obj, k, v)
        return obj
    obj = _AttrDict()
    for k, v in data.items():
        setattr(obj, k, v)
    return obj


def _clean_panel_msg(raw):
    text = re.sub(r"<[^>]+>", " ", str(raw or "")).strip()
    text = re.sub(r"\s+", " ", text)
    if len(text) > 160:
        text = text[:160] + "..."
    return text or "面板未返回成功回执"


def bt_ok(res, label):
    if isinstance(res, str):
        text = res.strip()
        if text.startswith("{"):
            try:
                res = json.loads(text)
            except ValueError:
                raise Denied(label + "失败：" + _clean_panel_msg(text)) from None
        elif not text or text.lower().startswith("error:"):
            raise Denied(label + "失败：" + _clean_panel_msg(text))
        else:
            return {"status": True, "msg": _clean_panel_msg(text)}
    if res is False or res is None:
        raise Denied(label + "失败：面板未返回成功回执")
    if isinstance(res, dict):
        if res.get("status") is False:
            raise Denied(label + "失败：" + _clean_panel_msg(res.get("msg")))
        return res
    return {"status": True}


def generate_password(length=20):
    chars = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
    ]
    chars.extend(secrets.choice(_ALNUM) for _ in range(max(0, length - 3)))
    for idx in range(len(chars) - 1, 0, -1):
        swap = secrets.randbelow(idx + 1)
        chars[idx], chars[swap] = chars[swap], chars[idx]
    return "".join(chars)


def _strip_trail(path_str):
    cleaned = str(path_str or "").strip().replace("\\", "/")
    while "//" in cleaned:
        cleaned = cleaned.replace("//", "/")
    return cleaned.rstrip("/") if len(cleaned) > 1 else cleaned


def _within_root(target_real, base_real, allow_equal=False):
    t = os.path.normcase(os.path.normpath(str(target_real)))
    b = os.path.normcase(os.path.normpath(str(base_real)))
    if t == b:
        return bool(allow_equal)
    prefix = b if b.endswith(os.sep) else (b + os.sep)
    return t.startswith(prefix)


def _machine_seed():
    for cand in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            if os.path.isfile(cand) and not os.path.islink(cand):
                val = Path(cand).read_text("utf-8", errors="ignore").strip()
                if val:
                    return val
        except OSError:
            continue
    return os.uname().nodename if hasattr(os, "uname") else "local-host"


def _parse_upstream_url(raw_url):
    text = str(raw_url or "").strip()
    if not text:
        return "", None
    if "://" not in text:
        text = "http://" + text
    try:
        parsed = urlsplit(text)
        return (parsed.hostname or "").strip().lower(), parsed.port
    except ValueError:
        return "", None


def _extract_proxy_meta(meta):
    """Extract normalized rules, SSL, redirects, and custom-rule flags from Baota proxy JSON."""
    if not isinstance(meta, dict):
        return {"rules": [], "ssl_enabled": False, "redirects": [], "custom_rules": False}
    ssl_info = meta.get("ssl_info")
    ssl_enabled = bool(isinstance(ssl_info, dict) and ssl_info.get("ssl_status"))
    redirects = list(meta.get("redirect") or []) if isinstance(meta.get("redirect"), list) else []
    top_sub = meta.get("sub_filter")
    custom = bool(
        (isinstance(top_sub, dict) and top_sub.get("sub_filter_str"))
        or str(meta.get("server_block") or "").strip()
    )
    raw_list = None
    for key in ("proxy_info", "proxys", "proxy_list"):
        if isinstance(meta.get(key), list) and meta.get(key):
            raw_list = meta[key]
            break
    rules = []
    if raw_list:
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            if item.get("proxy_status", True) is False or item.get("status", 1) in (0, "0", False):
                continue
            u_host, u_port = _parse_upstream_url(item.get("proxy_pass") or item.get("proxysite"))
            loc = str(item.get("proxy_path") or item.get("proxydir") or "/").strip() or "/"
            p_host = str(item.get("proxy_host") or item.get("todomain") or "").strip()
            item_sub = item.get("sub_filter")
            if (isinstance(item_sub, dict) and item_sub.get("sub_filter_str")) or str(item.get("custom_conf") or "").strip():
                custom = True
            if loc not in ("", "/"):
                custom = True
            rules.append({
                "location": loc,
                "upstream_host": u_host,
                "upstream_port": u_port,
                "proxy_host": p_host,
            })
    elif meta.get("proxy_pass"):
        u_host, u_port = _parse_upstream_url(meta.get("proxy_pass"))
        rules.append({
            "location": str(meta.get("proxy_path") or "/").strip() or "/",
            "upstream_host": u_host,
            "upstream_port": u_port,
            "proxy_host": str(meta.get("proxy_host") or "").strip(),
        })
    if len(rules) > 1:
        custom = True
    return {"rules": rules, "ssl_enabled": ssl_enabled, "redirects": redirects, "custom_rules": custom}


def _mysql_errno(exc):
    if getattr(exc, "args", None) and isinstance(exc.args[0], int):
        return exc.args[0]
    return None


def _classify_mysql_err(exc, db_name):
    errno = _mysql_errno(exc)
    if errno == 1049:
        return "bad", "数据库 " + str(db_name) + " 不存在 (MySQL 1049)"
    if errno == 1146:
        return "bad", "数据库 " + str(db_name) + " 缺少核心表 (MySQL 1146)"
    if errno in _MYSQL_AUTH_ERRNOS:
        return "unknown", "数据库 " + str(db_name) + " 认证失败或无读取权限 (MySQL " + str(errno) + ")"
    return "unknown", "数据库 " + str(db_name) + " 连接或查询异常"


def _rows_as_dicts(cursor, fetched, fallback_cols):
    if not fetched:
        return []
    desc = getattr(cursor, "description", None)
    cols = tuple(d[0] for d in desc) if desc else fallback_cols
    out = []
    for item in fetched:
        if isinstance(item, dict):
            out.append(dict(item))
        elif isinstance(item, (list, tuple)):
            out.append({cols[i]: item[i] for i in range(min(len(cols), len(item)))})
    return out


class BaotaRuntime(object):
    """Anti-Corruption Layer for Baota 10.0.2 / 13.2.0 internal modules and PyMySQL."""

    def __init__(
        self,
        panel_dir=DEFAULT_PANEL_DIR,
        public_mod=None,
        pymysql_mod=None,
        database_cls=None,
        proxy_cls=None,
        go_cls=None,
        site_cls=None,
    ):
        self.panel_dir = panel_dir
        self._explicit = any(
            x is not None for x in (public_mod, pymysql_mod, database_cls, proxy_cls, go_cls, site_cls)
        )
        self._public = public_mod
        self._pymysql = pymysql_mod
        self._database_cls = database_cls
        self._proxy_cls = proxy_cls
        self._go_cls = go_cls
        self._site_cls = site_cls
        self._loaded = False
        self._writable = False
        self._missing_reason = ""

    def _ensure_loaded(self):
        if self._loaded:
            return
        self._loaded = True
        if self._explicit:
            missing = []
            for name, obj in (
                ("public", self._public),
                ("pymysql", self._pymysql),
                ("database", self._database_cls),
                ("proxy", self._proxy_cls),
                ("goModel", self._go_cls),
            ):
                if obj is None:
                    missing.append(name)
            if self._proxy_cls is not None and not hasattr(self._proxy_cls, "set_site_stop"):
                # Check instance too in case a test double defines it dynamically
                try:
                    has_native_stop = hasattr(self._proxy_cls(), "set_site_stop")
                except Exception:
                    has_native_stop = False
                if not has_native_stop and self._site_cls is None:
                    missing.append("panelSite")
            self._writable = not missing
            self._missing_reason = ("缺少面板运行时模块：" + ", ".join(missing)) if missing else ""
            return

        if os.name == "nt" or not os.path.isdir(self.panel_dir):
            self._writable = False
            self._missing_reason = "当前不在宝塔 Linux 面板环境。"
            return

        for sub in ("", "class", "class_v2"):
            cand = os.path.join(self.panel_dir, sub) if sub else self.panel_dir
            if os.path.isdir(cand) and cand not in sys.path:
                sys.path.insert(0, cand)

        missing = []
        try:
            import public as bt_pub
            self._public = bt_pub
        except Exception:
            missing.append("public")
        try:
            import pymysql as pm
            self._pymysql = pm
        except Exception:
            missing.append("pymysql")
        try:
            import database as bt_db
            self._database_cls = getattr(bt_db, "database", bt_db)
        except Exception:
            missing.append("database")
        try:
            import panelSite as bt_site
            self._site_cls = getattr(bt_site, "panelSite", bt_site)
        except Exception:
            self._site_cls = None

        for mod_name in ("mod.project.proxy.comMod", "projectModel.proxyModel"):
            try:
                mod = __import__(mod_name, fromlist=["main"])
                self._proxy_cls = getattr(mod, "main")
                break
            except Exception:
                continue
        if self._proxy_cls is None:
            missing.append("mod.project.proxy.comMod")
        elif not hasattr(self._proxy_cls, "set_site_stop") and self._site_cls is None:
            missing.append("panelSite")

        for mod_name in ("projectModel.goModel", "class_v2.projectModelV2.goModel", "mod.project.go.comMod"):
            try:
                mod = __import__(mod_name, fromlist=["main"])
                self._go_cls = getattr(mod, "main")
                break
            except Exception:
                continue
        if self._go_cls is None:
            missing.append("projectModel.goModel")

        self._writable = not missing
        self._missing_reason = ("面板模块未就绪：" + ", ".join(missing)) if missing else ""

    @property
    def available(self):
        self._ensure_loaded()
        return self._writable

    @property
    def missing_reason(self):
        self._ensure_loaded()
        return self._missing_reason

    def public(self):
        self._ensure_loaded()
        if self._public is None and not self._explicit:
            try:
                import public as bt_pub
                self._public = bt_pub
            except Exception:
                pass
        return self._public

    def mysql_connect(self):
        self._ensure_loaded()
        if self._pymysql is None and not self._explicit:
            try:
                import pymysql as pm
                self._pymysql = pm
            except Exception:
                pass
        return getattr(self._pymysql, "connect", None) if self._pymysql is not None else None

    def query_table(self, table, fields):
        pub = self.public()
        if pub is None or not hasattr(pub, "M"):
            return "unknown", []
        try:
            res = pub.M(table).field(fields).order("id asc").select()
        except Exception:
            return "unknown", []
        if isinstance(res, str) or not isinstance(res, list):
            return "unknown", []
        return "ok", [dict(r) for r in res if isinstance(r, dict)]

    def get_db_password(self, db_name):
        """Read decrypted DB password from Baota `databases` table (auto-decrypts `BT-0x:` on 10.0.2 & 13.2.0)."""
        pub = self.public()
        if pub is None or not hasattr(pub, "M"):
            return None
        try:
            q = pub.M("databases")
            if hasattr(q, "where"):
                rows = q.where("name=?", (db_name,)).field("id,name,username,password").select()
            else:
                rows = q.field("id,name,username,password").select()
            if isinstance(rows, list):
                for row in rows:
                    if isinstance(row, dict) and str(row.get("name") or "").strip().lower() == db_name.lower():
                        pw = row.get("password")
                        return str(pw) if pw is not None else ""
        except Exception:
            return None
        return None

    def read_panel_snapshot(self, proxy_meta_dir=DEFAULT_PROXY_META_DIR, backup_roots=DEFAULT_BACKUP_ROOTS):
        s_state, sites = self.query_table("sites", "id,name,path,status,ps,project_type,project_config")
        d_state, dom_rows = self.query_table("domain", "id,pid,name,port")
        db_state, db_rows = self.query_table("databases", "id,name,username,accept,ps,type")
        bk_state, bk_rows = self.query_table("backup", "id,type,name,pid,filename,size,addtime")

        doms_by_pid = {}
        if d_state == "ok":
            for d in dom_rows:
                try:
                    pid = int(d.get("pid"))
                except (TypeError, ValueError):
                    continue
                name = reconcile.canon_host(str(d.get("name") or ""))
                if name and name not in doms_by_pid.setdefault(pid, []):
                    doms_by_pid[pid].append(name)

        go_projects = []
        proxies = []
        other_sites = []
        if s_state == "ok":
            for s in sites:
                try:
                    sid = int(s.get("id"))
                except (TypeError, ValueError):
                    continue
                name = str(s.get("name") or "").strip()
                ptype = str(s.get("project_type") or "").strip()
                enabled = str(s.get("status", "1")).strip() == "1"
                s_doms = list(doms_by_pid.get(sid, []))
                raw_pc = s.get("project_config")
                pc = {}
                if isinstance(raw_pc, dict):
                    pc = dict(raw_pc)
                elif isinstance(raw_pc, str) and raw_pc.strip():
                    try:
                        loaded = json.loads(raw_pc)
                        if isinstance(loaded, dict):
                            pc = loaded
                    except ValueError:
                        pc = {}

                if ptype.lower() == "go":
                    for extra in pc.get("domains") or []:
                        eh = reconcile.canon_host(str(extra or ""))
                        if eh and eh not in s_doms:
                            s_doms.append(eh)
                    proj_path = str(pc.get("project_path") or s.get("path") or "").strip()
                    proj_exe = str(pc.get("project_exe") or "").strip()
                    try:
                        g_port = int(pc.get("port")) if pc.get("port") else None
                    except (TypeError, ValueError):
                        g_port = None
                    go_projects.append({
                        "id": sid,
                        "name": str(pc.get("project_name") or name),
                        "panel_name": name,
                        "path": proj_path,
                        "exe": proj_exe,
                        "port": g_port,
                        "enabled": enabled,
                        "domains": s_doms,
                    })
                elif ptype.lower() == "proxy":
                    meta_state = "ok"
                    meta_obj = pc
                    if proxy_meta_dir:
                        meta_file = os.path.join(proxy_meta_dir, name, name + ".json")
                        try:
                            if os.path.islink(meta_file):
                                meta_state = "unknown"
                            elif os.path.isfile(meta_file):
                                meta_obj = json.loads(Path(meta_file).read_text("utf-8"))
                        except PermissionError:
                            meta_state = "unknown"
                        except (OSError, ValueError):
                            meta_state = "unknown"
                    for extra in (meta_obj.get("domain_list") if isinstance(meta_obj, dict) else None) or []:
                        eh = reconcile.canon_host(str(extra or "").split(":", 1)[0])
                        if eh and eh not in s_doms:
                            s_doms.append(eh)
                    parsed_meta = _extract_proxy_meta(meta_obj)
                    proxies.append({
                        "id": sid,
                        "name": name,
                        "path": str(s.get("path") or "").strip(),
                        "ps": str(s.get("ps") or "").strip(),
                        "enabled": enabled,
                        "domains": s_doms,
                        "meta_state": meta_state,
                        "rules": parsed_meta["rules"],
                        "ssl_enabled": parsed_meta["ssl_enabled"],
                        "redirects": parsed_meta["redirects"],
                        "custom_rules": parsed_meta["custom_rules"],
                    })
                else:
                    if not s_doms and name and "." in name:
                        nh = reconcile.canon_host(name)
                        if nh:
                            s_doms.append(nh)
                    other_sites.append({
                        "id": sid,
                        "name": name,
                        "path": str(s.get("path") or "").strip(),
                        "project_type": ptype,
                        "enabled": enabled,
                        "domains": s_doms,
                    })

        checked_backups = []
        if bk_state == "ok":
            roots_real = [os.path.realpath(r) for r in (backup_roots or ()) if r and os.path.isdir(r)]
            for b in bk_rows:
                item = dict(b)
                try:
                    item["type"] = int(b.get("type", -1))
                    item["pid"] = int(b.get("pid", -1))
                    item["size"] = int(b.get("size") or 0)
                except (TypeError, ValueError):
                    continue
                fname = str(b.get("filename") or "").strip()
                if fname and roots_real:
                    try:
                        st = os.lstat(fname)
                        f_real = os.path.realpath(fname)
                        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                            item["file_ok"] = False
                        elif not any(_within_root(f_real, rr, allow_equal=False) for rr in roots_real):
                            item["file_ok"] = False
                        elif st.st_size <= 0:
                            item["file_ok"] = False
                        else:
                            item["file_ok"] = True
                    except FileNotFoundError:
                        item["file_ok"] = False
                    except PermissionError:
                        item["file_ok"] = "unknown"
                    except OSError:
                        item["file_ok"] = "unknown"
                checked_backups.append(item)

        return {
            "sites_state": s_state,
            "domains_state": d_state,
            "databases_state": db_state,
            "backups_state": bk_state,
            "go_projects": go_projects,
            "proxies": proxies,
            "other_sites": other_sites,
            "databases": db_rows if db_state == "ok" else [],
            "backups": checked_backups,
        }

    def add_database(self, db_name, password, comment):
        self._ensure_loaded()
        require(self._writable and self._database_cls is not None, "宝塔数据库模块不可用")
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
            res = self._database_cls().AddDatabase(bt_args(self._public, payload))
        except Denied:
            raise
        except Exception:
            raise Denied("调用宝塔创建数据库失败") from None
        bt_ok(res, "宝塔创建数据库")

    def create_proxy(self, domain_list, upstream_url, proxy_host, remark):
        self._ensure_loaded()
        require(self._writable and self._proxy_cls is not None, "宝塔反代模块不可用")
        payload = {
            "domains": "\n".join(domain_list),
            "proxy_pass": upstream_url,
            "proxy_path": "/",
            "proxy_host": proxy_host,
            "proxy_type": "http",
            "remark": remark,
        }
        try:
            res = self._proxy_cls().create(bt_args(self._public, payload))
        except Denied:
            raise
        except Exception:
            raise Denied("调用宝塔创建反代失败") from None
        bt_ok(res, "宝塔创建反代")

    def set_proxy_status(self, proxy_id, site_name, enabled):
        """Capability-detected proxy toggle across Baota 13.2.0 (`comMod.set_site_stop`) and 10.0.2 (`panelSite`)."""
        self._ensure_loaded()
        require(self._writable and self._proxy_cls is not None, "宝塔反代模块不可用")
        proxy_obj = self._proxy_cls()
        try:
            if hasattr(proxy_obj, "set_site_stop"):
                payload = {
                    "site_id": str(proxy_id),
                    "site_name": str(site_name),
                    "status": "1" if enabled else "0",
                }
                res = proxy_obj.set_site_stop(bt_args(self._public, payload))
            else:
                require(self._site_cls is not None, "宝塔站点启停模块 panelSite 不可用")
                site_obj = self._site_cls()
                args = bt_args(self._public, {"id": str(proxy_id), "name": str(site_name)})
                res = site_obj.SiteStart(args) if enabled else site_obj.SiteStop(args)
        except Denied:
            raise
        except Exception:
            raise Denied("切换宝塔反代启停状态失败") from None
        bt_ok(res, "切换宝塔反代状态")

    def restart_go(self, project_name):
        """Restart Go project safely across 10.0.2 (where `restart_project` fails if stopped) and 13.2.0."""
        self._ensure_loaded()
        require(self._writable and self._go_cls is not None, "宝塔 Go 项目模块不可用")
        go_obj = self._go_cls()
        name_arg = {"project_name": str(project_name)}
        try:
            if hasattr(go_obj, "stop_project") and hasattr(go_obj, "start_project"):
                try:
                    go_obj.stop_project(bt_args(self._public, name_arg))
                except Exception:
                    pass
                bt_ok(go_obj.start_project(bt_args(self._public, name_arg)), "启动 Go 项目")
                return
            require(hasattr(go_obj, "restart_project"), "宝塔 Go 项目模块缺少重启接口")
            bt_ok(go_obj.restart_project(bt_args(self._public, name_arg)), "重启 Go 项目")
        except Denied:
            raise
        except Exception:
            raise Denied("重启宝塔 Go 项目失败") from None


class PanelService(object):
    """Imperative shell orchestrating read-only inspection and idempotent single-host writes."""

    def __init__(
        self,
        store,
        runtime=None,
        wwwroot_dir=DEFAULT_WWWROOT,
        allowed_roots=None,
        backup_roots=DEFAULT_BACKUP_ROOTS,
        proxy_meta_dir=DEFAULT_PROXY_META_DIR,
        fetch=None,
        probe_runtime=None,
        machine_id=None,
        nginx_http_port=80,
        nginx_https_port=443,
        restart_timeout=20.0,
        poll_interval=0.2,
    ):
        self.store = store
        self.runtime = runtime if runtime is not None else BaotaRuntime()
        self.wwwroot_dir = _strip_trail(wwwroot_dir)
        self.allowed_roots = tuple(allowed_roots) if allowed_roots is not None else None
        self.backup_roots = tuple(backup_roots) if backup_roots is not None else ()
        self.proxy_meta_dir = proxy_meta_dir
        self.fetch = fetch
        self.probe_runtime = probe_runtime
        self.machine_seed = machine_id if (isinstance(machine_id, str) and machine_id.strip()) else _machine_seed()
        self.nginx_http_port = int(nginx_http_port)
        self.nginx_https_port = int(nginx_https_port)
        self.restart_timeout = float(restart_timeout)
        self.poll_interval = float(poll_interval)
        self._plans = {}

    @property
    def writable(self):
        return self.runtime.available

    def _allowed_roots_real(self, snap):
        raw = list(self.allowed_roots) if self.allowed_roots is not None else list(DEFAULT_ALLOWED_ROOTS)
        raw.append(self.wwwroot_dir)
        for g in snap.get("go_projects") or []:
            if g.get("path"):
                raw.append(str(Path(str(g["path"])).parent))
        roots = []
        for item in raw:
            if not item:
                continue
            real = os.path.realpath(item)
            if real not in roots:
                roots.append(real)
        return tuple(roots)

    def _physical_root(self, dir_name):
        folder(dir_name)
        base = self.wwwroot_dir
        if os.name == "nt" and base.startswith("/") and not os.path.exists(base):
            return base.rstrip("/") + "/" + dir_name
        return _strip_trail(os.path.join(base, dir_name))

    def _inspect_dir(self, raw_path, allowed_roots_real, require_under_wwwroot=False):
        path_str = str(raw_path or "").strip()
        if not path_str or ".." in Path(path_str).parts:
            return {"state": "bad", "exists": False, "invalid": True, "error": "站点目录路径无效"}
        try:
            st = os.lstat(path_str)
        except FileNotFoundError:
            return {"state": "bad", "exists": False, "invalid": False, "error": "站点目录不存在"}
        except PermissionError:
            return {"state": "unknown", "exists": True, "invalid": False, "error": "站点目录无读取权限"}
        except OSError:
            return {"state": "unknown", "exists": True, "invalid": False, "error": "站点目录状态读取失败"}

        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or os.path.ismount(path_str):
            return {"state": "bad", "exists": True, "invalid": True, "error": "站点目录不能为软链或挂载点"}

        real_dir = os.path.realpath(path_str)
        if require_under_wwwroot and (os.name != "nt" or os.path.exists(self.wwwroot_dir)):
            if not _within_root(real_dir, os.path.realpath(self.wwwroot_dir), allow_equal=False):
                return {"state": "bad", "exists": True, "invalid": True, "error": "站点目录超出受控根目录"}
        elif allowed_roots_real and not any(_within_root(real_dir, r, allow_equal=False) for r in allowed_roots_real):
            return {"state": "bad", "exists": True, "invalid": True, "error": "站点目录不在受控根目录内"}

        p_obj = Path(real_dir)
        try:
            pub_p = p_obj / "public"
            tpl_p = p_obj / "template"
            has_pub = pub_p.is_dir() and not pub_p.is_symlink()
            has_tpl = tpl_p.is_dir() and not tpl_p.is_symlink()
            templates_read = []
            templates_with_index = []
            if has_tpl:
                for entry in os.scandir(str(tpl_p)):
                    if not entry.is_symlink() and entry.is_dir(follow_symlinks=False):
                        templates_read.append(entry.name)
                        ep = Path(entry.path)
                        if (ep / "index.html").is_file() or (ep / "index/index.html").is_file():
                            templates_with_index.append(entry.name)
        except PermissionError:
            return {"state": "unknown", "exists": True, "invalid": False, "error": "站点子目录无读取权限"}
        except OSError:
            return {"state": "unknown", "exists": True, "invalid": False, "error": "站点子目录读取失败"}

        return {
            "state": "ok",
            "exists": True,
            "invalid": False,
            "real_dir": real_dir,
            "has_public_dir": has_pub,
            "has_template_dir": has_tpl,
            "templates_read": templates_read,
            "templates_with_index": templates_with_index,
        }

    def _connect_mysql(self, cfg, autocommit=True, with_errno=False):
        def ret(st, conn, err, code=None):
            return (st, conn, err, code) if with_errno else (st, conn, err)

        db_name = str(cfg.get("database") or "").strip()
        user = str(cfg.get("user") or "").strip()
        password = str(cfg.get("password") or "")
        host = str(cfg.get("host") or "127.0.0.1").strip() or "127.0.0.1"
        if not db_name:
            return ret("bad", None, "数据库名称为空")
        if not reconcile.is_local_host(host):
            return ret("bad", None, "拒绝连接非本机数据库地址")
        try:
            port = int(cfg.get("port") or DEFAULT_MYSQL_PORT)
            if not (1 <= port <= 65535):
                return ret("bad", None, "数据库端口无效")
        except (TypeError, ValueError):
            return ret("bad", None, "数据库端口配置无效")
        connect_fn = self.runtime.mysql_connect()
        if connect_fn is None:
            return ret("unknown", None, "缺少 pymysql 模块，无法核对数据库")
        connect_host = "127.0.0.1" if host.lower() in ("", "localhost") else host.strip("[]")
        try:
            conn = connect_fn(
                host=connect_host,
                port=port,
                user=user,
                password=password,
                database=db_name,
                charset="utf8mb4",
                connect_timeout=DEFAULT_DB_TIMEOUT,
                read_timeout=DEFAULT_DB_TIMEOUT,
                write_timeout=DEFAULT_DB_TIMEOUT,
                autocommit=autocommit,
                local_infile=False,
            )
            return ret("ok", conn, None)
        except Exception as exc:
            st, reason = _classify_mysql_err(exc, db_name)
            return ret(st, None, reason, _mysql_errno(exc))

    def _query_main_websites(self, mysql_cfg):
        st, conn, err = self._connect_mysql(mysql_cfg, autocommit=True)
        if st != "ok" or conn is None:
            return {"state": st, "rows": [], "error": err}
        cur = None
        try:
            cur = conn.cursor()
            cur.execute("SELECT id, name, root_path, mysql, status, parent_id FROM websites ORDER BY id ASC")
            raw_rows = _rows_as_dicts(cur, cur.fetchall(), ("id", "name", "root_path", "mysql", "status", "parent_id"))
        except Exception as exc:
            est, reason = _classify_mysql_err(exc, mysql_cfg.get("database"))
            return {"state": est, "rows": [], "error": reason}
        finally:
            if cur is not None:
                try:
                    cur.close()
                except Exception:
                    pass
            try:
                conn.close()
            except Exception:
                pass

        parsed = []
        for row in raw_rows:
            try:
                sid = int(row.get("id"))
            except (TypeError, ValueError):
                continue
            if sid <= 0:
                continue
            mysql_valid = True
            if sid == 1:
                sm = dict(mysql_cfg)
            else:
                raw_m = row.get("mysql")
                if isinstance(raw_m, dict):
                    sm = dict(raw_m)
                elif isinstance(raw_m, str) and raw_m.strip():
                    try:
                        loaded = json.loads(raw_m)
                        sm = loaded if isinstance(loaded, dict) else {}
                        mysql_valid = isinstance(loaded, dict)
                    except ValueError:
                        sm = {}
                        mysql_valid = False
                else:
                    sm = {}
                    mysql_valid = False
                if sm.get("use_default"):
                    sm["user"] = mysql_cfg.get("user", "")
                    sm["password"] = mysql_cfg.get("password", "")
                    sm["host"] = mysql_cfg.get("host", "127.0.0.1")
                    sm["port"] = mysql_cfg.get("port", DEFAULT_MYSQL_PORT)
            parsed.append({
                "id": sid,
                "name": str(row.get("name") or "").strip(),
                "root": _strip_trail(row.get("root_path") or ""),
                "status": int(row.get("status") if row.get("status") is not None else 1),
                "parent": int(row.get("parent_id") or 0),
                "mysql_valid": mysql_valid,
                "site_mysql": sm,
                "use_default": bool(sm.get("use_default")),
                "db": str(sm.get("database") or "").strip(),
                "db_user": str(sm.get("user") or "").strip(),
                "db_host": str(sm.get("host") or "127.0.0.1").strip() or "127.0.0.1",
            })
        return {"state": "ok", "rows": parsed, "error": None}

    def _query_subsite_readonly(self, sub_mysql):
        """Strictly read-only (`SHOW TABLES` & `SELECT`) inspection of a subsite database."""
        st, conn, err, errno = self._connect_mysql(sub_mysql, autocommit=True, with_errno=True)
        if st != "ok" or conn is None:
            return {
                "state": st,
                "error": err,
                "auth_denied": errno in (1044, 1045),
                "db_missing": errno == 1049,
            }
        db_name = sub_mysql.get("database")
        cur = None
        try:
            cur = conn.cursor()
            cur.execute("SHOW TABLES")
            tables = set()
            for item in cur.fetchall() or []:
                val = next(iter(item.values())) if isinstance(item, dict) and item else (item[0] if item else "")
                if val:
                    tables.add(str(val).strip().lower())
            if not tables:
                return {"state": "ok", "empty": True, "tables": tables}
            if "settings" not in tables or "admins" not in tables:
                return {"state": "ok", "empty": False, "missing_core": True, "tables": tables}

            cur.execute("SELECT COUNT(*) AS cnt FROM `admins`")
            adm = cur.fetchone()
            admin_count = int((next(iter(adm.values())) if isinstance(adm, dict) else adm[0]) or 0) if adm else 0

            cur.execute(
                "SELECT `key`, `value` FROM `settings` WHERE `key` IN ('system', 'index', 'storage', 'multi_lang')"
            )
            srows = _rows_as_dicts(cur, cur.fetchall(), ("key", "value"))
        except Exception as exc:
            est, reason = _classify_mysql_err(exc, db_name)
            return {"state": est, "error": reason}
        finally:
            if cur is not None:
                try:
                    cur.close()
                except Exception:
                    pass
            try:
                conn.close()
            except Exception:
                pass

        kv = {str(r["key"]): ("" if r.get("value") is None else str(r["value"])) for r in srows if isinstance(r.get("key"), str)}
        raw_sys = (kv.get("system") or "").strip()
        if not raw_sys:
            return {"state": "ok", "empty": False, "missing_system": True, "admin_count": admin_count}
        try:
            sys_cfg = json.loads(raw_sys)
            if not isinstance(sys_cfg, dict):
                return {"state": "bad", "error": "settings.system 格式无效"}
        except ValueError:
            return {"state": "bad", "error": "settings.system JSON 损坏"}

        idx_cfg = {}
        if (kv.get("index") or "").strip():
            try:
                loaded_idx = json.loads(kv["index"])
                if isinstance(loaded_idx, dict):
                    idx_cfg = loaded_idx
            except ValueError:
                pass

        external_storage = False
        if (kv.get("storage") or "").strip():
            try:
                st_cfg = json.loads(kv["storage"])
                if isinstance(st_cfg, dict):
                    stype = str(st_cfg.get("storage_type") or "local").strip().lower()
                    external_storage = stype not in ("", "local", "0", "default")
            except ValueError:
                pass

        multi_lang_open = False
        if (kv.get("multi_lang") or "").strip():
            try:
                ml_cfg = json.loads(kv["multi_lang"])
                if isinstance(ml_cfg, dict):
                    multi_lang_open = bool(ml_cfg.get("open"))
            except ValueError:
                pass

        extra_urls = [
            str(sys_cfg.get(k) or "").strip()
            for k in ("front_url", "mobile_url", "admin_url")
            if str(sys_cfg.get(k) or "").strip()
        ]
        tpl = str(sys_cfg.get("template_name") or "").strip() or "default"
        return {
            "state": "ok",
            "empty": False,
            "admin_count": admin_count,
            "base_url": str(sys_cfg.get("base_url") or "").strip(),
            "extra_urls": extra_urls,
            "site_name": str(sys_cfg.get("site_name") or "").strip(),
            "seo_title": str(idx_cfg.get("seo_title") or "").strip(),
            "template": tpl,
            "external_storage": external_storage,
            "multi_lang_open": multi_lang_open,
        }

    def _read_instance_dir(self, candidate_path, panel_go, allowed_roots_real):
        """Resolve an AnQiCMS project directory (or binary path) and parse `config.json`."""
        raw = str(candidate_path or "").strip()
        if not raw or ".." in Path(raw).parts:
            return None, "实例路径无效"
        try:
            st = os.lstat(raw)
        except OSError:
            return None, "实例路径无法访问"
        if stat.S_ISLNK(st.st_mode):
            return None, "拒绝软链实例路径"
        if stat.S_ISREG(st.st_mode):
            proj_dir = os.path.dirname(os.path.realpath(raw))
        elif stat.S_ISDIR(st.st_mode):
            proj_dir = os.path.realpath(raw)
        else:
            return None, "实例路径类型无效"

        if allowed_roots_real and not any(_within_root(proj_dir, r, allow_equal=False) for r in allowed_roots_real):
            return None, "实例目录不在受控根目录内"

        cfg_path = os.path.join(proj_dir, "config.json")
        try:
            cst = os.lstat(cfg_path)
            if stat.S_ISLNK(cst.st_mode) or not stat.S_ISREG(cst.st_mode) or cst.st_size > 262144:
                return None, "实例缺少有效的 config.json"
            cfg = json.loads(Path(cfg_path).read_text("utf-8"))
        except (OSError, ValueError):
            return None, "实例 config.json 无法读取或格式损坏"

        if not isinstance(cfg, dict) or not isinstance(cfg.get("mysql"), dict):
            return None, "实例 config.json 缺少 mysql 配置"

        # Ownership check: either registered in Baota Go Projects or contains AnQiCMS layout
        if panel_go is None:
            has_layout = (
                os.path.isdir(os.path.join(proj_dir, "template"))
                and (
                    os.path.isdir(os.path.join(proj_dir, "locales"))
                    or os.path.isfile(os.path.join(proj_dir, "anqicms"))
                    or os.path.isfile(os.path.join(proj_dir, "anqicms.exe"))
                )
            )
            if not has_layout:
                return None, "目录未通过 AnQiCMS 实例结构核验"

        server_sec = cfg.get("server") if isinstance(cfg.get("server"), dict) else {}
        raw_port = server_sec.get("port") or cfg.get("port") or (panel_go.get("port") if panel_go else None) or DEFAULT_ANQI_PORT
        try:
            port = int(raw_port)
            require(1 <= port <= 65535, "实例端口超出范围")
        except (TypeError, ValueError, Denied):
            return None, "实例端口配置无效"

        uid = hashlib.sha256(
            (self.machine_seed + "|" + os.path.normcase(proj_dir) + "|" + str(port)).encode("utf-8")
        ).hexdigest()[:16]
        name = str(panel_go["name"]) if panel_go and panel_go.get("name") else os.path.basename(proj_dir)
        return {
            "id": uid,
            "name": name,
            "path": _strip_trail(proj_dir),
            "port": port,
            "mysql": dict(cfg["mysql"]),
            "main_db": str(cfg["mysql"].get("database") or "").strip(),
            "panel_go": panel_go,
        }, None

    def _probe_runtime_state(self, port, panel_go):
        if self.probe_runtime is not None:
            res = self.probe_runtime(port, panel_go.get("exe") if panel_go else None)
            return bool(res[0]), res[1]
        return probe.probe_startup(port, fetch=self.fetch)

    def _collect_candidates(self, path, port, snap, roots_real):
        candidates = []
        evidence = []
        seen = set()

        def add_candidate(cpath, go_item, explicit=False):
            meta, err = self._read_instance_dir(cpath, go_item, roots_real)
            if meta is None:
                if explicit and err:
                    evidence.append(err)
                return
            if port is not None and int(meta["port"]) != int(port):
                if explicit:
                    evidence.append("实例配置端口 :" + str(meta["port"]) + " 与指定端口 :" + str(port) + " 不一致")
                return
            key = (os.path.normcase(meta["path"]), meta["port"])
            if key not in seen:
                seen.add(key)
                candidates.append(meta)

        if path:
            matched_go = None
            target_real = os.path.realpath(str(path))
            if os.path.isfile(target_real):
                target_real = os.path.dirname(target_real)
            for g in snap.get("go_projects") or []:
                gp = g.get("path") or g.get("exe")
                if gp:
                    g_real = os.path.realpath(str(gp))
                    if os.path.isfile(g_real):
                        g_real = os.path.dirname(g_real)
                    if os.path.normcase(g_real) == os.path.normcase(target_real):
                        matched_go = g
                        break
            add_candidate(path, matched_go, explicit=True)
        else:
            if snap.get("sites_state") != "ok":
                evidence.append("宝塔站点列表不可读，请检查面板运行环境或手工补录实例")
            for g in snap.get("go_projects") or []:
                cpath = g.get("path") or g.get("exe")
                if cpath:
                    add_candidate(cpath, g, explicit=False)
            for m in self.store.manual_entries():
                if m.get("path"):
                    add_candidate(m["path"], None, explicit=False)
        return candidates, evidence

    def discover(self, path=None, port=None):
        if port is not None:
            if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
                return {"instances": [], "evidence": ["监听端口无效"]}
        snap = self.runtime.read_panel_snapshot(
            proxy_meta_dir=self.proxy_meta_dir,
            backup_roots=self.backup_roots,
        )
        roots_real = self._allowed_roots_real(snap)
        candidates, evidence = self._collect_candidates(path, port, snap, roots_real)

        instances = []
        for meta in candidates:
            running, phase = self._probe_runtime_state(meta["port"], meta["panel_go"])
            meta["running"] = running
            meta["startup_phase"] = phase
            main_db = self._query_main_websites(meta["mysql"])
            sub_dbs = {}
            dir_infos = {}
            if main_db["state"] == "ok":
                for row in main_db["rows"]:
                    sid = row["id"]
                    if row["mysql_valid"] and row["db"]:
                        sub_dbs[sid] = self._query_subsite_readonly(row["site_mysql"])
                    else:
                        sub_dbs[sid] = {"state": "bad", "error": "主库子站连接配置无效"}
                    if sid == 1 and (not row["root"] or not str(sub_dbs[sid].get("base_url") or "").strip()):
                        row["root"] = meta["path"]
                    dir_infos[sid] = self._inspect_dir(row["root"], roots_real)

            pending_bundle = []
            for p_item in self.store.pending_for(meta["id"]):
                p_dir = self._inspect_dir(p_item["root"], roots_real, require_under_wwwroot=True)
                pw = self.runtime.get_db_password(p_item["db"])
                if pw is None:
                    p_db = {"state": "unknown", "error": "无法从宝塔数据库表读取凭据"}
                else:
                    p_db = self._query_subsite_readonly({
                        "database": p_item["db"],
                        "user": p_item["db"],
                        "password": pw,
                        "host": meta["mysql"].get("host") or "127.0.0.1",
                        "port": meta["mysql"].get("port") or DEFAULT_MYSQL_PORT,
                    })
                pending_bundle.append((p_item, p_dir, p_db))

            rec = reconcile.reconcile_instance(
                inst_meta=meta,
                main_db=main_db,
                subsite_dbs=sub_dbs,
                dir_infos=dir_infos,
                panel_snap=snap,
                pending_items=pending_bundle,
            )
            instances.append(rec["instance"])
            for ev in rec["evidence"]:
                if ev not in evidence:
                    evidence.append(ev)

        instances.sort(key=lambda i: (int(i["port"]), str(i["name"]), str(i["id"])))
        return {"instances": instances, "evidence": evidence}

    def inventory(self, path=None, port=None, exclude_pending_uid=None, exclude_domains=()):
        snap = self.runtime.read_panel_snapshot(
            proxy_meta_dir=self.proxy_meta_dir,
            backup_roots=self.backup_roots,
        )
        if self.writable:
            require(
                snap["sites_state"] == "ok" and snap["domains_state"] == "ok" and snap["databases_state"] == "ok",
                "宝塔站点或数据库列表不可读，已拒绝建站写入",
            )
        hosts = set()
        dbs = set()
        accounts = set()
        roots = set()

        excluded_doms = {reconcile.canon_host(d) for d in exclude_domains if d}
        owned_pending = [
            p for p in self.store.pending_for(exclude_pending_uid)
            if exclude_pending_uid and reconcile.canon_host(p.get("domain")) in excluded_doms
        ]

        def owned(resource, pending, id_key):
            domain = pending["domain"]
            expected = pending.get(id_key)
            return (expected is None or resource.get("id") == expected) and resource.get("ps") in (
                pending.get("remark") or domain, domain, "AnqiDock:" + domain,
            )

        owned_dirs = {p["dir"].casefold() for p in owned_pending if p.get("dir")}

        for group in ("go_projects", "proxies", "other_sites"):
            for s in snap.get(group) or []:
                if group == "proxies" and any(
                    owned(s, p, "proxy_id") and set(s.get("domains") or []) == set(p["hosts"])
                    for p in owned_pending
                ):
                    continue
                for h in s.get("domains") or []:
                    nh = reconcile.canon_host(h)
                    if nh:
                        hosts.add(nh)
                spath = _strip_trail(s.get("path") or "")
                if spath:
                    leaf = os.path.basename(spath).casefold()
                    roots.add(spath.casefold())
                    if leaf:
                        roots.add((DEFAULT_WWWROOT + "/" + leaf).casefold())

        for d in snap.get("databases") or []:
            dn = str(d.get("name") or "").strip().casefold()
            un = str(d.get("username") or "").strip().casefold()
            if any(dn == un == p["db"].casefold() and owned(d, p, "db_id") for p in owned_pending):
                continue
            if dn:
                dbs.add(dn)
            if un:
                accounts.add(un)

        if os.path.isdir(self.wwwroot_dir):
            for entry in os.scandir(self.wwwroot_dir):
                leaf = entry.name.casefold()
                if leaf in owned_dirs:
                    continue
                roots.add((DEFAULT_WWWROOT + "/" + leaf).casefold())
                roots.add(_strip_trail(entry.path).casefold())

        disc = self.discover(path, port)
        for inst in disc["instances"]:
            for s in inst["sites"]:
                if s.get("stage") and reconcile.canon_host(s.get("domain")) in excluded_doms:
                    continue
                for h in s.get("hosts") or []:
                    nh = reconcile.canon_host(h)
                    if nh:
                        hosts.add(nh)
                if s.get("domain") and not reconcile.is_local_host(s["domain"]):
                    hosts.add(reconcile.canon_host(s["domain"]))
                if s.get("db"):
                    dbs.add(s["db"].casefold())
                if s.get("db_user"):
                    accounts.add(s["db_user"].casefold())
                if s.get("root"):
                    rpath = _strip_trail(s["root"])
                    roots.add(rpath.casefold())
                    leaf = os.path.basename(rpath).casefold()
                    if leaf:
                        roots.add((DEFAULT_WWWROOT + "/" + leaf).casefold())

        for p in self.store.pending_for():
            if exclude_pending_uid and p.get("uid") == exclude_pending_uid and reconcile.canon_host(p.get("domain")) in excluded_doms:
                continue
            for h in p.get("hosts") or []:
                nh = reconcile.canon_host(h)
                if nh:
                    hosts.add(nh)
            if p.get("db"):
                dbs.add(p["db"].casefold())
                accounts.add(p["db"].casefold())
            if p.get("dir"):
                roots.add((DEFAULT_WWWROOT + "/" + p["dir"]).casefold())
                roots.add(self._physical_root(p["dir"]).casefold())

        return {"hosts": hosts, "db": dbs, "accounts": accounts, "roots": roots}

    def _remember_plan(self, plan):
        if len(self._plans) >= 16:
            del self._plans[next(iter(self._plans))]
        self._plans[plan["id"]] = plan
        return plan

    def _resolve_instance_ctx(self, uid):
        snap = self.runtime.read_panel_snapshot(
            proxy_meta_dir=self.proxy_meta_dir,
            backup_roots=self.backup_roots,
        )
        roots_real = self._allowed_roots_real(snap)
        candidates, _ = self._collect_candidates(None, None, snap, roots_real)
        meta = next((c for c in candidates if c["id"] == uid), None)
        require(meta is not None, "所选实例不再可用")
        running, phase = self._probe_runtime_state(meta["port"], meta["panel_go"])
        meta["running"] = running
        meta["startup_phase"] = phase
        return meta, snap, roots_real

    def issue_prepare_plan(self, uid, rows):
        disc = self.discover()
        inst = next((x for x in disc["instances"] if x["id"] == uid), None)
        require(inst is not None, "请先核验本机实例")
        require(inst["running"], "实例没有运行")
        pid = secrets.token_hex(12)
        h = reconcile.plan_digest("prepare", uid, inst["port"], rows)
        return self._remember_plan({
            "id": pid,
            "uid": uid,
            "kind": "prepare",
            "port": inst["port"],
            "rows": rows,
            "site": None,
            "hash": h,
        })

    def issue_repair_plan(self, uid, site_id):
        disc = self.discover()
        inst = next((x for x in disc["instances"] if x["id"] == uid), None)
        require(inst is not None, "请先核验本机实例")
        require(inst["running"], "实例没有运行")
        site = next((s for s in inst["sites"] if s["id"] == site_id), None)
        require(site is not None, "站点不存在")
        rows = [reconcile.repair_plan(site, inst["port"])]
        if not self.writable:
            return {"rows": rows, "notice": "仅预览 · 不修改反代"}
        pid = secrets.token_hex(12)
        h = reconcile.plan_digest("repair", uid, inst["port"], rows, site=site_id)
        return self._remember_plan({
            "id": pid,
            "uid": uid,
            "kind": "repair",
            "port": inst["port"],
            "rows": rows,
            "site": site_id,
            "hash": h,
        })

    def _clean_stubs(self, phys_dir):
        if not os.path.isdir(phys_dir):
            return
        for entry in list(os.scandir(phys_dir)):
            if entry.name in _BENIGN_NEW_ENTRIES:
                continue
            if entry.name.lower() in _BOILERPLATE_STUBS and not entry.is_symlink() and entry.is_file(follow_symlinks=False):
                os.unlink(entry.path)
        for entry in os.scandir(phys_dir):
            if entry.name in _BENIGN_NEW_ENTRIES:
                continue
            raise Denied("新站目录存在非预期文件，已中止：" + entry.name)

    def _ensure_single_prepared(self, uid, meta, row):
        """Level-triggered idempotent convergence for one prepared subsite."""
        domain = row["domain"]
        db_name = identifier(row["db"])
        dir_name = folder(row["dir"])
        hosts = list(row["hosts"])
        scheme = row["scheme"]
        phys_root = self._physical_root(dir_name)
        remark = domains.normalize(domain)["remark"]
        tags = (remark, domain, "AnqiDock:" + domain)

        existing_pending = next(
            (p for p in self.store.pending_for(uid) if p.get("domain") == domain),
            None,
        )
        if existing_pending is not None:
            require(
                existing_pending.get("db") == db_name
                and existing_pending.get("dir") == dir_name
                and list(existing_pending.get("hosts") or []) == hosts
                and existing_pending.get("scheme") == scheme,
                "待导入站点参数与既有预留记录冲突",
            )
            pending = existing_pending
        else:
            require(not os.path.lexists(phys_root), "网站目录已被占用")
            pending = self.store.upsert_pending({
                "remark": remark,
                "uid": uid,
                "domain": domain,
                "scheme": scheme,
                "hosts": hosts,
                "db": db_name,
                "dir": dir_name,
                "root": phys_root,
                "proxy_id": None,
                "failed": False,
            })

        # 1. Converge directory
        if not os.path.lexists(phys_root):
            os.makedirs(phys_root, mode=0o755)
            if os.name == "posix" and pwd is not None and grp is not None:
                try:
                    os.chown(phys_root, pwd.getpwnam("www").pw_uid, grp.getgrnam("www").gr_gid)
                except (KeyError, OSError):
                    pass
        st = os.lstat(phys_root)
        require(not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode), "网站目录状态异常")

        # 2. Converge empty Baota database + user (password stored only in Baota `databases`!)
        snap = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir, backup_roots=())
        require(snap["databases_state"] == "ok", "宝塔数据库表不可读")
        db_match = next(
            (d for d in snap["databases"] if str(d.get("name") or "").strip().lower() == db_name.lower()),
            None,
        )
        if db_match is None:
            require(not pending.get("db_created"), "已建数据库缺失，请核对资源")
            pwd_val = generate_password()
            self.runtime.add_database(db_name, pwd_val, remark)
            snap = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir, backup_roots=())
            db_match = next(
                (d for d in snap["databases"] if str(d.get("name") or "").strip().lower() == db_name.lower()),
                None,
            )
        else:
            require(existing_pending and db_match.get("ps") in tags, "数据库已被非本任务资源占用")
            pwd_val = self.runtime.get_db_password(db_name)
            require(bool(pwd_val), "无法回读已建数据库凭据")

        require(
            db_match is not None and str(db_match.get("username") or "").strip().lower() == db_name.lower(),
            "未能确认宝塔数据库与同名账号",
        )
        require(pending.get("db_id") in (None, db_match.get("id")), "数据库编号已变化")
        pending.update(remark=remark, db_created=True, db_id=db_match.get("id"))
        self.store.upsert_pending(pending)
        sub_check = self._query_subsite_readonly({
            "database": db_name,
            "user": db_name,
            "password": pwd_val,
            "host": meta["mysql"].get("host") or "127.0.0.1",
            "port": meta["mysql"].get("port") or DEFAULT_MYSQL_PORT,
        })
        require(sub_check.get("state") == "ok" and sub_check.get("empty") is True, "目标数据库不可连接或非空")

        # 3. Converge Baota native reverse proxy (kept enabled by default)
        require(snap["sites_state"] == "ok" and snap["domains_state"] == "ok", "宝塔反代列表不可读")
        target_set = {reconcile.canon_host(h) for h in hosts}
        p_matches = [
            p for p in snap["proxies"]
            if {reconcile.canon_host(d) for d in (p.get("domains") or [])} & target_set
        ]
        require(len(p_matches) <= 1, "域名命中多个反代项目")
        proxy = p_matches[0] if p_matches else None
        if proxy is None:
            require(not pending.get("proxy_id"), "已建反代缺失，请核对资源")
            ordered = list(hosts)
            if dir_name in ordered:
                ordered = [dir_name] + [h for h in ordered if h != dir_name]
            self.runtime.create_proxy(ordered, "http://127.0.0.1:" + str(meta["port"]), domain, remark)
            snap = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir, backup_roots=())
            p_matches = [
                p for p in snap["proxies"]
                if {reconcile.canon_host(d) for d in (p.get("domains") or [])} & target_set
            ]
            require(len(p_matches) == 1, "创建反代后未能唯一确认项目")
            proxy = p_matches[0]
        else:
            require(existing_pending and proxy.get("ps") in tags, "域名已被既有宝塔反代占用")

        require(
            reconcile.proxy_rules_match(proxy, hosts, meta["port"], domain),
            "反代规则与期望配置不一致",
        )
        require(pending.get("proxy_id") in (None, proxy["id"]), "反代编号已变化")
        pending["proxy_id"] = proxy["id"]
        self.store.upsert_pending(pending)

        self._clean_stubs(phys_root)
        self.store.audit("prepare", uid, pending["id"], "pending", domain=domain,
                         detail="空库 " + db_name + " · 目录与反代")
        return {"id": pending["id"], "domain": domain, "proxy_id": proxy["id"]}

    def execute_plan(self, data):
        require(self.writable, "当前环境不支持写入操作")
        require(data.get("confirmed") is True, "请先确认当前操作")
        plan = self._plans.get(data.get("id")) if isinstance(data.get("id"), str) else None
        uid = data.get("uid") or (plan["uid"] if plan else None)
        kind = data.get("kind") or (plan["kind"] if plan else ("repair" if data.get("site") else "prepare"))
        rows = data.get("rows") if isinstance(data.get("rows"), list) else (plan["rows"] if plan else None)
        site_id = data.get("site") if data.get("site") is not None else (plan["site"] if plan else None)
        token = data.get("hash")
        require(bool(uid) and isinstance(rows, list) and rows and isinstance(token, str), "计划已失效，请重新检查")

        with self.store.lock(uid):
            meta, _, _ = self._resolve_instance_ctx(uid)
            require(meta["running"], "实例没有运行")
            expected = reconcile.plan_digest(kind, uid, meta["port"], rows, site=site_id)
            require(secrets.compare_digest(expected, token), "计划已变更，请重新检查")

            if kind == "repair":
                sid = number(site_id, 2, 2**32 - 1)
                return [self._repair_proxy_locked(uid, meta, sid, rows[0])]

            # Re-verify inventory excluding only already-recorded pending items from this batch
            batch_domains = [r.get("domain") for r in rows if isinstance(r, dict) and r.get("domain")]
            inv = self.inventory(exclude_pending_uid=uid, exclude_domains=batch_domains)
            items = [
                {"url": r["domain"], "scheme": r["scheme"], "db": r["db"], "dir": r["dir"], "hosts": r["hosts"]}
                for r in rows
            ]
            rechecked = domains.preview(items, inv)
            require(not any(r.get("errors") for r in rechecked), "资源已被占用，请重新核对")

            results = []
            for row in rechecked:
                try:
                    results.append(self._ensure_single_prepared(uid, meta, row))
                except (Denied, OSError) as exc:
                    self.store.audit("prepare", uid, 0, "failed", domain=row.get("domain", ""))
                    results.append({
                        "domain": row.get("domain", ""),
                        "error": str(exc) if isinstance(exc, Denied) else "资源未建齐，请核对后重试",
                    })
            if not any(r.get("error") for r in results) and plan:
                self._plans.pop(plan["id"], None)
            return results

    def _repair_proxy_locked(self, uid, meta, sid, expected_row):
        disc = self.discover()
        inst = next((x for x in disc["instances"] if x["id"] == uid), None)
        site = next((s for s in (inst["sites"] if inst else ()) if s["id"] == sid), None)
        require(site is not None, "站点不存在")
        fresh_row = reconcile.repair_plan(site, meta["port"])
        require(fresh_row == expected_row, "反代归属已变化，请重新检查")

        snap_before = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir, backup_roots=())
        before_ids = {p["id"] for p in snap_before["proxies"]}
        hosts = list(fresh_row["hosts"])
        leaf = os.path.basename(_strip_trail(fresh_row["root"]))
        if leaf in hosts:
            hosts = [leaf] + [h for h in hosts if h != leaf]

        self.runtime.create_proxy(
            hosts,
            "http://127.0.0.1:" + str(meta["port"]),
            fresh_row["domain"],
            domains.normalize(fresh_row["domain"])["remark"],
        )
        snap_after = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir, backup_roots=())
        target_set = {reconcile.canon_host(h) for h in fresh_row["hosts"]}
        created = [
            p for p in snap_after["proxies"]
            if p["id"] not in before_ids and ({reconcile.canon_host(d) for d in (p.get("domains") or [])} & target_set)
        ]
        require(len(created) == 1, "补建反代后未能唯一锁定新反代项目")
        proxy = created[0]
        try:
            self._verify_site_http(meta, sid, proxy=proxy, check_gateway=True)
        except Exception:
            try:
                self.runtime.set_proxy_status(proxy["id"], proxy["name"], False)
            except Exception:
                pass
            raise
        self.store.audit("repair", uid, sid, "repaired", domain=fresh_row["domain"],
                         detail="恢复 :" + str(meta["port"]) + " 宝塔原生反代")
        return {"id": sid, "proxy_id": proxy["id"], "domain": fresh_row["domain"]}

    def recheck(self, uid, sid):
        require(self.writable, "当前环境不支持写入操作")
        with self.store.lock(uid):
            pending = self.store.find_pending(uid, sid)
            require(pending is not None, "待导入站点不存在")
            pending["failed"] = False
            self.store.upsert_pending(pending)

    def _activation_candidates(self, uid, ids):
        require(
            type(ids) is list
            and 1 <= len(ids) <= 100
            and all(type(s) is int and s > 1 for s in ids)
            and len(set(ids)) == len(ids),
            "启用清单无效",
        )
        disc = self.discover()
        inst = next((x for x in disc["instances"] if x["id"] == uid), None)
        require(inst is not None and inst["running"], "实例未就绪")
        by_id = {s["id"]: s for s in inst["sites"]}
        rows = []
        for sid in ids:
            site = by_id.get(sid)
            require(site is not None and site.get("stage"), "站点状态已变更，请刷新后重试")
            ready = site.get("stage") == "ready" and site.get("checks") == ["ok", "ok", "ok", "ok"]
            sig = digest([site["domain"], site["hosts"], site["db"], site["root"], site.get("template"), site.get("actual_url")]) if ready else None
            rows.append({
                "id": sid,
                "domain": site["domain"],
                "db": site["db"],
                "root": site["root"],
                "target_url": site.get("target_url"),
                "actual_url": site.get("actual_url"),
                "progress": site.get("progress"),
                "ready": ready,
                "signature": sig,
            })
        neighbors, impact = reconcile.impact_summary(inst["sites"])
        return inst, rows, neighbors, impact

    def review_activation(self, uid, ids):
        require(self.writable, "当前环境不支持写入操作")
        inst, rows, neighbors, impact = self._activation_candidates(uid, ids)
        pid = secrets.token_hex(12)
        h = reconcile.plan_digest("activate", uid, inst["port"], rows, neighbors=neighbors, impact=impact)
        return self._remember_plan({
            "id": pid,
            "uid": uid,
            "kind": "activate",
            "port": inst["port"],
            "rows": rows,
            "neighbors": neighbors,
            "impact": impact,
            "hash": h,
        })

    def _primary_forbidden_tokens(self, meta):
        tokens = {"127.0.0.1"}
        info = self._query_subsite_readonly(meta["mysql"])
        if info.get("state") == "ok":
            for k in ("seo_title", "site_name", "base_url"):
                val = str(info.get(k) or "").strip()
                if val:
                    tokens.add(val)
            parsed = reconcile.parse_base_url(info.get("base_url") or "")
            if parsed["ok"] and parsed["host"]:
                tokens.add(parsed["host"])
        return tokens

    def _site_markers(self, meta, sub_mysql, domain, is_primary=False):
        info = self._query_subsite_readonly(sub_mysql)
        require(info.get("state") == "ok" and not info.get("empty"), "无法读取站点数据库特征")
        forbidden = set() if is_primary else self._primary_forbidden_tokens(meta)
        markers = []
        for raw in (info.get("seo_title"), info.get("site_name"), info.get("base_url"), domain):
            val = str(raw or "").strip()
            if val and val not in forbidden and val not in markers:
                markers.append(val)
        return markers, forbidden

    def _verify_site_http(self, meta, sid, proxy=None, sub_mysql=None, domain=None, hosts=None, check_gateway=True):
        if sub_mysql is None or domain is None:
            main_db = self._query_main_websites(meta["mysql"])
            require(main_db["state"] == "ok", "主库无法读取")
            wrow = next((r for r in main_db["rows"] if r["id"] == sid), None)
            require(wrow is not None, "站点记录不存在")
            sub_mysql = wrow["site_mysql"]
            s_info = self._query_subsite_readonly(sub_mysql)
            require(s_info.get("state") == "ok", "无法读取站点配置")
            parsed = reconcile.parse_base_url(s_info.get("base_url") or "")
            domain = parsed["host"] if parsed["ok"] else ("127.0.0.1" if sid == 1 else "")
            require(bool(domain), "站点规范域名无效")
            if proxy is None:
                snap = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir, backup_roots=())
                proxy = next(
                    (p for p in snap["proxies"] if domain in {reconcile.canon_host(d) for d in (p.get("domains") or [])}),
                    None,
                )
            hosts = list(proxy["domains"]) if proxy and proxy.get("domains") else [domain]

        markers, forbidden = self._site_markers(meta, sub_mysql, domain, is_primary=(sid == 1))
        require(bool(markers), "站点缺少可区分于默认主站的正文特征")
        probe.probe_app_site(meta["port"], domain, markers, forbidden=forbidden, fetch=self.fetch)
        if check_gateway and proxy is not None:
            probe.probe_gateway_site(
                hosts or [domain],
                domain,
                markers,
                forbidden=forbidden,
                ssl_enabled=bool(proxy.get("ssl_enabled")),
                http_port=self.nginx_http_port,
                https_port=self.nginx_https_port,
                fetch=self.fetch,
            )

    def _insert_active_website(self, meta, pending, password):
        """Deferred registration: write complete `status=1` row to `websites` only at activation time."""
        st, conn, err = self._connect_mysql(meta["mysql"], autocommit=False)
        require(st == "ok" and conn is not None, err or "无法连接主库")
        now = self.store.now()
        mysql_port = int(meta["mysql"].get("port") or DEFAULT_MYSQL_PORT)
        mysql_json = json.dumps({
            "database": pending["db"],
            "user": pending["db"],
            "password": password,
            "host": "127.0.0.1",
            "port": mysql_port,
            "use_default": False,
        }, separators=(",", ":"), ensure_ascii=False)
        cur = None
        try:
            cur = conn.cursor()
            cur.execute("SHOW COLUMNS FROM websites")
            cols = {str(r.get("Field") or "").strip().lower() for r in _rows_as_dicts(cur, cur.fetchall(), ("Field",))}
            require({"id", "name", "root_path", "mysql", "status", "parent_id"} <= cols, "主库 websites 表结构不符")

            cur.execute("SELECT id, root_path, mysql FROM websites")
            for row in _rows_as_dicts(cur, cur.fetchall(), ("id", "root_path", "mysql")):
                r_root = reconcile.norm_path_key(row.get("root_path") or "")
                try:
                    rm = json.loads(row["mysql"]) if isinstance(row.get("mysql"), str) and row["mysql"] else {}
                except ValueError:
                    rm = {}
                r_db = str(rm.get("database") or "").strip().lower() if isinstance(rm, dict) else ""
                require(
                    r_root != reconcile.norm_path_key(pending["root"]) and r_db != pending["db"].lower(),
                    "主库 websites 已存在同目录或同数据库记录",
                )

            values = {
                "name": pending["domain"],
                "root_path": pending["root"],
                "mysql": mysql_json,
                "status": 1,
                "parent_id": 0,
            }
            if "token_secret" in cols:
                values["token_secret"] = generate_password(32)
            if "created_time" in cols:
                values["created_time"] = now
            if "updated_time" in cols:
                values["updated_time"] = now
            if "sync_time" in cols:
                values["sync_time"] = 0
            if "language_icon" in cols:
                values["language_icon"] = ""

            col_list = list(values.keys())
            sql = "INSERT INTO websites (" + ", ".join("`" + c + "`" for c in col_list) + ") VALUES (" + ", ".join(["%s"] * len(col_list)) + ")"
            cur.execute(sql, tuple(values[c] for c in col_list))
            new_id = int(getattr(cur, "lastrowid", 0) or 0)
            if new_id <= 1:
                cur.execute("SELECT id FROM websites WHERE root_path = %s ORDER BY id DESC LIMIT 1", (pending["root"],))
                fetched = cur.fetchone()
                if isinstance(fetched, dict):
                    new_id = int(fetched.get("id") or 0)
                elif fetched:
                    new_id = int(fetched[0] or 0)
            require(new_id > 1, "写入主库 websites 未能取得站点 ID")
            conn.commit()
            return new_id
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            if isinstance(exc, Denied):
                raise
            raise Denied("写入主库 websites 失败") from None
        finally:
            if cur is not None:
                try:
                    cur.close()
                except Exception:
                    pass
            try:
                conn.close()
            except Exception:
                pass

    def _delete_website_row(self, meta, website_id, strict=False):
        wid = int(website_id)
        require(wid > 1, "默认主站记录受保护，禁止移除")
        st, conn, _ = self._connect_mysql(meta["mysql"], autocommit=False)
        if st != "ok" or conn is None:
            if strict:
                raise Denied("无法连接主库，移除残留记录失败")
            return
        cur = None
        try:
            cur = conn.cursor()
            cur.execute("DELETE FROM websites WHERE id = %s AND id > 1", (wid,))
            if strict:
                cur.execute("SELECT id, name, root_path, mysql, status, parent_id FROM websites ORDER BY id ASC")
                still_there = any(
                    int(r.get("id") or 0) == wid
                    for r in _rows_as_dicts(cur, cur.fetchall(), ("id", "name", "root_path", "mysql", "status", "parent_id"))
                )
                require(not still_there, "主库残留记录移除后回读仍存在")
            conn.commit()
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            if strict:
                if isinstance(exc, Denied):
                    raise
                raise Denied("从主库移除残留记录失败") from None
        finally:
            if cur is not None:
                try:
                    cur.close()
                except Exception:
                    pass
            try:
                conn.close()
            except Exception:
                pass

    def remove_stale(self, data):
        """Remove a residual AnQiCMS `websites` row or pending record whose Baota site & DB are both deleted."""
        require(self.writable, "当前环境不支持写入操作")
        require(data.get("confirmed") is True, "请确认移除残留记录")
        uid = data.get("uid")
        require(isinstance(uid, str) and bool(uid.strip()), "实例标识无效")
        sid = number(data.get("site"), 2, 2**32 - 1)

        with self.store.lock(uid):
            pending = self.store.find_pending(uid, sid)
            disc = self.discover()
            inst = next((x for x in disc.get("instances") or [] if x["id"] == uid), None)
            require(inst is not None, "未找到目标实例")

            if pending is not None:
                p_site = next((s for s in inst.get("sites") or [] if s.get("stage") and int(s["id"]) == sid), None)
                require(
                    p_site is not None and p_site.get("stale") is True,
                    "该待办分站仍有关联的宝塔网站或数据库，无法作为残留记录移除",
                )
                self.store.remove_pending(uid, sid)
                self.store.audit(
                    "cleanup", uid, sid, "cleaned",
                    domain=str(pending.get("domain") or ""),
                    detail="已清理失效待办记录",
                )
                return {"id": sid, "kind": "pending"}

            meta, _, _ = self._resolve_instance_ctx(uid)
            w_site = next((s for s in inst.get("sites") or [] if not s.get("stage") and int(s["id"]) == sid), None)
            require(w_site is not None, "未找到该站点记录，可能已被移除")
            require(
                w_site.get("stale") is True and not w_site.get("protected"),
                "该站点仍有关联的宝塔网站或数据库，或状态尚未确认，禁止直接移除主库记录",
            )
            self._delete_website_row(meta, sid, strict=True)
            label = next(
                (
                    x for x in (w_site.get("domain"), w_site.get("name"), w_site.get("remark"), w_site.get("db"))
                    if isinstance(x, str) and re.fullmatch(r"[a-zA-Z0-9._-]{1,253}", x)
                ),
                "",
            )
            self.store.audit("cleanup", uid, sid, "cleaned", domain=label, detail="已从主库移除残留登记")
            return {"id": sid, "kind": "website"}

    def _restart_and_wait(self, meta):
        panel_go = meta.get("panel_go")
        require(panel_go is not None and panel_go.get("panel_name"), "实例未在宝塔 Go 项目中登记，无法自动重启")
        self.runtime.restart_go(panel_go["panel_name"])
        deadline = time.monotonic() + self.restart_timeout
        while True:
            running, phase = self._probe_runtime_state(meta["port"], panel_go)
            if phase == "failed":
                raise Denied("实例重启后状态异常 (/__startup failed)")
            if running and phase != "running":
                return
            if time.monotonic() >= deadline:
                raise Denied("实例重启等待就绪超时")
            time.sleep(self.poll_interval)

    def activate_sites(self, data):
        require(self.writable, "当前环境不支持写入操作")
        require(data.get("confirmed") is True, "请确认启用清单")
        plan = self._plans.get(data.get("id")) if isinstance(data.get("id"), str) else None
        uid = data.get("uid") or (plan["uid"] if plan else None)
        chosen_ids = data.get("ids")
        token = data.get("hash")
        require(bool(uid) and isinstance(chosen_ids, list) and chosen_ids and isinstance(token, str), "启用计划已失效")

        with self.store.lock(uid):
            meta, snap, _ = self._resolve_instance_ctx(uid)
            require(meta["running"], "实例未运行")
            review_rows = data.get("review_rows") if isinstance(data.get("review_rows"), list) else (plan["rows"] if plan else None)
            if review_rows is None:
                _, review_rows, exp_neighbors, exp_impact = self._activation_candidates(uid, chosen_ids)
            else:
                exp_neighbors = plan["neighbors"] if plan else data.get("neighbors", 0)
                exp_impact = plan["impact"] if plan else data.get("impact", "")

            expected_hash = reconcile.plan_digest(
                "activate", uid, meta["port"], review_rows, neighbors=exp_neighbors, impact=exp_impact
            )
            require(secrets.compare_digest(expected_hash, token), "启用清单已过期或变更，请重新检查")
            if plan:
                self._plans.pop(plan["id"], None)

            inst_now, current_rows, cur_neighbors, cur_impact = self._activation_candidates(uid, chosen_ids)
            require((cur_neighbors, cur_impact) == (exp_neighbors, exp_impact), "同实例在用站点范围已变化，请重新检查")
            review_by_id = {r["id"]: r for r in review_rows}
            require(
                all(r["ready"] and r == review_by_id.get(r["id"]) for r in current_rows),
                "待启用站点内容或核对状态已变化，请重新检查",
            )

            # Pre-sample healthy existing sites (primary #1 + up to 1 active subsite) before mutation
            sample_ids = []
            for s in inst_now["sites"]:
                if not s.get("host_only") and not s.get("stage") and s["checks"] == ["ok", "ok", "ok", "ok"]:
                    if s["id"] == 1 or len(sample_ids) < 2:
                        try:
                            self._verify_site_http(meta, s["id"], check_gateway=(s["proxy_id"] is not None))
                            sample_ids.append(s["id"])
                        except Exception:
                            if s["id"] == 1:
                                pass

            # Stage deferred `websites` insertions
            staged = []
            try:
                for sid in chosen_ids:
                    pending = self.store.find_pending(uid, sid)
                    require(pending is not None, "待启用预留记录不存在")
                    pw = self.runtime.get_db_password(pending["db"])
                    require(bool(pw), "无法从宝塔读取分站数据库密码")
                    proxy = next((p for p in snap["proxies"] if p["id"] == pending.get("proxy_id")), None)
                    require(
                        proxy is not None and reconcile.proxy_rules_match(proxy, pending["hosts"], meta["port"], pending["domain"]),
                        "预留反代状态异常",
                    )
                    wid = self._insert_active_website(meta, pending, pw)
                    staged.append((sid, wid, pending, pw, proxy))

                # Single merged Go restart across the whole batch
                self._restart_and_wait(meta)

                # Verify sampled neighbors immediately after Go restart
                for n_id in sample_ids:
                    self._verify_site_http(meta, n_id, check_gateway=False)
            except Exception:
                for sid, wid, pending, _, _ in staged:
                    self._delete_website_row(meta, wid)
                    self.store.audit("rollback", uid, sid, "rolled_back", domain=pending["domain"])
                if staged:
                    try:
                        self._restart_and_wait(meta)
                    except Exception:
                        pass
                raise

            enabled_ids = []
            failed_ids = []
            need_cleanup_restart = False

            for sid, wid, pending, pw, proxy in staged:
                sub_mysql = {
                    "database": pending["db"],
                    "user": pending["db"],
                    "password": pw,
                    "host": meta["mysql"].get("host") or "127.0.0.1",
                    "port": meta["mysql"].get("port") or DEFAULT_MYSQL_PORT,
                }
                proxy_opened = False
                try:
                    # Layer-1 app port check, then ensure Nginx reverse proxy is active & run Layer-2 gateway check
                    self._verify_site_http(
                        meta, wid, proxy=proxy, sub_mysql=sub_mysql,
                        domain=pending["domain"], hosts=pending["hosts"], check_gateway=False,
                    )
                    p_after = proxy
                    if not proxy.get("enabled", True):
                        self.runtime.set_proxy_status(proxy["id"], proxy["name"], True)
                        proxy_opened = True
                        snap_check = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir, backup_roots=())
                        p_after = next((p for p in snap_check["proxies"] if p["id"] == proxy["id"]), None)
                        require(p_after is not None and p_after.get("enabled") is True, "反代启用后回读未生效")
                    self._verify_site_http(
                        meta, wid, proxy=p_after, sub_mysql=sub_mysql,
                        domain=pending["domain"], hosts=pending["hosts"], check_gateway=True,
                    )
                    for n_id in sample_ids:
                        self._verify_site_http(meta, n_id, check_gateway=False)
                    self.store.remove_pending(uid, sid)
                    self.store.audit("activate", uid, wid, "enabled", domain=pending["domain"])
                    enabled_ids.append(sid)
                except Exception:
                    if proxy_opened:
                        try:
                            self.runtime.set_proxy_status(proxy["id"], proxy["name"], False)
                        except Exception:
                            pass
                    self._delete_website_row(meta, wid)
                    need_cleanup_restart = True
                    pending["failed"] = True
                    self.store.upsert_pending(pending)
                    self.store.audit("rollback", uid, sid, "rolled_back", domain=pending["domain"])
                    failed_ids.append(sid)

            if need_cleanup_restart:
                try:
                    self._restart_and_wait(meta)
                except Exception:
                    pass

            return {"enabled": enabled_ids, "failed": failed_ids}
