"""Single thin Baota Panel Anti-Corruption Layer (ACL) and Imperative Shell.

Unifies read-only host discovery and single-host site preparation/activation across
Baota 10.0.2 (Python 3.7.16) and Baota 13.2.0 (Python 3.13.14) via capability
detection, level-triggered idempotent convergence, and deferred `websites` writes.
"""

import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import string
import subprocess
import sys
import time
from urllib.parse import urlsplit

from . import importer, reconcile
from .reconcile import Denied, folder, identifier, number, require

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
DEFAULT_ANQI_PORT = 8001
DEFAULT_MYSQL_PORT = 3306
DEFAULT_DB_TIMEOUT = 3

_BOILERPLATE_STUBS = frozenset({"index.html", "404.html", "502.html", ".htaccess"})
_BENIGN_NEW_ENTRIES = frozenset({".user.ini", "proxy_cache_dir", ".well-known"})
_ALNUM = string.ascii_letters + string.digits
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
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", str(raw or ""))).strip()
    return (text[:160] + "..." if len(text) > 160 else text) or "面板未返回成功回执"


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
    """Extract normalized rules and redirects from Baota proxy JSON."""
    if not isinstance(meta, dict):
        return {"rules": [], "redirects": []}
    redirects = list(meta.get("redirect") or []) if isinstance(meta.get("redirect"), list) else []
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
            rules.append({
                "location": str(item.get("proxy_path") or item.get("proxydir") or "/").strip() or "/",
                "upstream_host": u_host,
                "upstream_port": u_port,
                "proxy_host": str(item.get("proxy_host") or item.get("todomain") or "").strip(),
            })
    elif meta.get("proxy_pass"):
        u_host, u_port = _parse_upstream_url(meta.get("proxy_pass"))
        rules.append({
            "location": str(meta.get("proxy_path") or "/").strip() or "/",
            "upstream_host": u_host,
            "upstream_port": u_port,
            "proxy_host": str(meta.get("proxy_host") or "").strip(),
        })
    return {"rules": rules, "redirects": redirects}


def _classify_mysql_err(exc, db_name):
    errno = exc.args[0] if getattr(exc, "args", None) and isinstance(exc.args[0], int) else None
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


def _required_import_free_bytes(extracted_bytes, sql_bytes):
    ext = max(0, int(extracted_bytes or 0))
    sql = max(0, int(sql_bytes or 0))
    payload = ext + sql
    headroom = min(max(payload, 8 * 1024 * 1024), 64 * 1024 * 1024)
    return ext + sql * 2 + headroom


def probe_startup(port, fetch=None, timeout=1.5):
    """Check whether local AnQiCMS HTTP port is listening and ready (v3.6.6 404/redirect/HTML or v3.8.6+ JSON)."""
    raw_headers = ()
    try:
        if fetch is not None:
            status, raw_headers, body = fetch(int(port), "127.0.0.1", "/__startup", False)
        else:
            conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=timeout)
            try:
                conn.request("GET", "/__startup", headers={"Host": "127.0.0.1", "Connection": "close"})
                resp = conn.getresponse()
                status = int(resp.status)
                raw_headers = resp.getheaders()
                body = resp.read(65536)
            finally:
                conn.close()
    except (OSError, ValueError, http.client.HTTPException):
        return False, None

    if status >= 500:
        return False, None
    hdrs = {
        str(k).lower(): str(v)
        for k, v in (raw_headers.items() if isinstance(raw_headers, dict) else (raw_headers or ()))
    }
    is_anqi_cors = (
        "update-token" in hdrs.get("access-control-expose-headers", "").lower()
        or "sub-site-id" in hdrs.get("access-control-allow-headers", "").lower()
    )
    if status == 404:  # Older AnQiCMS releases have no startup endpoint.
        return True, "ready"
    if status == 200 and body:
        try:
            payload = json.loads(body.decode("utf-8", errors="replace"))
            if isinstance(payload, dict) and isinstance(payload.get("phase"), str):
                phase = payload["phase"].strip().lower()
                return phase in ("ready", "running"), phase
        except ValueError:
            if is_anqi_cors:
                return True, "ready"
    if status in (301, 302, 307, 308) and (bool(hdrs.get("location", "").strip()) or is_anqi_cors):
        return True, "ready"
    return False, None


class SqlImportInterrupted(Denied):
    """The SQL client ran and may have committed a partial dump."""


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
            missing = [
                name for name, obj in (
                    ("public", self._public),
                    ("pymysql", self._pymysql),
                    ("database", self._database_cls),
                    ("proxy", self._proxy_cls),
                    ("goModel", self._go_cls),
                )
                if obj is None
            ]
            if self._proxy_cls is not None and not hasattr(self._proxy_cls, "set_site_stop"):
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

    def read_panel_snapshot(self, proxy_meta_dir=DEFAULT_PROXY_META_DIR):
        s_state, sites = self.query_table("sites", "id,name,path,status,ps,project_type,project_config")
        d_state, dom_rows = self.query_table("domain", "id,pid,name,port")
        db_state, db_rows = self.query_table("databases", "id,name,username,accept,ps,type")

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

        go_projects, proxies, other_sites = [], [], []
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
                    try:
                        g_port = int(pc.get("port")) if pc.get("port") else None
                    except (TypeError, ValueError):
                        g_port = None
                    go_projects.append({
                        "id": sid,
                        "name": str(pc.get("project_name") or name),
                        "panel_name": name,
                        "path": str(pc.get("project_path") or s.get("path") or "").strip(),
                        "exe": str(pc.get("project_exe") or "").strip(),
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
                        "redirects": parsed_meta["redirects"],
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

        return {
            "sites_state": s_state,
            "domains_state": d_state,
            "databases_state": db_state,
            "go_projects": go_projects,
            "proxies": proxies,
            "other_sites": other_sites,
            "databases": db_rows if db_state == "ok" else [],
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
                res = proxy_obj.set_site_stop(bt_args(self._public, {
                    "site_id": str(proxy_id),
                    "site_name": str(site_name),
                    "status": "1" if enabled else "0",
                }))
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

    def delete_proxy(self, proxy_id, site_name):
        """Delete Baota reverse-proxy project & NGINX vhost without delegating directory rm -rf."""
        self._ensure_loaded()
        require(self._writable and self._proxy_cls is not None, "宝塔反代模块不可用")
        proxy_obj = self._proxy_cls()
        try:
            if hasattr(proxy_obj, "delete"):
                res = proxy_obj.delete(bt_args(self._public, {
                    "id": int(proxy_id),
                    "site_name": str(site_name),
                    "remove_path": 0,
                    "reload": 1,
                }))
                bt_ok(res, "删除宝塔反代")
                return
            if hasattr(proxy_obj, "DeleteSite"):
                res = proxy_obj.DeleteSite(bt_args(self._public, {
                    "id": int(proxy_id),
                    "webname": str(site_name),
                }))
            else:
                require(
                    self._site_cls is not None and hasattr(self._site_cls, "DeleteSite"),
                    "宝塔站点删除模块不可用",
                )
                res = self._site_cls().DeleteSite(bt_args(self._public, {
                    "id": int(proxy_id),
                    "webname": str(site_name),
                }))
        except Denied:
            raise
        except Exception:
            raise Denied("调用宝塔删除反代站点失败") from None
        # Baota 10.0.2 DeleteSite swallows a trailing `dp` NameError and returns None; callers re-verify via snapshot.
        if res is not None:
            bt_ok(res, "删除宝塔反代")

    def delete_database(self, db_id, db_name):
        """Delete a Baota MySQL database, user, and panel row (honoring panel recycle bin)."""
        self._ensure_loaded()
        require(self._writable and self._database_cls is not None, "宝塔数据库模块不可用")
        payload = {"id": int(db_id), "name": str(db_name)}
        prev_cwd = None
        changed_cwd = False
        if os.name == "posix" and not self._explicit and self.panel_dir and os.path.isdir(self.panel_dir):
            try:
                prev_cwd = os.getcwd()
                if os.path.normpath(prev_cwd) != os.path.normpath(self.panel_dir):
                    os.chdir(self.panel_dir)
                    changed_cwd = True
            except OSError:
                changed_cwd = False
        try:
            res = self._database_cls().DeleteDatabase(bt_args(self._public, payload))
        except Denied:
            raise
        except Exception:
            raise Denied("调用宝塔删除数据库失败") from None
        finally:
            if changed_cwd and prev_cwd:
                try:
                    os.chdir(prev_cwd)
                except OSError:
                    pass
        bt_ok(res, "删除宝塔数据库")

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

    @staticmethod
    def _cnf_quote(val):
        text = str(val or "")
        require("\n" not in text and "\r" not in text and "\x00" not in text, "数据库凭据包含非法换行符")
        return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'

    def import_subsite_sql(self, sub_mysql, sql_path, temp_dir, timeout=120):
        """Stream-import SQL into a new subsite DB via local `mysql` with 0600 extra-file."""
        host = str(sub_mysql.get("host") or "127.0.0.1").strip() or "127.0.0.1"
        require(reconcile.is_local_host(host), "拒绝向非本机数据库导入")
        connect_host = "127.0.0.1" if host.lower() in ("", "localhost") else host.strip("[]")
        port = int(sub_mysql.get("port") or DEFAULT_MYSQL_PORT)
        db_name = str(sub_mysql.get("database") or "").strip()
        user = str(sub_mysql.get("user") or "").strip()
        password = str(sub_mysql.get("password") or "")
        require(bool(db_name) and bool(user), "分站数据库参数不完整")

        mysql_bin = None
        for cand in (
            "/www/server/mysql/bin/mysql",
            "/www/server/mysql/bin/mariadb",
            shutil.which("mysql"),
            shutil.which("mariadb"),
        ):
            if cand and os.path.isfile(cand):
                mysql_bin = cand
                break
        require(mysql_bin is not None, "未找到本机 mysql/mariadb 客户端程序")

        cnf_path = os.path.join(str(temp_dir), ".my_" + secrets.token_hex(8) + ".cnf")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(cnf_path, flags, 0o600)
        try:
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            cnf_text = (
                "[client]\n"
                + "host=" + self._cnf_quote(connect_host) + "\n"
                + "port=" + str(port) + "\n"
                + "user=" + self._cnf_quote(user) + "\n"
                + "password=" + self._cnf_quote(password) + "\n"
                + "default-character-set=utf8mb4\n"
            )
            os.write(fd, cnf_text.encode("utf-8"))
        finally:
            os.close(fd)

        try:
            cmd = [
                mysql_bin,
                "--defaults-extra-file=" + cnf_path,
                "--binary-mode",
                "--local-infile=0",
                "--default-character-set=utf8mb4",
                db_name,
            ]
            with open(str(sql_path), "rb") as sql_fh:
                proc = subprocess.run(
                    cmd,
                    stdin=sql_fh,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    shell=False,
                    timeout=timeout,
                )
            if proc.returncode != 0:
                err_txt = (proc.stderr or b"").decode("utf-8", errors="ignore").lower()
                if "utf8mb4_0900_ai_ci" in err_txt or "unknown collation" in err_txt:
                    raise SqlImportInterrupted("SQL 包含目标 MySQL 版本不支持的排序规则（如 utf8mb4_0900_ai_ci），请兼容导出后重试")
                if "access denied" in err_txt and "at line" not in err_txt:
                    raise Denied("分站数据库账号认证失败，无法导入 SQL")
                raise SqlImportInterrupted("执行 SQL 导入失败，请检查转储结构与 MySQL 兼容性")
        except subprocess.TimeoutExpired:
            raise SqlImportInterrupted("SQL 导入超时（超过 " + str(timeout) + " 秒）") from None
        except OSError:
            raise Denied("调用本机 MySQL 客户端执行导入失败") from None
        finally:
            try:
                os.unlink(cnf_path)
            except OSError:
                pass


class PanelService(object):
    """Imperative shell orchestrating read-only inspection and idempotent single-host writes."""

    def __init__(
        self,
        store,
        runtime=None,
        wwwroot_dir=DEFAULT_WWWROOT,
        allowed_roots=None,
        proxy_meta_dir=DEFAULT_PROXY_META_DIR,
        fetch=None,
        probe_runtime=None,
        machine_id=None,
        restart_timeout=20.0,
        poll_interval=0.2,
    ):
        self.store = store
        self.uploads = importer.UploadManager(self.store.base / "uploads", clock=self.store.clock)
        self.runtime = runtime if runtime is not None else BaotaRuntime()
        self.wwwroot_dir = _strip_trail(wwwroot_dir)
        self.allowed_roots = tuple(allowed_roots) if allowed_roots is not None else None
        self.proxy_meta_dir = proxy_meta_dir
        self.fetch = fetch
        self.probe_runtime = probe_runtime
        self.machine_seed = machine_id if (isinstance(machine_id, str) and machine_id.strip()) else _machine_seed()
        self.restart_timeout = float(restart_timeout)
        self.poll_interval = float(poll_interval)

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
            if item:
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
            templates_read, templates_with_index = [], []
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

    def _connect_mysql(self, cfg, autocommit=True):
        db_name = str(cfg.get("database") or "").strip()
        user = str(cfg.get("user") or "").strip()
        password = str(cfg.get("password") or "")
        host = str(cfg.get("host") or "127.0.0.1").strip() or "127.0.0.1"
        if not db_name:
            return "bad", None, "数据库名称为空"
        if not reconcile.is_local_host(host):
            return "bad", None, "拒绝连接非本机数据库地址"
        try:
            port = int(cfg.get("port") or DEFAULT_MYSQL_PORT)
            if not (1 <= port <= 65535):
                return "bad", None, "数据库端口无效"
        except (TypeError, ValueError):
            return "bad", None, "数据库端口配置无效"
        connect_fn = self.runtime.mysql_connect()
        if connect_fn is None:
            return "unknown", None, "缺少 pymysql 模块，无法核对数据库"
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
            return "ok", conn, None
        except Exception as exc:
            st, reason = _classify_mysql_err(exc, db_name)
            return st, None, reason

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
            for obj in (cur, conn):
                if obj is not None:
                    try:
                        obj.close()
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
                        sm, mysql_valid = {}, False
                else:
                    sm, mysql_valid = {}, False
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
        st, conn, err = self._connect_mysql(sub_mysql, autocommit=True)
        if st != "ok" or conn is None:
            return {"state": st, "error": err}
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

            cur.execute("SELECT `key`, `value` FROM `settings` WHERE `key` = 'system'")
            srows = _rows_as_dicts(cur, cur.fetchall(), ("key", "value"))
        except Exception as exc:
            est, reason = _classify_mysql_err(exc, db_name)
            return {"state": est, "error": reason}
        finally:
            for obj in (cur, conn):
                if obj is not None:
                    try:
                        obj.close()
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

        extra_urls = [
            str(sys_cfg.get(k) or "").strip()
            for k in ("front_url", "mobile_url", "admin_url")
            if str(sys_cfg.get(k) or "").strip()
        ]
        return {
            "state": "ok",
            "empty": False,
            "admin_count": admin_count,
            "base_url": str(sys_cfg.get("base_url") or "").strip(),
            "extra_urls": extra_urls,
            "template": str(sys_cfg.get("template_name") or "").strip() or "default",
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
        else:
            res = probe_startup(port, fetch=self.fetch)
        return bool(res[0]) and res[1] == "ready", res[1]

    def _collect_candidates(self, path, port, snap, roots_real):
        candidates, evidence, seen = [], [], set()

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
        snap = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir)
        roots_real = self._allowed_roots_real(snap)
        candidates, evidence = self._collect_candidates(path, port, snap, roots_real)

        instances = []
        for meta in candidates:
            running, _ = self._probe_runtime_state(meta["port"], meta["panel_go"])
            meta["running"] = running
            main_db = self._query_main_websites(meta["mysql"])
            sub_dbs, dir_infos = {}, {}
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
        snap = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir)
        if self.writable:
            require(
                snap["sites_state"] == "ok" and snap["domains_state"] == "ok" and snap["databases_state"] == "ok",
                "宝塔站点或数据库列表不可读，已拒绝建站写入",
            )
        hosts, dbs, accounts, roots = set(), set(), set(), set()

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

    def preview_plan(self, data):
        if "site" in data:
            disc = self.discover(data.get("path"), data.get("port"))
            inst = next((x for x in disc["instances"] if x["id"] == data.get("uid")), None)
            require(inst is not None, "请先核验本机实例")
            if self.writable:
                require(inst["running"], "实例没有运行")
            site = next((s for s in inst["sites"] if s["id"] == data["site"]), None)
            require(site is not None, "站点不存在")
            res = {"rows": [reconcile.repair_plan(site, inst["port"])]}
            if not self.writable:
                res["notice"] = "仅预览 · 不修改反代"
            return res

        inv = self.inventory(data.get("path"), data.get("port"))
        rows = reconcile.preview(data.get("items"), inv)
        if self.writable:
            disc = self.discover()
            inst = next((x for x in disc["instances"] if x["id"] == data.get("uid")), None)
            require(inst is not None, "请先核验本机实例")
            require(inst["running"], "实例没有运行")
        res = {"rows": rows}
        if not self.writable:
            res["notice"] = "仅核对本批与已发现的登记 · 全机占用未核实"
        return res

    def _resolve_instance_ctx(self, uid):
        snap = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir)
        roots_real = self._allowed_roots_real(snap)
        candidates, _ = self._collect_candidates(None, None, snap, roots_real)
        meta = next((c for c in candidates if c["id"] == uid), None)
        require(meta is not None, "所选实例不再可用")
        running, _ = self._probe_runtime_state(meta["port"], meta["panel_go"])
        meta["running"] = running
        return meta, snap, roots_real

    def _check_blank_dir(self, phys_dir, clean_new_stubs=False):
        with os.scandir(phys_dir) as entries_it:
            for entry in entries_it:
                if entry.name in _BENIGN_NEW_ENTRIES:
                    continue
                if clean_new_stubs and entry.name.lower() in _BOILERPLATE_STUBS and entry.is_file(follow_symlinks=False):
                    os.unlink(entry.path)
                    continue
                raise Denied("网站目录已有文件，请先核对：" + entry.name)

    def _ensure_single_prepared(self, uid, meta, row):
        """Level-triggered idempotent convergence for one prepared subsite."""
        domain = row["domain"]
        db_name = identifier(row["db"])
        dir_name = folder(row["dir"])
        hosts = list(row["hosts"])
        scheme = row["scheme"]
        phys_root = self._physical_root(dir_name)
        remark = reconcile.normalize(domain)["remark"]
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

        if not os.path.lexists(phys_root):
            os.makedirs(phys_root, mode=0o755)
            if os.name == "posix" and pwd is not None and grp is not None:
                try:
                    os.chown(phys_root, pwd.getpwnam("www").pw_uid, grp.getgrnam("www").gr_gid)
                except (KeyError, OSError):
                    pass
        st = os.lstat(phys_root)
        require(not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode), "网站目录状态异常")

        snap = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir)
        require(snap["databases_state"] == "ok", "宝塔数据库表不可读")
        db_match = next(
            (d for d in snap["databases"] if str(d.get("name") or "").strip().lower() == db_name.lower()),
            None,
        )
        if db_match is None:
            require(not pending.get("db_created"), "已建数据库缺失，请核对资源")
            pwd_val = generate_password()
            self.runtime.add_database(db_name, pwd_val, remark)
            snap = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir)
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
            ordered = ([dir_name] + [h for h in hosts if h != dir_name]) if dir_name in hosts else list(hosts)
            self._check_blank_dir(phys_root)
            self.runtime.create_proxy(ordered, "http://127.0.0.1:" + str(meta["port"]), domain, remark)
            self._check_blank_dir(phys_root, clean_new_stubs=True)
            snap = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir)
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
        if not pending.get("proxy_id"):
            self._check_blank_dir(phys_root, clean_new_stubs=True)
        pending["proxy_id"] = proxy["id"]
        self.store.upsert_pending(pending)

        self.store.audit("prepare", uid, pending["id"], "pending", domain=domain,
                         detail="空库 " + db_name + " · 目录与反代")
        return {"id": pending["id"], "domain": domain, "proxy_id": proxy["id"]}

    def apply(self, data):
        require(self.writable, "当前环境不支持写入操作")
        require(data.get("confirmed") is True, "请先确认当前操作")
        uid = data.get("uid")
        require(isinstance(uid, str) and bool(uid.strip()), "实例标识无效")

        with self.store.lock(uid):
            meta, _, _ = self._resolve_instance_ctx(uid)
            require(meta["running"], "实例没有运行")
            if data.get("kind") == "repair" or data.get("site") is not None:
                sid = number(data.get("site"), 2, 2**32 - 1)
                return [self._repair_proxy_locked(uid, meta, sid)]

            rows = data.get("rows")
            require(isinstance(rows, list) and bool(rows), "建站清单无效")
            batch_domains = [r.get("domain") for r in rows if isinstance(r, dict) and r.get("domain")]
            inv = self.inventory(exclude_pending_uid=uid, exclude_domains=batch_domains)
            items = [
                {"url": r["domain"], "scheme": r["scheme"], "db": r["db"], "dir": r["dir"], "hosts": r["hosts"]}
                for r in rows
            ]
            rechecked = reconcile.preview(items, inv)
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
            return results

    def _repair_proxy_locked(self, uid, meta, sid):
        disc = self.discover()
        inst = next((x for x in disc["instances"] if x["id"] == uid), None)
        site = next((s for s in (inst["sites"] if inst else ()) if s["id"] == sid), None)
        require(site is not None, "站点不存在")
        row = reconcile.repair_plan(site, meta["port"])

        snap_before = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir)
        before_ids = {p["id"] for p in snap_before["proxies"]}
        hosts = list(row["hosts"])
        leaf = os.path.basename(_strip_trail(row["root"]))
        if leaf in hosts:
            hosts = [leaf] + [h for h in hosts if h != leaf]

        self.runtime.create_proxy(
            hosts,
            "http://127.0.0.1:" + str(meta["port"]),
            row["domain"],
            reconcile.normalize(row["domain"])["remark"],
        )
        snap_after = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir)
        target_set = {reconcile.canon_host(h) for h in row["hosts"]}
        created = [
            p for p in snap_after["proxies"]
            if p["id"] not in before_ids and ({reconcile.canon_host(d) for d in (p.get("domains") or [])} & target_set)
        ]
        require(len(created) == 1, "补建反代后未能唯一锁定新反代项目")
        proxy = created[0]
        self.store.audit("repair", uid, sid, "repaired", domain=row["domain"],
                         detail="恢复 :" + str(meta["port"]) + " 宝塔原生反代")
        return {"id": sid, "proxy_id": proxy["id"], "domain": row["domain"]}

    def recheck(self, uid, sid):
        require(self.writable, "当前环境不支持写入操作")
        with self.store.lock(uid):
            pending = self.store.find_pending(uid, sid)
            require(pending is not None, "待导入站点不存在")
            pending["failed"] = False
            self.store.upsert_pending(pending)

    def _assert_empty_waiting_slot(self, uid, sid):
        require(self.writable, "当前环境不支持写入操作")
        sid = number(sid, 2, 2**32 - 1)
        pending = self.store.find_pending(uid, sid)
        require(pending is not None, "仅允许对新建待导入分站执行导入")
        meta, _, _ = self._resolve_instance_ctx(uid)
        disc = self.discover()
        inst = next((x for x in disc["instances"] if x["id"] == uid), None)
        require(inst is not None, "实例状态不可用")
        for active in inst["sites"]:
            if not active.get("stage"):
                require(
                    active["db"].casefold() != pending["db"].casefold()
                    and reconcile.norm_path_key(active["root"]) != reconcile.norm_path_key(pending["root"]),
                    "主库已登记该数据库或目录，禁止导入",
                )
        site = next((s for s in inst["sites"] if s["id"] == sid), None)
        require(
            site is not None and site.get("stage") == "waiting" and not site.get("stale"),
            "仅允许对处于待导入（waiting）状态的空分站执行导入",
        )

        sub_pwd = self.runtime.get_db_password(pending["db"])
        require(bool(sub_pwd), "无法读取新建分站数据库凭据")
        sub_mysql = {
            "database": pending["db"],
            "user": pending["db"],
            "password": sub_pwd,
            "host": meta["mysql"].get("host") or "127.0.0.1",
            "port": meta["mysql"].get("port") or DEFAULT_MYSQL_PORT,
        }
        sub_check = self._query_subsite_readonly(sub_mysql)
        require(
            sub_check.get("state") == "ok" and sub_check.get("empty") is True,
            "分站数据库非空，出于保护策略已拒绝覆盖",
        )

        phys_root = self._physical_root(pending["dir"])
        require(os.path.isdir(phys_root) and not os.path.islink(phys_root), "网站目录状态异常")
        self._check_blank_dir(phys_root)

        target_url = pending["scheme"] + "://" + pending["domain"]
        return meta, pending, sub_mysql, phys_root, target_url

    def _prepare_session_artifacts(self, sess_dir, sess_meta, pending):
        slots = sess_meta.get("slots") or {}
        require("archive" in slots, "缺少网站程序压缩包")
        for slot_name, s_info in slots.items():
            require(s_info.get("done") is True, "上传分片尚未完成：" + slot_name)
            bpath = sess_dir / (slot_name + ".bin")
            require(
                bpath.is_file() and not bpath.is_symlink() and os.path.getsize(str(bpath)) == int(s_info.get("size") or 0),
                "上传文件不完整：" + slot_name,
            )

        arc_path = sess_dir / "archive.bin"
        has_ext_sql = "sql" in slots
        arc_report = importer.inspect_archive(
            arc_path,
            has_external_sql=has_ext_sql,
            orig_name=slots["archive"]["name"],
        )
        prepared_sql = sess_dir / "prepared.sql"
        if has_ext_sql:
            importer.materialize_sql_file(sess_dir / "sql.bin", slots["sql"]["name"], prepared_sql)
        else:
            importer.extract_embedded_sql(arc_path, arc_report["kind"], arc_report["embedded_sql_raw"], prepared_sql)

        sql_report = importer.inspect_sql_file(prepared_sql, pending["db"])
        active_tpl = sql_report.get("active_template") or ""
        if active_tpl and active_tpl not in set(arc_report["templates"]):
            raise Denied("SQL 启用模板 template/" + active_tpl + " 不在程序压缩包内，请核对文件配对")
        return arc_path, prepared_sql, arc_report, sql_report

    def import_init(self, data):
        uid = data.get("uid")
        sid = number(data.get("site"), 2, 2**32 - 1)
        self._assert_empty_waiting_slot(uid, sid)
        return self.uploads.create_session(uid, sid, data.get("files"))

    def import_chunk(self, data, chunk_bytes):
        require(self.writable, "当前环境不支持写入操作")
        uid = data.get("uid")
        sid = number(data.get("site"), 2, 2**32 - 1)
        return self.uploads.append_chunk(uid, sid, data.get("upload_id"), data.get("slot"), data.get("offset"), chunk_bytes)

    def import_cancel(self, data):
        require(self.writable, "当前环境不支持写入操作")
        uid = data.get("uid")
        sid = number(data.get("site"), 2, 2**32 - 1)
        return self.uploads.remove_session(uid, sid, data.get("upload_id"))

    def import_preflight(self, data):
        uid = data.get("uid")
        sid = number(data.get("site"), 2, 2**32 - 1)
        upload_id = data.get("upload_id")
        _, pending, _, _, target_url = self._assert_empty_waiting_slot(uid, sid)
        with self.uploads._guard:
            sess_dir, sess_meta = self.uploads.load_session(uid, sid, upload_id)
            _, _, arc_report, sql_report = self._prepare_session_artifacts(sess_dir, sess_meta, pending)
            report = {
                "upload_id": upload_id,
                "mode": arc_report["mode"],
                "archive_kind": arc_report["kind"],
                "strip_prefix": arc_report["strip_prefix"],
                "strip_parts": arc_report["strip_parts"],
                "file_count": arc_report["file_count"],
                "extracted_bytes": arc_report["extracted_bytes"],
                "filtered": arc_report["filtered"],
                "templates": arc_report["templates"],
                "embedded_sql": arc_report["embedded_sql_name"],
                "table_count": sql_report["table_count"],
                "active_template": sql_report["active_template"],
                "source_url": sql_report["source_url"],
                "target_url": target_url,
            }
            sess_meta["preflight"] = report
            self.uploads.save_session(sess_dir, sess_meta)
            return report

    def _rehome_subsite_settings(self, sub_mysql, target_url, valid_templates):
        st, conn, err = self._connect_mysql(sub_mysql, autocommit=False)
        require(st == "ok" and conn is not None, err or "导入后无法连接分站数据库")
        cur = None
        try:
            cur = conn.cursor()
            cur.execute("SHOW TABLES")
            tables = set()
            for item in cur.fetchall() or []:
                val = next(iter(item.values())) if isinstance(item, dict) and item else (item[0] if item else "")
                if val:
                    tables.add(str(val).strip().lower())
            require("settings" in tables and "admins" in tables, "导入的 SQL 缺少 settings/admins 核心表")

            cur.execute("SELECT COUNT(*) AS cnt FROM `admins`")
            adm = cur.fetchone()
            admin_cnt = int((next(iter(adm.values())) if isinstance(adm, dict) else adm[0]) or 0) if adm else 0
            require(admin_cnt > 0, "导入的 SQL 中 admins 表无管理员记录")

            cur.execute("SELECT `key`, `value` FROM `settings` WHERE `key` = 'system'")
            rows = _rows_as_dicts(cur, cur.fetchall(), ("key", "value"))
            raw_sys = str((rows[0].get("value") if rows else "") or "").strip()
            require(bool(raw_sys), "导入的 SQL 缺少 settings.system 系统配置")
            try:
                sys_cfg = json.loads(raw_sys)
            except ValueError:
                raise Denied("导入的 settings.system JSON 格式无效") from None
            require(isinstance(sys_cfg, dict), "导入的 settings.system 格式无效")

            tpl = str(sys_cfg.get("template_name") or "").strip() or "default"
            require(tpl in set(valid_templates or ()), "库内启用模板 template/" + tpl + " 不存在于程序压缩包内")

            old_base = str(sys_cfg.get("base_url") or "").strip()
            old_parsed = reconcile.parse_base_url(old_base)
            old_host = old_parsed["host"] if old_parsed.get("ok") else ""
            if not old_host and old_base:
                try:
                    u_old = urlsplit(old_base if "://" in old_base else "http://" + old_base)
                    old_host = (u_old.hostname or "").strip().lower()
                except ValueError:
                    old_host = ""

            sys_cfg["base_url"] = target_url
            for key in ("front_url", "mobile_url", "admin_url"):
                extra_val = str(sys_cfg.get(key) or "").strip()
                if not extra_val:
                    continue
                try:
                    u_ex = urlsplit(extra_val if "://" in extra_val else "http://" + extra_val)
                    ex_host = (u_ex.hostname or "").strip().lower()
                except ValueError:
                    ex_host = ""
                if ex_host and (reconcile.is_local_host(ex_host) or (old_host and ex_host == old_host)):
                    sys_cfg[key] = ""

            updated_json = json.dumps(sys_cfg, ensure_ascii=False, separators=(",", ":"))
            cur.execute("UPDATE `settings` SET `value` = %s WHERE `key` = 'system'", (updated_json,))
            conn.commit()
        except Denied:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise Denied("自动对齐新站域名设置失败") from None
        finally:
            for obj in (cur, conn):
                if obj is not None:
                    try:
                        obj.close()
                    except Exception:
                        pass

        readback = self._query_subsite_readonly(sub_mysql)
        require(
            readback.get("state") == "ok" and not readback.get("empty") and readback.get("base_url") == target_url,
            "域名对齐后回读核验未通过",
        )
        return tpl, old_base

    def _rollback_import_sql(self, sub_mysql):
        st, conn, _ = self._connect_mysql(sub_mysql, autocommit=False)
        if st != "ok" or conn is None:
            return False
        cur = None
        try:
            cur = conn.cursor()
            cur.execute("SHOW FULL TABLES")
            rows = cur.fetchall() or []
            views, tables = [], []
            for row in rows:
                if isinstance(row, dict):
                    vals = list(row.values())
                else:
                    vals = list(row)
                if not vals:
                    continue
                tname = str(vals[0] or "").strip()
                ttype = str(vals[1] or "").upper() if len(vals) > 1 else ""
                if not tname:
                    continue
                quoted = "`" + tname.replace("`", "``") + "`"
                if "VIEW" in ttype:
                    views.append(quoted)
                else:
                    tables.append(quoted)
            if views or tables:
                cur.execute("SET FOREIGN_KEY_CHECKS = 0")
                for v in views:
                    cur.execute("DROP VIEW IF EXISTS " + v)
                for t in tables:
                    cur.execute("DROP TABLE IF EXISTS " + t)
                cur.execute("SET FOREIGN_KEY_CHECKS = 1")
                conn.commit()
            cur.execute("SHOW FULL TABLES")
            return not cur.fetchall()
        except Exception:
            return False
        finally:
            for obj in (cur, conn):
                if obj is not None:
                    try:
                        obj.close()
                    except Exception:
                        pass

    def import_commit(self, data):
        require(self.writable, "当前环境不支持写入操作")
        require(data.get("confirmed") is True, "请先确认导入预检信息")
        uid = data.get("uid")
        sid = number(data.get("site"), 2, 2**32 - 1)
        upload_id = data.get("upload_id")

        with self.store.lock(uid + ":site:" + str(sid)):
            try:
                _, pending, sub_mysql, phys_root, target_url = self._assert_empty_waiting_slot(uid, sid)
                with self.uploads._guard:
                    sess_dir, sess_meta = self.uploads.load_session(uid, sid, upload_id)
                    arc_path, prepared_sql, arc_report, _ = self._prepare_session_artifacts(sess_dir, sess_meta, pending)
                sql_bytes = os.path.getsize(str(prepared_sql)) if prepared_sql.is_file() else 0
                require(
                    shutil.disk_usage(phys_root).free >= _required_import_free_bytes(arc_report["extracted_bytes"], sql_bytes),
                    "网站目录可用空间不足，无法解压成品包与导入数据库",
                )

                www_uid_gid = None
                if os.name == "posix" and pwd is not None and grp is not None:
                    try:
                        www_uid_gid = (pwd.getpwnam("www").pw_uid, grp.getgrnam("www").gr_gid)
                    except KeyError:
                        www_uid_gid = None

                stage_dir = Path(phys_root) / (".anqidock_import_" + upload_id[:12])
                try:
                    stage_dir.mkdir(mode=0o700)
                except FileExistsError:
                    raise Denied("暂存目录已存在，请核对后重试") from None
                promoted = []
                sql_imported = False
                try:
                    importer.extract_archive_to_staging(
                        arc_path,
                        arc_report["strip_parts"],
                        stage_dir,
                        orig_name=sess_meta["slots"]["archive"]["name"],
                        chown_uid_gid=www_uid_gid,
                    )
                    self.runtime.import_subsite_sql(sub_mysql, prepared_sql, sess_dir)
                    sql_imported = True
                    tpl, _ = self._rehome_subsite_settings(sub_mysql, target_url, arc_report["templates"])

                    with os.scandir(str(stage_dir)) as stage_entries:
                        stage_list = list(stage_entries)
                    for entry in stage_list:
                        if entry.name in _BENIGN_NEW_ENTRIES:
                            continue
                        dst = os.path.join(phys_root, entry.name)
                        if os.path.lexists(dst):
                            raise Denied("目标站点目录存在意外冲突条目：" + entry.name)
                        os.replace(entry.path, dst)
                        promoted.append(dst)
                    os.rmdir(str(stage_dir))
                except Exception as exc:
                    sql_touched = bool(sql_imported or isinstance(exc, SqlImportInterrupted))
                    live_mutated = bool(promoted or sql_touched)
                    restored = True
                    for path in [stage_dir] + promoted:
                        try:
                            importer._rmtree_safe(path)
                            if os.path.lexists(path):
                                restored = False
                        except OSError:
                            restored = False
                    if sql_touched and not self._rollback_import_sql(sub_mysql):
                        restored = False
                    reason = str(exc) if isinstance(exc, Denied) else "导入未完成"
                    if not restored:
                        self.store.audit("import", uid, sid, "rollback_failed", domain=pending["domain"])
                        raise Denied(reason + "。回退未确认完成，请核对分站数据库和网站目录") from None
                    if not live_mutated:
                        self.store.audit("import", uid, sid, "failed", domain=pending["domain"], detail="导入未完成，未写入分站数据")
                        if isinstance(exc, Denied):
                            raise
                        raise Denied("解压成品包未完成，未写入分站数据，可重新导入") from None
                    self.store.audit("import", uid, sid, "rolled_back", domain=pending["domain"])
                    raise Denied(reason + "。已回退，可重新导入") from None

                latest = self.store.find_pending(uid, sid)
                if latest and latest.get("failed"):
                    latest["failed"] = False
                    self.store.upsert_pending(latest)
                self.store.audit(
                    "import", uid, sid, "imported",
                    domain=pending["domain"],
                    detail="已导入成品包与数据库 · 模板 " + tpl,
                )
                return {"id": sid, "domain": pending["domain"], "template": tpl, "target_url": target_url}
            finally:
                try:
                    self.uploads.remove_session(uid, sid, upload_id)
                except Exception:
                    pass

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
            for obj in (cur, conn):
                if obj is not None:
                    try:
                        obj.close()
                    except Exception:
                        pass

    def _delete_website_row(self, meta, website_id):
        wid = int(website_id)
        require(wid > 1, "默认主站记录受保护，禁止移除")
        st, conn, _ = self._connect_mysql(meta["mysql"], autocommit=False)
        require(st == "ok" and conn is not None, "无法连接主库，移除登记失败")
        cur = None
        try:
            cur = conn.cursor()
            cur.execute("DELETE FROM websites WHERE id = %s AND id > 1", (wid,))
            cur.execute("SELECT id FROM websites WHERE id = %s", (wid,))
            require(cur.fetchone() is None, "移除后主库登记仍存在")
            conn.commit()
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            if isinstance(exc, Denied):
                raise
            raise Denied("从主库移除登记失败") from None
        finally:
            for obj in (cur, conn):
                if obj is not None:
                    try:
                        obj.close()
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
                self.store.audit("cleanup", uid, sid, "cleaned", domain=str(pending.get("domain") or ""), detail="已清理失效待办记录")
                return {"id": sid, "kind": "pending"}

            meta, _, _ = self._resolve_instance_ctx(uid)
            w_site = next((s for s in inst.get("sites") or [] if not s.get("stage") and int(s["id"]) == sid), None)
            require(w_site is not None, "未找到该站点记录，可能已被移除")
            require(w_site.get("stale") is True, "该站点在宝塔面板中仍有关联网站或数据库，无法直接移除主库记录")
            self._delete_website_row(meta, sid)
            label = next(
                (x for x in (w_site.get("domain"), w_site.get("name"), w_site.get("remark"), w_site.get("db"))
                 if isinstance(x, str) and re.fullmatch(r"[a-zA-Z0-9._-]{1,253}", x)),
                "",
            )
            self.store.audit("cleanup", uid, sid, "cleaned", domain=label, detail="已从主库移除残留登记")
            return {"id": sid, "kind": "website"}

    def _assert_deletable_site_dir(self, raw_root, meta):
        path_str = _strip_trail(raw_root)
        wwwroot_base = _strip_trail(self.wwwroot_dir)
        require(
            bool(path_str) and bool(wwwroot_base) and ".." not in Path(path_str).parts,
            "站点目录路径无效，拒绝自动删除",
        )
        parent_str = _strip_trail(os.path.dirname(path_str))
        leaf = os.path.basename(path_str)
        require(
            reconcile.norm_path_key(parent_str) == reconcile.norm_path_key(wwwroot_base),
            "站点目录不在受控 /www/wwwroot 一级子目录内，拒绝自动删除",
        )
        require(
            leaf not in ("", ".", "..") and "/" not in leaf and "\\" not in leaf and "\x00" not in leaf,
            "站点目录名称无效，拒绝自动删除",
        )
        require(
            reconcile.norm_path_key(path_str) != reconcile.norm_path_key(meta.get("path") or ""),
            "禁止删除 Go 宿主程序目录",
        )
        if os.path.lexists(path_str):
            st = os.lstat(path_str)
            require(
                not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode) and not os.path.ismount(path_str),
                "站点目录为软链或挂载点，拒绝自动删除",
            )
            if os.name != "nt" or os.path.exists(wwwroot_base):
                real_dir = os.path.realpath(path_str)
                real_www = os.path.realpath(wwwroot_base)
                require(
                    _within_root(real_dir, real_www, allow_equal=False)
                    and os.path.normcase(os.path.dirname(real_dir)) == os.path.normcase(real_www),
                    "站点真实目录超出 /www/wwwroot 一级子目录，拒绝自动删除",
                )
                if meta.get("path") and os.path.exists(meta["path"]):
                    require(
                        os.path.normcase(real_dir) != os.path.normcase(os.path.realpath(meta["path"])),
                        "禁止删除 Go 宿主程序目录",
                    )
        return path_str

    def _remove_site_dir_safe(self, raw_root, meta):
        path_str = self._assert_deletable_site_dir(raw_root, meta)
        if not os.path.lexists(path_str):
            return
        user_ini = os.path.join(path_str, ".user.ini")
        if os.name == "posix" and os.path.lexists(user_ini) and not os.path.islink(user_ini):
            chattr_bin = "/usr/bin/chattr" if os.path.isfile("/usr/bin/chattr") else shutil.which("chattr")
            if chattr_bin:
                try:
                    subprocess.run(
                        [chattr_bin, "-i", user_ini],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        shell=False,
                        timeout=5,
                    )
                except Exception:
                    pass
        importer._rmtree_safe(path_str)
        require(not os.path.lexists(path_str), "站点目录未能完全清理")

    def delete_site(self, data):
        """Delete either a pending subsite (0ms Go impact) or an active subsite with 4-way teardown."""
        require(self.writable, "当前环境不支持写入操作")
        require(data.get("confirmed") is True, "请先确认删除操作")
        uid = data.get("uid")
        require(isinstance(uid, str) and bool(uid.strip()), "实例标识无效")
        sid = number(data.get("site"), 2, 2**32 - 1)

        with self.store.lock(uid):
            with self.store.lock(uid + ":site:" + str(sid)):
                meta, snap, _ = self._resolve_instance_ctx(uid)
                require(
                    snap["sites_state"] == "ok" and snap["domains_state"] == "ok" and snap["databases_state"] == "ok",
                    "宝塔站点或数据库表不可读，已拒绝删除",
                )
                disc = self.discover()
                inst = next((x for x in disc.get("instances") or [] if x["id"] == uid), None)
                require(inst is not None and inst.get("db_status") == "ok", "主库状态不可核实，已拒绝删除")
                pending = self.store.find_pending(uid, sid)

                if pending is not None:
                    p_site = next((s for s in inst["sites"] if s.get("stage") and int(s["id"]) == sid), None)
                    require(p_site is not None, "待上线分站状态已变化，请刷新后重试")
                    db_name = str(pending.get("db") or "").strip()
                    require(
                        bool(db_name) and db_name.lower() != str(meta.get("main_db") or "").strip().lower(),
                        "禁止删除主数据库",
                    )
                    phys_root = self._assert_deletable_site_dir(self._physical_root(pending["dir"]), meta)
                    phys_key = reconcile.norm_path_key(phys_root)
                    domain = str(pending.get("domain") or "")
                    remark = pending.get("remark") or reconcile.normalize(domain)["remark"]
                    tags = (remark, domain, "AnqiDock:" + domain)

                    for active in inst["sites"]:
                        if not active.get("stage"):
                            require(
                                str(active.get("db") or "").strip().lower() != db_name.lower()
                                and reconcile.norm_path_key(active.get("root") or "") != phys_key,
                                "主库已登记该数据库或目录，禁止撤销删除",
                            )
                    for other_p in self.store.pending_for():
                        if other_p.get("uid") == uid and int(other_p.get("id", 0)) == sid:
                            continue
                        other_root = self._physical_root(other_p["dir"]) if other_p.get("dir") else ""
                        require(
                            str(other_p.get("db") or "").strip().lower() != db_name.lower()
                            and reconcile.norm_path_key(other_root) != phys_key,
                            "存在共用同一数据库或目录的待办记录，禁止删除",
                        )

                    proxy_row = None
                    if pending.get("proxy_id") is not None:
                        cand = next((p for p in snap["proxies"] if p["id"] == pending.get("proxy_id")), None)
                        if cand is not None:
                            target_hosts = {reconcile.canon_host(h) for h in (pending.get("hosts") or [])}
                            cand_hosts = {reconcile.canon_host(h) for h in (cand.get("domains") or [])}
                            require(bool(cand_hosts & target_hosts) or cand.get("ps") in tags, "反代归属校验未通过，禁止删除")
                            proxy_row = cand
                    else:
                        target_hosts = {reconcile.canon_host(h) for h in (pending.get("hosts") or [])}
                        p_hits = [
                            p for p in snap["proxies"]
                            if {reconcile.canon_host(h) for h in (p.get("domains") or [])} & target_hosts
                        ]
                        require(len(p_hits) <= 1, "域名命中多个反代项目，禁止删除")
                        if p_hits:
                            require(p_hits[0].get("ps") in tags, "反代归属校验未通过，禁止删除")
                            proxy_row = p_hits[0]

                    for other in list(snap["other_sites"]) + list(snap["go_projects"]):
                        require(
                            reconcile.norm_path_key(other.get("path") or "") != phys_key,
                            "站点目录被其他面板项目占用，禁止删除",
                        )
                    for op_site in snap["proxies"]:
                        if proxy_row is not None and op_site["id"] == proxy_row["id"]:
                            continue
                        require(
                            reconcile.norm_path_key(op_site.get("path") or "") != phys_key,
                            "站点目录被其他反代项目占用，禁止删除",
                        )
                    if proxy_row is not None:
                        for active in inst["sites"]:
                            if not active.get("stage"):
                                require(active.get("proxy_id") != proxy_row["id"], "该反代已被在线分站占用，禁止删除")

                    db_matches = [
                        d for d in snap["databases"]
                        if str(d.get("name") or "").strip().lower() == db_name.lower()
                    ]
                    require(len(db_matches) <= 1, "数据库名称存在多条重复登记，禁止删除")
                    db_row = None
                    if db_matches:
                        cand_db = db_matches[0]
                        require(pending.get("db_id") in (None, cand_db.get("id")), "数据库编号已变化，请刷新后核对")
                        require(
                            bool(pending.get("db_created")) or cand_db.get("ps") in tags,
                            "数据库归属校验未通过，禁止删除",
                        )
                        db_user = str(cand_db.get("username") or "").strip().lower()
                        if db_user:
                            user_hits = [
                                d for d in snap["databases"]
                                if str(d.get("username") or "").strip().lower() == db_user
                            ]
                            require(len(user_hits) <= 1, "数据库账号被多库共用，为防连坐禁止删除")
                        db_row = cand_db

                    self.uploads.purge_site_sessions(uid, sid)
                    if proxy_row is not None:
                        self.runtime.delete_proxy(proxy_row["id"], proxy_row["name"])
                    if db_row is not None:
                        self.runtime.delete_database(db_row["id"], db_row["name"])
                    self._remove_site_dir_safe(phys_root, meta)

                    snap_after = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir)
                    if proxy_row is not None:
                        require(
                            not any(p["id"] == proxy_row["id"] for p in snap_after["proxies"]),
                            "删除宝塔反代未生效，请核对面板站点状态",
                        )
                    require(
                        not any(str(d.get("name") or "").strip().lower() == db_name.lower() for d in snap_after["databases"]),
                        "删除宝塔数据库未生效，请核对面板数据库状态",
                    )
                    require(not os.path.lexists(phys_root), "站点目录仍存在，请核对文件权限")

                    self.store.remove_pending(uid, sid)
                    self.store.audit(
                        "delete", uid, sid, "deleted",
                        domain=domain,
                        detail="已撤销待上线分站及反代、数据库与目录",
                    )
                    return {"id": sid, "kind": "pending", "domain": domain}

                w_site = next((s for s in inst["sites"] if not s.get("stage") and int(s["id"]) == sid), None)
                require(w_site is not None, "未找到该分站记录，可能已被移除")
                require(not w_site.get("stale"), "该站点在宝塔已无登记，请使用“移除记录”清理主库残留")
                require(not w_site.get("host_only") and int(w_site["id"]) > 1, "默认主站受保护，禁止删除")
                require("unknown" not in (w_site.get("checks") or []), "站点存在未核实状态，出于安全策略禁止自动全量删除")
                require(not w_site.get("shared_db_user"), "该分站与其他站点共用数据库账号，为防连坐禁止自动删库")
                require(not w_site.get("protected"), "该分站命中共享资源或路径保护策略，禁止自动全量删除")
                require(bool(meta.get("running")), "Go 实例当前未运行，请先恢复实例运行后再执行全量删除")
                require(
                    meta.get("panel_go") is not None and bool(meta["panel_go"].get("panel_name")),
                    "实例未在宝塔 Go 项目中登记，无法在删除后自动刷新实例",
                )

                expected = str(w_site.get("domain") or w_site.get("name") or w_site.get("db") or "").strip()
                typed = str(data.get("confirm_text") or "").strip()
                require(bool(expected) and typed.lower() == expected.lower(), "输入的确认域名或标识不匹配")

                db_name = str(w_site.get("db") or "").strip()
                require(
                    bool(db_name) and db_name.lower() != str(meta.get("main_db") or "").strip().lower(),
                    "禁止删除主数据库",
                )
                phys_root = self._assert_deletable_site_dir(w_site.get("root") or "", meta)
                phys_key = reconcile.norm_path_key(phys_root)

                for other in inst["sites"]:
                    if int(other["id"]) == sid:
                        continue
                    require(
                        str(other.get("db") or "").strip().lower() != db_name.lower()
                        and reconcile.norm_path_key(other.get("root") or "") != phys_key,
                        "数据库或站点目录与其他站点冲突，禁止全量删除",
                    )
                    if w_site.get("proxy_id") is not None:
                        require(other.get("proxy_id") != w_site.get("proxy_id"), "反代项目被其他站点共用，禁止删除")
                for other_p in self.store.pending_for():
                    other_root = self._physical_root(other_p["dir"]) if other_p.get("dir") else ""
                    require(
                        str(other_p.get("db") or "").strip().lower() != db_name.lower()
                        and reconcile.norm_path_key(other_root) != phys_key,
                        "数据库或站点目录正被待办分站引用，禁止全量删除",
                    )
                for other in list(snap["other_sites"]) + list(snap["go_projects"]):
                    require(
                        reconcile.norm_path_key(other.get("path") or "") != phys_key,
                        "站点目录被其他面板项目占用，禁止全量删除",
                    )
                for op_site in snap["proxies"]:
                    if w_site.get("proxy_id") is not None and op_site["id"] == w_site.get("proxy_id"):
                        continue
                    require(
                        reconcile.norm_path_key(op_site.get("path") or "") != phys_key,
                        "站点目录被其他反代项目占用，禁止全量删除",
                    )

                db_matches = [
                    d for d in snap["databases"]
                    if str(d.get("name") or "").strip().lower() == db_name.lower()
                ]
                require(len(db_matches) == 1, "未能在宝塔数据库列表唯一匹配该分站数据库，请人工核对")
                db_row = db_matches[0]
                db_user = str(db_row.get("username") or "").strip().lower()
                if db_user:
                    user_hits = [
                        d for d in snap["databases"]
                        if str(d.get("username") or "").strip().lower() == db_user
                    ]
                    require(len(user_hits) <= 1, "宝塔中存在共用同一账号的数据库，禁止自动删库")

                proxy_row = None
                if w_site.get("proxy_id") is not None:
                    proxy_row = next((p for p in snap["proxies"] if p["id"] == w_site.get("proxy_id")), None)
                    require(proxy_row is not None, "关联反代状态已变化，请刷新后重试")

                label = next(
                    (x for x in (w_site.get("domain"), w_site.get("name"), w_site.get("remark"), db_name)
                     if isinstance(x, str) and re.fullmatch(r"[a-zA-Z0-9._-]{1,253}", x)),
                    "",
                )
                if proxy_row is not None:
                    self.runtime.delete_proxy(proxy_row["id"], proxy_row["name"])
                    snap_proxy = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir)
                    require(
                        not any(p["id"] == proxy_row["id"] for p in snap_proxy["proxies"]),
                        "删除宝塔反代未生效，已中止后续主库与删库操作",
                    )

                self._delete_website_row(meta, sid)

                issues = []
                try:
                    self._restart_and_wait(meta)
                except Exception:
                    issues.append("实例重启未确认就绪")
                try:
                    self.runtime.delete_database(db_row["id"], db_row["name"])
                except Exception:
                    issues.append("数据库删除未完成")
                try:
                    self._remove_site_dir_safe(phys_root, meta)
                except Exception:
                    issues.append("站点目录清理未完成")

                snap_after = self.runtime.read_panel_snapshot(proxy_meta_dir=self.proxy_meta_dir)
                if proxy_row is not None and any(p["id"] == proxy_row["id"] for p in snap_after["proxies"]):
                    issues.append("宝塔反代仍存在")
                if any(str(d.get("name") or "").strip().lower() == db_name.lower() for d in snap_after["databases"]):
                    issues.append("宝塔数据库登记仍存在")
                if os.path.lexists(phys_root):
                    issues.append("站点目录仍存在")

                if issues:
                    self.store.audit("delete", uid, sid, "delete_partial", domain=label)
                    raise Denied("主库登记已移除，但以下收尾项待核对：" + "、".join(dict.fromkeys(issues)))

                self.store.audit(
                    "delete", uid, sid, "deleted",
                    domain=label,
                    detail="已彻底删除分站反代、数据库 " + db_name + " 与站点目录",
                )
                return {"id": sid, "kind": "website", "domain": label}

    def _restart_and_wait(self, meta):
        panel_go = meta.get("panel_go")
        require(panel_go is not None and panel_go.get("panel_name"), "实例未在宝塔 Go 项目中登记，无法自动重启")
        self.runtime.restart_go(panel_go["panel_name"])
        deadline = time.monotonic() + self.restart_timeout
        while True:
            running, phase = self._probe_runtime_state(meta["port"], panel_go)
            if phase == "failed":
                raise Denied("实例重启后状态异常 (/__startup failed)")
            if running and phase == "ready":
                return
            if time.monotonic() >= deadline:
                raise Denied("实例重启等待就绪超时")
            time.sleep(self.poll_interval)

    def activate_sites(self, data):
        require(self.writable, "当前环境不支持写入操作")
        require(data.get("confirmed") is True, "请确认启用清单")
        uid = data.get("uid")
        require(isinstance(uid, str) and bool(uid.strip()), "实例标识无效")
        ids = data.get("ids")
        require(
            type(ids) is list and 1 <= len(ids) <= 100 and all(type(s) is int and s > 1 for s in ids) and len(set(ids)) == len(ids),
            "启用清单无效",
        )

        with self.store.lock(uid):
            meta, snap, _ = self._resolve_instance_ctx(uid)
            require(meta["running"], "实例未运行")
            disc = self.discover()
            inst = next((x for x in disc["instances"] if x["id"] == uid), None)
            require(inst is not None and inst["running"], "实例未就绪")
            by_id = {s["id"]: s for s in inst["sites"]}
            for sid in ids:
                site = by_id.get(sid)
                require(
                    site is not None and site.get("stage") == "ready" and site.get("checks") == ["ok", "ok", "ok", "ok"],
                    "待启用站点内容或核对状态已变化，请刷新后重试",
                )

            staged = []
            enabled_proxies = []
            try:
                for sid in ids:
                    pending = self.store.find_pending(uid, sid)
                    require(pending is not None, "待启用预留记录不存在")
                    pw = self.runtime.get_db_password(pending["db"])
                    require(bool(pw), "无法从宝塔读取分站数据库密码")
                    proxy = next((p for p in snap["proxies"] if p["id"] == pending.get("proxy_id")), None)
                    require(
                        proxy is not None and reconcile.proxy_rules_match(proxy, pending["hosts"], meta["port"], pending["domain"]),
                        "预留反代状态异常",
                    )
                    if not proxy.get("enabled", True):
                        self.runtime.set_proxy_status(proxy["id"], proxy["name"], True)
                        enabled_proxies.append(proxy)
                    wid = self._insert_active_website(meta, pending, pw)
                    staged.append((sid, wid, pending))

                self._restart_and_wait(meta)
            except Exception as exc:
                if not staged and not enabled_proxies:
                    raise
                restored = True
                for sid, wid, pending in staged:
                    try:
                        self._delete_website_row(meta, wid)
                    except Denied:
                        restored = False
                for proxy in enabled_proxies:
                    try:
                        self.runtime.set_proxy_status(proxy["id"], proxy["name"], False)
                    except Denied:
                        restored = False
                if staged:
                    try:
                        self._restart_and_wait(meta)
                    except Exception:
                        restored = False
                for sid, wid, pending in staged:
                    pending["failed"] = True
                    self.store.upsert_pending(pending)
                    self.store.audit("rollback", uid, sid, "rolled_back" if restored else "rollback_failed", domain=pending["domain"])
                reason = str(exc) if isinstance(exc, Denied) else "启用未完成"
                if not restored:
                    raise Denied(reason + "。回退未确认完成，请核对主库登记、反代和实例状态") from None
                raise Denied(reason + "。已回退，请重新核验") from None

            for sid, wid, pending in staged:
                self.store.remove_pending(uid, sid)
                self.store.audit("activate", uid, wid, "enabled", domain=pending["domain"])
            return {"enabled": list(ids), "failed": []}
