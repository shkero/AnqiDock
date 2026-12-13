"""BaoTa Panel personal plugin controller. Only authenticated panel POST requests are accepted."""

import importlib.util
import json
from pathlib import Path
import secrets
import sys
from threading import Lock
import time
from urllib.parse import urlsplit

PLUGIN_ROOT = Path(__file__).resolve().parent
VERSION = json.loads((PLUGIN_ROOT / "info.json").read_text("utf-8"))["versions"]

# BaoTa reloads the top-level controller independently of its imported modules.
# Bind relative imports to this release without mutating the panel's sys.path.
if not __package__:
    __package__ = "_anqidock_" + VERSION.replace(".", "_")
    if __package__ not in sys.modules:
        spec = importlib.util.spec_from_file_location(__package__, str(PLUGIN_ROOT / "__init__.py"))
        package = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(package)
        sys.modules.setdefault(__package__, package)

from .dockcore import baota_acl, reconcile
from .dockcore.domains import preview
from .dockcore.guard import number, require
from .dockcore.rpc import respond
from .dockcore.state import StateStore

PRIVATE = Path("/www/server/panel/data/anqidock")
READONLY_NOTICE = "当前环境仅支持只读查看和建站预览。"

# Short-lived preview inventory cache (names only, max 30s) for debounced form edits.
_INVENTORIES = {}
_INVENTORY_LOCK = Lock()
_DEFAULT_SERVICE = None
_SERVICE_LOCK = Lock()


def _get_service(private_dir=PRIVATE):
    global _DEFAULT_SERVICE
    with _SERVICE_LOCK:
        if _DEFAULT_SERVICE is None or _DEFAULT_SERVICE.store.base != Path(private_dir).absolute():
            _DEFAULT_SERVICE = baota_acl.PanelService(StateStore(private_dir))
        return _DEFAULT_SERVICE


def _preview_inventory(data, known=None):
    key = data.get("inventory")
    scope = (data.get("uid"), data.get("path"), data.get("port"))
    with _INVENTORY_LOCK:
        now = time.monotonic()
        for expired in [k for k, val in _INVENTORIES.items() if val[0] <= now]:
            del _INVENTORIES[expired]
        if known is None:
            entry = _INVENTORIES.get(key) if isinstance(key, str) else None
            return entry[2] if entry and entry[1] == scope else None
        if len(_INVENTORIES) >= 8:
            del _INVENTORIES[next(iter(_INVENTORIES))]
        key = secrets.token_hex(16)
        _INVENTORIES[key] = (now + 30, scope, known)
        return key


def _management(request, session):
    require(
        request.method == "POST"
        and request.path.rstrip("/") == "/plugin"
        and request.args.get("action") == "a"
        and request.args.get("name") == "anqidock"
        and request.args.get("s") == "manage"
        and session.get("login") is True,
        "仅限已登录的宝塔管理入口",
    )
    origin = urlsplit(request.headers.get("Origin", ""))
    require(
        origin.scheme == request.scheme
        and origin.netloc == request.host
        and request.headers.get("X-AnqiDock") == "1",
        "来源校验失败",
    )
    op = request.form.get("op")
    if op == "bootstrap":
        session.setdefault("anqidock_csrf", secrets.token_urlsafe(32))
        return {"csrf": session["anqidock_csrf"], "version": VERSION}
    token = session.get("anqidock_csrf")
    require(
        token and secrets.compare_digest(token, request.headers.get("X-AnqiDock-CSRF", "")),
        "会话已过期，请重新打开插件",
    )
    raw = request.form.get("payload", "{}")
    require(len(raw) < 65536, "请求过大")
    data = json.loads(raw)
    require(isinstance(data, dict), "无效请求")
    return _dispatch(op, data)


def _dispatch(op, data, service=None):
    svc = service if service is not None else _get_service()
    now = int(time.time())

    if not svc.writable:
        notice = svc.runtime.missing_reason or READONLY_NOTICE
        require(op in ("state", "poll", "discover", "plan"), READONLY_NOTICE)
        base = {"mode": "panel", "writable": False, "now": now, "jobs": [], "windows": [], "notice": notice}
        if op == "poll":
            return base
        if op == "plan":
            if "site" in data:
                disc = svc.discover(data.get("path"), data.get("port"))
                view = reconcile.catalog(disc, now)
                inst = next((x for x in view["instances"] if x["id"] == data.get("uid")), None)
                require(inst is not None, "请先核验本机实例")
                site = next((s for s in inst["sites"] if s["id"] == data["site"]), None)
                require(site is not None, "站点不存在")
                return {"rows": [reconcile.repair_plan(site, inst["port"])], "notice": "仅预览 · 不修改反代"}
            cached = _preview_inventory(data)
            if cached is None:
                cached = svc.inventory(data.get("path"), data.get("port"))
                key = _preview_inventory(data, cached)
            else:
                key = data["inventory"]
            return {
                "rows": preview(data["items"], cached),
                "inventory": key,
                "notice": "仅核对本批与已发现的登记 · 全机占用未核实",
            }
        disc = svc.discover(data.get("path"), data.get("port")) if op == "discover" else svc.discover()
        return dict(base, audit=svc.store.recent_audit(), **reconcile.catalog(disc, now))

    require(
        op in ("state", "poll", "discover", "plan", "apply", "recheck_site", "review_activation", "activate", "remove_stale"),
        "仅支持本机站点检查、建站准备、导入核对、反代启用与残留记录清理",
    )
    base = {"mode": "panel", "writable": True, "now": now, "jobs": [], "windows": []}
    if op == "poll":
        return base
    if op == "recheck_site":
        svc.recheck(data["uid"], number(data["site"], 2, 2**32 - 1))
        return dict(base, audit=svc.store.recent_audit(), **reconcile.catalog(svc.discover(), now))
    if op == "remove_stale":
        return svc.remove_stale(data)
    if op == "apply":
        return svc.execute_plan(data)
    if op == "review_activation":
        return svc.review_activation(data["uid"], data["ids"])
    if op == "activate":
        return svc.activate_sites(data)
    if op == "plan":
        if "site" in data:
            return svc.issue_repair_plan(data["uid"], data["site"])
        cached = _preview_inventory(data)
        if cached is None:
            cached = svc.inventory()
            key = _preview_inventory(data, cached)
        else:
            key = data["inventory"]
        rows = preview(data["items"], cached)
        if any(r["errors"] for r in rows):
            return {"rows": rows, "inventory": key}
        plan = svc.issue_prepare_plan(data["uid"], rows)
        return dict(plan, inventory=key)

    if op == "discover":
        disc = svc.discover(data.get("path"), data.get("port"))
        if data.get("path") and disc.get("instances"):
            for inst in disc["instances"]:
                svc.store.remember_manual(inst["id"], data["path"], inst["port"])
    else:
        disc = svc.discover()
    return dict(base, audit=svc.store.recent_audit(), **reconcile.catalog(disc, now))


class anqidock_main(object):
    def manage(self, args):
        def call():
            from flask import request, session

            return _management(request, session)

        return respond(call)
