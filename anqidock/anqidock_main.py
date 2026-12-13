"""BaoTa controller. Only the authenticated panel POST bridge is public."""

import importlib.util
import json
import secrets
import sys
import time
from threading import Lock
from pathlib import Path
from urllib.parse import urlsplit

PLUGIN_ROOT = Path(__file__).resolve().parent
VERSION = json.loads((PLUGIN_ROOT / "info.json").read_text("utf-8"))["versions"]

# BaoTa reloads the top-level controller independently of its imported modules.
# Bind its relative imports to this release without changing the panel's sys.path.
if not __package__:
    __package__ = "_anqidock_" + VERSION.replace(".", "_")
    if __package__ not in sys.modules:
        spec = importlib.util.spec_from_file_location(__package__, str(PLUGIN_ROOT / "__init__.py"))
        package = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(package)
        sys.modules.setdefault(__package__, package)

from .dockcore import live
from .dockcore.domains import preview
from .dockcore.guard import Denied, number, require
from .dockcore.ledger import Ledger
from .dockcore.local import LocalPlans, repair_plan
from .dockcore.panel import BtRuntime, PanelNode
from .dockcore.rpc import respond
from .dockcore.views import catalog


PRIVATE = Path("/www/server/panel/data/anqidock")
LOCK = "当前面板仅支持巡检和预览。"
CROSS_HOST_LOCK = "跨机迁移接收通道尚未在面板开放；当前支持本机巡检、新建分站、导入核对与反代启用。"


# One short-lived inventory per open preview. Keep names only, never discovery
# records, CMS settings, connection details or a reusable authorization token.
_INVENTORIES = {}
_INVENTORY_LOCK = Lock()


def _preview_inventory(data, known=None):
    key = data.get("inventory")
    scope = (data.get("uid"), data.get("path"), data.get("port"))
    with _INVENTORY_LOCK:
        now = time.monotonic()
        for expired in [k for k, value in _INVENTORIES.items() if value[0] <= now]:
            del _INVENTORIES[expired]
        if known is None:
            entry = _INVENTORIES.get(key) if isinstance(key, str) else None
            return entry[2] if entry and entry[1] == scope else None
        if len(_INVENTORIES) >= 8:
            del _INVENTORIES[next(iter(_INVENTORIES))]
        key = secrets.token_hex(16)
        _INVENTORIES[key] = (now + 30, scope, known)
        return key


def _preview_rows(data, known, key):
    return dict(rows=preview(data["items"], known), inventory=key,
                notice="仅核对本批与已发现的登记 · 全机占用未核实")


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
        return dict(csrf=session["anqidock_csrf"], version=VERSION)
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


def _dispatch(op, data, *, node=None):
    if node is None:
        runtime = BtRuntime()
        if not runtime.available:
            return _dispatch_readonly(op, data, runtime.missing_reason or LOCK)
        node = PanelNode(Ledger(PRIVATE), runtime=runtime)

    if not node.writable:
        return _dispatch_readonly(op, data, LOCK)

    now = int(time.time())
    if op == "export":
        return node.store.export(data["format"])
    require(
        op in ("state", "poll", "discover", "plan", "apply", "recheck_site", "review_activation", "activate"),
        CROSS_HOST_LOCK,
    )
    result = dict(mode="panel", writable=True, now=now, jobs=[], windows=[], notice=CROSS_HOST_LOCK)
    if op == "poll":
        return result
    if op == "recheck_site":
        node.recheck(data["uid"], number(data["site"], 2, 2**32 - 1))
        return dict(result, **catalog(node.discover(), now))
    if op == "apply":
        return LocalPlans(node).execute(data["id"], data["hash"], data.get("confirmed"))
    if op == "review_activation":
        return LocalPlans(node).review(data["uid"], data["ids"])
    if op == "activate":
        return LocalPlans(node).activate(data["id"], data["hash"], data["ids"], data.get("confirmed"))
    if op == "plan":
        if "site" in data:
            return LocalPlans(node).plan(data["uid"], site=data["site"])
        inst = node.instance(data["uid"])
        require(inst["running"], "实例没有运行")
        plans = LocalPlans(node)
        cached = _preview_inventory(data)
        if cached is not None:
            rows = preview(data["items"], cached)
            if any(r["errors"] for r in rows):
                return dict(rows=rows, inventory=data["inventory"])
            plan = plans._issue(data["uid"], rows, "prepare")
            return dict(plan, inventory=data["inventory"])
        inv = node.inventory()
        key = _preview_inventory(data, inv)
        rows = preview(data["items"], inv)
        if any(r["errors"] for r in rows):
            return dict(rows=rows, inventory=key)
        plan = plans._issue(data["uid"], rows, "prepare")
        return dict(plan, inventory=key)
    if op == "discover":
        discovery = node.discover(data.get("path"), data.get("port"))
        if data.get("path") and discovery.get("instances"):
            for inst in discovery["instances"]:
                node.remember_manual(inst["id"], data["path"], inst["port"])
    else:
        discovery = node.discover()
    return dict(result, **catalog(discovery, now))


def _dispatch_readonly(op, data, notice=LOCK):
    require(op in ("state", "poll", "discover", "plan", "export"), LOCK)
    now = int(time.time())
    if op == "export":
        return Ledger(PRIVATE).export(data["format"])
    result = dict(mode="panel", writable=False, now=now, jobs=[], windows=[], notice=notice)
    if op == "poll":
        return result
    if op == "plan" and "site" not in data:
        cached = _preview_inventory(data)
        if cached is not None:
            return _preview_rows(data, cached, data["inventory"])
    known = dict(hosts=set(), db=set(), accounts=set(), roots=set())
    if op == "plan":
        discovery = live.discover(data.get("path"), data.get("port"), inventory=known)
    elif op == "discover":
        discovery = live.discover(data.get("path"), data.get("port"))
    else:
        discovery = live.discover()
    view = catalog(discovery, now)
    if op == "plan":
        inst = next((x for x in view["instances"] if x["id"] == data["uid"]), None)
        require(inst, "请先验证本机实例")
        if "site" in data:
            site = next((s for s in inst["sites"] if s["id"] == data["site"]), None)
            require(site, "站点不存在")
            rows = [repair_plan(site, inst["port"])]
        else:
            sites = [s for i in view["instances"] for s in i["sites"]]
            known["hosts"].update(h.casefold() for s in sites for h in s["hosts"])
            known["db"].update(s["db"].casefold() for s in sites if s["db"])
            known["roots"].update(s["root"].casefold() for s in sites if s["root"])
            return _preview_rows(data, known, _preview_inventory(data, known))
        return dict(rows=rows, notice="仅预览 · 不修改反代")
    return dict(result, **view)


class anqidock_main:
    def manage(self, args):
        def call():
            from flask import request, session

            return _management(request, session)

        return respond(call)
