"""BaoTa controller. Only the authenticated panel POST bridge is public."""

import json
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

# Some panel builds import *_main.py as a top-level module via a custom loader.
if __package__:
    from .dockcore import live
    from .dockcore.domains import preview
    from .dockcore.guard import require
    from .dockcore.ledger import Ledger
    from .dockcore.local import repair_plan
    from .dockcore.rpc import respond
    from .dockcore.views import catalog
else:
    plugin_root = str(Path(__file__).resolve().parent)
    if plugin_root not in sys.path:
        sys.path.insert(0, plugin_root)
    from dockcore import live
    from dockcore.domains import preview
    from dockcore.guard import require
    from dockcore.ledger import Ledger
    from dockcore.local import repair_plan
    from dockcore.rpc import respond
    from dockcore.views import catalog


PRIVATE = Path("/www/server/panel/data/anqidock")
LOCK = "实机写入待解锁。请先在 AnqiCMS 后台按正规授权创建空白站，关闭演示数据，再返回重新巡检并核对反代。"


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
        return dict(csrf=session["anqidock_csrf"])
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


def _dispatch(op, data):
    require(op in ("state", "poll", "discover", "plan", "export"), LOCK)
    now = int(time.time())
    if op == "export":
        return Ledger(PRIVATE).export(data["format"])
    result = dict(mode="panel", writable=False, now=now, jobs=[], windows=[], notice=LOCK)
    if op == "poll":
        return result
    if op == "discover" or (op == "plan" and data.get("path")):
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
            known = dict(
                hosts={h.lower() for s in sites for h in s["hosts"]},
                db={s["db"].lower() for s in sites},
                roots={s["root"].lower() for s in sites},
            )
            rows = preview(data["items"], known)
        return dict(rows=rows, notice=LOCK + " 当前只检查已发现资源，账号、目录和全机占用还需核对。")
    return dict(result, **view)


class anqidock_main:
    def manage(self, args):
        def call():
            from flask import request, session

            return _management(request, session)

        return respond(call)
