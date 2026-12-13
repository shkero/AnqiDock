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

from .dockcore import baota_acl
from .dockcore.reconcile import Denied, number, require
from .dockcore.state import StateStore

PRIVATE = Path("/www/server/panel/data/anqidock")
READONLY_NOTICE = "当前环境仅支持只读查看和建站预览。"
_READONLY_OPS = ("state", "discover", "plan")
_WRITABLE_OPS = ("state", "discover", "plan", "apply", "recheck_site", "activate", "remove_stale")

_DEFAULT_SERVICE = None
_SERVICE_LOCK = Lock()


def _get_service(private_dir=PRIVATE):
    global _DEFAULT_SERVICE
    with _SERVICE_LOCK:
        if _DEFAULT_SERVICE is None or _DEFAULT_SERVICE.store.base != Path(private_dir).absolute():
            _DEFAULT_SERVICE = baota_acl.PanelService(StateStore(private_dir))
        return _DEFAULT_SERVICE


def respond(handler, *args):
    try:
        return dict(ok=True, data=handler(*args))
    except Denied as exc:
        return dict(ok=False, message=str(exc))
    except (TypeError, ValueError, KeyError, OSError, AttributeError):
        return dict(ok=False, message="请求或资源状态无效，请刷新后重试")
    except Exception:
        return dict(ok=False, message="操作未完成，请检查运行环境与步骤回读结果")


def _management(request, session, service=None):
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
    return _dispatch(op, data, service=service)


def _dispatch(op, data, service=None):
    svc = service if service is not None else _get_service()
    now = int(time.time())

    if not svc.writable:
        require(op in _READONLY_OPS, READONLY_NOTICE)
    else:
        require(op in _WRITABLE_OPS, "仅支持本机站点检查、建站准备、导入核对、反代启用与残留记录清理")

    if op == "plan":
        return svc.preview_plan(data)
    if op == "apply":
        return svc.apply(data)
    if op == "activate":
        return svc.activate_sites(data)
    if op == "remove_stale":
        return svc.remove_stale(data)
    if op == "recheck_site":
        svc.recheck(data["uid"], number(data["site"], 2, 2**32 - 1))
        disc = svc.discover()
    elif op == "discover":
        disc = svc.discover(data.get("path"), data.get("port"))
        if data.get("path") and disc.get("instances"):
            for inst in disc["instances"]:
                svc.store.remember_manual(inst["id"], data["path"], inst["port"])
    else:
        disc = svc.discover()

    res = {
        "mode": "panel",
        "writable": svc.writable,
        "inspected": now,
        "audit": svc.store.recent_audit(),
        "instances": disc["instances"],
        "evidence": disc["evidence"],
    }
    if not svc.writable:
        res["notice"] = svc.runtime.missing_reason or READONLY_NOTICE
    return res


class anqidock_main(object):
    def manage(self, args):
        def call():
            from flask import request, session

            return _management(request, session)

        return respond(call)
