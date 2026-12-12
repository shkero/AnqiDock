"""Safe envelope. No tracebacks, driver exceptions, or raw requests are reflected."""

from .guard import Denied


def respond(handler, *args):
    try:
        return dict(ok=True, data=handler(*args))
    except Denied as exc:
        return dict(ok=False, message=str(exc))
    except (TypeError, ValueError, KeyError, OSError, AttributeError):
        return dict(ok=False, message="请求或资源状态无效，请重新巡检并核对操作范围")
    except Exception:
        return dict(ok=False, message="操作未完成，请检查运行环境与步骤回读结果")
