"""Only fixed, operator-readable messages may cross the RPC boundary."""

import hashlib
import json
import re


class Denied(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Denied(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def identifier(value):
    require(
        isinstance(value, str)
        and re.fullmatch(r"[a-z0-9_]{1,32}", value)
        and value not in {"root", "mysql", "sys", "information_schema", "performance_schema"},
        "库名须为 1–32 位小写字母、数字或下划线，且不能使用保留名称",
    )
    return value


def folder(value):
    require(
        isinstance(value, str)
        and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,164}", value)
        and ".." not in value
        and not value.endswith("."),
        "目录必须是 /www/wwwroot 下独立的单层目录",
    )
    return value


def number(value, low, high):
    require(type(value) is int and low <= value <= high, "数值超出允许范围")
    return value
