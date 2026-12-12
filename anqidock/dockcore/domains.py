"""Offline PSL matching, including exception, wildcard and private rules."""

import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from . import idna
from .guard import Denied, require, folder, identifier


def ascii_host(value):
    require(isinstance(value, str) and 1 <= len(value) <= 512, "域名长度无效")
    try:
        host = idna.encode(value, uts46=True, std3_rules=True).decode()
        return host[:-1] if host.endswith(".") else host
    except UnicodeError:
        raise Denied("域名编码无效") from None


@lru_cache(maxsize=1)
def rules():
    records = Path(__file__).with_name("public_suffix_list.dat").read_text("utf-8")
    exact, wild, exceptions = set(), set(), set()
    for entry in records.splitlines():
        if not entry or entry.startswith("//"):
            continue
        if entry.startswith("!"):
            exceptions.add(ascii_host(entry[1:]))
        elif entry.startswith("*."):
            wild.add(ascii_host(entry[2:]))
        else:
            exact.add(ascii_host(entry))
    return exact, wild, exceptions


def registered(host):
    exact, wild, exceptions = rules()
    parts = host.split(".")
    start = len(parts)
    for i in range(len(parts)):
        suffix = ".".join(parts[i:])
        if suffix in exceptions:
            start = i + 1
            break
        if suffix in exact:
            start = min(start, i)
        if suffix in wild and i:
            start = min(start, i - 1)
    require(0 < start < len(parts), "请使用公共后缀列表中可注册的完整域名")
    return ".".join(parts[start - 1 :])


def normalize(item):
    if isinstance(item, str):
        item = {"url": item}
    require(
        type(item) is dict and set(item) <= {"url", "db", "dir", "scheme", "hosts"},
        "建站字段不完整或包含多余设置",
    )
    value = item.get("url")
    require(
        isinstance(value, str)
        and 0 < len(value.strip()) <= 2048
        and not re.search(r"[\\\x00-\x20]", value.strip()),
        "网址格式无效",
    )
    value = value.strip()
    try:
        url = urlsplit(value if "://" in value else "https://" + value)
        port = url.port
    except ValueError:
        raise Denied("网址格式无效") from None
    scheme = item.get("scheme", url.scheme)
    require(
        url.scheme in ("http", "https")
        and scheme in ("http", "https")
        and not port
        and ":" not in url.netloc
        and url.username is None
        and url.hostname,
        "只接受 HTTP(S) 域名，不含账号或端口",
    )
    host = ascii_host(url.hostname)
    base = registered(host)
    is_apex = host in (base, "www." + base)
    name = base if is_apex else host
    domain = ascii_host("www." + base if is_apex else host)
    hosts = item.get("hosts", [base, domain] if is_apex else [domain])
    require(isinstance(hosts, list) and 1 <= len(hosts) <= 32, "绑定域名数量无效")
    hosts = [ascii_host(h) for h in hosts]
    require(
        domain in hosts and len(set(hosts)) == len(hosts) and all(registered(h) == base for h in hosts),
        "请保留规范域名，且绑定不重复的同根域名",
    )
    db = identifier(item.get("db", re.sub("[^a-z0-9]", "_", name)[:32]))
    directory = folder(item.get("dir", name))
    return dict(
        domain=domain,
        scheme=scheme,
        hosts=hosts,
        proxy_host=domain,
        db=db,
        account=db,
        root="/www/wwwroot/" + directory,
        dir=directory,
    )


def conflicts(rows, inventory):
    """Mark both rows of an intra-batch collision, including account truncation."""
    errors = [set() for row in rows]
    seen = {}
    for i, row in enumerate(rows):
        for kind, values, reason in (
            ("hosts", row["hosts"], "域名已绑定"),
            ("db", [row["db"]], "库名冲突"),
            ("accounts", [row["db"]], "账号冲突"),
            ("roots", [row["root"]], "目录冲突"),
        ):
            for value in values:
                key = kind, value.casefold()
                if key[1] in inventory.get(kind, set()):
                    errors[i].add(reason)
                if key in seen:
                    errors[i].add(reason)
                    errors[seen[key]].add(reason)
                seen[key] = i
    return [sorted(e) for e in errors]


def preview(items, inventory):
    require(type(items) is list and 1 <= len(items) <= 100, "每批请输入 1 至 100 个站点")
    rows, mapped = [], []
    for item in items:
        # Retain good rows and defaults while reporting a bad edit at its source.
        supplied = {"url": item} if isinstance(item, str) else item
        require(type(supplied) is dict and set(supplied) <= {"url", "db", "dir", "scheme", "hosts"},
                "建站字段无效")
        try:
            row = normalize(supplied.get("url"))
        except Denied as error:
            rows.append(dict(errors=[str(error)], fields={"url": str(error)}))
            continue
        fields = {}
        for key in ("scheme", "hosts", "db", "dir"):
            if key not in supplied:
                continue
            try:
                value = normalize({"url": supplied["url"], key: supplied[key]})
                row[key] = value[key]
                row["root"] = "/www/wwwroot/" + row["dir"]
                row["account"] = row["db"]
            except Denied as error:
                fields[key] = str(error)
        row["fields"] = fields
        mapped.append(row)
        rows.append(row)
    labels = {"域名已绑定": "hosts", "库名冲突": "db", "账号冲突": "db", "目录冲突": "dir"}
    for row, errors in zip(mapped, conflicts(mapped, inventory)):
        row["errors"] = list(row["fields"].values()) + errors
        for error in errors:
            row["fields"].setdefault(labels[error], error)
    return rows
