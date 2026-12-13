"""Lightweight stdlib domain normalization, batch derivation, and conflict checks.

Compatible with Python 3.7 through Python 3.13+ using built-in `encodings.idna`.
"""

import re
from urllib.parse import urlsplit

from .guard import Denied, folder, identifier, require

# Common multi-label public/platform suffixes where `<label>.<suffix>` is an apex site.
# Every derived field (`hosts`, `db`, `dir`, `scheme`) remains editable in preview.
_MULTI_PART_SUFFIXES = frozenset({
    "com.cn", "net.cn", "org.cn", "gov.cn", "ac.cn", "edu.cn", "mil.cn",
    "ah.cn", "bj.cn", "cq.cn", "fj.cn", "gd.cn", "gs.cn", "gx.cn", "gz.cn",
    "ha.cn", "hb.cn", "he.cn", "hi.cn", "hk.cn", "hl.cn", "hn.cn", "jl.cn",
    "js.cn", "jx.cn", "ln.cn", "mo.cn", "nm.cn", "nx.cn", "qh.cn", "sc.cn",
    "sd.cn", "sh.cn", "sn.cn", "sx.cn", "tj.cn", "tw.cn", "xj.cn", "xz.cn",
    "yn.cn", "zj.cn",
    "co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk", "net.uk",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "gr.jp", "lg.jp",
    "com.hk", "org.hk", "net.hk", "edu.hk", "gov.hk", "idv.hk",
    "com.tw", "org.tw", "net.tw", "edu.tw", "gov.tw", "idv.tw",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "com.sg", "edu.sg", "gov.sg", "net.sg", "org.sg",
    "com.my", "net.my", "org.my", "co.kr", "or.kr", "ne.kr",
    "co.nz", "net.nz", "org.nz", "com.br", "net.br", "org.br",
    "co.in", "net.in", "org.in", "co.za", "com.mx", "com.tr", "com.ru",
    "github.io", "gitlab.io", "pages.dev", "vercel.app", "netlify.app",
})
_JP_PREF_CITIES = frozenset({
    "chiba.jp", "fukuoka.jp", "hiroshima.jp", "kawasaki.jp", "kitakyushu.jp",
    "kobe.jp", "kyoto.jp", "nagoya.jp", "niigata.jp", "okayama.jp", "osaka.jp",
    "sagamihara.jp", "saitama.jp", "sapporo.jp", "sendai.jp", "shizuoka.jp",
    "tokyo.jp", "yokohama.jp",
})
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})$")


def ascii_host(value):
    require(isinstance(value, str) and 1 <= len(value.strip()) <= 253, "域名长度无效")
    raw = value.strip()
    require(
        not raw.endswith("..")
        and ".." not in raw
        and not re.search(r"[/\\:@\s\x00-\x20*?]", raw),
        "域名格式无效",
    )
    if raw.endswith("."):
        raw = raw[:-1]
    require(bool(raw), "域名长度无效")
    try:
        host = raw.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise Denied("域名编码无效") from None
    parts = host.split(".")
    require(
        len(parts) >= 2
        and len(host) <= 253
        and all(_LABEL_RE.match(p) for p in parts)
        and bool(_TLD_RE.match(parts[-1])),
        "请输入完整有效的域名",
    )
    return host


def registered(host):
    parts = host.split(".")
    tail2 = ".".join(parts[-2:])
    if tail2 in _JP_PREF_CITIES:
        if len(parts) >= 3 and parts[-3] == "city":
            return ".".join(parts[-3:])
        require(len(parts) >= 4, "请使用可注册的完整域名")
        return ".".join(parts[-4:])
    if tail2 in _MULTI_PART_SUFFIXES:
        require(len(parts) >= 3, "请使用可注册的完整域名")
        return ".".join(parts[-3:])
    require(len(parts) >= 2, "请使用可注册的完整域名")
    return tail2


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
        remark=name,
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
    errors = [set() for _ in rows]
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
        supplied = {"url": item} if isinstance(item, str) else item
        require(
            type(supplied) is dict and set(supplied) <= {"url", "db", "dir", "scheme", "hosts"},
            "建站字段无效",
        )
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
