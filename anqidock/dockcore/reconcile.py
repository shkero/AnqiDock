"""Zero-I/O Functional Core: guards, domain derivation, and 4-way site reconciliation.

Contains zero I/O (no filesystem, database, network, or Baota panel calls).
Compatible with Python 3.7 through Python 3.13+.
"""

import os
import re
from urllib.parse import urlsplit

_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
_PASSTHROUGH_HEADERS = frozenset({"$host", "$http_host", "$server_name"})
_RESERVED_DBS = frozenset({"root", "mysql", "sys", "information_schema", "performance_schema"})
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
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})$")


class Denied(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Denied(message)


def identifier(value):
    require(
        isinstance(value, str)
        and bool(re.fullmatch(r"[a-z0-9_]{1,32}", value))
        and value not in _RESERVED_DBS,
        "库名须为 1–32 位小写字母、数字或下划线，且不能使用保留名称",
    )
    return value


def folder(value):
    require(
        isinstance(value, str)
        and bool(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,164}", value))
        and ".." not in value
        and not value.endswith("."),
        "目录必须是 /www/wwwroot 下独立的单层目录",
    )
    return value


def number(value, low, high):
    require(type(value) is int and low <= value <= high, "数值超出允许范围")
    return value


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
    for row, errs in zip(mapped, conflicts(mapped, inventory)):
        row["errors"] = list(row["fields"].values()) + errs
        for err in errs:
            row["fields"].setdefault(labels[err], err)
    return rows


def canon_host(value):
    if not isinstance(value, str):
        return ""
    raw = value.strip().lower()
    if not raw or raw in _PASSTHROUGH_HEADERS:
        return raw
    if raw.startswith("[") and "]" in raw:
        raw = raw[1:raw.index("]")]
    elif ":" in raw and raw.count(":") == 1:
        raw = raw.split(":", 1)[0]
    while raw.endswith("."):
        raw = raw[:-1]
    if not raw:
        return ""
    try:
        return raw.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return raw


def is_local_host(value):
    h = canon_host(value)
    return h in _LOCAL_HOSTS or h.startswith("127.")


def norm_path_key(value):
    if not isinstance(value, str):
        return ""
    cleaned = value.strip().replace("\\", "/")
    while "//" in cleaned:
        cleaned = cleaned.replace("//", "/")
    if len(cleaned) > 1 and cleaned.endswith("/"):
        cleaned = cleaned[:-1]
    return cleaned.lower()


def parse_base_url(raw_url):
    """Validate an AnQiCMS `base_url` without auto-fixing drift."""
    empty = {"ok": False, "scheme": "", "host": "", "subpath": False}
    if not isinstance(raw_url, str) or not raw_url.strip():
        return empty
    try:
        parsed = urlsplit(raw_url.strip())
        port = parsed.port
    except ValueError:
        return empty
    scheme = (parsed.scheme or "").lower()
    if (
        scheme not in ("http", "https")
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or not parsed.hostname
    ):
        return empty
    default_port = 443 if scheme == "https" else 80
    host = canon_host(parsed.hostname)
    if not host:
        return empty
    if port is not None and port != default_port:
        return {"ok": False, "scheme": scheme, "host": host, "subpath": False}
    return {"ok": True, "scheme": scheme, "host": host, "subpath": (parsed.path or "/") != "/"}


def _primary_public_base(raw_url):
    """Return parsed base_url dict only when sid=1 has a valid public domain; otherwise None."""
    parsed = parse_base_url(str(raw_url or "").strip())
    if not parsed["ok"] or is_local_host(parsed["host"]):
        return None
    try:
        host = ascii_host(parsed["host"])
        registered(host)
    except Denied:
        return None
    return dict(parsed, host=host)


def proxy_rules_match(proxy, hosts, port, proxy_host):
    if not isinstance(proxy, dict):
        return False
    p_hosts = sorted(canon_host(h) for h in (proxy.get("domains") or []) if canon_host(h))
    exp_hosts = sorted(canon_host(h) for h in hosts if canon_host(h))
    if p_hosts != exp_hosts:
        return False
    rules = proxy.get("rules") or []
    root_rules = [r for r in rules if r.get("location") in ("", "/")]
    chosen = root_rules[0] if root_rules else (rules[0] if rules else None)
    if not isinstance(chosen, dict):
        return False
    return (
        is_local_host(chosen.get("upstream_host") or "")
        and chosen.get("upstream_port") == int(port)
        and canon_host(chosen.get("proxy_host") or "") == canon_host(proxy_host)
    )


def _redirects_cover_aliases(proxy, canonical_domain, covered_hosts):
    redirects = proxy.get("redirects") or []
    if not redirects:
        return set()
    canon = canon_host(canonical_domain)
    redirected = set()
    for item in redirects:
        if not isinstance(item, dict) or item.get("status", True) is False:
            continue
        to_url = str(item.get("tourl") or "").strip()
        target_host = canon_host(urlsplit(to_url).hostname or "") if "://" in to_url else canon_host(to_url)
        if target_host and (target_host == canon or target_host in covered_hosts):
            for src in item.get("redirectdomain") or []:
                sh = canon_host(src)
                if sh:
                    redirected.add(sh)
    return redirected


def reconcile_proxy(site_id, domain, cms_hosts, instance_port, panel_go_site, panel_snap, passthrough_probe=None):
    """Pure reconciliation of Baota native reverse proxy state for one site."""
    def result(state, proxy_id=None, proxy_domains=(), proxy_host="", upstream_port=None, issues=()):
        return {
            "state": state,
            "proxy_id": proxy_id,
            "proxy_domains": list(proxy_domains),
            "proxy_host": proxy_host,
            "upstream_port": upstream_port,
            "issues": list(issues),
        }

    canon_dom = canon_host(domain)
    if not canon_dom:
        return result("unknown", issues=["未取得有效规范域名，无法核对反代归属"])
    if site_id == 1 and is_local_host(canon_dom):
        return result("ok", upstream_port=instance_port)
    if panel_snap.get("sites_state") != "ok" or panel_snap.get("domains_state") != "ok":
        return result("unknown", issues=["宝塔站点或域名表不可读，反代状态未知"])

    cms_set = {canon_host(h) for h in (cms_hosts or [canon_dom]) if canon_host(h)} | {canon_dom}
    matched = [
        p for p in panel_snap.get("proxies", [])
        if cms_set & {canon_host(d) for d in (p.get("domains") or []) if canon_host(d)}
    ]
    other_conflicts = [
        str(other.get("name") or other.get("id"))
        for other in list(panel_snap.get("other_sites") or []) + list(panel_snap.get("go_projects") or [])
        if not (site_id == 1 and panel_go_site and other.get("id") == panel_go_site.get("id"))
        and (cms_set & {canon_host(d) for d in (other.get("domains") or []) if canon_host(d)})
    ]

    if len(matched) > 1:
        ids_txt = ", ".join("#" + str(p["id"]) for p in matched)
        return result("bad", issues=["命中多个宝塔反代项目 (" + ids_txt + ")"])

    if not matched:
        if site_id == 1 and panel_go_site:
            go_set = {canon_host(d) for d in (panel_go_site.get("domains") or []) if canon_host(d)}
            if not go_set or (cms_set & go_set):
                if other_conflicts:
                    return result("bad", proxy_domains=sorted(go_set), upstream_port=instance_port,
                                  issues=["域名与其他宝塔站点冲突：" + "、".join(other_conflicts)])
                if not panel_go_site.get("enabled", True):
                    return result("bad", proxy_domains=sorted(go_set), upstream_port=instance_port,
                                  issues=["默认主站关联的 Go 项目处于停用状态"])
                return result("ok", proxy_domains=sorted(go_set), upstream_port=instance_port)
        msg = "域名已被非反代站点占用：" + "、".join(other_conflicts) if other_conflicts else "缺少宝塔原生反代"
        return result("bad", issues=[msg])

    proxy = matched[0]
    p_domains = [canon_host(d) for d in (proxy.get("domains") or []) if canon_host(d)]
    p_set = set(p_domains)
    issues = []
    state = "ok"

    if other_conflicts:
        state = "bad"
        issues.append("域名与其他宝塔站点冲突：" + "、".join(other_conflicts))
    if not proxy.get("enabled", True):
        state = "bad"
        issues.append("反代已停用")
    if proxy.get("meta_state") == "unknown":
        return result("unknown", proxy_id=proxy["id"], proxy_domains=p_domains, issues=["反代元数据无法读取，状态未知"])

    missing_bindings = sorted(cms_set - p_set)
    if missing_bindings:
        state = "bad"
        issues.append("反代缺少域名绑定：" + "、".join(missing_bindings))

    rules = proxy.get("rules") or []
    root_rules = [r for r in rules if r.get("location") in ("", "/")]
    rule = root_rules[0] if root_rules else (rules[0] if rules else None)
    if not isinstance(rule, dict):
        return result("bad", proxy_id=proxy["id"], proxy_domains=p_domains, issues=issues + ["反代缺少根路径转发规则"])

    u_host = rule.get("upstream_host") or ""
    u_port = rule.get("upstream_port")
    p_host = str(rule.get("proxy_host") or "").strip()
    p_host_canon = canon_host(p_host)

    if not is_local_host(u_host) or u_port != int(instance_port):
        state = "bad"
        issues.append("反代上游端口不符")
    elif p_host_canon in _PASSTHROUGH_HEADERS or not p_host_canon:
        uncovered = p_set - cms_set - _redirects_cover_aliases(proxy, canon_dom, cms_set)
        if not uncovered or passthrough_probe == "ok":
            pass
        elif passthrough_probe == "bad":
            state = "bad"
            issues.append("Host 不符")
        elif state == "ok":
            state = "unknown"
            issues.append("反代使用透传 Host (" + (p_host or "$http_host") + ")，别名入口待核验")
    elif p_host_canon not in cms_set:
        state = "bad"
        issues.append("Host 不符")

    return result(state, proxy_id=proxy["id"], proxy_domains=p_domains, proxy_host=p_host, upstream_port=u_port, issues=issues)


def _remark(domain, root, *sources):
    for source in sources:
        value = str(source or "").strip()
        if value.startswith("AnqiDock:"):
            value = value[len("AnqiDock:"):].strip()
        if value:
            return value
    return os.path.basename((root or "").rstrip("/")) or (domain[4:] if domain.startswith("www.") else domain)


def _candidate_hosts(*raw_values):
    out = set()
    for raw in raw_values:
        val = str(raw or "").strip()
        if not val or "." not in val:
            continue
        if "://" in val:
            parsed = parse_base_url(val)
            h = parsed["host"] if parsed["ok"] else ""
        else:
            h = canon_host(val.split("/", 1)[0].split(":", 1)[0])
        if h and "." in h and not is_local_host(h):
            out.add(h)
            if h.startswith("www.") and "." in h[4:]:
                out.add(h[4:])
            elif not h.startswith("www."):
                out.add("www." + h)
    return out


def _index_panel_sites(panel_snap, exclude_go_id=None):
    all_sites = (
        list(panel_snap.get("proxies") or [])
        + list(panel_snap.get("other_sites") or [])
        + list(panel_snap.get("go_projects") or [])
    )
    paths, hosts, ids = set(), set(), set()
    for bs in all_sites:
        bid = bs.get("id")
        if bid is not None:
            ids.add(bid)
        if exclude_go_id is None or bid != exclude_go_id:
            pk = norm_path_key(bs.get("path") or "")
            if pk:
                paths.add(pk)
        for d in bs.get("domains") or ():
            ch = canon_host(d)
            if ch:
                hosts.add(ch)
        nh = canon_host(bs.get("name") or "")
        if nh and "." in nh:
            hosts.add(nh)
        ps_val = str(bs.get("ps") or "").strip()
        if ps_val.startswith("AnqiDock:"):
            ps_val = ps_val[len("AnqiDock:"):].strip()
        ph = canon_host(ps_val)
        if ph and "." in ph:
            hosts.add(ph)
    return paths, hosts, ids


def _site_row(base):
    checks = base["checks"]
    stage = base.get("stage")
    return {
        "id": base["id"],
        "name": base.get("name", ""),
        "domain": base["domain"],
        "remark": base["remark"],
        "host_only": bool(base.get("host_only")),
        "db": base["db"],
        "checks": checks,
        "proxy_host": base.get("proxy_host", ""),
        "proxy_id": base.get("proxy_id"),
        "hosts": base["hosts"],
        "template": base.get("template", ""),
        "root": base["root"],
        "issues": list(dict.fromkeys(base.get("issues") or [])),
        "protected": bool(base.get("protected")),
        "scheme": base.get("scheme", ""),
        "shared_db_user": bool(base.get("shared_db_user")),
        "stale": bool(base.get("stale")),
        "db_readable": bool(base.get("db_readable")),
        "upstream_port": base.get("upstream_port"),
        "stage": stage,
        "target_url": base.get("target_url", ""),
        "actual_url": base.get("actual_url", ""),
        "progress": base.get("progress", ""),
        "todo": stage in ("waiting", "ready", "mismatch", "failed", "incomplete"),
        "bad": "bad" in checks,
        "unknown": "unknown" in checks,
    }


def reconcile_pending_site(pending, inst_port, panel_snap, dir_info, sub_db_info):
    """Pure state derivation for a deferred-registration prepared subsite."""
    sid = int(pending["id"])
    domain = pending["domain"]
    scheme = pending.get("scheme") or "https"
    hosts = list(pending.get("hosts") or [domain])
    db_name = pending["db"]
    root_path = pending["root"]
    site = {
        "id": sid,
        "name": "",
        "domain": domain,
        "remark": _remark(domain, root_path, pending.get("remark")),
        "host_only": False,
        "db": db_name,
        "checks": ["ok", "ok", "ok", "ok"],
        "proxy_host": domain,
        "proxy_id": pending.get("proxy_id"),
        "hosts": hosts,
        "template": "",
        "root": root_path,
        "issues": [],
        "protected": True,
        "scheme": scheme,
        "shared_db_user": False,
        "stale": False,
        "upstream_port": inst_port,
        "target_url": scheme + "://" + domain,
        "actual_url": "",
    }

    def finish(stage, progress, idx=None, check_state="bad"):
        if idx is not None:
            site["checks"][idx] = check_state
            site["issues"].append(progress)
        site["stage"] = stage
        site["progress"] = progress
        return _site_row(site)

    if panel_snap.get("sites_state") != "ok" or panel_snap.get("domains_state") != "ok":
        return finish("incomplete", "宝塔站点或域名表不可读，预留资源状态未知。", 2, "unknown")
    if panel_snap.get("databases_state") != "ok":
        return finish("incomplete", "宝塔数据库表不可读，预留资源状态未知。", 1, "unknown")

    db_rows = [
        d for d in (panel_snap.get("databases") or [])
        if str(d.get("name") or "").strip().lower() == db_name.lower()
    ]
    if len(db_rows) == 0:
        bt_paths, bt_hosts, bt_ids = _index_panel_sites(panel_snap)
        root_key = norm_path_key(root_path)
        cand_hosts = {canon_host(h) for h in hosts if canon_host(h)} | _candidate_hosts(
            domain, os.path.basename((root_path or "").rstrip("/\\"))
        )
        if (
            (not pending.get("proxy_id") or pending.get("proxy_id") not in bt_ids)
            and not (root_key and root_key in bt_paths)
            and not (cand_hosts & bt_hosts)
        ):
            site["proxy_id"] = None
            site["stale"] = True
            site["db_readable"] = sub_db_info.get("state") == "ok"
            dir_ok = dir_info.get("state") == "ok" and dir_info.get("exists") and not dir_info.get("invalid")
            site["checks"] = ["bad", "bad", "bad", "ok" if dir_ok else "bad"]
            return finish("incomplete", "宝塔中已无对应网站与数据库登记，可移除此条待办记录。", 1, "bad")
    if len(db_rows) != 1 or str(db_rows[0].get("username") or "").strip().lower() != db_name.lower():
        return finish("incomplete", "宝塔数据库登记或同名账号缺失，请核对资源。", 1, "bad")
    if pending.get("db_id") not in (None, db_rows[0].get("id")):
        return finish("incomplete", "预留数据库编号已变化，请核对资源。", 1, "bad")

    proxies = [
        p for p in (panel_snap.get("proxies") or [])
        if (pending.get("proxy_id") and p.get("id") == pending.get("proxy_id"))
        or (not pending.get("proxy_id") and {canon_host(h) for h in (p.get("domains") or [])} & {canon_host(h) for h in hosts})
    ]
    if len(proxies) != 1:
        return finish("incomplete", "预留的宝塔反代项目不存在或冲突，请核对资源。", 2, "bad")
    proxy = proxies[0]
    site["proxy_id"] = proxy["id"]
    if proxy.get("meta_state") == "unknown":
        return finish("incomplete", "反代元数据不可读，状态未知。", 2, "unknown")
    if not proxy_rules_match(proxy, hosts, inst_port, domain):
        return finish("incomplete", "预留反代的域名绑定、端口或 Host 已变化，请核对资源。", 2, "bad")

    d_state = dir_info.get("state", "bad")
    if d_state == "unknown":
        return finish("incomplete", dir_info.get("error") or "网站目录无读取权限。", 3, "unknown")
    if not dir_info.get("exists"):
        return finish("incomplete", dir_info.get("error") or "网站目录不存在或已被移除。", 3, "bad")
    if dir_info.get("invalid"):
        return finish("incomplete", dir_info.get("error") or "网站目录路径或软链异常。", 3, "bad")

    has_base_dirs = bool(dir_info.get("has_template_dir") and dir_info.get("has_public_dir"))
    db_state = sub_db_info.get("state", "unknown")
    if db_state == "unknown":
        return finish("incomplete", sub_db_info.get("error") or "无法读取数据库，请检查连接和权限。", 1, "unknown")
    if db_state == "bad":
        return finish("incomplete", sub_db_info.get("error") or "分站数据库异常，请核对资源。", 1, "bad")
    if sub_db_info.get("empty"):
        msg = "已检测到网站文件，数据库还没有业务表。" if has_base_dirs else "文件和 SQL 待导入。"
        return finish("waiting", msg)
    if sub_db_info.get("missing_core") or sub_db_info.get("missing_system"):
        return finish("waiting", "数据库尚未导入完整（缺少 settings/admins 核心表），请导入后再检查。")
    if int(sub_db_info.get("admin_count") or 0) <= 0:
        return finish("waiting", "数据库 admins 表尚无管理员记录，请确认成品 SQL 已完整导入。")

    tpl = str(sub_db_info.get("template") or "default").strip() or "default"
    site["template"] = tpl
    actual_url = str(sub_db_info.get("base_url") or "").strip()
    site["actual_url"] = actual_url
    parsed = parse_base_url(actual_url)
    if not parsed["ok"] or parsed["subpath"]:
        return finish("mismatch", "库内地址含无效字段或子路径，请在外部核对。")
    if parsed["scheme"] != scheme or parsed["host"] != canon_host(domain):
        return finish("mismatch", "地址不一致，已暂停启用。请在外部核对后重新检查。")
    if not has_base_dirs:
        return finish("waiting", "已检测到业务表，请检查 template/ 和 public/ 的解压层级。")
    if tpl not in set(dir_info.get("templates_with_index") or ()):
        return finish("waiting", "未找到启用模板 template/" + tpl + " 的首页文件，请检查解压层级。")
    if pending.get("failed"):
        return finish("failed", "启用未完成，请核对主库登记、反代和实例状态后重新检查。")
    return finish("ready", "文件、业务表和地址已核对。")


def reconcile_instance(
    inst_meta,
    main_db,
    subsite_dbs,
    dir_infos,
    panel_snap,
    pending_items=(),
    passthrough_probes=None,
):
    """Pure 4-way reconciliation producing UI-ready instance & site dicts."""
    port = int(inst_meta["port"])
    panel_go = inst_meta.get("panel_go")
    probes = passthrough_probes or {}
    evidence = list(inst_meta.get("evidence") or [])

    if main_db.get("state") != "ok":
        if main_db.get("error"):
            evidence.append(main_db["error"])
        return {
            "instance": {
                "id": inst_meta["id"],
                "name": inst_meta["name"],
                "port": port,
                "running": bool(inst_meta.get("running")),
                "path": inst_meta.get("path", ""),
                "main_db": inst_meta.get("main_db", ""),
                "db_status": main_db.get("state") or "unknown",
                "default_domain": "",
                "host_only": True,
                "sites": [],
            },
            "evidence": evidence,
        }

    rows = list(main_db.get("rows") or [])
    valid_ids = {int(r["id"]) for r in rows}
    main_db_name = str(inst_meta.get("main_db") or "").strip().lower()
    panel_go_id = panel_go.get("id") if isinstance(panel_go, dict) else None
    panel_tables_ok = (
        panel_snap.get("sites_state") == "ok"
        and panel_snap.get("domains_state") == "ok"
        and panel_snap.get("databases_state") == "ok"
    )
    bt_paths, bt_hosts, _ = (
        _index_panel_sites(panel_snap, exclude_go_id=panel_go_id)
        if panel_tables_ok else (set(), set(), set())
    )

    db_counts, user_counts, root_counts = {}, {}, {}
    for r in rows:
        dk = (r.get("db") or "").strip().lower()
        uk = (r.get("db_user") or "").strip().lower()
        rk = norm_path_key(r.get("root") or "")
        if dk:
            db_counts[dk] = db_counts.get(dk, 0) + 1
        if uk:
            user_counts[uk] = user_counts.get(uk, 0) + 1
        if rk:
            root_counts[rk] = root_counts.get(rk, 0) + 1

    panel_dbs_by_name = {}
    if panel_snap.get("databases_state") == "ok":
        for d in panel_snap.get("databases") or []:
            dn = str(d.get("name") or "").strip().lower()
            if dn:
                panel_dbs_by_name.setdefault(dn, []).append(d)

    sites = []
    for r in sorted(rows, key=lambda item: int(item["id"])):
        sid = int(r["id"])
        checks = ["ok", "ok", "ok", "ok"]
        issues = []
        db_name = str(r.get("db") or "").strip()
        db_user = str(r.get("db_user") or "").strip()
        root_path = str(r.get("root") or "").strip()
        parent_id = int(r.get("parent") or 0)
        shared_db = bool(db_name and db_counts.get(db_name.lower(), 0) > 1)
        shared_root = bool(root_path and root_counts.get(norm_path_key(root_path), 0) > 1)
        shared_user = bool(db_user and user_counts.get(db_user.lower(), 0) > 1)

        if int(r.get("status", 1)) != 1:
            checks[0] = "bad"
            issues.append("主库登记未启用 (status!=1)")
        if not r.get("mysql_valid", True) or not db_name:
            checks[0] = "bad"
            issues.append("主库数据库连接配置无效")
        if not is_local_host(r.get("db_host") or "127.0.0.1"):
            checks[0] = "bad"
            issues.append("拒绝非本机数据库地址")
        if shared_db:
            checks[0] = "bad"
            issues.append("多个站点共用同一数据库 " + db_name)
        if shared_root:
            checks[0] = "bad"
            issues.append("多个站点共用同一目录")
        if parent_id != 0 and (parent_id == sid or parent_id not in valid_ids):
            checks[0] = "bad"
            issues.append("parent_id 关联站点不存在或循环")

        sub = subsite_dbs.get(sid) or {"state": "unknown", "error": "未读取子库状态"}
        domain, scheme, template, cms_hosts, subpath = "", "", "", [], False
        if panel_snap.get("databases_state") != "ok":
            db_registered, matches = "unknown", []
        else:
            matches = panel_dbs_by_name.get(db_name.lower(), []) if db_name else []
            db_registered = "ok" if len(matches) == 1 else "bad"

        sub_ok_for_host = (
            sub.get("state") == "ok"
            and (
                sub.get("empty")
                or sub.get("missing_core")
                or sub.get("missing_system")
                or _primary_public_base(sub.get("base_url")) is None
            )
        )
        host_only = bool(sid == 1 and sub_ok_for_host)
        if host_only:
            issues = []
            checks = ["ok", main_db["state"], "ok", "ok"]
        elif sub.get("state") == "unknown":
            checks[1] = "unknown"
            issues.append(sub.get("error") or "子库无法连接或无读取权限")
        elif sub.get("state") == "bad" or sub.get("empty") or sub.get("missing_core") or sub.get("missing_system"):
            checks[1] = "bad"
            issues.append(sub.get("error") or "子库缺少核心 settings 配置")
        else:
            template = str(sub.get("template") or "default").strip() or "default"
            parsed_base = parse_base_url(str(sub.get("base_url") or "").strip())
            if not parsed_base["ok"]:
                checks[1] = "bad"
                issues.append("子库 settings.system.base_url 无效")
            else:
                domain, scheme, subpath = parsed_base["host"], parsed_base["scheme"], parsed_base["subpath"]
                cms_hosts.append(domain)
            for extra_url in sub.get("extra_urls") or ():
                ep = parse_base_url(extra_url)
                if ep["ok"] and ep["host"] and ep["host"] not in cms_hosts:
                    cms_hosts.append(ep["host"])
            if shared_db:
                checks[1] = "bad"
            elif db_registered == "unknown":
                checks[1] = "unknown"
                issues.append("宝塔数据库登记表不可读")
            elif db_registered == "bad":
                checks[1] = "bad"
                issues.append("数据库未在宝塔面板登记")

        p_res = reconcile_proxy(
            site_id=sid,
            domain="127.0.0.1" if host_only else domain,
            cms_hosts=cms_hosts,
            instance_port=port,
            panel_go_site=panel_go,
            panel_snap=panel_snap,
            passthrough_probe=probes.get(sid),
        )
        checks[2] = p_res["state"]
        issues.extend(p_res["issues"])
        proxy_id = p_res["proxy_id"]
        hosts = list(cms_hosts) + [pd for pd in p_res["proxy_domains"] if pd not in cms_hosts]

        d_info = dir_infos.get(sid) or {"state": "unknown", "error": "目录未检查"}
        if d_info.get("state") == "unknown":
            checks[3] = "unknown"
            issues.append(d_info.get("error") or "站点目录无读取权限")
        elif d_info.get("state") == "bad" or not d_info.get("exists") or d_info.get("invalid"):
            checks[3] = "bad"
            issues.append(d_info.get("error") or "站点目录缺失或路径异常")
        elif shared_root and sid != 1:
            checks[3] = "bad"
        elif not host_only:
            if not d_info.get("has_public_dir") or not d_info.get("has_template_dir"):
                checks[3] = "bad"
                issues.append("站点目录缺少 template/ 或 public/")
            elif template and template not in set(d_info.get("templates_read") or ()):
                checks[3] = "bad"
                issues.append("缺少子库启用的模板目录 template/" + template)

        protected = bool(
            sid == 1
            or "unknown" in checks
            or parent_id != 0
            or shared_db
            or shared_root
            or subpath
            or d_info.get("invalid")
        )

        is_main_db = bool(r.get("use_default")) or (bool(db_name) and db_name.lower() == main_db_name)
        in_baota_db = is_main_db or len(matches) > 0
        site_hosts = {canon_host(h) for h in cms_hosts if canon_host(h)} | _candidate_hosts(
            r.get("name"), os.path.basename((root_path or "").rstrip("/\\"))
        )
        root_key = norm_path_key(root_path)
        in_baota_sites = (
            proxy_id is not None
            or bool(root_key and root_key in bt_paths)
            or bool(site_hosts & bt_hosts)
        )
        stale = bool(panel_tables_ok and sid > 1 and not host_only and not in_baota_db and not in_baota_sites)
        if stale:
            dir_ok = d_info.get("state") == "ok" and d_info.get("exists") and not d_info.get("invalid")
            checks = ["bad", "bad", "bad", "ok" if dir_ok else "bad"]
            issues = ["宝塔面板中已无对应网站与数据库，主库仍保留残留记录"]
            if sub.get("state") == "ok":
                issues.append("分站数据库仍可读取，请确认该站点已停用")
            if d_info.get("exists"):
                issues.append("磁盘目录仍在，移除记录不会删除现有文件")
            protected = False

        proxy_ps = next(
            (p.get("ps") for p in panel_snap.get("proxies", []) if proxy_id is not None and p.get("id") == proxy_id),
            "",
        )
        db_ps = matches[0].get("ps") if len(matches) == 1 else ""
        sites.append(_site_row({
            "id": sid,
            "name": str(r.get("name") or "").strip(),
            "domain": domain,
            "remark": _remark(domain, root_path, proxy_ps, db_ps),
            "host_only": host_only,
            "db": db_name,
            "checks": checks,
            "proxy_host": p_res["proxy_host"],
            "proxy_id": proxy_id,
            "hosts": hosts,
            "template": template,
            "root": root_path,
            "issues": issues,
            "protected": protected,
            "scheme": scheme,
            "shared_db_user": shared_user,
            "stale": stale,
            "db_readable": sub.get("state") == "ok",
            "upstream_port": p_res["upstream_port"],
        }))

    for item, p_dir, p_db in pending_items:
        sites.append(reconcile_pending_site(item, port, panel_snap, p_dir, p_db))

    sites.sort(key=lambda s: (s["id"] == 1, not s["bad"], not s["stale"], not s["unknown"], not s["todo"], s["id"]))
    primary = next((s for s in sites if s["id"] == 1), {})
    default_domain = primary.get("domain") or ""
    return {
        "instance": {
            "id": inst_meta["id"],
            "name": inst_meta["name"],
            "port": port,
            "running": bool(inst_meta.get("running")),
            "path": inst_meta.get("path", ""),
            "main_db": inst_meta.get("main_db", ""),
            "db_status": "ok",
            "default_domain": default_domain,
            "host_only": bool(primary.get("host_only", not default_domain)),
            "sites": sites,
        },
        "evidence": evidence,
    }


def repair_plan(site, port):
    require(
        not site.get("protected")
        and site.get("checks") == ["ok", "ok", "bad", "ok"]
        and site.get("proxy_id") is None
        and bool(site.get("hosts"))
        and site.get("domain") in site.get("hosts"),
        "仅支持补建缺失反代，复杂规则和不确定归属请人工核对",
    )
    return {
        "domain": site["domain"],
        "hosts": list(site["hosts"]),
        "root": site["root"],
        "db": site["db"],
        "proxy_host": site["domain"],
        "upstream": "127.0.0.1:" + str(port),
        "errors": [],
    }
