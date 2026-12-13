"""Pure Functional Core for AnQiCMS 4-way site reconciliation and planning.

Contains zero I/O (no filesystem, database, network, or Baota panel calls).
All inputs and outputs are plain Python dicts/lists/primitives.
Compatible with Python 3.7 through Python 3.13+.
"""

import os
from urllib.parse import urlsplit

from .guard import Denied, digest, require

_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
_PASSTHROUGH_HEADERS = frozenset({"$host", "$http_host", "$server_name"})


def canon_host(value):
    if not isinstance(value, str):
        return ""
    raw = value.strip().lower()
    if not raw:
        return ""
    if raw in _PASSTHROUGH_HEADERS:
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
    if not isinstance(raw_url, str) or not raw_url.strip():
        return {"ok": False, "scheme": "", "host": "", "subpath": False}
    text = raw_url.strip()
    try:
        parsed = urlsplit(text)
        port = parsed.port
    except ValueError:
        return {"ok": False, "scheme": "", "host": "", "subpath": False}
    scheme = (parsed.scheme or "").lower()
    if (
        scheme not in ("http", "https")
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or not parsed.hostname
    ):
        return {"ok": False, "scheme": "", "host": "", "subpath": False}
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        return {"ok": False, "scheme": scheme, "host": canon_host(parsed.hostname), "subpath": False}
    path = parsed.path or "/"
    host = canon_host(parsed.hostname)
    if not host:
        return {"ok": False, "scheme": "", "host": "", "subpath": False}
    if path != "/":
        return {"ok": True, "scheme": scheme, "host": host, "subpath": True}
    return {"ok": True, "scheme": scheme, "host": host, "subpath": False}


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


def evaluate_backup(proxy_id, panel_db_id, backup_state, backup_rows):
    if backup_state != "ok":
        return {
            "status": "unknown",
            "db_status": "unknown",
            "site_status": "unknown",
            "last_time": None,
            "detail": "宝塔备份表无法读取",
        }
    rows = backup_rows or []

    def classify(btype, pid):
        if pid is None:
            return "uncovered", None
        matches = [r for r in rows if r.get("type") == btype and r.get("pid") == pid]
        if not matches:
            return "uncovered", None
        latest = sorted(matches, key=lambda r: (str(r.get("addtime") or ""), int(r.get("id") or 0)))[-1]
        size = int(latest.get("size") or 0)
        file_ok = latest.get("file_ok", True)
        if file_ok == "unknown":
            return "unknown", latest.get("addtime")
        if size <= 0 or file_ok is False:
            return "failed", latest.get("addtime")
        return "ok", latest.get("addtime")

    db_st, db_time = classify(1, panel_db_id)
    site_st, site_time = classify(0, proxy_id) if proxy_id is not None else ("uncovered", None)
    last_time = db_time or site_time
    if "unknown" in (db_st, site_st):
        overall = "unknown"
    elif "failed" in (db_st, site_st):
        overall = "failed"
    elif db_st == "ok":
        overall = "ok"
    else:
        overall = "uncovered"
    return {
        "status": overall,
        "db_status": db_st,
        "site_status": site_st,
        "last_time": last_time,
        "detail": overall,
    }


def _redirects_cover_aliases(proxy, canonical_domain, covered_hosts):
    """Check if Baota proxy redirect metadata 301/302-redirects remaining bound domains to canonical_domain."""
    redirects = proxy.get("redirects") or []
    if not redirects:
        return set()
    canon = canon_host(canonical_domain)
    redirected = set()
    for item in redirects:
        if not isinstance(item, dict):
            continue
        if item.get("status", True) is False:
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
    canon_dom = canon_host(domain)
    if not canon_dom:
        return {
            "state": "unknown",
            "proxy_id": None,
            "proxy_domains": [],
            "proxy_host": "",
            "upstream_port": None,
            "custom_rules": False,
            "issues": ["未取得有效规范域名，无法核对反代归属"],
        }
    if site_id == 1 and is_local_host(canon_dom):
        return {
            "state": "ok",
            "proxy_id": None,
            "proxy_domains": [],
            "proxy_host": "",
            "upstream_port": instance_port,
            "custom_rules": False,
            "issues": [],
        }
    if panel_snap.get("sites_state") != "ok" or panel_snap.get("domains_state") != "ok":
        return {
            "state": "unknown",
            "proxy_id": None,
            "proxy_domains": [],
            "proxy_host": "",
            "upstream_port": None,
            "custom_rules": False,
            "issues": ["宝塔站点或域名表不可读，反代状态未知"],
        }

    cms_set = {canon_host(h) for h in (cms_hosts or [canon_dom]) if canon_host(h)}
    cms_set.add(canon_dom)

    matched = []
    for p in panel_snap.get("proxies", []):
        p_set = {canon_host(d) for d in (p.get("domains") or []) if canon_host(d)}
        if cms_set & p_set:
            matched.append(p)

    other_conflicts = []
    for other in list(panel_snap.get("other_sites") or []) + list(panel_snap.get("go_projects") or []):
        if site_id == 1 and panel_go_site and other.get("id") == panel_go_site.get("id"):
            continue
        o_set = {canon_host(d) for d in (other.get("domains") or []) if canon_host(d)}
        if cms_set & o_set:
            other_conflicts.append(str(other.get("name") or other.get("id")))

    if len(matched) > 1:
        ids_txt = ", ".join("#" + str(p["id"]) for p in matched)
        return {
            "state": "bad",
            "proxy_id": None,
            "proxy_domains": [],
            "proxy_host": "",
            "upstream_port": None,
            "custom_rules": False,
            "issues": ["命中多个宝塔反代项目 (" + ids_txt + ")"],
        }

    if not matched:
        if site_id == 1 and panel_go_site:
            go_set = {canon_host(d) for d in (panel_go_site.get("domains") or []) if canon_host(d)}
            if not go_set or (cms_set & go_set):
                if other_conflicts:
                    return {
                        "state": "bad",
                        "proxy_id": None,
                        "proxy_domains": sorted(go_set),
                        "proxy_host": "",
                        "upstream_port": instance_port,
                        "custom_rules": False,
                        "issues": ["域名与其他宝塔站点冲突：" + "、".join(other_conflicts)],
                    }
                if not panel_go_site.get("enabled", True):
                    return {
                        "state": "bad",
                        "proxy_id": None,
                        "proxy_domains": sorted(go_set),
                        "proxy_host": "",
                        "upstream_port": instance_port,
                        "custom_rules": False,
                        "issues": ["默认主站关联的 Go 项目处于停用状态"],
                    }
                return {
                    "state": "ok",
                    "proxy_id": None,
                    "proxy_domains": sorted(go_set),
                    "proxy_host": "",
                    "upstream_port": instance_port,
                    "custom_rules": False,
                    "issues": [],
                }
        msg = "域名已被非反代站点占用：" + "、".join(other_conflicts) if other_conflicts else "缺少宝塔原生反代"
        return {
            "state": "bad",
            "proxy_id": None,
            "proxy_domains": [],
            "proxy_host": "",
            "upstream_port": None,
            "custom_rules": False,
            "issues": [msg],
        }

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
        return {
            "state": "unknown",
            "proxy_id": proxy["id"],
            "proxy_domains": p_domains,
            "proxy_host": "",
            "upstream_port": None,
            "custom_rules": bool(proxy.get("custom_rules")),
            "issues": ["反代元数据无法读取，状态未知"],
        }

    missing_bindings = sorted(cms_set - p_set)
    if missing_bindings:
        state = "bad"
        issues.append("反代缺少域名绑定：" + "、".join(missing_bindings))

    rules = proxy.get("rules") or []
    root_rules = [r for r in rules if r.get("location") in ("", "/")]
    rule = root_rules[0] if root_rules else (rules[0] if rules else None)
    if not isinstance(rule, dict):
        return {
            "state": "bad",
            "proxy_id": proxy["id"],
            "proxy_domains": p_domains,
            "proxy_host": "",
            "upstream_port": None,
            "custom_rules": bool(proxy.get("custom_rules")),
            "issues": issues + ["反代缺少根路径转发规则"],
        }

    u_host = rule.get("upstream_host") or ""
    u_port = rule.get("upstream_port")
    p_host = str(rule.get("proxy_host") or "").strip()
    p_host_canon = canon_host(p_host)

    if not is_local_host(u_host) or u_port != int(instance_port):
        state = "bad"
        issues.append("反代上游端口不符")
    elif p_host_canon in _PASSTHROUGH_HEADERS or not p_host_canon:
        uncovered = p_set - cms_set - _redirects_cover_aliases(proxy, canon_dom, cms_set)
        if not uncovered:
            pass
        elif passthrough_probe == "ok":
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

    return {
        "state": state,
        "proxy_id": proxy["id"],
        "proxy_domains": p_domains,
        "proxy_host": p_host,
        "upstream_port": u_port,
        "custom_rules": bool(proxy.get("custom_rules")),
        "issues": issues,
    }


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


def _index_panel_sites(panel_snap):
    all_sites = (
        list(panel_snap.get("proxies") or [])
        + list(panel_snap.get("other_sites") or [])
        + list(panel_snap.get("go_projects") or [])
    )
    paths = set()
    hosts = set()
    ids = set()
    for bs in all_sites:
        if bs.get("id") is not None:
            ids.add(bs.get("id"))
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


def reconcile_pending_site(pending, inst_port, panel_snap, dir_info, sub_db_info):
    """Pure state derivation for a deferred-registration prepared subsite."""
    sid = int(pending["id"])
    domain = pending["domain"]
    scheme = pending.get("scheme") or "https"
    hosts = list(pending.get("hosts") or [domain])
    db_name = pending["db"]
    root_path = pending["root"]
    target_url = scheme + "://" + domain

    site = {
        "id": sid,
        "domain": domain,
        "remark": _remark(domain, root_path, pending.get("remark")),
        "hosts": hosts,
        "root": root_path,
        "scheme": scheme,
        "parent": 0,
        "db": db_name,
        "db_user": db_name,
        "template": "",
        "proxy_id": pending.get("proxy_id"),
        "proxy_host": domain,
        "upstream_port": inst_port,
        "target_url": target_url,
        "actual_url": "",
        "checks": ["ok", "ok", "ok", "ok"],
        "issues": [],
        "protected": True,
        "protect_reasons": [],
        "backup": {"status": "uncovered", "db_status": "uncovered", "site_status": "uncovered", "last_time": None, "detail": "待启用分站"},
        "db_registered": "ok",
        "stale": False,
        "shared_db_user": False,
        "external_storage": False,
        "custom_proxy_rules": False,
    }

    def finish(stage, progress, idx=None, check_state="bad"):
        if idx is not None:
            site["checks"][idx] = check_state
            site["issues"].append(progress)
        site["stage"] = stage
        site["progress"] = progress
        return site

    if panel_snap.get("sites_state") != "ok" or panel_snap.get("domains_state") != "ok":
        return finish("incomplete", "宝塔站点或域名表不可读，预留资源状态未知。", 2, "unknown")
    if panel_snap.get("databases_state") != "ok":
        return finish("incomplete", "宝塔数据库表不可读，预留资源状态未知。", 1, "unknown")

    db_rows = [
        d for d in (panel_snap.get("databases") or [])
        if str(d.get("name") or "").strip().lower() == db_name.lower()
    ]
    if len(db_rows) == 0 and sub_db_info.get("state") != "ok":
        bt_paths, bt_hosts, bt_ids = _index_panel_sites(panel_snap)
        root_key = norm_path_key(root_path)
        cand_hosts = {canon_host(h) for h in hosts if canon_host(h)} | _candidate_hosts(domain, os.path.basename((root_path or "").rstrip("/\\")))
        site_gone = (
            (not pending.get("proxy_id") or pending.get("proxy_id") not in bt_ids)
            and not (root_key and root_key in bt_paths)
            and not (cand_hosts & bt_hosts)
        )
        if site_gone:
            site["db_registered"] = "bad"
            site["proxy_id"] = None
            site["stale"] = True
            site["checks"] = ["bad", "bad", "bad", "ok" if (dir_info.get("state") == "ok" and dir_info.get("exists") and not dir_info.get("invalid")) else "bad"]
            return finish("incomplete", "宝塔中的对应网站与数据库均已删除，可移除此条待办记录。", 1, "bad")
    if len(db_rows) != 1 or str(db_rows[0].get("username") or "").strip().lower() != db_name.lower():
        site["db_registered"] = "bad"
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
    templates_on_disk = set(dir_info.get("templates_with_index") or ())
    if tpl not in templates_on_disk:
        return finish("waiting", "未找到启用模板 template/" + tpl + " 的首页文件，请检查解压层级。")

    if pending.get("failed"):
        return finish("failed", "验站未通过，已回退主库登记。请核对入口和站点内容。")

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
    """Pure 4-way reconciliation for one AnQiCMS instance and its sites."""
    port = int(inst_meta["port"])
    panel_go = inst_meta.get("panel_go")
    probes = passthrough_probes or {}
    evidence = list(inst_meta.get("evidence") or [])

    if main_db.get("state") != "ok":
        db_status = main_db.get("state") or "unknown"
        if main_db.get("error"):
            evidence.append(main_db["error"])
        if any(
            r.get("upstream_port") == port
            for p in (panel_snap.get("proxies") or [])
            for r in (p.get("rules") or [])
        ):
            evidence.append("主库未完成核对，指向端口 :" + str(port) + " 的反代不判定为孤儿反代")
        return {
            "instance": {
                "id": inst_meta["id"],
                "name": inst_meta["name"],
                "port": port,
                "running": bool(inst_meta.get("running")),
                "path": inst_meta.get("path", ""),
                "main_db": inst_meta.get("main_db", ""),
                "panel_site_id": panel_go.get("id") if isinstance(panel_go, dict) else None,
                "db_status": db_status,
                "startup_phase": inst_meta.get("startup_phase"),
                "sites": [],
            },
            "evidence": evidence,
        }

    rows = list(main_db.get("rows") or [])
    valid_ids = {int(r["id"]) for r in rows}
    parent_ids = {int(r.get("parent") or 0) for r in rows if int(r.get("parent") or 0) > 0}
    main_db_name = str(inst_meta.get("main_db") or "").strip().lower()
    panel_tables_ok = (
        panel_snap.get("sites_state") == "ok"
        and panel_snap.get("domains_state") == "ok"
        and panel_snap.get("databases_state") == "ok"
    )
    bt_paths, bt_hosts, _ = _index_panel_sites(panel_snap) if panel_tables_ok else (set(), set(), set())

    db_counts = {}
    user_counts = {}
    root_counts = {}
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
    claimed_proxy_ids = set()
    unknown_db_sids = set()
    stale_candidates = {}

    for r in sorted(rows, key=lambda item: int(item["id"])):
        sid = int(r["id"])
        checks = ["ok", "ok", "ok", "ok"]
        issues = []
        protect_reasons = []

        db_name = str(r.get("db") or "").strip()
        db_user = str(r.get("db_user") or "").strip()
        root_path = str(r.get("root") or "").strip()
        parent_id = int(r.get("parent") or 0)
        shared_db = bool(db_name and db_counts.get(db_name.lower(), 0) > 1)
        shared_root = bool(root_path and root_counts.get(norm_path_key(root_path), 0) > 1)
        shared_user = bool(db_user and user_counts.get(db_user.lower(), 0) > 1)

        # 0. Registration (`websites`)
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
            protect_reasons.append("与其他站点共用数据库")
        if shared_root:
            checks[0] = "bad"
            issues.append("多个站点共用同一目录")
            protect_reasons.append("与其他站点共用目录")
        if parent_id != 0:
            protect_reasons.append("存在父子或多语言关联站点")
            if parent_id == sid or parent_id not in valid_ids:
                checks[0] = "bad"
                issues.append("parent_id 关联站点不存在或循环")

        # 1. Subsite database & Baota `databases` registration
        sub = subsite_dbs.get(sid) or {"state": "unknown", "error": "未读取子库状态"}
        domain = ""
        scheme = ""
        template = ""
        cms_hosts = []
        external_storage = False
        panel_db_id = None

        matches = []
        if panel_snap.get("databases_state") != "ok":
            db_registered = "unknown"
        else:
            matches = panel_dbs_by_name.get(db_name.lower(), []) if db_name else []
            db_registered = "ok" if len(matches) == 1 else "bad"
            if len(matches) == 1:
                panel_db_id = matches[0].get("id")

        host_only = sid == 1 and not str(sub.get("base_url") or "").strip()
        if host_only:
            # The websites query already proved main DB connectivity.
            issues = []
            checks = ["ok", main_db["state"], "ok", "ok"]
        elif sub.get("state") == "unknown":
            checks[1] = "unknown"
            unknown_db_sids.add(sid)
            issues.append(sub.get("error") or "子库无法连接或无读取权限")
        elif sub.get("state") == "bad" or sub.get("empty") or sub.get("missing_core") or sub.get("missing_system"):
            checks[1] = "bad"
            issues.append(sub.get("error") or "子库缺少核心 settings 配置")
        else:
            template = str(sub.get("template") or "default").strip() or "default"
            external_storage = bool(sub.get("external_storage"))
            if external_storage:
                protect_reasons.append("使用外置对象存储")
            if sub.get("multi_lang_open"):
                protect_reasons.append("启用多语言站点关联")
            raw_base = str(sub.get("base_url") or "").strip()
            parsed_base = parse_base_url(raw_base)
            if not parsed_base["ok"]:
                checks[1] = "bad"
                issues.append("子库 settings.system.base_url 无效")
            else:
                domain = parsed_base["host"]
                scheme = parsed_base["scheme"]
                if parsed_base["subpath"]:
                    protect_reasons.append("使用子目录路径路由")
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

        # 2. Reverse proxy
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
        if proxy_id is not None:
            claimed_proxy_ids.add(proxy_id)

        hosts = list(cms_hosts)
        for pd in p_res["proxy_domains"]:
            if pd not in hosts:
                hosts.append(pd)

        # 3. Physical directory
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

        backup = evaluate_backup(
            proxy_id=proxy_id,
            panel_db_id=panel_db_id,
            backup_state=panel_snap.get("backups_state", "unknown"),
            backup_rows=panel_snap.get("backups"),
        )

        if sid == 1:
            protect_reasons.insert(0, "默认主站受保护")
        if "unknown" in checks:
            protect_reasons.append("存在未确认状态，禁止自动变更")
        if p_res["custom_rules"]:
            protect_reasons.append("存在自定义反代规则")

        protected = bool(
            sid == 1
            or "unknown" in checks
            or parent_id != 0
            or shared_db
            or shared_root
            or external_storage
            or p_res["custom_rules"]
            or d_info.get("invalid")
        )

        db_missing = bool(sub.get("db_missing")) or (
            sub.get("state") == "bad" and "1049" in str(sub.get("error") or "")
        )
        db_dead = db_missing or (sub.get("state") == "unknown" and bool(sub.get("auth_denied")))
        if (
            panel_tables_ok
            and sid > 1
            and not host_only
            and parent_id == 0
            and sid not in parent_ids
            and not shared_db
            and not shared_root
            and not shared_user
            and not r.get("use_default")
            and bool(db_name)
            and r.get("mysql_valid", True)
            and db_name.lower() != main_db_name
            and len(matches) == 0
            and db_dead
            and proxy_id is None
            and d_info.get("state") != "unknown"
            and not d_info.get("invalid")
        ):
            root_key = norm_path_key(root_path)
            cand_hosts = _candidate_hosts(r.get("name"), os.path.basename((root_path or "").rstrip("/\\")))
            if not (root_key and root_key in bt_paths) and not (cand_hosts & bt_hosts):
                stale_candidates[sid] = (cand_hosts, bool(d_info.get("exists")))

        proxy_ps = next((p.get("ps") for p in panel_snap.get("proxies", [])
                         if proxy_id is not None and p.get("id") == proxy_id), "")
        db_ps = matches[0].get("ps") if len(matches) == 1 else ""
        sites.append({
            "id": sid,
            "name": str(r.get("name") or "").strip(),
            "remark": _remark(domain, root_path, proxy_ps, db_ps),
            "host_only": host_only,
            "domain": domain,
            "db": db_name,
            "db_user": db_user,
            "root": root_path,
            "hosts": hosts,
            "template": template,
            "checks": checks,
            "issues": list(dict.fromkeys(issues)),
            "protected": protected,
            "protect_reasons": list(dict.fromkeys(protect_reasons)),
            "proxy_id": proxy_id,
            "proxy_host": p_res["proxy_host"],
            "upstream_port": p_res["upstream_port"],
            "parent": parent_id,
            "scheme": scheme,
            "backup": backup,
            "db_registered": db_registered,
            "stale": False,
            "use_default_db_auth": bool(r.get("use_default")),
            "shared_db_user": shared_user,
            "shared_db": shared_db,
            "shared_root": shared_root,
            "external_storage": external_storage,
            "custom_proxy_rules": p_res["custom_rules"],
        })

    # Append deferred-registration pending sites for this instance
    for item, p_dir, p_db in pending_items:
        p_site = reconcile_pending_site(item, port, panel_snap, p_dir, p_db)
        if p_site.get("proxy_id") is not None:
            claimed_proxy_ids.add(p_site["proxy_id"])
        sites.append(p_site)

    # Unclaimed proxies pointing to this port (or with unreadable proxy metadata)
    unclaimed_on_port = [
        p for p in (panel_snap.get("proxies") or [])
        if p.get("id") not in claimed_proxy_ids
        and any(r.get("upstream_port") == port and is_local_host(r.get("upstream_host") or "") for r in (p.get("rules") or []))
    ]
    unclaimed_ambiguous = bool(unclaimed_on_port) or any(
        p.get("id") not in claimed_proxy_ids and p.get("meta_state") == "unknown"
        for p in (panel_snap.get("proxies") or [])
    )

    for s in sites:
        if s.get("stage"):
            continue
        cand = stale_candidates.get(s["id"])
        if cand is None:
            continue
        cand_hosts, dir_exists = cand
        if not cand_hosts and unclaimed_ambiguous:
            continue
        unknown_db_sids.discard(s["id"])
        s["stale"] = True
        s["checks"] = ["bad", "bad", "bad", "ok" if (dir_exists and s["checks"][3] == "ok") else "bad"]
        stale_issues = ["宝塔面板中的对应网站与数据库均已删除，主库仍保留残留记录"]
        if dir_exists:
            stale_issues.append("磁盘目录仍在，移除记录不会删除现有文件")
        s["issues"] = stale_issues
        s["protect_reasons"] = []
        s["protected"] = False

    if unclaimed_on_port and unknown_db_sids:
        evidence.append("因存在未完成核对的子库，指向 :" + str(port) + " 的未匹配反代严禁判定为孤儿反代")

    return {
        "instance": {
            "id": inst_meta["id"],
            "name": inst_meta["name"],
            "port": port,
            "running": bool(inst_meta.get("running")),
            "path": inst_meta.get("path", ""),
            "main_db": inst_meta.get("main_db", ""),
            "panel_site_id": panel_go.get("id") if isinstance(panel_go, dict) else None,
            "db_status": "ok",
            "startup_phase": inst_meta.get("startup_phase"),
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


def impact_summary(sites):
    active = {
        str(s["id"]): {k: s.get(k) for k in ("id", "domain", "hosts", "db", "root", "scheme")}
        for s in sites
        if not s.get("stage") and s.get("checks", ["bad"])[0] == "ok"
    }
    return len(active), digest(active)


def plan_digest(kind, uid, port, rows, site=None, neighbors=0, impact=""):
    return digest({
        "kind": kind,
        "uid": uid,
        "port": int(port),
        "rows": rows,
        "site": site,
        "neighbors": int(neighbors),
        "impact": str(impact),
    })


def catalog(discovery, now):
    """Project reconciled instance/site records into operator UI state."""
    instances = []
    for raw in discovery.get("instances") or []:
        inst = {k: raw[k] for k in ("id", "name", "port", "running")}
        primary = next((s for s in raw.get("sites") or [] if s["id"] == 1), {})
        inst.update(path=raw.get("path", ""), main_db=raw.get("main_db", ""),
                    default_domain=primary.get("domain") or "",
                    host_only=bool(primary.get("host_only", not primary.get("domain"))))
        inst["db_status"] = raw.get("db_status", "ok")
        sites = []
        for record in raw.get("sites") or []:
            row = {
                k: record.get(k)
                for k in (
                    "id",
                    "name",
                    "domain",
                    "remark",
                    "host_only",
                    "db",
                    "checks",
                    "proxy_host",
                    "proxy_id",
                    "hosts",
                    "template",
                    "root",
                    "parent",
                    "issues",
                    "protected",
                    "scheme",
                    "backup",
                    "custom_proxy_rules",
                    "shared_db_user",
                    "db_registered",
                    "stale",
                    "protect_reasons",
                    "external_storage",
                    "upstream_port",
                    "stage",
                    "target_url",
                    "actual_url",
                    "progress",
                )
            }
            row["stale"] = bool(row.get("stale"))
            row["todo"] = row["stage"] in ("waiting", "ready", "mismatch", "failed", "incomplete")
            row["bad"] = "bad" in (row["checks"] or ())
            row["unknown"] = "unknown" in (row["checks"] or ())
            row["protected"] = bool(row["protected"] or row["unknown"] or row["todo"])
            row["protect_reasons"] = list(dict.fromkeys(row["protect_reasons"] or []))
            row["signature"] = digest(row)
            sites.append(row)
        inst["sites"] = sorted(
            sites,
            key=lambda s: (s["id"] == 1, not s["bad"], not s["stale"], not s["unknown"], not s["todo"], s["id"]),
        )
        instances.append(inst)
    return {
        "instances": instances,
        "evidence": list(discovery.get("evidence") or []),
        "inspected": int(now),
    }
