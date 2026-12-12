"""Generate immutable source and destination mappings from current observations."""

import re
import secrets

from .domains import conflicts
from .guard import digest, folder, identifier, number, require

WRITERS = ["后台编辑和上传", "公开表单、评论与投稿", "订单回调", "定时采集与外发任务"]


def version(value):
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value), "CMS 版本无法核对")
    return tuple(map(int, value.split(".")))


def order(inst, ids):
    require(isinstance(ids, list) and 1 <= len(ids) <= 100, "请选择 1–100 个分站")
    for sid in ids:
        number(sid, 2, 2**32 - 1)
    require(len(ids) == len(set(ids)), "分站清单重复")
    group = set(ids)
    rows = inst["records"]
    require(all(str(i) in rows for i in group), "源站 ID 已变更")
    for s in rows.values():
        if s["parent"]:
            require((s["id"] in group) == (s["parent"] in group), "请选中完整的父子站依赖")
    result = []
    while group:
        ready = sorted(i for i in group if rows[str(i)]["parent"] == 0 or rows[str(i)]["parent"] in result)
        require(ready, "父子站关系存在循环或缺少依赖")
        result.extend(ready)
        group.difference_update(ready)
    return result


def read_source(node, uid, sid):
    state = node.state()
    inst = state["instances"][uid]
    row = inst["records"][str(sid)]
    site = node.inspect(state, inst, row)
    require(
        not site["protected"] and site["checks"] == ["ok"] * 4, "源站四端未通过、受保护或读取失败，请先巡检"
    )
    folder(site["root"].removeprefix("/www/wwwroot/"))
    require(site["root"].startswith("/www/wwwroot/"), "源站路径超出站点目录")
    resources = node.resources(uid, sid)
    return {
        **site,
        "resources": resources,
        "metadata": digest(row),
        "port": inst["port"],
        "host": node.id,
        "instance": uid,
    }


def build(node, peer, uid, target, ids, names, quota, stopped=False):
    source, dest = node.instance(uid), peer.instance(target)
    require(node.id != peer.id, "禁止向同机别名迁移")
    require(source["running"] and dest["running"], "源或目标实例未就绪")
    require(version(dest["version"]) >= version(source["version"]), "目标 CMS 版本较低")
    rows = []
    for sid in order(source, ids):
        s = source["records"][str(sid)]
        origin = read_source(node, uid, sid)
        errors = []
        if s["engine"] != "InnoDB" and not stopped:
            errors.append("非事务表需要确认停写窗口")
        if s["cross_db"] or s["ddl"]:
            errors.append("存在跨库对象、事件或 DDL 风险")
        if s["external"] or s["special"]:
            errors.append("外置存储或特殊域名依赖待处理")
        if origin["resources"]["exceptions"]:
            errors.append("存在约定外目录、链接或读取异常")
        name = identifier(names.get(str(sid), s["db"]))
        mapping = dict(
            id=sid,
            domain=s["domain"],
            hosts=s["hosts"],
            db=name,
            scheme=s["scheme"],
            root="/www/wwwroot/" + folder(s["root"].split("/")[-1]),
            proxy_host=s["domain"],
            port=dest["port"],
            parent=s["parent"],
        )
        rows.append(
            dict(
                id=sid,
                source=origin,
                mapping=mapping,
                errors=errors,
                phase="PREFLIGHT",
                percent=0,
                generation=secrets.token_hex(16),
                error="",
            )
        )
    collisions = conflicts([r["mapping"] for r in rows], peer.inventory())
    total = sum(r["source"]["resources"]["size"] for r in rows)
    peak = total * 5 + len(rows) * 1024 * 1024
    for r, extra in zip(rows, collisions):
        r["errors"].extend(extra)
        if peak > min(quota, peer.state()["free"]) or total * 2 > node.state()["free"]:
            r["errors"].append("暂存、解压和导入峰值空间不足")
    return rows, total, peak


def plan_hash(job):
    return digest(
        [
            job[k]
            for k in (
                "id",
                "revision",
                "source",
                "uid",
                "target",
                "dest",
                "ids",
                "total",
                "peak",
                "impact",
                "stopped",
            )
        ]
        + [[r["source"], r["mapping"], r["generation"], r["errors"]] for r in job["rows"]]
    )


def check_fresh(node, peer, job):
    require(plan_hash(job) == job["hash"], "计划完整性校验失败")
    rows, total, peak = build(
        node, peer, job["uid"], job["dest"], job["ids"], job["names"], job["quota"], job["stopped"]
    )
    require(
        peak == job["peak"]
        and total == job["total"]
        and not any(r["errors"] for r in rows)
        and all(
            (a["source"], a["mapping"]) == (b["source"], b["mapping"]) for a, b in zip(rows, job["rows"])
        ),
        "资源有变化或冲突，请重新预检",
    )
