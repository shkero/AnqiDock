"""Projection for the panel. No handles, private connection fields or payloads leave the server."""

from .guard import digest
from .migration import FINAL, PENDING

LANES = {
    "PREFLIGHT": 0,
    "QUEUED": 0,
    "IMPORTING": 1,
    "RESYNCING": 1,
    PENDING: 2,
    "ENABLING": 2,
    "WRITABLE": 2,
    "RECHECKED": 2,
    "CLEANING": 2,
}


def catalog(discovery, now, jobs=()):
    instances = []
    for raw in discovery["instances"]:
        inst = {k: raw[k] for k in ("id", "name", "port", "running")}
        inst["db_status"] = raw.get("db_status", "ok")
        sites = []
        for record in raw["sites"]:
            row = {
                k: record.get(k)
                for k in (
                    "id",
                    "domain",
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
                    "protect_reasons",
                    "external_storage",
                    "non_empty_data",
                    "unexpected_dirs",
                    "extra_files",
                    "excluded_entries",
                    "upstream_port",
                    "stage",
                    "target_url",
                    "actual_url",
                    "progress",
                )
            }
            active = next(
                (
                    (j, r)
                    for j in jobs
                    for r in j["rows"]
                    if j["uid"] == inst["id"] and r["id"] == row["id"] and r["phase"] not in FINAL
                ),
                None,
            )
            row["job"] = active[0]["id"] if active else None
            row["pending"] = bool(active and active[1]["lane"] == 2)
            row["review_needed"] = any(
                row[k]
                for k in ("custom_proxy_rules", "external_storage", "non_empty_data", "unexpected_dirs", "extra_files")
            )
            row["todo"] = row["stage"] in {"waiting", "ready", "mismatch", "failed", "incomplete"}
            row["bad"] = "bad" in row["checks"]
            row["unknown"] = "unknown" in row["checks"]
            row["protected"] = bool(row["protected"] or row["review_needed"] or row["unknown"] or row["todo"])
            reasons = list(row["protect_reasons"] or [])
            if row["extra_files"]:
                reasons.append("根目录含未识别的文件，迁出前请核对。")
            if row["custom_proxy_rules"]:
                reasons.append("存在自定义反代规则，请核对迁移范围。")
            if row["external_storage"]:
                reasons.append("使用外置存储，请核对迁移范围。")
            if row["unexpected_dirs"]:
                reasons.append("迁出前需核对目录：" + "、".join(row["unexpected_dirs"]))
            elif row["non_empty_data"]:
                reasons.append("迁出前需核对 data/ 中的额外内容。")
            row["protect_reasons"] = list(dict.fromkeys(reasons))
            row["eligible"] = (
                inst["running"]
                and not row["protected"]
                and not row["bad"]
                and not row["job"]
                and row["id"] != 1
            )
            row["signature"] = digest(row)
            sites.append(row)
        inst["sites"] = sorted(sites, key=lambda s: (
            s["id"] == 1, not s["bad"], not s["unknown"], not s["todo"], not s["pending"]
        ))
        instances.append(inst)
    return dict(instances=instances, evidence=discovery.get("evidence", []), inspected=now)


def job_view(engine, job, target=False):
    grant = engine.dst.store.get("grant/" + job["id"])
    active = (
        engine.gate.active(grant)
        and not job["closed"]
        and grant["plan"] == job["hash"]
        and (job["channel"] != "signed" or engine.gate.api.has(job["id"]))
    )
    out = {
        k: job[k]
        for k in (
            "id",
            "uid",
            "dest",
            "revision",
            "hash",
            "started",
            "closed",
            "total",
            "peak",
            "impact",
            "writers",
            "created",
            "channel",
        )
    }
    blocked = any(r["errors"] for r in job["rows"])
    out.update(
        paired=active,
        approved=active and grant["approved"],
        confirmed=active and job["started"] and grant["started"],
        blocked=blocked,
        paused=bool(engine.store.get("pause/" + job["id"])),
    )
    if active:
        node = engine.src if target else engine.dst
        inst = node.instance(job["uid" if target else "dest"])
        out["peer"] = "{} · {} (:{})".format(node.state()["label"], inst["name"], inst["port"])
    rows = []
    for raw in job["rows"]:
        source = raw.get("baseline", raw["source"])
        row = {
            k: raw.get(k)
            for k in (
                "id",
                "errors",
                "error",
                "mapping",
                "phase",
                "step",
                "percent",
                "accepted",
                "snapshot_at",
                "locked",
                "written",
                "new_id",
                "proxy_id",
            )
        }
        receipt = raw.get("receipt", {})
        if raw.get("candidate"):
            row.update(percent=raw["candidate"]["percent"], step=raw["candidate"].get("step", "transfer"))
        row.update(
            lane=LANES.get(raw["phase"], -1),
            source_db=source["db"],
            source_root=source["root"],
            source_proxy=source["proxy_id"],
            size=source["resources"]["size"],
            excluded=source["resources"]["excluded"],
            exceptions=source["resources"]["exceptions"],
            rechecked=receipt.get("ts"),
            public_archives=source["resources"].get("public_archives", []),
            cleanable=bool(
                active
                and grant["started"]
                and raw["phase"] in ("RECHECKED", "CLEANING")
                and receipt.get("expires", 0) > engine.store.now()
            ),
            expires=receipt.get("expires", 0),
        )
        rows.append(row)
    return dict(out, rows=rows)
