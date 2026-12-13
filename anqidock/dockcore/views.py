"""Projection for the panel. No handles, private connection fields or payloads leave the server."""

from .guard import digest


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
            row["job"] = None
            row["pending"] = False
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
                reasons.append("根目录含未识别的文件，请核对。")
            if row["custom_proxy_rules"]:
                reasons.append("存在自定义反代规则，请核对。")
            if row["external_storage"]:
                reasons.append("使用外置存储，请核对。")
            if row["unexpected_dirs"]:
                reasons.append("需核对目录：" + "、".join(row["unexpected_dirs"]))
            elif row["non_empty_data"]:
                reasons.append("需核对 data/ 中的额外内容。")
            row["protect_reasons"] = list(dict.fromkeys(reasons))
            row["eligible"] = (
                inst["running"]
                and not row["protected"]
                and not row["bad"]
                and row["id"] != 1
            )
            row["signature"] = digest(row)
            sites.append(row)
        inst["sites"] = sorted(
            sites,
            key=lambda s: (s["id"] == 1, not s["bad"], not s["unknown"], not s["todo"]),
        )
        instances.append(inst)
    return dict(instances=instances, evidence=discovery.get("evidence", []), inspected=now)
