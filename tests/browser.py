"""End-to-end Playwright browser tests against the single-host loopback rehearsal server."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading

from simulator.__main__ import make_server
from simulator.service import Lab


def stage_operator_files(lab):
    """Prepare 3 sites on instance #2, stage external SQL snapshots, and simulate 1 deleted-in-Baota residual site."""
    # Simulate operator deleting site126.example.com's Baota website & database while forgetting main-DB `websites` cleanup
    stale_proxy = next(s for s in lab.host.data["sites"] if s["name"] == "site126.example.com")
    lab.host.data["sites"] = [s for s in lab.host.data["sites"] if s["id"] != stale_proxy["id"]]
    lab.host.data["domains"] = [d for d in lab.host.data["domains"] if d["pid"] != stale_proxy["id"]]
    lab.host.data["databases"] = [d for d in lab.host.data["databases"] if d["name"] != "site126_example_com"]
    stale_db_file = lab.host.db_file("site126_example_com")
    if stale_db_file.exists():
        stale_db_file.unlink()
    lab.host._save()

    state = lab.request("state")
    uid = next(i["id"] for i in state["instances"] if i["port"] == 8002)
    plan = lab.request("plan", {"uid": uid, "items": ["alpha.cn", "beta.cn", "gamma.cn"]})
    prepared = lab.request("apply", {
        "id": plan["id"], "uid": uid, "kind": "prepare",
        "rows": plan["rows"], "hash": plan["hash"], "confirmed": True,
    })
    samples = []
    for row_plan, item in zip(plan["rows"], prepared):
        site_dir = lab.host.wwwroot / row_plan["dir"]
        db_file = lab.host.db_file(row_plan["db"])
        good_payload = {
            "tables": ["admins", "settings", "archives"],
            "admins": 1,
            "settings": {
                "system": {
                    "base_url": "https://" + item["domain"],
                    "site_name": "OperatorSite-" + str(item["id"]),
                    "template_name": "default",
                },
                "index": {"seo_title": "OperatorTitle-" + str(item["id"])},
            },
        }
        wrong_payload = {
            "tables": ["admins", "settings", "archives"],
            "admins": 1,
            "settings": {
                "system": {
                    "base_url": "https://local.example.cn",
                    "site_name": "OperatorSite-" + str(item["id"]),
                    "template_name": "default",
                },
            },
        }
        good_file = lab.host.dbs_dir / (row_plan["db"] + ".good.json")
        wrong_file = lab.host.dbs_dir / (row_plan["db"] + ".wrong.json")
        good_file.write_text(json.dumps(good_payload, indent=2), "utf-8")
        wrong_file.write_text(json.dumps(wrong_payload, indent=2), "utf-8")
        samples.append({
            "id": item["id"],
            "root": str(site_dir),
            "db_file": str(db_file),
            "good_db": str(good_file),
            "wrong_db": str(wrong_file),
        })
    return json.dumps(samples)


def main():
    with tempfile.TemporaryDirectory() as folder:
        lab = Lab(Path(folder), instances=2)
        try:
            with make_server(lab) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    env = os.environ.copy()
                    env["OPERATOR_SAMPLES"] = stage_operator_files(lab)
                    env["LAB_URL"] = "http://127.0.0.1:" + str(server.server_port)
                    subprocess.run(["node", "tests/ui.cjs"], env=env, check=True, timeout=120)
                finally:
                    server.shutdown()
                    thread.join()
        finally:
            lab.close()


if __name__ == "__main__":
    main()
