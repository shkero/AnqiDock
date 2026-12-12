"""End-to-end browser tests against a real loopback lab with two independent ledgers."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading

from anqidock.dockcore.local import LocalPlans
from anqidock.dockcore import snapshot
from simulator.__main__ import make_server
from simulator.service import Lab


def stage_operator_files(lab):
    """Only the browser test driver moves the imports, outside the plugin API."""
    uid = next(i["id"] for i in lab.src.state()["instances"].values() if i["port"] == 8002)
    plans = LocalPlans(lab.src)
    plan = plans.plan(uid, items=["alpha.demo.cn", "beta.demo.cn", "gamma.demo.cn"])
    prepared = plans.execute(plan["id"], plan["hash"], True)
    samples = []
    for item in prepared:
        row = lab.src.instance(uid)["records"][str(item["id"])]
        folder = lab.src.volume(row["reservation"]["gen"])
        for domain, name in [(item["domain"], "operator.db"), ("local.example.cn", "wrong.db")]:
            snapshot.seed(folder / name, domain, "default", "operator-site-" + str(item["id"]))
        samples.append(dict(path=str(folder), id=item["id"]))
    return json.dumps(samples)


def main():
    with tempfile.TemporaryDirectory() as folder:
        lab = Lab(Path(folder), instances=2, fixture_transfer=True)
        try:
            with make_server(lab) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    env = os.environ.copy()
                    env["OPERATOR_SAMPLES"] = stage_operator_files(lab)
                    env["LAB_URL"] = "http://127.0.0.1:" + str(server.server_port)
                    subprocess.run(["node", "tests/ui.cjs"], env=env, check=True, timeout=150)
                finally:
                    server.shutdown()
                    thread.join()
        finally:
            lab.close()


if __name__ == "__main__":
    main()
