"""Finished website workflow. All imported material is supplied by the test, outside the RPC."""
from contextlib import closing
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from anqidock.dockcore.guard import Denied
from simulator.host import _seed_sqlite_site
from simulator.service import Lab


class FinishedSiteTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.now = 1900000000
        self.open()

    def open(self):
        self.lab = Lab(self.home, count=2, anomalies=False, clock=lambda: self.now)
        self.addCleanup(self.lab.close)
        self.node = self.lab.src
        self.uid = next(iter(self.node.state()["instances"]))

    def call(self, op, **data):
        return self.lab.request("source", op, dict(uid=self.uid, **data))

    def site(self, sid):
        return next(r for r in self.call("state")["instances"][0]["sites"] if r["id"] == sid)

    def volume(self, sid):
        row = self.node.instance(self.uid)["records"][str(sid)]
        return self.node.volume(self.node.state()["paths"][row["root"]])

    def prepare(self, *names):
        plan = self.call("plan", items=list(names))
        return [r["id"] for r in self.execute(plan)]

    def execute(self, plan):
        return self.call("apply", id=plan["id"], hash=plan["hash"], confirmed=True)

    def supply(self, sid, domain=None, scheme="https", files=True):
        # Model an operator's file copy and database import. No upload/seed RPC exists.
        folder = self.volume(sid)
        db = folder / "data.db"
        _seed_sqlite_site(folder / "operator.db", domain or self.site(sid)["domain"], "default",
                          f"marker-for-site-{sid}", scheme=scheme)
        (folder / "operator.db").replace(db)
        if files:
            root = folder / "files"
            (root / "template/default").mkdir(parents=True, exist_ok=True)
            (root / "template/default/index.html").write_text("<main>template</main>")
            (root / "public/static").mkdir(parents=True, exist_ok=True)
            (root / "public/static/site.css").write_text(f"/* {sid} */")

    def activate(self, plan, ids, confirmed=True):
        return self.call("activate", id=plan["id"], hash=plan["hash"], ids=ids, confirmed=confirmed)

    def fingerprint(self, sid):
        root = self.volume(sid)
        return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file()}

    def test_restart_import_and_no_business_writes(self):
        a, b = self.prepare("shanghe.cn", "shop.yuting.com.cn")
        self.assertEqual(self.site(a)["stage"], "waiting")
        self.assertFalse(self.site(a)["bad"])
        self.assertFalse(self.site(a)["eligible"])
        self.supply(a, files=False)
        self.assertEqual(self.site(a)["stage"], "waiting")
        self.supply(a)
        self.supply(b)
        before = [self.fingerprint(x) for x in (a, b)]
        self.lab.close()
        self.open()
        self.assertEqual(self.site(a)["stage"], "ready")
        self.assertFalse(self.node.instance(self.uid)["records"][str(a)]["enabled"])
        plan = self.call("review_activation", ids=[a, b])
        with self.assertRaises(Denied):
            self.activate(plan, [a], False)
        with self.assertRaises(Denied):
            self.activate(plan, [a, b, 2])
        self.assertEqual(self.activate(plan, [a, b])["enabled"], [a, b])
        with self.assertRaises(Denied):
            self.activate(plan, [a, b])
        self.assertEqual([self.fingerprint(x) for x in (a, b)], before)
        self.assertEqual(len(self.node.instance(self.uid)["restarts"]), 1)
        self.assertFalse(self.site(a)["todo"])
        self.assertTrue(self.site(a)["eligible"])

    def test_mismatch_and_stale_review_never_write(self):
        a, b = self.prepare("shanghe.cn", "yunqi.cn")
        self.supply(b)
        for domain, scheme in [("demo.example.com", "https"), ("shanghe.cn", "https"),
                               ("www.shanghe.cn", "http")]:
            self.supply(a, domain, scheme)
            self.assertEqual(self.site(a)["stage"], "mismatch")
            before = self.fingerprint(a)
            with self.assertRaises(Denied):
                self.activate(self.call("review_activation", ids=[a, b]), [a, b])
            self.assertEqual(self.fingerprint(a), before)
        self.supply(a)
        plan = self.call("review_activation", ids=[a, b])
        with closing(sqlite3.connect(self.volume(a) / "data.db")) as db, db:
            db.execute("UPDATE site_settings SET setting_value='new-content-marker' WHERE setting_key='marker'")
        with self.assertRaises(Denied):
            self.activate(plan, [a, b])
        self.assertEqual(self.activate(plan, [b])["enabled"], [b])
        self.assertEqual(self.site(a)["stage"], "ready")
        with closing(sqlite3.connect(self.volume(a) / "data.db")) as db, db:
            db.execute("UPDATE site_settings SET setting_value=? WHERE setting_key='base_url'", ("https://www.shanghe.cn/old",))
        self.assertEqual(self.site(a)["stage"], "mismatch")

    def test_invalid_import_and_resource_replacement(self):
        sid, = self.prepare("wuye.cn")
        (self.volume(sid) / "data.db").write_bytes(b"incomplete")
        self.assertTrue(self.site(sid)["unknown"])
        self.supply(sid)
        self.node.mutate(lambda st: st["accounts"].remove("wuye_cn"))
        self.assertTrue(self.site(sid)["bad"])
        self.assertFalse(self.call("review_activation", ids=[sid])["rows"][0]["ready"])

    def test_partial_verification_and_retry(self):
        a, b = self.prepare("yihan.cn", "linye.cn")
        for sid in (a, b):
            self.supply(sid)
        self.node.faults["probe"] = {b: "fallback"}
        old = self.fingerprint(b)
        result = self.activate(self.call("review_activation", ids=[a, b]), [a, b])
        self.assertEqual(result, dict(enabled=[a], failed=[b]))
        self.assertEqual(self.site(b)["stage"], "failed")
        self.assertEqual(self.fingerprint(b), old)
        self.node.faults.clear()
        self.call("recheck_site", site=b)
        self.assertEqual(self.site(b)["stage"], "ready")
        self.assertEqual(self.activate(self.call("review_activation", ids=[b]), [b])["enabled"], [b])

    def test_neighbor_failure_blocks_exposure(self):
        a, = self.prepare("yanlu.cn")
        self.supply(a)
        plan = self.call("review_activation", ids=[a])
        restart = self.node.restart
        def fail(uid, job):
            restart(uid, job)
            self.node.faults["probe"] = {1: "503"}
        with patch.object(self.node, "restart", fail), self.assertRaises(ValueError):
            self.activate(plan, [a])
        self.assertFalse(self.node.state()["proxies"][str(self.site(a)["proxy_id"])]["enabled"])

    def test_neighbor_mapping_changed_with_same_count(self):
        sid, = self.prepare("xianglan.cn")
        self.supply(sid)
        plan = self.call("review_activation", ids=[sid])
        self.node.mutate(lambda state: state["instances"][self.uid]["records"]["2"]
                         ["hosts"].append("extra.demo.cn"))
        with self.assertRaisesRegex(Denied, "同实例"):
            self.activate(plan, [sid])
        self.assertEqual(self.site(sid)["stage"], "ready")
        self.assertFalse(self.node.instance(self.uid)["restarts"])

    def test_interrupted_prepare_and_race(self):
        self.node.faults.update(prepare=1, lost_ack=True)
        plan = self.call("plan", items=["shouxin.cn", "shanlu.com.cn"])
        first = self.execute(plan)
        self.assertIn("error", first[1])
        self.supply(first[0]["id"])
        before = self.fingerprint(first[0]["id"])
        self.lab.close()
        self.open()
        second = self.execute(plan)
        self.assertEqual(first[0], second[0])
        self.assertIn("id", second[1])
        self.assertEqual(self.fingerprint(first[0]["id"]), before)
        race = self.call("plan", items=["race.cn"])
        self.node.mutate(lambda st: st["accounts"].append("race_cn"))
        with self.assertRaises(Denied):
            self.execute(race)
        self.assertNotIn("race_cn", self.node.state()["dbs"])

    def test_default_rpc_disallows_overwriting_and_removal(self):
        for op in ("start", "resume", "cleanup", "cleanup_batch", "resync", "resync_preview"):
            with self.assertRaises(Denied):
                self.call(op, job="unused", confirmed=True)

    def test_preview_errors_are_local(self):
        result = self.call("plan", items=["bad", "test.cn", dict(url="other.cn", db="root", dir=".."),
                                          "a-b.cn", "a.b.cn"])
        self.assertNotIn("hash", result)
        self.assertIn("url", result["rows"][0]["fields"])
        self.assertEqual(result["rows"][1]["errors"], [])
        self.assertEqual(set(result["rows"][2]["fields"]), {"db", "dir"})
        self.assertTrue(all("db" in r["fields"] for r in result["rows"][3:]))
