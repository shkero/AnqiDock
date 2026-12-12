"""Integration acceptance. Both simulated control planes and all files live under temp."""

import hashlib
import secrets
import tempfile
import unittest
from pathlib import Path

from anqidock.dockcore import snapshot
from anqidock.dockcore.guard import Denied, digest
from anqidock.dockcore.handoff import Handoff, STEPS
from anqidock.dockcore.local import LocalPlans
from anqidock.dockcore.migration import PENDING, find
from simulator.host import Host


def fingerprint(node):
    return (
        digest(node.state()),
        {
            p.relative_to(node.volumes): hashlib.sha256(p.read_bytes()).digest()
            for p in node.volumes.rglob("*")
            if p.is_file()
        },
    )


class Fixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.now = 1900000000
        self.a = Host(self.root / "a", "alpha", lambda: self.now)
        self.b = Host(self.root / "b", "beta", lambda: self.now, count=1, target=True)
        self.uid = next(iter(self.a.state()["instances"]))
        self.dest = next(iter(self.b.state()["instances"]))
        self.engine = Handoff(self.a, self.b)

    def code(self):
        return self.engine.receive(self.dest, 3, 50 * 1024 * 1024)

    def pair(self, ids=None):
        j = self.engine.pair(self.uid, ids or [3], self.code())
        self.job, self.token = j["id"], j["hash"]
        return j

    def start(self, ids=None):
        j = self.pair(ids)
        self.engine.approve(self.job, self.token, True)
        self.engine.confirm(self.job, self.token, True)
        self.engine.run(self.job)
        return self.engine.job(j["id"])

    def row(self, sid=3):
        return find(self.engine.job(self.job), sid)

    def ready(self):
        self.start()
        self.engine.enable(self.job, 3, self.token, True)
        return self.engine.recheck(self.job, 3, True)

    def fault(self, name, site=3):
        def fail(step, sid):
            if (step, sid) == (name, site):
                raise ConnectionError("injected")

        self.engine.interrupt = fail


class LocalTests(Fixture):
    def test_unknown_and_two_instances(self):
        h = Host(self.root / "c", "gamma", lambda: self.now, instances=2)
        h.mutate(lambda st: st["problems"].update(b_example_com="denied"))
        data = h.discover()["instances"]
        self.assertEqual(len(data), 2)
        s = data[0]["sites"][2]
        self.assertTrue(s["protected"])
        self.assertEqual(s["checks"][1], "unknown")
        self.assertFalse(h.state()["panel_open"])
        with self.assertRaises(Denied):
            Handoff(h, self.b).pair(data[0]["id"], [3], self.code())
        with self.assertRaises(Denied):
            LocalPlans(h).plan(data[0]["id"], site=3)

    def test_create_and_repair(self):
        local = LocalPlans(self.a)
        duplicate = local.plan(self.uid, ["a.example.com", "a.example.com"])
        old = fingerprint(self.a)
        self.assertNotIn("id", duplicate)
        self.assertEqual(old, fingerprint(self.a))
        plan = local.plan(self.uid, ["域名.cn", "special.example.com.cn", "domain.com.cn"])
        result = local.execute(plan["id"], plan["hash"], True)
        self.assertEqual(len(result), 3)
        for entry in result:
            row = self.a.instance(self.uid)["records"][str(entry["id"])]
            self.assertFalse(row["enabled"])
            self.assertNotIn("initial", entry)
            volume = self.a.volume(row["reservation"]["gen"])
            self.assertEqual((volume / "data.db").stat().st_size, 0)
            self.assertFalse(list((volume / "files").iterdir()))
            self.assertFalse(self.a.state()["proxies"][str(entry["proxy_id"])]["enabled"])
        self.assertEqual(len(self.a.instance(self.uid)["records"]), 7)
        with self.assertRaises(Denied):
            local.execute(plan["id"], plan["hash"], True)
        self.a.mutate(lambda s: s["proxies"].pop("43"))
        repair = local.plan(self.uid, site=3)
        self.a.faults["lost_ack"] = True
        result = local.execute(repair["id"], repair["hash"], True)
        self.assertGreater(result[0]["proxy_id"], 43)
        with self.assertRaises(Denied):
            local.plan(self.uid, site=3)

    def test_ambiguous_proxy_never_adopted(self):
        self.a.mutate(lambda s: s["proxies"].pop("43"))
        local = LocalPlans(self.a)
        plan = local.plan(self.uid, site=3)
        self.a.faults["ambiguous"] = True
        with self.assertRaises(Denied):
            local.execute(plan["id"], plan["hash"], True)
        count = len(self.a.state()["proxies"])
        with self.assertRaises(Denied):
            local.execute(plan["id"], plan["hash"], True)
        self.assertEqual(len(self.a.state()["proxies"]), count)
        self.assertIsNone(self.a.store.get("proxy/" + self.uid + "/3"))


class WorkflowTests(Fixture):
    def test_only_b_migrates(self):
        original = fingerprint(self.a)
        neighbor = fingerprint(self.b)
        j = self.pair()
        self.assertEqual([r["id"] for r in j["rows"]], [3])
        self.assertEqual(neighbor, fingerprint(self.b))
        with self.assertRaises(Denied):
            self.engine.confirm(self.job, self.token, True)
        self.engine.approve(self.job, self.token, True)
        self.assertEqual(neighbor, fingerprint(self.b))
        self.engine.confirm(self.job, self.token, True)
        self.engine.run(self.job)
        self.assertEqual(original, fingerprint(self.a))
        r = self.row()
        self.assertEqual(r["phase"], PENDING, r["error"])
        self.assertFalse(list(self.a.stage.iterdir()))
        self.assertFalse(list(self.b.stage.iterdir()))
        self.assertNotEqual(r["new_id"], 3)
        self.assertEqual(r["isolation"]["db_hash"], r["source"]["resources"]["db_hash"])
        self.assertEqual(r["isolation"]["files_hash"], r["source"]["resources"]["files_hash"])
        self.assertEqual(self.b.instance(self.dest)["records"][str(r["new_id"])]["owner"], self.job)
        current = fingerprint(self.b)[1]
        self.assertTrue(all(current[k] == v for k, v in neighbor[1].items()))
        with self.assertRaises(Denied):
            self.engine.cleanup(self.job, 3, "cached", True)
        self.assertEqual(original, fingerprint(self.a))

    def test_replan_and_batch_scope(self):
        self.b.mutate(lambda s: s["accounts"].append("b_example_com"))
        j = self.pair()
        self.assertTrue(j["rows"][0]["errors"])
        with self.assertRaises(Denied):
            self.engine.approve(self.job, self.token, True)
        changed = self.engine.rename(self.job, self.token, 3, "new_b")
        self.engine.approve(self.job, changed["hash"], True)
        other = self.engine.pair(self.uid, [2], self.code())
        updated = self.engine.rename(self.job, changed["hash"], 3, "newer_b")
        self.assertEqual(self.engine.job(other["id"])["hash"], other["hash"])
        for token in (self.token, changed["hash"], updated["hash"]):
            with self.assertRaises(Denied):
                self.engine.confirm(self.job, token, True)
        self.assertEqual(self.a.instance(self.uid)["records"]["3"]["db"], "b_example_com")
        self.assertEqual(updated["revision"], 3)

    def test_approval_cannot_omit_revision_or_reuse_an_old_receipt(self):
        j = self.pair()
        with self.assertRaises(Denied):
            self.engine.approve(self.job, None, True)
        self.engine.approve(self.job, j["hash"], True)
        with self.assertRaises(Denied):
            self.engine.confirm(self.job, None, True)
        self.engine.confirm(self.job, j["hash"], True)
        self.engine.run(self.job)
        self.engine.enable(self.job, 3, j["hash"], True)
        view = self.engine.recheck(self.job, 3, True)
        self.engine.gate.revoke(self.job)
        self.engine.reauthorize(self.job, self.code())
        self.engine.approve(self.job, j["hash"], True)
        self.engine.confirm(self.job, j["hash"], True)
        with self.assertRaises(Denied):
            self.engine.cleanup(self.job, 3, view["token"], True)

    def test_lost_start_confirmation_ack_can_resume_same_plan_once(self):
        original = fingerprint(self.b)
        self.pair()
        self.engine.approve(self.job, self.token, True)
        self.fault("start_ack", 0)
        with self.assertRaises(ConnectionError):
            self.engine.confirm(self.job, self.token, True)
        self.assertEqual(fingerprint(self.b), original)
        from anqidock.dockcore.views import job_view

        pending = job_view(self.engine, self.engine.job(self.job))
        self.assertTrue(pending["approved"])
        self.assertFalse(pending["confirmed"])
        self.engine = Handoff(self.a, self.b)
        self.engine.confirm(self.job, self.token, True)
        with self.assertRaises(Denied):
            self.engine.confirm(self.job, self.token, True)
        self.engine.run(self.job)
        self.assertEqual(self.row()["phase"], PENDING)
        self.assertEqual(len(self.b.instance(self.dest)["restarts"]), 1)

    def test_plan_tamper(self):
        j = self.pair()
        j["rows"][0]["mapping"]["db"] = "modified"
        self.a.store.put("job/" + self.job, j)
        with self.assertRaises(Denied):
            self.engine.approve(self.job, self.token, True)

    def test_parent_mapping_and_preflight(self):
        self.a.mutate(lambda s: s["instances"][self.uid]["records"]["3"].update(parent=4))
        with self.assertRaises(Denied):
            self.pair()
        j = self.start([3, 4])
        self.assertEqual([r["id"] for r in j["rows"]], [4, 3])
        self.assertEqual(
            self.b.instance(self.dest)["records"][str(self.row()["new_id"])]["parent"],
            self.row(4)["new_id"],
        )
        self.assertEqual(len(self.b.instance(self.dest)["restarts"]), 1)

    def test_version_disk_and_engine(self):
        self.b.mutate(lambda s: s["instances"][self.dest].update(version="3.7.2"))
        with self.assertRaises(Denied):
            self.pair()
        self.b.mutate(lambda s: s["instances"][self.dest].update(version="3.8.6"))
        self.b.mutate(lambda s: s.update(free=1))
        self.a.mutate(
            lambda s: s["instances"][self.uid]["records"]["3"].update(
                engine="MyISAM", cross_db=True, external=True
            )
        )
        j = self.pair()
        self.assertGreaterEqual(len(j["rows"][0]["errors"]), 4)
        with self.assertRaises(Denied):
            self.engine.approve(self.job, self.token, True)

    def test_stream_resume_expiry_and_wrong_generation(self):
        self.engine.chunk_size = 256
        self.fault("chunk")
        self.start()
        self.assertEqual(self.row()["phase"], "IMPORTING")
        self.assertEqual(len(self.b.instance(self.dest)["records"]), 2)
        self.now += 3601
        self.engine = Handoff(self.a, self.b)
        self.engine.chunk_size = 256
        with self.assertRaises(Denied):
            self.engine.run(self.job)
        self.engine.reauthorize(self.job, self.code())
        with self.assertRaises(Denied):
            self.engine.run(self.job)
        self.engine.approve(self.job, self.token, True)
        self.engine.confirm(self.job, self.token, True)
        self.engine.run(self.job)
        self.assertEqual(self.row()["phase"], PENDING, self.row()["error"])

    def test_100_percent_still_verifying(self):
        self.b.faults["probe"] = {201: "503"}
        self.start()
        for mode in ("redirect", "fallback", "503"):
            self.b.faults["probe"] = {201: mode}
            self.engine.run(self.job)
            self.assertEqual(self.row()["percent"], 100)
            self.assertEqual(self.row()["phase"], "IMPORTING")
            self.assertTrue(self.row()["error"])
        self.b.faults.clear()
        self.engine.run(self.job)
        self.assertEqual(self.row()["phase"], PENDING)
        self.assertEqual(len(self.b.instance(self.dest)["restarts"]), 1)

    def test_partial_results_one_shared_restart(self):
        self.fault("before_import")
        before = fingerprint(self.a)
        self.start([2, 3, 4])
        self.assertEqual([self.row(i)["phase"] for i in (2, 3, 4)], [PENDING, "IMPORTING", PENDING])
        self.assertEqual(fingerprint(self.a), before)
        self.engine.interrupt = None
        self.engine.run(self.job)
        self.assertEqual(self.row()["phase"], PENDING)
        self.assertEqual(len(self.b.instance(self.dest)["restarts"]), 1)

    def test_signed_transport_failure_restart_and_no_secret_at_rest(self):
        key = bytearray(secrets.token_hex(24).encode())
        raw = bytes(key)
        for reason in ["tls", "timeout", "version_route_blocked"]:
            self.b.mutate(lambda st, cause=reason: st.update(route=cause))
            with self.assertRaises(Denied):
                self.engine.pair(self.uid, [3], self.code(), key=key, consent=True)
        self.assertFalse(self.b.state()["panel_open"])
        self.assertEqual(self.b.state()["whitelist"], [])
        self.b.mutate(lambda st: st.update(panel_open=True, whitelist=[self.a.id]))
        with self.assertRaises(Denied):
            self.engine.pair(self.uid, [3], self.code(), key=key, consent=False)
        code = self.code()
        j = self.engine.pair(self.uid, [3], code, key=key, consent=True)
        self.engine.approve(j["id"], j["hash"], True)
        self.engine.confirm(j["id"], j["hash"], True)
        with self.assertRaises(Denied):
            Handoff(self.a, self.b).run(j["id"])
        self.fault("before_import")
        self.engine.run(j["id"])
        self.assertFalse(any(key))
        for f in self.root.rglob("*"):
            if f.is_file():
                data = f.read_bytes()
                self.assertNotIn(raw, data)
                self.assertNotIn(code.encode(), data)
        for fmt in ("json", "csv"):
            output = self.a.store.export(fmt)
            self.assertNotIn(raw.decode(), output)
            self.assertNotIn(code, output)
            self.assertNotIn("mysql", output)


class CleanupTests(Fixture):
    def test_resync_restarts_after_lost_swap_ack(self):
        self.start()
        before = self.row()["isolation"]["gen"]
        source = self.a.volume(self.row()["source"]["resources"]["gen"])
        snapshot.set_marker(source / "data.db", "after-change")
        plan = self.engine.resync_preview(self.job, 3)
        self.fault("replace")
        with self.assertRaises(ConnectionError):
            self.engine.resync(self.job, 3, plan["token"], True, True)
        row = self.row()
        self.assertEqual(row["phase"], "RESYNCING")
        self.assertFalse(row["accepted"])
        self.engine = Handoff(self.a, self.b)
        plan = self.engine.resync_preview(self.job, 3)
        self.engine.resync(self.job, 3, plan["token"], True, True)
        self.assertEqual(self.row()["phase"], PENDING)
        self.assertEqual(self.row()["isolation"]["gen"], row["candidate"]["generation"])
        self.assertNotEqual(self.row()["isolation"]["gen"], before)

    def test_interrupted_lock_does_not_reopen_resync(self):
        self.start()
        self.fault("lock")
        with self.assertRaises(ConnectionError):
            self.engine.enable(self.job, 3, self.token, True)
        self.engine = Handoff(self.a, self.b)
        with self.assertRaises(Denied):
            self.engine.resync_preview(self.job, 3)
        self.engine.enable(self.job, 3, self.token, True)
        self.assertTrue(self.row()["written"])
        for host in [self.a, self.b]:
            self.assertTrue(host.store.get("lock/" + self.row()["generation"]))

    def test_batch_cleanup_requires_full_reapproval_and_one_restart(self):
        self.a.mutate(lambda s: s["instances"][self.uid]["records"]["3"].update(parent=2))
        self.start([2, 3])
        for sid in (2, 3):
            self.engine.enable(self.job, sid, self.token, True)
        checks = [self.engine.recheck(self.job, sid, True) for sid in (2, 3)]
        with self.assertRaises(Denied):
            self.engine.cleanup(self.job, 2, checks[0]["token"], True)
        self.fault("detach", 3)
        with self.assertRaises(ConnectionError):
            self.engine.cleanup_batch(
                self.job, [dict(site=v["id"], token=v["token"]) for v in checks], True
            )
        fresh = [self.engine.review(self.job, sid) for sid in (2, 3)]
        with self.assertRaises(Denied):
            self.engine.cleanup(self.job, 3, fresh[1]["token"], True)
        self.engine.interrupt = None
        self.engine.cleanup_batch(self.job, [dict(site=v["id"], token=v["token"]) for v in fresh], True)
        self.assertEqual(len(self.a.instance(self.uid)["restarts"]), 1)
        self.assertEqual(set(self.a.instance(self.uid)["records"]), {"1", "4"})
        self.assertTrue(self.engine.job(self.job)["closed"])

    def test_reenabled_proxy_after_checkpoint_blocks_detach(self):
        view = self.ready()
        self.fault("after_stop")
        with self.assertRaises(ConnectionError):
            self.engine.cleanup(self.job, 3, view["token"], True)
        self.a.mutate(lambda s: s["proxies"]["43"].update(enabled=True))
        with self.assertRaises(Denied):
            self.engine.review(self.job, 3)
        self.assertIn("3", self.a.instance(self.uid)["records"])

    def test_immutable_lock(self):
        self.start()
        new = self.engine.resync_preview(self.job, 3)
        source = self.a.volume(self.row()["source"]["resources"]["gen"])
        snapshot.set_marker(source / "data.db", "new-marker")
        (source / "files/public/uploads/fresh.bin").write_bytes(b"new")
        with self.assertRaises(Denied):
            self.engine.enable(self.job, 3, self.token, True)
        with self.assertRaises(Denied):
            self.engine.resync(self.job, 3, new["token"], True, True)
        new = self.engine.resync_preview(self.job, 3)
        with self.assertRaises(Denied):
            self.engine.resync(self.job, 3, new["token"], False, True)
        self.engine.resync(self.job, 3, new["token"], True, True)
        self.engine.enable(self.job, 3, self.token, True)
        target = self.b.volume(self.row()["isolation"]["gen"])
        self.assertTrue((target / "files/public/uploads/fresh.bin").exists())
        snapshot.set_marker(target / "data.db", "live-write")
        engine = Handoff(self.a, self.b)
        with self.assertRaises(Denied):
            engine.resync_preview(self.job, 3)
        self.assertEqual(snapshot.inspect_site(target / "data.db")["marker"], "live-write")

    def test_unknown_isolation_and_residual_traffic(self):
        self.start()
        rec = str(self.row()["new_id"])
        self.b.mutate(lambda s: s["instances"][self.dest]["records"][rec].update(isolated=None))
        with self.assertRaises(Denied):
            Handoff(self.a, self.b).resync_preview(self.job, 3)
        self.b.mutate(lambda s: s["instances"][self.dest]["records"][rec].update(isolated=True))
        self.engine.enable(self.job, 3, self.token, True)
        self.a.mutate(lambda s: s["traffic"].update(b_example_com=5))
        with self.assertRaises(Denied):
            self.engine.recheck(self.job, 3, True)
        self.assertNotIn("receipt", self.row())
        self.a.mutate(lambda s: s["traffic"].update(b_example_com=0))
        self.a.mutate(lambda s: s["backups"].clear())
        view = self.engine.recheck(self.job, 3, True)
        with self.assertRaises(Denied):
            self.engine.cleanup(self.job, 3, view["token"], True)
        self.engine.cleanup(self.job, 3, view["token"], True, True)
        self.assertEqual(self.row()["phase"], "DONE")

    def test_missing_counters_or_uncertain_handoff_never_unlock_cleanup(self):
        self.ready()
        self.a.mutate(lambda s: s["writes"].pop("b_example_com"))
        with self.assertRaises(Denied):
            self.engine.recheck(self.job, 3, True)
        self.assertNotIn("receipt", self.row())
        self.a.mutate(lambda s: s["writes"].update(b_example_com=0))
        self.b.store.put("lock/" + self.row()["generation"], None)
        with self.assertRaises(Denied):
            self.engine.recheck(self.job, 3, True)
        self.assertIn("b_example_com", self.a.state()["dbs"])

    def test_public_downloads_listed_separately_in_approval_and_review(self):
        from anqidock.dockcore.views import job_view

        gen = self.a.resources(self.uid, 3)["gen"]
        rel = "public/uploads/catalog.zip"
        archive = self.a.volume(gen) / "files" / rel
        archive.write_bytes(b"site-download")
        info = self.ready()
        summary = job_view(self.engine, self.engine.job(self.job), True)
        self.assertEqual(summary["rows"][0]["public_archives"], [rel])
        self.assertEqual(info["public_archives"], [rel])
        self.assertTrue(archive.is_file())
        self.assertFalse((self.b.volume(self.row()["generation"]) / "files" / rel).exists())

    def test_shared_account_expired_and_wrong_receipt(self):
        def share(s):
            s["dbs"]["b_example_com"]["account"] = "a_example_com"

        self.a.mutate(share)
        view = self.ready()
        self.assertTrue(view["shared"])
        before = fingerprint(self.a)
        self.now += 121
        with self.assertRaises(Denied):
            self.engine.cleanup(self.job, 3, view["token"], True)
        fresh = self.engine.recheck(self.job, 3, True)
        with self.assertRaises(Denied):
            self.engine.cleanup(self.job, 3, view["token"], True)
        self.assertEqual(fingerprint(self.a), before)
        self.engine.cleanup(self.job, 3, fresh["token"], True)
        self.assertIn("a_example_com", self.a.state()["accounts"])
        self.assertNotIn("b_example_com", self.a.state()["dbs"])

    def test_replacement_and_data_directory(self):
        view = self.ready()
        root = self.a.volume(self.row()["source"]["resources"]["gen"]) / "files"
        (root / "data").mkdir()
        (root / "data/order").write_bytes(b"hold")
        with self.assertRaises(Denied):
            self.engine.cleanup(self.job, 3, view["token"], True)
        self.assertTrue((root / "data/order").exists())
        original = root.with_name("original")
        root.rename(original)
        try:
            root.symlink_to(original, target_is_directory=True)
        except OSError:
            root.mkdir()
        with self.assertRaises(Denied):
            self.engine.cleanup(self.job, 3, view["token"], True)
        self.assertTrue((original / "data/order").exists())

    def test_stop_on_midway_ownership_change(self):
        view = self.ready()
        self.fault("stop")
        with self.assertRaises(ConnectionError):
            self.engine.cleanup(self.job, 3, view["token"], True)
        self.a.mutate(lambda s: s["instances"][self.uid]["records"]["3"].update(root="/www/wwwroot/else"))
        with self.assertRaises(Denied):
            self.engine.review(self.job, 3)
        self.assertIn("43", self.a.state()["proxies"])
        self.assertIn("b_example_com", self.a.state()["dbs"])

    def exercise_recovery(self, step):
        view = self.ready()
        self.fault(step)
        with self.assertRaises(ConnectionError):
            self.engine.cleanup(self.job, 3, view["token"], True)
        self.engine = Handoff(self.a, self.b)
        self.now += 121
        with self.assertRaises(Denied):
            self.engine.review(self.job, 3)
        view = self.engine.recheck(self.job, 3, True)
        self.assertEqual(view["pending"], list(STEPS[STEPS.index(step) :]))
        self.engine.cleanup(self.job, 3, view["token"], True)
        self.assertTrue(self.engine.job(self.job)["closed"])
        events = self.a.store.events(self.job)
        results = [e["step"] for e in events if e["phase"] == "verified" and e["step"] in STEPS]
        self.assertEqual(results, list(STEPS))
        self.assertEqual(len(self.a.instance(self.uid)["restarts"]), 1)
        self.assertEqual(set(self.a.instance(self.uid)["records"]), {"1", "2", "4"})
        self.assertNotIn("43", self.a.state()["proxies"])
        self.assertNotIn("b_example_com", self.a.state()["dbs"])
        self.assertNotIn("/www/wwwroot/b.example.com", self.a.state()["paths"])


for _step in STEPS:
    setattr(CleanupTests, "test_recover_" + _step, lambda self, step=_step: self.exercise_recovery(step))
