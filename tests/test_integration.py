"""Stateful write integration and failure-regression tests using the canonical LabHost fake."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from anqidock.dockcore.reconcile import Denied, preview
from simulator.host import LabHost


class StatefulIntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp_path = Path(tmp.name)

    def test_deferred_registration_prepare_import_mismatch_and_batch_activate(self):
        for bt10 in (False, True):
            with self.subTest(bt10_mode=bt10):
                h = LabHost(self.tmp_path / ("bt10" if bt10 else "bt13"), count=0, anomalies=False, use_bt10_stop=bt10)
                svc = h.service
                uid = svc.discover()["instances"][0]["id"]

                plan = svc.preview_plan({"uid": uid, "items": ["alpha.cn", "beta.cn"]})
                res = svc.apply({"uid": uid, "kind": "prepare", "rows": plan["rows"], "confirmed": True})
                self.assertEqual(len(res), 2)
                self.assertTrue(all("id" in r and "error" not in r for r in res))

                # Deferred registration guarantee: main DB `websites` NOT written during prepare,
                # and `state.json` contains ZERO passwords!
                self.assertEqual(len(h.websites), 1)
                self.assertEqual(h.data["databases"][-1]["ps"], "beta.cn")
                self.assertEqual(h.data["sites"][-1]["ps"], "beta.cn")
                self.assertEqual(h.data["sites"][-1]["status"], "1")
                self.assertEqual(svc.store.recent_audit()[0]["detail"], "空库 beta_cn · 目录与反代")
                state_raw = svc.store.path.read_text("utf-8")
                for db in h.data["databases"]:
                    if db["name"] != "anqi_main":
                        self.assertNotIn(db["password"], state_raw)
                # `proxy_cache_dir` tolerated while Baota `index.html` stub removed!
                self.assertTrue((h.wwwroot / "alpha.cn" / "proxy_cache_dir").is_dir())
                self.assertFalse((h.wwwroot / "alpha.cn" / "index.html").exists())

                h.seed_operator_import("alpha.cn", "alpha_cn", "https://www.alpha.cn", "AlphaBrand")
                h.seed_operator_import("beta.cn", "beta_cn", "http://www.beta.cn", "BetaBrand")
                sites = {s["domain"]: s for s in svc.discover()["instances"][0]["sites"] if s["id"] != 1}
                self.assertEqual(sites["www.alpha.cn"]["stage"], "ready")
                self.assertEqual(sites["www.beta.cn"]["stage"], "mismatch")

                ids = [r["id"] for r in res]
                with self.assertRaises(Denied):
                    svc.activate_sites({"uid": uid, "ids": ids, "confirmed": True})

                h.seed_operator_import("beta.cn", "beta_cn", "https://www.beta.cn", "BetaBrand")
                act = svc.activate_sites({"uid": uid, "ids": ids, "confirmed": True})
                self.assertEqual(act, {"enabled": ids, "failed": []})
                self.assertEqual(h.restarts, 1)
                self.assertEqual(len(h.websites), 3)
                self.assertEqual(svc.store.pending_for(uid), [])

    def test_crash_recovery_idempotence_and_preexisting_resource_rejection(self):
        h = LabHost(self.tmp_path / "crash", count=0, anomalies=False)
        svc = h.service
        uid = svc.discover()["instances"][0]["id"]

        for fault, dom in (("crash_after_db", "one.demo.cn"), ("crash_after_proxy", "two.demo.cn")):
            rows = svc.preview_plan({"uid": uid, "items": [dom]})["rows"]
            h.fault = fault
            first = svc.apply({"uid": uid, "rows": rows, "confirmed": True})
            self.assertIn("error", first[0])
            second = svc.apply({"uid": uid, "rows": rows, "confirmed": True})
            self.assertIn("id", second[0])
            self.assertNotIn("error", second[0])
            pending = svc.store.find_pending(uid, second[0]["id"])
            self.assertTrue(pending["db_created"])
            self.assertEqual(pending["proxy_id"], h.data["sites"][-1]["id"])
            self.assertFalse((h.wwwroot / rows[0]["dir"] / "index.html").exists())
            sess = svc.import_init({"uid": uid, "site": second[0]["id"], "files": [{"slot": "archive", "name": "a.zip", "size": 10}]})
            svc.import_cancel({"uid": uid, "site": second[0]["id"], "upload_id": sess["upload_id"]})
            self.assertEqual(len([d for d in h.data["databases"] if d["name"] == rows[0]["db"]]), 1)

        # DB ID drift cannot silently override an existing pending record.
        h.data["databases"][-1]["id"] += 1000
        replaced = next(s for s in svc.discover()["instances"][0]["sites"] if s["domain"] == "two.demo.cn")
        self.assertEqual(replaced["stage"], "incomplete")
        self.assertIn("编号已变化", replaced["progress"])

        for kind in ("db", "proxy"):
            name = kind + ".demo.cn"
            rows = svc.preview_plan({"uid": uid, "items": [{"url": name, "dir": "custom_" + kind}]})["rows"]
            if kind == "db":
                svc.runtime.add_database(rows[0]["db"], "private", name)
            else:
                svc.runtime.create_proxy([name], "http://127.0.0.1:8001", name, name)
            with self.assertRaises(Denied):
                svc.apply({"uid": uid, "rows": rows, "confirmed": True})
            self.assertFalse(any(p["domain"] == name for p in svc.store.pending_for(uid)))

        # Pre-existing unowned directory must NEVER be claimed!
        (h.wwwroot / "existing.demo.cn").mkdir(parents=True)
        (h.wwwroot / "existing.demo.cn" / "user.txt").write_text("precious", "utf-8")
        raw_rows = preview(["existing.demo.cn"], {"hosts": set(), "db": set(), "accounts": set(), "roots": set()})
        with self.assertRaises(Denied):
            svc.apply({"uid": uid, "rows": raw_rows, "confirmed": True})
        self.assertEqual((h.wwwroot / "existing.demo.cn" / "user.txt").read_text("utf-8"), "precious")

        with svc.store.lock(uid):
            with self.assertRaises(Denied):
                with svc.store.lock(uid):
                    pass

    def test_activation_verifies_rollback_and_restores_proxy(self):
        for fail_delete in (False, True):
            with self.subTest(fail_delete=fail_delete):
                h = LabHost(self.tmp_path / str(fail_delete), count=0, anomalies=False)
                svc = h.service
                uid = svc.discover()["instances"][0]["id"]
                rows = svc.preview_plan({"uid": uid, "items": ["good.cn"]})["rows"]
                sid = svc.apply({"uid": uid, "rows": rows, "confirmed": True})[0]["id"]
                h.seed_operator_import("good.cn", "good_cn", "https://www.good.cn", "GoodSite")
                h.data["sites"][-1]["status"] = "0"
                svc.restart_timeout = 0
                svc.fetch = lambda *args: (503, {}, b"") if h.restarts == 1 else h._fetch(*args)
                with patch.object(svc, "_delete_website_row", wraps=svc._delete_website_row) as delete:
                    if fail_delete:
                        delete.side_effect = Denied("无法连接主库")
                    with self.assertRaisesRegex(Denied, "回退未确认" if fail_delete else "已回退"):
                        svc.activate_sites({"uid": uid, "ids": [sid], "confirmed": True})
                self.assertEqual(len(h.websites), 2 if fail_delete else 1)
                self.assertEqual(h.data["sites"][-1]["status"], "0")
                self.assertEqual(svc.store.recent_audit()[0]["phase"], "rollback_failed" if fail_delete else "rolled_back")

    def test_activation_startup_failure_rollback_repair_and_stale_cleanup(self):
        h = LabHost(self.tmp_path / "rollback", count=0, anomalies=False)
        svc = h.service
        uid = svc.discover()["instances"][0]["id"]

        rows = svc.preview_plan({"uid": uid, "items": ["good.cn"]})["rows"]
        sid = svc.apply({"uid": uid, "rows": rows, "confirmed": True})[0]["id"]
        h.seed_operator_import("good.cn", "good_cn", "https://www.good.cn", "GoodSite")

        h.fault = "fail_restart"
        with self.assertRaises(Denied):
            svc.activate_sites({"uid": uid, "ids": [sid], "confirmed": True})
        # Failed Go restart rolled back `websites` row, marked pending failed, and preserved imported files
        self.assertEqual(len(h.websites), 1)
        self.assertTrue(svc.store.find_pending(uid, sid)["failed"])
        self.assertEqual(svc.store.recent_audit()[0]["step"], "rollback")
        # The registration is gone but the second restart also failed.
        self.assertEqual(svc.store.recent_audit()[0]["phase"], "rollback_failed")
        self.assertTrue((h.wwwroot / "good.cn/template/default/index.html").is_file())

        # Clear fault, recheck, and activate cleanly
        h.fault = None
        svc.recheck(uid, sid)
        self.assertEqual(svc.activate_sites({"uid": uid, "ids": [sid], "confirmed": True}), {"enabled": [sid], "failed": []})
        self.assertEqual(len(h.websites), 2)

        # Delete proxy -> missing-proxy repair restores it; live or DB-kept site CANNOT be removed as stale
        active_sub = next(s for s in svc.discover()["instances"][0]["sites"] if s["domain"] == "www.good.cn")
        with self.assertRaises(Denied):
            svc.remove_stale({"uid": uid, "site": active_sub["id"], "confirmed": True})

        h.data["sites"][:] = [s for s in h.data["sites"] if s["id"] != active_sub["proxy_id"]]
        h.data["domains"][:] = [d for d in h.data["domains"] if d["pid"] != active_sub["proxy_id"]]
        with self.assertRaises(Denied):
            svc.remove_stale({"uid": uid, "site": active_sub["id"], "confirmed": True})

        rep_res = svc.apply({"uid": uid, "kind": "repair", "site": active_sub["id"], "confirmed": True})
        self.assertEqual(rep_res[0]["domain"], "www.good.cn")
        repaired_sub = next(s for s in svc.discover()["instances"][0]["sites"] if s["id"] == active_sub["id"])
        self.assertEqual(repaired_sub["checks"], ["ok", "ok", "ok", "ok"])

        # Delete BOTH Baota website and Baota database -> remove residual main-DB record cleanly without Go restart
        restarts_before = h.restarts
        h.data["sites"][:] = [s for s in h.data["sites"] if s["id"] != repaired_sub["proxy_id"]]
        h.data["domains"][:] = [d for d in h.data["domains"] if d["pid"] != repaired_sub["proxy_id"]]
        h.data["databases"][:] = [d for d in h.data["databases"] if d["name"] != "good_cn"]
        del h.data["subsites"]["good_cn"]

        stale_sub = next(s for s in svc.discover()["instances"][0]["sites"] if s["id"] == repaired_sub["id"])
        self.assertTrue(stale_sub["stale"])
        self.assertFalse(stale_sub["protected"])
        self.assertEqual(svc.remove_stale({"uid": uid, "site": repaired_sub["id"], "confirmed": True}), {"id": repaired_sub["id"], "kind": "website"})
        self.assertEqual(h.restarts, restarts_before)
        self.assertEqual([r["name"] for r in h.websites], ["Default"])
        self.assertTrue((h.wwwroot / "good.cn/template/default/index.html").is_file())
        self.assertEqual(svc.store.recent_audit()[0]["detail"], "已从主库移除残留登记")

        # Prepare pending site, delete its Baota website & DB, and remove the stale pending entry
        p_rows = svc.preview_plan({"uid": uid, "items": ["abandoned.cn"]})["rows"]
        p_id = svc.apply({"uid": uid, "rows": p_rows, "confirmed": True})[0]["id"]
        with self.assertRaises(Denied):
            svc.remove_stale({"uid": uid, "site": p_id, "confirmed": True})
        p_entry = svc.store.find_pending(uid, p_id)
        h.data["sites"][:] = [s for s in h.data["sites"] if s["id"] != p_entry["proxy_id"]]
        h.data["domains"][:] = [d for d in h.data["domains"] if d["pid"] != p_entry["proxy_id"]]
        h.data["databases"][:] = [d for d in h.data["databases"] if d["name"] != "abandoned_cn"]
        del h.data["subsites"]["abandoned_cn"]
        self.assertEqual(svc.remove_stale({"uid": uid, "site": p_id, "confirmed": True}), {"id": p_id, "kind": "pending"})
        self.assertIsNone(svc.store.find_pending(uid, p_id))
        self.assertEqual(svc.store.recent_audit()[0]["detail"], "已清理失效待办记录")

    def test_delete_pending_and_full_delete_active_subsite_across_bt10_and_bt13(self):
        for bt10 in (False, True):
            with self.subTest(bt10_mode=bt10):
                h = LabHost(self.tmp_path / ("del_bt10" if bt10 else "del_bt13"), count=1, anomalies=False, use_bt10_stop=bt10)
                svc = h.service
                uid = svc.discover()["instances"][0]["id"]
                restarts_before = h.restarts

                # 1) Wrong-server pending teardown (with active upload session) -> zero Go restarts
                p_rows = svc.preview_plan({"uid": uid, "items": ["wrong-server.cn"]})["rows"]
                sid_pending = svc.apply({"uid": uid, "kind": "prepare", "rows": p_rows, "confirmed": True})[0]["id"]
                sess = svc.import_init({
                    "uid": uid, "site": sid_pending,
                    "files": [{"slot": "archive", "name": "wrong.zip", "size": 6}],
                })
                svc.import_chunk({
                    "uid": uid, "site": sid_pending, "upload_id": sess["upload_id"], "slot": "archive", "offset": 0,
                }, b"PK\x03\x04xx")
                self.assertEqual(len(list(svc.uploads.base.iterdir())), 1)

                del_p = svc.delete_site({"uid": uid, "site": sid_pending, "confirmed": True})
                self.assertEqual(del_p["kind"], "pending")
                self.assertEqual(h.restarts, restarts_before)
                self.assertEqual(list(svc.uploads.base.iterdir()), [])
                self.assertIsNone(svc.store.find_pending(uid, sid_pending))
                self.assertFalse(any(d["name"] == "wrong_server_cn" for d in h.data["databases"]))
                self.assertNotIn("wrong_server_cn", h.data["subsites"])
                self.assertFalse(any(s["name"] == "wrong-server.cn" for s in h.data["sites"]))
                self.assertFalse((h.wwwroot / "wrong-server.cn").exists())
                self.assertEqual(len(h.websites), 2)
                self.assertEqual(svc.store.recent_audit()[0]["step"], "delete")
                self.assertEqual(svc.store.recent_audit()[0]["phase"], "deleted")

                # 2) Full 4-way deletion of active registered subsite (type-to-confirm enforced)
                a_rows = svc.preview_plan({"uid": uid, "items": ["retire.cn"]})["rows"]
                sid_ready = svc.apply({"uid": uid, "kind": "prepare", "rows": a_rows, "confirmed": True})[0]["id"]
                h.seed_operator_import("retire.cn", "retire_cn", "https://www.retire.cn", "RetireSite")
                svc.activate_sites({"uid": uid, "ids": [sid_ready], "confirmed": True})
                self.assertEqual(h.restarts, restarts_before + 1)
                self.assertEqual(len(h.websites), 3)

                active_sub = next(s for s in svc.discover()["instances"][0]["sites"] if s.get("domain") == "www.retire.cn")
                with self.assertRaisesRegex(Denied, "确认"):
                    svc.delete_site({"uid": uid, "site": active_sub["id"], "confirmed": True, "confirm_text": "wrong.cn"})
                with self.assertRaises(Denied):
                    svc.delete_site({"uid": uid, "site": 1, "confirmed": True, "confirm_text": "Default"})

                del_a = svc.delete_site({
                    "uid": uid, "site": active_sub["id"], "confirmed": True, "confirm_text": "www.retire.cn",
                })
                self.assertEqual(del_a, {"id": active_sub["id"], "kind": "website", "domain": "www.retire.cn"})
                self.assertEqual(h.restarts, restarts_before + 2)
                self.assertEqual(len(h.websites), 2)
                self.assertFalse(any(w["id"] == active_sub["id"] for w in h.websites))
                self.assertFalse(any(s["name"] == "retire.cn" for s in h.data["sites"]))
                self.assertFalse(any(d["name"] == "retire_cn" for d in h.data["databases"]))
                self.assertNotIn("retire_cn", h.data["subsites"])
                self.assertFalse((h.wwwroot / "retire.cn").exists())
                neighbor = next(s for s in svc.discover()["instances"][0]["sites"] if s.get("domain") == "www.shanyu.cn")
                self.assertEqual(neighbor["checks"], ["ok", "ok", "ok", "ok"])
                self.assertEqual(svc.store.recent_audit()[0]["phase"], "deleted")

                # 3) Hard safety guards (shared account & out-of-wwwroot / nested path)
                if not bt10:
                    h.data["databases"].append({
                        "id": 999999, "name": "other_shared", "username": "shanyu_cn",
                        "password": "pw", "accept": "127.0.0.1", "ps": "shared", "type": "MySQL",
                    })
                    with self.assertRaisesRegex(Denied, "共用"):
                        svc.delete_site({"uid": uid, "site": neighbor["id"], "confirmed": True, "confirm_text": "www.shanyu.cn"})
                    self.assertTrue((h.wwwroot / "shanyu.cn").exists())
                    h.data["databases"][:] = [d for d in h.data["databases"] if d["id"] != 999999]

                    ext_dir = self.tmp_path / "outside_shanyu"
                    ext_dir.mkdir(parents=True, exist_ok=True)
                    (ext_dir / "keep.txt").write_text("safe", "utf-8")
                    h.data["instances"]["anqi_main"]["websites"][1]["root_path"] = str(ext_dir)
                    svc_wide = svc
                    svc_wide.allowed_roots = (str(self.tmp_path), str(h.wwwroot))
                    with self.assertRaisesRegex(Denied, "一级子目录"):
                        svc_wide.delete_site({"uid": uid, "site": neighbor["id"], "confirmed": True, "confirm_text": "www.shanyu.cn"})
                    self.assertTrue((ext_dir / "keep.txt").is_file())

                    nested_dir = h.wwwroot / "group" / "shanyu.cn"
                    nested_dir.mkdir(parents=True, exist_ok=True)
                    (nested_dir / "keep.txt").write_text("safe", "utf-8")
                    h.data["instances"]["anqi_main"]["websites"][1]["root_path"] = str(nested_dir)
                    with self.assertRaisesRegex(Denied, "一级子目录"):
                        svc_wide.delete_site({"uid": uid, "site": neighbor["id"], "confirmed": True, "confirm_text": "www.shanyu.cn"})
                    self.assertTrue((nested_dir / "keep.txt").is_file())


if __name__ == "__main__":
    unittest.main()
