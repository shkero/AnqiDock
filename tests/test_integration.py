"""Focused stateful write integration and failure-regression tests for PanelService."""

import json
from pathlib import Path
import tempfile
import unittest

from anqidock.dockcore import baota_acl
from anqidock.dockcore.guard import Denied
from anqidock.dockcore.state import StateStore


class _MiniHarness(object):
    """Minimal stateful Baota + MySQL + HTTP loopback harness (~110 lines, zero SQL regex translator)."""

    def __init__(self, base_dir, use_bt10_stop=False):
        self.base = Path(base_dir).resolve()
        self.wwwroot = self.base / "wwwroot"
        self.proxy_meta = self.base / "proxy_meta"
        self.anqi_dir = self.wwwroot / "anqicms"
        (self.anqi_dir / "template/default").mkdir(parents=True)
        (self.anqi_dir / "public").mkdir(parents=True)
        (self.anqi_dir / "locales").mkdir(parents=True)
        (self.anqi_dir / "config.json").write_text(
            json.dumps({
                "server": {"port": 8001},
                "mysql": {"database": "anqi_main", "host": "127.0.0.1", "port": 3306, "user": "anqi_main", "password": "pw_main"},
            }),
            "utf-8",
        )

        self.seq = 10
        self.restarts = 0
        self.fault = None
        self.http_faults = {}
        self.use_bt10_stop = use_bt10_stop

        self.sites = [{
            "id": 1, "name": "anqi_go", "path": str(self.anqi_dir), "status": "1", "ps": "go",
            "project_type": "Go",
            "project_config": json.dumps({"project_name": "anqi_go", "project_path": str(self.anqi_dir), "port": 8001}),
        }]
        self.domains = []
        self.databases = [{"id": 1, "name": "anqi_main", "username": "anqi_main", "password": "pw_main", "accept": "127.0.0.1", "ps": "main", "type": "MySQL"}]
        self.websites = [
            {"id": 1, "name": "Default", "root_path": str(self.anqi_dir), "mysql": "", "status": 1, "parent_id": 0},
        ]
        self.subsites = {
            "anqi_main": {
                "password": "pw_main",
                "tables": ["admins", "settings", "websites"],
                "admins": 1,
                "settings": {"system": {"base_url": "https://primary.demo.cn", "site_name": "PrimarySite", "template_name": "default"}},
            }
        }
        # Active memory snapshot inside simulated running Go process (only updates on restart_go!)
        self.live_go_sites = {}
        self._refresh_go_memory()

    def _refresh_go_memory(self):
        active = {}
        for row in self.websites:
            if int(row["status"]) != 1:
                continue
            db_name = "anqi_main" if row["id"] == 1 else json.loads(row["mysql"])["database"]
            sub = self.subsites.get(db_name)
            if sub and sub.get("tables") and "settings" in sub["tables"]:
                base_url = sub["settings"]["system"]["base_url"]
                host = base_url.split("://", 1)[-1].split("/", 1)[0].lower()
                active[host] = sub["settings"]["system"]["site_name"]
        self.live_go_sites = active

    def seed_operator_import(self, dir_name, db_name, base_url, site_name, tpl="default"):
        sdir = self.wwwroot / dir_name
        (sdir / "template" / tpl).mkdir(parents=True, exist_ok=True)
        (sdir / "template" / tpl / "index.html").write_text("<html>" + site_name + "</html>", "utf-8")
        (sdir / "public/static").mkdir(parents=True, exist_ok=True)
        (sdir / "public/static/app.css").write_text("body{}", "utf-8")
        self.subsites[db_name]["tables"] = ["admins", "settings", "archives"]
        self.subsites[db_name]["admins"] = 1
        self.subsites[db_name]["settings"] = {
            "system": {"base_url": base_url, "site_name": site_name, "template_name": tpl},
            "index": {"seo_title": site_name + " Title"},
        }

    def fetch(self, port, host, path="/", tls=False):
        h = host.lower()
        if path == "/__startup":
            if self.fault == "startup_failed":
                return 200, {}, b'{"phase":"failed"}'
            return 404, {}, b"404"
        if h in self.http_faults:
            return self.http_faults[h]
        if port == 8001:
            marker = self.live_go_sites.get(h, "PrimarySite")
            return 200, {}, ("<html>" + marker + " " + h + "</html>").encode("utf-8")
        # Nginx gateway (port 80/443): verify active proxy exists for host
        for s in self.sites:
            if s["project_type"] != "proxy":
                continue
            s_doms = [d["name"].lower() for d in self.domains if d["pid"] == s["id"]]
            if h in s_doms:
                if str(s["status"]) != "1":
                    return 200, {}, b"<html>bt-stop.html</html>"
                meta = json.loads((self.proxy_meta / s["name"] / (s["name"] + ".json")).read_text("utf-8"))
                ph = meta["proxy_info"][0]["proxy_host"].lower()
                eff = h if ph.startswith("$") else ph
                marker = self.live_go_sites.get(eff, "PrimarySite")
                return 200, {}, ("<html>" + marker + "</html>").encode("utf-8")
        return 404, {}, b"no vhost"

    def make_service(self):
        harness = self

        class _Pub(object):
            def to_dict_obj(self, d):
                return baota_acl._AttrDict(d)

            def M(self, table):
                src = {"sites": harness.sites, "domain": harness.domains, "databases": harness.databases, "backup": []}[table]
                items = [dict(r) for r in src]

                class _Q(object):
                    def where(self, clause, params=()):
                        if clause == "name=?" and params:
                            t = str(params[0]).lower()
                            items[:] = [r for r in items if str(r.get("name", "")).lower() == t]
                        return self

                    def field(self, cols):
                        allowed = {c.strip() for c in cols.split(",")}
                        items[:] = [{k: v for k, v in r.items() if k in allowed} for r in items]
                        return self

                    def order(self, _s):
                        return self

                    def select(self):
                        return list(items)

                return _Q()

        class _Db(object):
            def AddDatabase(self, get):
                harness.seq += 1
                name = get["name"].strip().lower()
                pw = get["password"]
                harness.databases.append({
                    "id": harness.seq, "name": name, "username": get.db_user,
                    "password": pw, "accept": "127.0.0.1", "ps": get.ps, "type": "MySQL",
                })
                harness.subsites[name] = {"password": pw, "tables": [], "admins": 0, "settings": {}}
                if harness.fault == "crash_after_db":
                    harness.fault = None
                    raise OSError("lost_db_ack")
                return {"status": True}

        class _ProxyBase(object):
            def create(self, get):
                harness.seq += 1
                pid = harness.seq
                dlist = [x.strip() for x in get.domains.splitlines() if x.strip()]
                sname = dlist[0]
                sdir = harness.wwwroot / sname
                # Real Baota comMod.create creates proxy_cache_dir and stub index.html!
                (sdir / "proxy_cache_dir").mkdir(parents=True, exist_ok=True)
                (sdir / "index.html").write_text("baota default", "utf-8")
                harness.sites.append({
                    "id": pid, "name": sname, "path": str(sdir), "status": "1",
                    "ps": get.remark, "project_type": "proxy", "project_config": "{}",
                })
                for idx, d in enumerate(dlist):
                    harness.domains.append({"id": pid * 100 + idx, "pid": pid, "name": d, "port": 80})
                pdir = harness.proxy_meta / sname
                pdir.mkdir(parents=True, exist_ok=True)
                (pdir / (sname + ".json")).write_text(json.dumps({
                    "site_name": sname,
                    "domain_list": dlist,
                    "ssl_info": {"ssl_status": False},
                    "proxy_info": [{"proxy_path": "/", "proxy_pass": get.proxy_pass, "proxy_host": get.proxy_host, "proxy_status": True}],
                }), "utf-8")
                if harness.fault == "crash_before_proxy_stop":
                    harness.fault = None
                    raise OSError("crash_before_stop")
                return {"status": True}

        class _Proxy13(_ProxyBase):
            def set_site_stop(self, get):
                st = str(get.get("status/d", 0))
                for s in harness.sites:
                    if s["name"] == get.site_name:
                        s["status"] = st
                return {"status": True}

        class _PanelSite10(object):
            def SiteStop(self, get):
                for s in harness.sites:
                    if str(s["id"]) == str(get.id):
                        s["status"] = "0"
                return {"status": True}

            def SiteStart(self, get):
                for s in harness.sites:
                    if str(s["id"]) == str(get.id):
                        s["status"] = "1"
                return {"status": True}

        class _Go(object):
            def stop_project(self, get):
                return {"status": True}

            def start_project(self, get):
                harness.restarts += 1
                harness._refresh_go_memory()
                return {"status": True}

        class _MySQL(object):
            def connect(self, **kw):
                db_name = kw["database"]
                is_main = db_name == "anqi_main"
                if not is_main:
                    sub = harness.subsites.get(db_name)
                    if sub is None:
                        err = Exception(1049, "Unknown database")
                        raise err
                    if kw.get("password") != sub["password"]:
                        raise Exception(1045, "Access denied")

                class _Cur(object):
                    def __init__(self):
                        self.description = None
                        self._rows = []
                        self.lastrowid = 0

                    def execute(self, sql, params=()):
                        up = sql.strip().upper()
                        if not is_main:
                            # Enforce permanent subsite read-only product constraint!
                            if not up.startswith(("SELECT ", "SHOW ")):
                                raise AssertionError("Subsite DB write forbidden: " + sql)
                            sub = harness.subsites[db_name]
                            if up == "SHOW TABLES":
                                self.description = [("Tables",)]
                                self._rows = [(t,) for t in sub["tables"]]
                            elif "FROM `ADMINS`" in up:
                                self.description = [("cnt",)]
                                self._rows = [(sub["admins"],)]
                            elif "FROM `SETTINGS`" in up:
                                self.description = [("key",), ("value",)]
                                self._rows = [(k, json.dumps(v)) for k, v in sub["settings"].items()]
                            return

                        if up.startswith("SHOW COLUMNS FROM WEBSITES"):
                            self.description = [("Field",)]
                            self._rows = [(c,) for c in ("id", "name", "root_path", "mysql", "token_secret", "status", "parent_id", "created_time", "updated_time")]
                        elif up.startswith("SELECT ") and "FROM WEBSITES" in up:
                            self.description = [("id",), ("name",), ("root_path",), ("mysql",), ("status",), ("parent_id",)]
                            self._rows = [dict(r) for r in harness.websites]
                        elif up.startswith("INSERT INTO WEBSITES"):
                            harness.seq += 1
                            cols = [c.strip(" `") for c in sql.split("(", 1)[1].split(")", 1)[0].split(",")]
                            rec = dict(zip(cols, params))
                            rec["id"] = harness.seq
                            harness.websites.append(rec)
                            self.lastrowid = rec["id"]
                        elif up.startswith("DELETE FROM WEBSITES"):
                            wid = int(params[0])
                            harness.websites[:] = [r for r in harness.websites if int(r["id"]) != wid]

                    def fetchall(self):
                        return list(self._rows)

                    def fetchone(self):
                        return self._rows[0] if self._rows else None

                    def close(self):
                        pass

                class _Conn(object):
                    def cursor(self):
                        return _Cur()

                    def commit(self):
                        pass

                    def rollback(self):
                        pass

                    def close(self):
                        pass

                return _Conn()

        rt = baota_acl.BaotaRuntime(
            public_mod=_Pub(),
            pymysql_mod=_MySQL(),
            database_cls=_Db,
            proxy_cls=_ProxyBase if self.use_bt10_stop else _Proxy13,
            go_cls=_Go,
            site_cls=_PanelSite10 if self.use_bt10_stop else None,
        )
        return baota_acl.PanelService(
            StateStore(self.base / "state"),
            runtime=rt,
            wwwroot_dir=str(self.wwwroot),
            allowed_roots=(str(self.wwwroot),),
            backup_roots=(),
            proxy_meta_dir=str(self.proxy_meta),
            fetch=self.fetch,
            machine_id="integration-lab",
        )


class StatefulIntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp_path = Path(tmp.name)

    def test_deferred_registration_prepare_import_mismatch_and_batch_activate(self):
        for bt10 in (False, True):
            with self.subTest(bt10_mode=bt10):
                h = _MiniHarness(self.tmp_path / ("bt10" if bt10 else "bt13"), use_bt10_stop=bt10)
                svc = h.make_service()
                uid = svc.discover()["instances"][0]["id"]

                from anqidock.dockcore.domains import preview
                rows = preview(["alpha.cn", "beta.cn"], svc.inventory())
                plan = svc.issue_prepare_plan(uid, rows)
                res = svc.execute_plan({"id": plan["id"], "hash": plan["hash"], "confirmed": True})
                self.assertEqual(len(res), 2)
                self.assertTrue(all("id" in r and "error" not in r for r in res))

                # Deferred registration guarantee: main DB `websites` NOT written during prepare,
                # and `state.json` contains ZERO passwords!
                self.assertEqual(len(h.websites), 1)
                self.assertEqual(h.databases[-1]["ps"], "beta.cn")
                self.assertEqual(h.sites[-1]["ps"], "beta.cn")
                self.assertEqual(h.sites[-1]["status"], "1")
                self.assertEqual(svc.store.recent_audit()[0]["detail"], "空库 beta_cn · 目录与反代")
                state_raw = svc.store.path.read_text("utf-8")
                for db in h.databases:
                    if db["name"] != "anqi_main":
                        self.assertNotIn(db["password"], state_raw)
                # `proxy_cache_dir` tolerated while Baota `index.html` stub removed!
                self.assertTrue((h.wwwroot / "alpha.cn" / "proxy_cache_dir").is_dir())
                self.assertFalse((h.wwwroot / "alpha.cn" / "index.html").exists())

                # Import files + SQL externally; beta gets wrong protocol -> mismatch pauses activation!
                h.seed_operator_import("alpha.cn", "alpha_cn", "https://www.alpha.cn", "AlphaBrand")
                h.seed_operator_import("beta.cn", "beta_cn", "http://www.beta.cn", "BetaBrand")

                sites = {s["domain"]: s for s in svc.discover()["instances"][0]["sites"] if s["id"] != 1}
                self.assertEqual(sites["www.alpha.cn"]["stage"], "ready")
                self.assertEqual(sites["www.beta.cn"]["stage"], "mismatch")

                ids = [r["id"] for r in res]
                rev = svc.review_activation(uid, ids)
                with self.assertRaises(Denied):
                    svc.activate_sites({"id": rev["id"], "hash": rev["hash"], "ids": ids, "confirmed": True})

                # Fix beta base_url and batch-activate both with ONE merged Go restart!
                h.seed_operator_import("beta.cn", "beta_cn", "https://www.beta.cn", "BetaBrand")
                rev2 = svc.review_activation(uid, ids)
                act = svc.activate_sites({"id": rev2["id"], "hash": rev2["hash"], "ids": ids, "confirmed": True})
                self.assertEqual(act, {"enabled": ids, "failed": []})
                self.assertEqual(h.restarts, 1)
                self.assertEqual(len(h.websites), 3)
                self.assertEqual(svc.store.pending_for(uid), [])

    def test_crash_recovery_idempotence_and_preexisting_resource_rejection(self):
        h = _MiniHarness(self.tmp_path / "crash")
        svc = h.make_service()
        uid = svc.discover()["instances"][0]["id"]
        from anqidock.dockcore.domains import preview

        for fault, dom in (("crash_after_db", "one.demo.cn"), ("crash_before_proxy_stop", "two.demo.cn")):
            rows = preview([dom], svc.inventory())
            plan = svc.issue_prepare_plan(uid, rows)
            h.fault = fault
            first = svc.execute_plan({"uid": uid, "rows": rows, "hash": plan["hash"], "confirmed": True})
            self.assertIn("error", first[0])
            # Retry converges cleanly to stopped proxy + empty DB without duplicate creation!
            second = svc.execute_plan({"uid": uid, "rows": rows, "hash": plan["hash"], "confirmed": True})
            self.assertIn("id", second[0])
            self.assertNotIn("error", second[0])
            pending = svc.store.find_pending(uid, second[0]["id"])
            self.assertTrue(pending["db_created"])
            self.assertEqual(pending["proxy_id"], h.sites[-1]["id"])
            self.assertEqual(h.sites[-1]["ps"], dom)
            self.assertEqual(h.databases[-1]["ps"], dom)
            self.assertEqual(len([d for d in h.databases if d["name"] == rows[0]["db"]]), 1)

        # Matching names and clean remarks cannot override a previously recorded DB identity.
        h.databases[-1]["id"] += 1000
        replaced = svc.discover()["instances"][0]["sites"][-1]
        self.assertEqual(replaced["stage"], "incomplete")
        self.assertIn("编号已变化", replaced["progress"])
        with self.assertRaises(Denied):
            svc.execute_plan({"uid": uid, "rows": rows, "hash": plan["hash"], "confirmed": True})

        for kind in ("db", "proxy"):
            name = kind + ".demo.cn"
            plan = svc.issue_prepare_plan(uid, preview([{"url": name, "dir": "custom_" + kind}], svc.inventory()))
            if kind == "db":
                svc.runtime.add_database(plan["rows"][0]["db"], "private", name)
            else:
                svc.runtime.create_proxy([name], "http://127.0.0.1:8001", name, name)
            with self.assertRaises(Denied):
                svc.execute_plan({"id": plan["id"], "hash": plan["hash"], "confirmed": True})
            self.assertFalse(any(p["domain"] == name for p in svc.store.pending_for(uid)))

        # Pre-existing unowned DB / directory must NEVER be claimed!
        (h.wwwroot / "existing.demo.cn").mkdir(parents=True)
        (h.wwwroot / "existing.demo.cn" / "user.txt").write_text("precious", "utf-8")
        raw_rows = preview(["existing.demo.cn"], {"hosts": set(), "db": set(), "accounts": set(), "roots": set()})
        plan_bad = svc.issue_prepare_plan(uid, raw_rows)
        with self.assertRaises(Denied):
            svc.execute_plan({"uid": uid, "rows": raw_rows, "hash": plan_bad["hash"], "confirmed": True})
        self.assertEqual((h.wwwroot / "existing.demo.cn" / "user.txt").read_text("utf-8"), "precious")

        # Concurrent instance lock rejects overlapping mutation immediately
        with svc.store.lock(uid):
            with self.assertRaises(Denied):
                with svc.store.lock(uid):
                    pass

    def test_activation_partial_failure_and_neighbor_rollback_fuse(self):
        h = _MiniHarness(self.tmp_path / "rollback")
        svc = h.make_service()
        uid = svc.discover()["instances"][0]["id"]
        from anqidock.dockcore.domains import preview

        rows = preview(["good.cn", "broken.cn"], svc.inventory())
        plan = svc.issue_prepare_plan(uid, rows)
        res = svc.execute_plan({"id": plan["id"], "hash": plan["hash"], "confirmed": True})
        good_id, bad_id = res[0]["id"], res[1]["id"]
        h.seed_operator_import("good.cn", "good_cn", "https://www.good.cn", "GoodSite")
        h.seed_operator_import("broken.cn", "broken_cn", "https://www.broken.cn", "BrokenSite")

        # Inject fallback-to-primary-site fault on www.broken.cn
        h.http_faults["www.broken.cn"] = (200, {}, b"<html>PrimarySite</html>")
        rev = svc.review_activation(uid, [good_id, bad_id])
        outcome = svc.activate_sites({"id": rev["id"], "hash": rev["hash"], "ids": [good_id, bad_id], "confirmed": True})
        self.assertEqual(outcome, {"enabled": [good_id], "failed": [bad_id]})
        # Failed site's `websites` row was rolled back, active proxy untouched, imported SQL/files untouched!
        self.assertEqual(len(h.websites), 2)
        bad_proxy = next(s for s in h.sites if s["name"] == "broken.cn")
        self.assertEqual(bad_proxy["status"], "1")
        self.assertTrue((h.wwwroot / "broken.cn/template/default/index.html").is_file())

        # Fix HTTP fault, recheck, and activate broken.cn
        h.http_faults.clear()
        svc.recheck(uid, bad_id)
        rev_retry = svc.review_activation(uid, [bad_id])
        self.assertEqual(
            svc.activate_sites({"id": rev_retry["id"], "hash": rev_retry["hash"], "ids": [bad_id], "confirmed": True}),
            {"enabled": [bad_id], "failed": []},
        )
        self.assertEqual(len(h.websites), 3)

        # Delete proxy of active site -> test missing-proxy repair!
        active_sub = next(s for s in svc.discover()["instances"][0]["sites"] if s["domain"] == "www.good.cn")
        # Live site cannot be removed as stale
        with self.assertRaises(Denied):
            svc.remove_stale({"uid": uid, "site": active_sub["id"], "confirmed": True})

        h.sites[:] = [s for s in h.sites if s["id"] != active_sub["proxy_id"]]
        h.domains[:] = [d for d in h.domains if d["pid"] != active_sub["proxy_id"]]
        # Missing proxy alone (DB still alive) MUST NOT allow stale removal!
        with self.assertRaises(Denied):
            svc.remove_stale({"uid": uid, "site": active_sub["id"], "confirmed": True})

        rep_plan = svc.issue_repair_plan(uid, active_sub["id"])
        rep_res = svc.execute_plan({"id": rep_plan["id"], "hash": rep_plan["hash"], "confirmed": True})
        self.assertEqual(rep_res[0]["domain"], "www.good.cn")
        repaired_sub = next(s for s in svc.discover()["instances"][0]["sites"] if s["id"] == active_sub["id"])
        self.assertEqual(repaired_sub["checks"], ["ok", "ok", "ok", "ok"])

        # Delete BOTH Baota website and Baota database of www.good.cn -> remove residual main-DB record cleanly!
        restarts_before = h.restarts
        h.sites[:] = [s for s in h.sites if s["id"] != repaired_sub["proxy_id"]]
        h.domains[:] = [d for d in h.domains if d["pid"] != repaired_sub["proxy_id"]]
        h.databases[:] = [d for d in h.databases if d["name"] != "good_cn"]
        del h.subsites["good_cn"]

        stale_sub = next(s for s in svc.discover()["instances"][0]["sites"] if s["id"] == repaired_sub["id"])
        self.assertTrue(stale_sub["stale"])
        self.assertFalse(stale_sub["protected"])

        removed = svc.remove_stale({"uid": uid, "site": repaired_sub["id"], "confirmed": True})
        self.assertEqual(removed, {"id": repaired_sub["id"], "kind": "website"})
        self.assertEqual(h.restarts, restarts_before)
        self.assertEqual([r["name"] for r in h.websites], ["Default", "www.broken.cn"])
        self.assertTrue((h.wwwroot / "good.cn/template/default/index.html").is_file())
        self.assertEqual(svc.store.recent_audit()[0]["step"], "cleanup")
        self.assertEqual(svc.store.recent_audit()[0]["phase"], "cleaned")
        self.assertEqual(svc.store.recent_audit()[0]["detail"], "已从主库移除残留登记")

        # Prepare a pending site, delete its Baota website & DB, and remove the stale pending entry
        p_rows = preview(["abandoned.cn"], svc.inventory())
        p_plan = svc.issue_prepare_plan(uid, p_rows)
        p_res = svc.execute_plan({"id": p_plan["id"], "hash": p_plan["hash"], "confirmed": True})
        p_id = p_res[0]["id"]
        with self.assertRaises(Denied):
            svc.remove_stale({"uid": uid, "site": p_id, "confirmed": True})
        p_entry = svc.store.find_pending(uid, p_id)
        h.sites[:] = [s for s in h.sites if s["id"] != p_entry["proxy_id"]]
        h.domains[:] = [d for d in h.domains if d["pid"] != p_entry["proxy_id"]]
        h.databases[:] = [d for d in h.databases if d["name"] != "abandoned_cn"]
        del h.subsites["abandoned_cn"]
        self.assertEqual(svc.remove_stale({"uid": uid, "site": p_id, "confirmed": True}), {"id": p_id, "kind": "pending"})
        self.assertIsNone(svc.store.find_pending(uid, p_id))
        self.assertEqual(svc.store.recent_audit()[0]["detail"], "已清理失效待办记录")


if __name__ == "__main__":
    unittest.main()
