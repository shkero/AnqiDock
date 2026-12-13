"""Table-driven unit tests (`unittest.subTest`) for the zero-I/O Functional Core."""

import unittest

from anqidock.dockcore import reconcile
from anqidock.dockcore.guard import Denied


def _base_snap(**overrides):
    snap = {
        "sites_state": "ok",
        "domains_state": "ok",
        "databases_state": "ok",
        "backups_state": "ok",
        "go_projects": [{"id": 1, "name": "anqi", "panel_name": "anqi", "port": 8001, "enabled": True, "domains": []}],
        "proxies": [
            {
                "id": 11,
                "name": "a.example.cn",
                "ps": "AnqiDock:www.a.example.cn",
                "enabled": True,
                "domains": ["a.example.cn", "www.a.example.cn"],
                "meta_state": "ok",
                "rules": [{"location": "/", "upstream_host": "127.0.0.1", "upstream_port": 8001, "proxy_host": "www.a.example.cn"}],
                "ssl_enabled": True,
                "redirects": [],
                "custom_rules": False,
            }
        ],
        "other_sites": [],
        "databases": [
            {"id": 100, "name": "anqi_main", "username": "anqi_main"},
            {"id": 101, "name": "a_db", "username": "a_db"},
        ],
        "backups": [
            {"id": 1, "type": 1, "pid": 101, "size": 4096, "addtime": "2026-12-12 01:00:00", "file_ok": True},
        ],
    }
    snap.update(overrides)
    return snap


def _ok_dir(tpl="default"):
    return {
        "state": "ok",
        "exists": True,
        "invalid": False,
        "has_public_dir": True,
        "has_template_dir": True,
        "templates_read": [tpl],
        "templates_with_index": [tpl],
    }


def _ok_sub(domain="www.a.example.cn", scheme="https", tpl="default", **extra):
    res = {
        "state": "ok",
        "empty": False,
        "admin_count": 1,
        "base_url": (scheme + "://" + domain) if domain else "",
        "extra_urls": [],
        "site_name": "Site A",
        "seo_title": "Title A",
        "template": tpl,
        "external_storage": False,
        "multi_lang_open": False,
    }
    res.update(extra)
    return res


class ReconcileCoreTests(unittest.TestCase):
    def test_host_topology_and_public_primary(self):
        meta = dict(id="u", name="go", port=8001, path="/srv/go", main_db="anqi_main",
                    running=True, panel_go={"id": 1, "domains": []})
        row = dict(id=1, root=meta["path"], db=meta["main_db"])
        for sub, domain in (({"state": "ok", "missing_system": True}, ""),
                            (_ok_sub(base_url=""), ""), (_ok_sub("public.cn"), "public.cn")):
            result = reconcile.reconcile_instance(
                meta, dict(state="ok", rows=[row]), {1: sub},
                {1: _ok_dir() if domain else dict(state="ok", exists=True)}, _base_snap())
            inst = reconcile.catalog({"instances": [result["instance"]]}, 1)["instances"][0]
            self.assertEqual(inst["path"], meta["path"])
            self.assertEqual(inst["main_db"], meta["main_db"])
            self.assertEqual(inst["host_only"], not domain)
            self.assertEqual(inst["default_domain"], domain)
            site = inst["sites"][0]
            self.assertEqual(site["domain"], domain)
            self.assertEqual(site["checks"], ["ok"] * 4)
            self.assertEqual(site["issues"], [])

    def test_four_way_reconciliation_matrix(self):
        inst_meta = {"id": "inst1", "name": "anqi", "port": 8001, "running": True, "panel_go": {"id": 1, "enabled": True, "domains": []}}
        primary_row = {"id": 1, "root": "/www/wwwroot/anqi", "status": 1, "parent": 0, "mysql_valid": True, "db": "anqi_main", "db_user": "anqi_main", "db_host": "127.0.0.1"}
        base_sub_row = {"id": 2, "root": "/www/wwwroot/a.example.cn", "status": 1, "parent": 0, "mysql_valid": True, "db": "a_db", "db_user": "a_db", "db_host": "127.0.0.1"}

        cases = [
            ("healthy_all_ok", base_sub_row, _ok_sub(), _ok_dir(), _base_snap(), ["ok", "ok", "ok", "ok"], False),
            ("disabled_registration", dict(base_sub_row, status=0), _ok_sub(), _ok_dir(), _base_snap(), ["bad", "ok", "ok", "ok"], False),
            ("remote_db_host_rejected", dict(base_sub_row, db_host="10.0.0.8"), _ok_sub(), _ok_dir(), _base_snap(), ["bad", "ok", "ok", "ok"], False),
            ("dangling_parent", dict(base_sub_row, parent=99), _ok_sub(), _ok_dir(), _base_snap(), ["bad", "ok", "ok", "ok"], True),
            ("sub_db_auth_unknown_never_bad", base_sub_row, {"state": "unknown", "error": "MySQL 1045"}, _ok_dir(), _base_snap(), ["ok", "unknown", "unknown", "ok"], True),
            ("sub_db_missing_1049_is_bad", base_sub_row, {"state": "bad", "error": "MySQL 1049"}, _ok_dir(), _base_snap(), ["ok", "bad", "unknown", "ok"], True),
            ("panel_databases_unreadable_is_unknown", base_sub_row, _ok_sub(), _ok_dir(), _base_snap(databases_state="unknown"), ["ok", "unknown", "ok", "ok"], True),
            ("unregistered_in_panel_databases_is_bad", base_sub_row, _ok_sub(), _ok_dir(), _base_snap(databases=[{"id": 100, "name": "anqi_main", "username": "anqi_main"}]), ["ok", "bad", "ok", "ok"], False),
            ("missing_proxy_is_bad_repairable", base_sub_row, _ok_sub(), _ok_dir(), _base_snap(proxies=[]), ["ok", "ok", "bad", "ok"], False),
            ("wrong_proxy_port_is_bad", base_sub_row, _ok_sub(), _ok_dir(), _base_snap(proxies=[dict(_base_snap()["proxies"][0], rules=[{"location": "/", "upstream_host": "127.0.0.1", "upstream_port": 9000, "proxy_host": "www.a.example.cn"}])]), ["ok", "ok", "bad", "ok"], False),
            ("passthrough_host_without_redirect_is_unknown", base_sub_row, _ok_sub(), _ok_dir(), _base_snap(proxies=[dict(_base_snap()["proxies"][0], rules=[{"location": "/", "upstream_host": "127.0.0.1", "upstream_port": 8001, "proxy_host": "$http_host"}])]), ["ok", "ok", "unknown", "ok"], True),
            ("passthrough_host_with_301_redirect_is_ok", base_sub_row, _ok_sub(), _ok_dir(), _base_snap(proxies=[dict(_base_snap()["proxies"][0], redirects=[{"redirectdomain": ["a.example.cn"], "tourl": "https://www.a.example.cn"}], rules=[{"location": "/", "upstream_host": "127.0.0.1", "upstream_port": 8001, "proxy_host": "$http_host"}])]), ["ok", "ok", "ok", "ok"], False),
            ("dir_permission_error_is_unknown", base_sub_row, _ok_sub(), {"state": "unknown", "error": "PermissionError"}, _base_snap(), ["ok", "ok", "ok", "unknown"], True),
            ("dir_missing_active_template_is_bad", base_sub_row, _ok_sub(tpl="shop"), _ok_dir(tpl="default"), _base_snap(), ["ok", "ok", "ok", "bad"], False),
            ("external_storage_locks_protection", base_sub_row, _ok_sub(external_storage=True), _ok_dir(), _base_snap(), ["ok", "ok", "ok", "ok"], True),
        ]

        for name, sub_row, sub_db, d_info, snap, exp_checks, exp_protected in cases:
            with self.subTest(case=name):
                out = reconcile.reconcile_instance(
                    inst_meta=inst_meta,
                    main_db={"state": "ok", "rows": [primary_row, sub_row]},
                    subsite_dbs={1: _ok_sub(domain=""), 2: sub_db},
                    dir_infos={1: _ok_dir(), 2: d_info},
                    panel_snap=snap,
                )
                site = next(s for s in out["instance"]["sites"] if s["id"] == 2)
                if name == "healthy_all_ok":
                    self.assertEqual(site["remark"], "www.a.example.cn")
                self.assertEqual(site["checks"], exp_checks)
                self.assertEqual(site["protected"], exp_protected)

    def test_unknown_db_protects_unclaimed_proxies_from_orphan_judgment(self):
        inst_meta = {"id": "inst1", "name": "anqi", "port": 8001, "running": True}
        out_main_unknown = reconcile.reconcile_instance(
            inst_meta=inst_meta,
            main_db={"state": "unknown", "error": "MySQL 1045"},
            subsite_dbs={},
            dir_infos={},
            panel_snap=_base_snap(),
        )
        self.assertEqual(out_main_unknown["instance"]["db_status"], "unknown")
        self.assertTrue(any("不判定为孤儿反代" in e for e in out_main_unknown["evidence"]))

        sub_row = {"id": 2, "root": "/www/wwwroot/a.example.cn", "status": 1, "parent": 0, "mysql_valid": True, "db": "a_db", "db_user": "a_db", "db_host": "127.0.0.1"}
        out_sub_unknown = reconcile.reconcile_instance(
            inst_meta=inst_meta,
            main_db={"state": "ok", "rows": [sub_row]},
            subsite_dbs={2: {"state": "unknown", "error": "timeout"}},
            dir_infos={2: _ok_dir()},
            panel_snap=_base_snap(),
        )
        self.assertTrue(any("严禁判定为孤儿反代" in e for e in out_sub_unknown["evidence"]))

    def test_pending_site_stages_table(self):
        pending = {
            "id": 100001,
            "uid": "inst1",
            "domain": "www.new.cn",
            "scheme": "https",
            "hosts": ["new.cn", "www.new.cn"],
            "db": "new_cn",
            "dir": "new.cn",
            "root": "/www/wwwroot/new.cn",
            "proxy_id": 22,
            "failed": False,
        }
        prepared_proxy = {
            "id": 22,
            "name": "new.cn",
            "enabled": True,
            "domains": ["new.cn", "www.new.cn"],
            "meta_state": "ok",
            "rules": [{"location": "/", "upstream_host": "127.0.0.1", "upstream_port": 8001, "proxy_host": "www.new.cn"}],
        }
        snap = _base_snap(
            proxies=[prepared_proxy],
            databases=[{"id": 201, "name": "new_cn", "username": "new_cn"}],
        )
        empty_dir = {"state": "ok", "exists": True, "invalid": False, "has_public_dir": False, "has_template_dir": False, "templates_with_index": []}
        drifted_proxy = dict(prepared_proxy, rules=[{"location": "/", "upstream_host": "127.0.0.1", "upstream_port": 9000, "proxy_host": "www.new.cn"}])

        cases = [
            ("empty_files_and_db", pending, snap, empty_dir, {"state": "ok", "empty": True}, "waiting"),
            ("files_ready_db_empty", pending, snap, _ok_dir(), {"state": "ok", "empty": True}, "waiting"),
            ("db_missing_admins", pending, snap, _ok_dir(), _ok_sub("www.new.cn", admin_count=0), "waiting"),
            ("scheme_mismatch", pending, snap, _ok_dir(), _ok_sub("www.new.cn", scheme="http"), "mismatch"),
            ("host_mismatch", pending, snap, _ok_dir(), _ok_sub("new.cn", scheme="https"), "mismatch"),
            ("subpath_rejected", pending, snap, _ok_dir(), _ok_sub("www.new.cn", base_url="https://www.new.cn/sub"), "mismatch"),
            ("missing_template_index", pending, snap, dict(_ok_dir(), templates_with_index=[]), _ok_sub("www.new.cn"), "waiting"),
            ("proxy_port_drifted", pending, _base_snap(proxies=[drifted_proxy], databases=snap["databases"]), _ok_dir(), _ok_sub("www.new.cn"), "incomplete"),
            ("db_permission_unknown", pending, snap, _ok_dir(), {"state": "unknown", "error": "denied"}, "incomplete"),
            ("previous_probe_failed", dict(pending, failed=True), snap, _ok_dir(), _ok_sub("www.new.cn"), "failed"),
            ("legacy_stopped_proxy_also_ready", pending, _base_snap(proxies=[dict(prepared_proxy, enabled=False)], databases=snap["databases"]), _ok_dir(), _ok_sub("www.new.cn"), "ready"),
            ("all_verified_ready", pending, snap, _ok_dir(), _ok_sub("www.new.cn"), "ready"),
        ]
        for label, p_item, s_snap, d_info, db_info, exp_stage in cases:
            with self.subTest(case=label):
                got = reconcile.reconcile_pending_site(p_item, 8001, s_snap, d_info, db_info)
                self.assertEqual(got["stage"], exp_stage)

    def test_backup_four_classifications_and_repair_plan(self):
        rows_ok = [{"id": 1, "type": 1, "pid": 10, "size": 512, "addtime": "2026-12-10", "file_ok": True}]
        rows_zero = [{"id": 2, "type": 1, "pid": 10, "size": 0, "addtime": "2026-12-10", "file_ok": True}]
        rows_perm = [{"id": 3, "type": 1, "pid": 10, "size": 512, "addtime": "2026-12-10", "file_ok": "unknown"}]

        self.assertEqual(reconcile.evaluate_backup(None, 10, "ok", rows_ok)["status"], "ok")
        self.assertEqual(reconcile.evaluate_backup(None, 10, "ok", rows_zero)["status"], "failed")
        self.assertEqual(reconcile.evaluate_backup(None, 10, "ok", [])["status"], "uncovered")
        self.assertEqual(reconcile.evaluate_backup(None, 10, "unknown", rows_ok)["status"], "unknown")
        self.assertEqual(reconcile.evaluate_backup(None, 10, "ok", rows_perm)["status"], "unknown")

        repairable = {"protected": False, "checks": ["ok", "ok", "bad", "ok"], "proxy_id": None, "domain": "www.a.cn", "hosts": ["a.cn", "www.a.cn"], "root": "/www/wwwroot/a.cn", "db": "a_cn"}
        plan = reconcile.repair_plan(repairable, 8001)
        self.assertEqual(plan["upstream"], "127.0.0.1:8001")
        with self.assertRaises(Denied):
            reconcile.repair_plan(dict(repairable, protected=True), 8001)

    def test_stale_record_detection_and_safety_guards(self):
        inst_meta = {
            "id": "inst1",
            "name": "anqi",
            "port": 8001,
            "main_db": "anqi_main",
            "running": True,
            "panel_go": {"id": 1, "enabled": True, "domains": []},
        }
        primary_row = {
            "id": 1, "name": "Default", "root": "/www/wwwroot/anqi",
            "status": 1, "parent": 0, "mysql_valid": True,
            "db": "anqi_main", "db_user": "anqi_main", "db_host": "127.0.0.1",
        }
        deleted_row = {
            "id": 2, "name": "www.old.example.cn", "root": "/www/wwwroot/old.example.cn",
            "status": 1, "parent": 0, "mysql_valid": True,
            "db": "old_db", "db_user": "old_db", "db_host": "127.0.0.1",
        }
        clean_snap = _base_snap(
            proxies=[],
            databases=[{"id": 100, "name": "anqi_main", "username": "anqi_main"}],
        )
        missing_dir = {"state": "bad", "exists": False, "invalid": False, "error": "站点目录不存在"}
        orphan_proxy = {
            "id": 99, "name": "mystery.cn", "path": "/www/wwwroot/mystery.cn", "ps": "",
            "enabled": True, "domains": ["mystery.cn"], "meta_state": "ok",
            "rules": [{"location": "/", "upstream_host": "127.0.0.1", "upstream_port": 8001, "proxy_host": "mystery.cn"}],
            "ssl_enabled": False, "redirects": [], "custom_rules": False,
        }

        # Any `websites` row (`id > 1`) absent from BOTH Baota websites and Baota databases is stale & removable
        for label, row_case, sub_db, d_info, snap_case, exp_dir_check in (
            ("mysql_1049_and_dir_deleted", deleted_row, {"state": "bad", "error": "MySQL 1049"}, missing_dir, clean_snap, "bad"),
            ("mysql_1045_and_dir_kept", deleted_row, {"state": "unknown", "error": "MySQL 1045"}, _ok_dir(), clean_snap, "ok"),
            ("mysql_timeout_still_stale_when_absent_in_baota", deleted_row, {"state": "unknown", "error": "timeout"}, missing_dir, clean_snap, "bad"),
            ("raw_mysql_leftover_still_stale_when_absent_in_baota", deleted_row, _ok_sub("www.old.example.cn"), _ok_dir(), clean_snap, "ok"),
            ("dangling_parent_or_brand_name_still_stale", dict(deleted_row, name="企业旧站", root="/www/wwwroot/custom_brand", parent=99), {"state": "bad", "error": "MySQL 1049"}, missing_dir, _base_snap(proxies=[orphan_proxy], databases=clean_snap["databases"]), "bad"),
        ):
            with self.subTest(stale_case=label):
                out = reconcile.reconcile_instance(
                    inst_meta=inst_meta,
                    main_db={"state": "ok", "rows": [primary_row, row_case]},
                    subsite_dbs={1: _ok_sub(domain=""), 2: sub_db},
                    dir_infos={1: _ok_dir(), 2: d_info},
                    panel_snap=snap_case,
                )
                self.assertEqual(out["evidence"], [])
                view = reconcile.catalog({"instances": [out["instance"]]}, 100)["instances"][0]
                site = next(s for s in view["sites"] if s["id"] == 2)
                self.assertTrue(site["stale"])
                self.assertFalse(site["protected"])
                self.assertEqual(site["checks"], ["bad", "bad", "bad", exp_dir_check])
                with self.assertRaises(Denied):
                    reconcile.repair_plan(site, 8001)

        # Negative guards: still present in Baota websites OR Baota databases (or Baota tables unreadable) -> NOT stale
        guard_cases = [
            ("panel_databases_unknown_is_never_stale", deleted_row, {"state": "bad"}, missing_dir, dict(clean_snap, databases_state="unknown")),
            ("panel_sites_unknown_is_never_stale", deleted_row, {"state": "bad"}, missing_dir, dict(clean_snap, sites_state="unknown")),
            ("db_still_in_baota_is_never_stale", deleted_row, {"state": "unknown"}, missing_dir, _base_snap(proxies=[], databases=[{"id": 100, "name": "anqi_main", "username": "anqi_main"}, {"id": 102, "name": "old_db", "username": "old_db"}])),
            ("proxy_still_in_baota_by_domain_is_never_stale", deleted_row, {"state": "bad"}, missing_dir, _base_snap(proxies=[dict(orphan_proxy, name="old.example.cn", domains=["old.example.cn"])], databases=clean_snap["databases"])),
            ("proxy_still_in_baota_by_path_is_never_stale", dict(deleted_row, name="BrandName"), {"state": "bad"}, missing_dir, _base_snap(proxies=[dict(orphan_proxy, path="/www/wwwroot/old.example.cn")], databases=clean_snap["databases"])),
            ("use_default_db_is_never_stale", dict(deleted_row, use_default=True), {"state": "bad"}, missing_dir, clean_snap),
        ]
        for label, row_case, sub_db, d_info, snap_case in guard_cases:
            with self.subTest(guard_case=label):
                out = reconcile.reconcile_instance(
                    inst_meta=inst_meta,
                    main_db={"state": "ok", "rows": [primary_row, row_case]},
                    subsite_dbs={1: _ok_sub(domain=""), 2: sub_db},
                    dir_infos={1: _ok_dir(), 2: d_info},
                    panel_snap=snap_case,
                )
                site = next(s for s in out["instance"]["sites"] if s["id"] == 2)
                self.assertFalse(site["stale"])

        # Pending site stale only when BOTH Baota proxy and Baota DB are gone
        pending = {
            "id": 100009, "uid": "inst1", "domain": "www.gone.cn", "scheme": "https",
            "hosts": ["gone.cn", "www.gone.cn"], "db": "gone_cn", "dir": "gone.cn",
            "root": "/www/wwwroot/gone.cn", "proxy_id": 88, "failed": False,
        }
        p_stale = reconcile.reconcile_pending_site(pending, 8001, clean_snap, missing_dir, {"state": "unknown"})
        self.assertTrue(p_stale["stale"])
        self.assertEqual(p_stale["stage"], "incomplete")
        p_proxy_kept = reconcile.reconcile_pending_site(
            pending, 8001,
            _base_snap(proxies=[dict(orphan_proxy, id=88, domains=["gone.cn", "www.gone.cn"])], databases=clean_snap["databases"]),
            missing_dir, {"state": "unknown"},
        )
        self.assertFalse(p_proxy_kept["stale"])


if __name__ == "__main__":
    unittest.main()
