"""Unit tests for the zero-I/O Functional Core (domains, guards, and 4-way reconciliation)."""

import unittest

from anqidock.dockcore import reconcile
from anqidock.dockcore.reconcile import Denied, normalize, preview


def _base_snap(**overrides):
    snap = {
        "sites_state": "ok",
        "domains_state": "ok",
        "databases_state": "ok",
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
                "redirects": [],
            }
        ],
        "other_sites": [],
        "databases": [
            {"id": 100, "name": "anqi_main", "username": "anqi_main"},
            {"id": 101, "name": "a_db", "username": "a_db"},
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
        "template": tpl,
    }
    res.update(extra)
    return res


class DomainTests(unittest.TestCase):
    def test_normalize_table(self):
        cases = [
            ("http://EXAMPLE.com.cn/a", "www.example.com.cn", ["example.com.cn", "www.example.com.cn"], "http", "example.com.cn", "example_com_cn"),
            ("例子.中国", "www.xn--fsqu00a.xn--fiqs8s", ["xn--fsqu00a.xn--fiqs8s", "www.xn--fsqu00a.xn--fiqs8s"], "https", "xn--fsqu00a.xn--fiqs8s", "xn__fsqu00a_xn__fiqs8s"),
            ("新站.cn", "www.xn--efvy48b.cn", ["xn--efvy48b.cn", "www.xn--efvy48b.cn"], "https", "xn--efvy48b.cn", "xn__efvy48b_cn"),
            ("shop.example.com.cn", "shop.example.com.cn", ["shop.example.com.cn"], "https", "shop.example.com.cn", "shop_example_com_cn"),
            ("foo.github.io", "www.foo.github.io", ["foo.github.io", "www.foo.github.io"], "https", "foo.github.io", "foo_github_io"),
            ({"url": "a.cn", "hosts": ["www.a.cn"], "db": "site"}, "www.a.cn", ["www.a.cn"], "https", "a.cn", "site"),
        ]
        for raw, exp_domain, exp_hosts, exp_scheme, exp_dir, exp_db in cases:
            with self.subTest(raw=raw):
                got = normalize(raw)
                self.assertEqual(got["domain"], exp_domain)
                self.assertEqual(got["hosts"], exp_hosts)
                self.assertEqual(got["proxy_host"], exp_domain)
                self.assertEqual(got["scheme"], exp_scheme)
                self.assertEqual(got["dir"], exp_dir)
                self.assertEqual(got["db"], exp_db)

    def test_remark_independent_of_directory_override(self):
        for url, expected in (("abc.com", "abc.com"), ("www.abc.com", "abc.com"), ("ts.abc.com", "ts.abc.com")):
            row = preview([{"url": url, "dir": "custom"}], {})[0]
            self.assertEqual(row["remark"], expected)
            self.assertEqual(row["dir"], "custom")

    def test_batch_conflicts_and_overrides(self):
        rows = preview(
            ["example.com", "WWW.example.com", "b.cn", "c.cn", "a" * 33 + ".com", "a" * 34 + ".cn"],
            {"accounts": {"b_cn"}, "roots": {"/www/wwwroot/c.cn"}},
        )
        self.assertTrue(all(x["errors"] for x in rows))
        self.assertIn("库名冲突", rows[-1]["errors"])

    def test_invalid_inputs(self):
        for item in [
            "", "com.cn", "co.uk", "*.cn", "a.bogus-tld", "127.0.0.1", "example.com:80",
            "https://u:p@a.cn", "ftp://x.cn", "a.b.ck..", "a.b\\c.com",
            {"url": "example.com", "dir": ".."},
            {"url": "a.cn", "db": "root"},
            {"url": "a.cn", "hosts": ["a.cn"]},
            {"url": "a.cn", "sql": "x"},
        ]:
            with self.subTest(item=item), self.assertRaises(Denied):
                normalize(item)


class ReconcileCoreTests(unittest.TestCase):
    def test_host_topology_and_public_primary(self):
        meta = dict(id="u", name="go", port=8001, path="/srv/go", main_db="anqi_main",
                    running=True, panel_go={"id": 1, "domains": []})
        row = dict(id=1, root=meta["path"], db=meta["main_db"])
        for sub, domain in (
            ({"state": "ok", "missing_system": True}, ""),
            (_ok_sub(base_url=""), ""),
            (_ok_sub(base_url="http://127.0.0.1:8001"), ""),
            (_ok_sub(base_url="http://127.0.0.1"), ""),
            (_ok_sub(base_url="http://198.51.100.25:8001"), ""),
            (_ok_sub(base_url="http://198.51.100.25"), ""),
            (_ok_sub(base_url="http://localhost:8001"), ""),
            (_ok_sub("public.cn"), "public.cn"),
        ):
            with self.subTest(base_url=sub.get("base_url", "<missing>")):
                inst = reconcile.reconcile_instance(
                    meta, dict(state="ok", rows=[row]), {1: sub},
                    {1: _ok_dir() if domain else dict(state="ok", exists=True)}, _base_snap(),
                )["instance"]
                self.assertEqual(inst["path"], meta["path"])
                self.assertEqual(inst["main_db"], meta["main_db"])
                self.assertEqual(inst["host_only"], not domain)
                self.assertEqual(inst["default_domain"], domain)
                site = inst["sites"][0]
                self.assertEqual(site["domain"], domain)
                self.assertEqual(site["checks"], ["ok"] * 4)
                self.assertEqual(site["issues"], [])

        # Non-primary subsites must STILL reject IP/port base_url values strictly.
        sub_row = {"id": 2, "root": "/www/wwwroot/a.example.cn", "status": 1, "parent": 0,
                   "mysql_valid": True, "db": "a_db", "db_user": "a_db", "db_host": "127.0.0.1"}
        sub_out = reconcile.reconcile_instance(
            dict(meta, running=True),
            dict(state="ok", rows=[row, sub_row]),
            {1: _ok_sub(base_url="http://127.0.0.1:8001"), 2: _ok_sub(base_url="http://198.51.100.25:8001")},
            {1: dict(state="ok", exists=True), 2: _ok_dir()},
            _base_snap(),
        )["instance"]
        sub_site = next(s for s in sub_out["sites"] if s["id"] == 2)
        self.assertEqual(sub_site["checks"][1], "bad")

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
            ("subpath_locks_protection", base_sub_row, _ok_sub(base_url="https://www.a.example.cn/sub"), _ok_dir(), _base_snap(), ["ok", "ok", "ok", "ok"], True),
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

    def test_unknown_main_db_and_repair_plan(self):
        out = reconcile.reconcile_instance(
            inst_meta={"id": "inst1", "name": "anqi", "port": 8001, "running": True},
            main_db={"state": "unknown", "error": "MySQL 1045"},
            subsite_dbs={},
            dir_infos={},
            panel_snap=_base_snap(),
        )
        self.assertEqual(out["instance"]["db_status"], "unknown")
        self.assertEqual(out["instance"]["sites"], [])
        self.assertIn("MySQL 1045", out["evidence"])

        repairable = {"protected": False, "checks": ["ok", "ok", "bad", "ok"], "proxy_id": None, "domain": "www.a.cn", "hosts": ["a.cn", "www.a.cn"], "root": "/www/wwwroot/a.cn", "db": "a_cn"}
        self.assertEqual(reconcile.repair_plan(repairable, 8001)["upstream"], "127.0.0.1:8001")
        with self.assertRaises(Denied):
            reconcile.repair_plan(dict(repairable, protected=True), 8001)

    def test_pending_site_stages_table(self):
        pending = {
            "id": 100001, "uid": "inst1", "domain": "www.new.cn", "scheme": "https",
            "hosts": ["new.cn", "www.new.cn"], "db": "new_cn", "dir": "new.cn",
            "root": "/www/wwwroot/new.cn", "proxy_id": 22, "failed": False,
        }
        prepared_proxy = {
            "id": 22, "name": "new.cn", "enabled": True, "domains": ["new.cn", "www.new.cn"],
            "meta_state": "ok",
            "rules": [{"location": "/", "upstream_host": "127.0.0.1", "upstream_port": 8001, "proxy_host": "www.new.cn"}],
        }
        snap = _base_snap(proxies=[prepared_proxy], databases=[{"id": 201, "name": "new_cn", "username": "new_cn"}])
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

    def test_stale_record_detection_and_safety_guards(self):
        inst_meta = {
            "id": "inst1", "name": "anqi", "port": 8001, "main_db": "anqi_main",
            "running": True, "panel_go": {"id": 1, "enabled": True, "domains": []},
        }
        primary_row = {
            "id": 1, "name": "Default", "root": "/www/wwwroot/anqi", "status": 1, "parent": 0,
            "mysql_valid": True, "db": "anqi_main", "db_user": "anqi_main", "db_host": "127.0.0.1",
        }
        deleted_row = {
            "id": 2, "name": "www.old.example.cn", "root": "/www/wwwroot/old.example.cn",
            "status": 1, "parent": 0, "mysql_valid": True, "db": "old_db", "db_user": "old_db", "db_host": "127.0.0.1",
        }
        clean_snap = _base_snap(proxies=[], databases=[{"id": 100, "name": "anqi_main", "username": "anqi_main"}])
        missing_dir = {"state": "bad", "exists": False, "invalid": False, "error": "站点目录不存在"}
        orphan_proxy = {
            "id": 99, "name": "mystery.cn", "path": "/www/wwwroot/mystery.cn", "ps": "",
            "enabled": True, "domains": ["mystery.cn"], "meta_state": "ok",
            "rules": [{"location": "/", "upstream_host": "127.0.0.1", "upstream_port": 8001, "proxy_host": "mystery.cn"}],
            "redirects": [],
        }

        for label, row_case, sub_db, d_info, snap_case, exp_dir_check in (
            ("mysql_1049_and_dir_deleted", deleted_row, {"state": "bad", "error": "MySQL 1049"}, missing_dir, clean_snap, "bad"),
            ("mysql_1045_and_dir_kept", deleted_row, {"state": "unknown", "error": "MySQL 1045"}, _ok_dir(), clean_snap, "ok"),
            ("mysql_timeout_still_stale", deleted_row, {"state": "unknown", "error": "timeout"}, missing_dir, clean_snap, "bad"),
            ("raw_mysql_leftover_still_stale", deleted_row, _ok_sub("www.old.example.cn"), _ok_dir(), clean_snap, "ok"),
            ("dangling_parent_still_stale", dict(deleted_row, name="企业旧站", root="/www/wwwroot/custom_brand", parent=99), {"state": "bad"}, missing_dir, _base_snap(proxies=[orphan_proxy], databases=clean_snap["databases"]), "bad"),
        ):
            with self.subTest(stale_case=label):
                out = reconcile.reconcile_instance(
                    inst_meta=inst_meta,
                    main_db={"state": "ok", "rows": [primary_row, row_case]},
                    subsite_dbs={1: _ok_sub(domain=""), 2: sub_db},
                    dir_infos={1: _ok_dir(), 2: d_info},
                    panel_snap=snap_case,
                )
                site = next(s for s in out["instance"]["sites"] if s["id"] == 2)
                self.assertTrue(site["stale"])
                self.assertEqual(site["db_readable"], sub_db.get("state") == "ok")
                self.assertFalse(site["protected"])
                self.assertEqual(site["checks"], ["bad", "bad", "bad", exp_dir_check])
                with self.assertRaises(Denied):
                    reconcile.repair_plan(site, 8001)

        guard_cases = [
            ("panel_databases_unknown", deleted_row, {"state": "bad"}, missing_dir, dict(clean_snap, databases_state="unknown")),
            ("panel_sites_unknown", deleted_row, {"state": "bad"}, missing_dir, dict(clean_snap, sites_state="unknown")),
            ("db_still_in_baota", deleted_row, {"state": "unknown"}, missing_dir, _base_snap(proxies=[], databases=[{"id": 100, "name": "anqi_main", "username": "anqi_main"}, {"id": 102, "name": "old_db", "username": "old_db"}])),
            ("proxy_still_in_baota_by_domain", deleted_row, {"state": "bad"}, missing_dir, _base_snap(proxies=[dict(orphan_proxy, name="old.example.cn", domains=["old.example.cn"])], databases=clean_snap["databases"])),
            ("proxy_still_in_baota_by_path", dict(deleted_row, name="BrandName"), {"state": "bad"}, missing_dir, _base_snap(proxies=[dict(orphan_proxy, path="/www/wwwroot/old.example.cn")], databases=clean_snap["databases"])),
            ("use_default_db", dict(deleted_row, use_default=True), {"state": "bad"}, missing_dir, clean_snap),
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
                self.assertFalse(next(s for s in out["instance"]["sites"] if s["id"] == 2)["stale"])

        pending = {
            "id": 100009, "uid": "inst1", "domain": "www.gone.cn", "scheme": "https",
            "hosts": ["gone.cn", "www.gone.cn"], "db": "gone_cn", "dir": "gone.cn",
            "root": "/www/wwwroot/gone.cn", "proxy_id": 88, "failed": False,
        }
        p_stale = reconcile.reconcile_pending_site(pending, 8001, clean_snap, missing_dir, {"state": "unknown"})
        self.assertTrue(p_stale["stale"])
        self.assertFalse(p_stale["db_readable"])
        self.assertEqual(p_stale["stage"], "incomplete")
        p_kept = reconcile.reconcile_pending_site(
            pending, 8001,
            _base_snap(proxies=[dict(orphan_proxy, id=88, domains=["gone.cn", "www.gone.cn"])], databases=clean_snap["databases"]),
            missing_dir, {"state": "unknown"},
        )
        self.assertFalse(p_kept["stale"])


if __name__ == "__main__":
    unittest.main()
