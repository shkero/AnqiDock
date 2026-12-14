"""Contract tests against real sanitized Baota 10.0.2 & 13.2.0 recorded fixtures and AST compat."""

import ast
import json
from pathlib import Path
import tempfile
import unittest

from anqidock.dockcore import baota_acl
from simulator.host import LabHost

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"

PY313_REMOVED_MODULES = frozenset({
    "aifc", "audioop", "cgi", "cgitb", "chunk", "crypt", "distutils", "imghdr",
    "mailcap", "msilib", "nis", "nntplib", "ossaudiodev", "pipes", "sndhdr",
    "spwd", "sunau", "telnetlib", "uu", "xdrlib",
})
PY39_FORBIDDEN_ATTRS = frozenset({"removeprefix", "removesuffix", "is_relative_to", "readlink"})


class BaotaContractTests(unittest.TestCase):
    def test_recorded_fixtures_10_0_2_and_13_2_0_replay(self):
        for fname, exp_bt in (("bt_10_0_2.json", "10.0.2"), ("bt_13_2_0.json", "13.2.0")):
            with self.subTest(fixture=fname):
                fixture = json.loads((FIXTURES_DIR / fname).read_text("utf-8"))
                self.assertEqual(fixture["meta"]["baota_version"], exp_bt)
                with tempfile.TemporaryDirectory() as tmp:
                    host = LabHost.from_fixture(Path(tmp), fixture)
                    disc = host.service.discover()
                    self.assertEqual(len(disc["instances"]), 1)
                    inst = disc["instances"][0]
                    self.assertEqual(inst["port"], 8001)
                    self.assertTrue(inst["running"])
                    by_id = {s["id"]: s for s in inst["sites"]}
                    self.assertEqual(by_id[2]["domain"], "www.alpha.example.cn")
                    self.assertEqual(by_id[2]["checks"], ["ok", "ok", "ok", "ok"])
                    # beta.example.cn uses $http_host + Baota 301 redirect metadata -> verified ok!
                    self.assertEqual(by_id[3]["domain"], "www.beta.example.cn")
                    self.assertEqual(by_id[3]["checks"], ["ok", "ok", "ok", "ok"])

    def test_capability_detection_10_0_2_vs_13_2_0_write_calls(self):
        remarks, calls_13, calls_10, go_calls = [], [], [], []

        class _Pub(object):
            def to_dict_obj(self, d):
                return baota_acl._AttrDict(d)

        class _Db(object):
            def AddDatabase(self, get):
                remarks.append(get.ps)
                return {"status": True, "sid": get.get("sid/d", -1)}

            def DeleteDatabase(self, get):
                calls_13.append(("del_db", get.id, get.name))
                return {"status": True}

        class _Proxy13(object):
            def create(self, get):
                remarks.append(get.remark)
                return {"status": True}

            def set_site_stop(self, get):
                calls_13.append((get.site_name, get.get("status/d", -1)))
                return {"status": True}

            def delete(self, get):
                calls_13.append(("del_proxy", get.id, get.site_name, get.get("remove_path", -1), get.get("reload", -1)))
                return {"status": True}

        class _Proxy10(object):
            def create(self, get):
                return {"status": True}

            def DeleteSite(self, get):
                calls_10.append(("del_proxy_10", get.id, get.webname, get.get("path", None)))
                return None

        class _PanelSite10(object):
            def SiteStop(self, get):
                calls_10.append(("stop", get.id, get.name))
                return {"status": True}

            def SiteStart(self, get):
                calls_10.append(("start", get.id, get.name))
                return {"status": True}

        class _Go10(object):
            def stop_project(self, get):
                go_calls.append(("stop", get.project_name))
                return {"status": False, "msg": "not running"}

            def start_project(self, get):
                go_calls.append(("start", get.project_name))
                return {"status": True, "msg": "started"}

        rt13 = baota_acl.BaotaRuntime(
            public_mod=_Pub(), pymysql_mod=object(), database_cls=_Db, proxy_cls=_Proxy13, go_cls=_Go10
        )
        self.assertTrue(rt13.available)
        rt13.add_database("abc_com", "dummy", "abc.com")
        rt13.create_proxy(["abc.com", "www.abc.com"], "http://127.0.0.1:8001", "www.abc.com", "abc.com")
        self.assertEqual(remarks, ["abc.com", "abc.com"])
        rt13.set_proxy_status(15, "alpha.example.cn", False)
        rt13.set_proxy_status(15, "alpha.example.cn", True)
        rt13.delete_proxy(15, "alpha.example.cn")
        rt13.delete_database(202, "abc_com")
        self.assertEqual(
            calls_13,
            [
                ("alpha.example.cn", 0),
                ("alpha.example.cn", 1),
                ("del_proxy", 15, "alpha.example.cn", 0, 1),
                ("del_db", 202, "abc_com"),
            ],
        )

        rt10 = baota_acl.BaotaRuntime(
            public_mod=_Pub(), pymysql_mod=object(), database_cls=_Db,
            proxy_cls=_Proxy10, go_cls=_Go10, site_cls=_PanelSite10,
        )
        self.assertTrue(rt10.available)
        rt10.set_proxy_status(15, "alpha.example.cn", False)
        rt10.set_proxy_status(15, "alpha.example.cn", True)
        rt10.delete_proxy(15, "alpha.example.cn")
        self.assertEqual(
            calls_10,
            [("stop", "15", "alpha.example.cn"), ("start", "15", "alpha.example.cn"), ("del_proxy_10", 15, "alpha.example.cn", None)],
        )
        rt10.restart_go("anqicms_go")
        self.assertEqual(go_calls, [("stop", "anqicms_go"), ("start", "anqicms_go")])

    def test_startup_probe_handles_v366_404_and_v386_json(self):
        self.assertEqual(baota_acl.probe_startup(8001, fetch=lambda p, h, u, t: (404, {}, b"Not Found")), (True, "ready"))
        self.assertEqual(baota_acl.probe_startup(8001, fetch=lambda p, h, u, t: (200, {}, b'{"phase":"ready"}')), (True, "ready"))
        self.assertEqual(baota_acl.probe_startup(8001, fetch=lambda p, h, u, t: (200, {}, b'{"phase":"running"}')), (True, "running"))
        self.assertEqual(
            baota_acl.probe_startup(8001, fetch=lambda p, h, u, t: (301, {"Location": "https://www.example.com/__startup"}, b"")),
            (True, "ready"),
        )
        self.assertEqual(
            baota_acl.probe_startup(
                8001,
                fetch=lambda p, h, u, t: (
                    200,
                    {"Access-Control-Expose-Headers": "Content-Disposition,Update-Token"},
                    b"<!DOCTYPE html><html>404</html>",
                ),
            ),
            (True, "ready"),
        )
        self.assertEqual(baota_acl.probe_startup(8001, fetch=lambda p, h, u, t: (200, {}, b'{"phase":"failed"}')), (False, "failed"))
        self.assertEqual(baota_acl.probe_startup(8001, fetch=lambda p, h, u, t: (502, {}, b"bad gateway")), (False, None))
        for status, hdrs, body in (
            (403, {}, b""), (301, {}, b""), (500, {"Access-Control-Expose-Headers": "Update-Token"}, b""),
            (500, {}, b'{"phase":"ready"}'), (503, {}, b""), (504, {}, b""),
            (200, {}, b""), (200, {}, b"not json"), (200, {}, b"{}"), (200, {}, b'{"phase":"unknown"}'),
        ):
            with self.subTest(status=status, hdrs=hdrs, body=body):
                self.assertFalse(baota_acl.probe_startup(8001, fetch=lambda *args: (status, hdrs, body))[0])

    def test_python37_to_python313_ast_compatibility(self):
        py_files = sorted((REPO_ROOT / "anqidock").rglob("*.py")) + sorted((REPO_ROOT / "simulator").rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 5)
        for path in py_files:
            tree = ast.parse(path.read_text("utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if hasattr(ast, "NamedExpr") and isinstance(node, ast.NamedExpr):
                    self.fail("Python 3.8+ walrus operator forbidden in " + str(path))
                if hasattr(ast, "Match") and isinstance(node, ast.Match):
                    self.fail("Python 3.10+ match/case forbidden in " + str(path))
                if isinstance(node, ast.Attribute) and node.attr in PY39_FORBIDDEN_ATTRS:
                    self.fail("Python 3.9+ method ." + node.attr + " forbidden in " + str(path))
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], PY313_REMOVED_MODULES, str(path))
                if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    self.assertNotIn(node.module.split(".")[0], PY313_REMOVED_MODULES, str(path))


if __name__ == "__main__":
    unittest.main()
