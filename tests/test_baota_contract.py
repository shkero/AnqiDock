"""Contract tests against real sanitized Baota 10.0.2 & 13.2.0 recorded fixtures and AST compat."""

import ast
import json
from pathlib import Path
import tempfile
import unittest

from anqidock.dockcore import baota_acl, probe
from anqidock.dockcore.state import StateStore

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"

# Modules removed in Python 3.13 stdlib (Baota 13.2.0 runs Python 3.13.14).
PY313_REMOVED_MODULES = frozenset({
    "aifc", "audioop", "cgi", "cgitb", "chunk", "crypt", "distutils", "imghdr",
    "mailcap", "msilib", "nis", "nntplib", "ossaudiodev", "pipes", "sndhdr",
    "spwd", "sunau", "telnetlib", "uu", "xdrlib",
})
# String/Path methods added in Python 3.9+ (Baota 10.0.2 runs Python 3.7.16).
PY39_FORBIDDEN_ATTRS = frozenset({"removeprefix", "removesuffix", "is_relative_to", "readlink"})


class _FixturePublic(object):
    def __init__(self, tables):
        self._tables = tables

    def to_dict_obj(self, data):
        return baota_acl._AttrDict(data)

    def M(self, table):
        rows = [dict(r) for r in self._tables.get(table, [])]

        class _Query(object):
            def __init__(self, items):
                self._items = items

            def where(self, clause, params=()):
                if clause == "name=?" and params:
                    target = str(params[0]).lower()
                    self._items = [r for r in self._items if str(r.get("name", "")).lower() == target]
                return self

            def field(self, cols):
                allowed = {c.strip() for c in cols.split(",") if c.strip()}
                self._items = [{k: v for k, v in r.items() if k in allowed} for r in self._items]
                return self

            def order(self, _spec):
                return self

            def select(self):
                return list(self._items)

        return _Query(rows)


class _FixtureMySQL(object):
    def __init__(self, anqi_fixture, root_map):
        self._anqi = anqi_fixture
        self._root_map = root_map

    def connect(self, **kwargs):
        db_name = kwargs["database"]
        anqi = self._anqi
        root_map = self._root_map

        class _Cursor(object):
            def __init__(self):
                self.description = None
                self._rows = []

            def execute(self, sql, params=()):
                up = sql.strip().upper()
                assert up.startswith(("SELECT ", "SHOW ")), "Read-only contract violated: " + sql
                if "FROM WEBSITES" in up:
                    self.description = [("id",), ("name",), ("root_path",), ("mysql",), ("status",), ("parent_id",)]
                    self._rows = []
                    for w in anqi["websites"]:
                        mapped = dict(w)
                        mapped["root_path"] = root_map.get(w["root_path"], w["root_path"])
                        self._rows.append(mapped)
                elif up == "SHOW TABLES":
                    sub = anqi["subsites"][db_name]
                    self.description = [("Tables",)]
                    self._rows = [(t,) for t in sub["tables"]]
                elif "FROM `ADMINS`" in up:
                    sub = anqi["subsites"][db_name]
                    self.description = [("cnt",)]
                    self._rows = [(sub["admin_count"],)]
                elif "FROM `SETTINGS`" in up:
                    sub = anqi["subsites"][db_name]
                    self.description = [("key",), ("value",)]
                    self._rows = [(k, json.dumps(v)) for k, v in sub["settings"].items()]

            def fetchall(self):
                return list(self._rows)

            def fetchone(self):
                return self._rows[0] if self._rows else None

            def close(self):
                pass

        class _Conn(object):
            def cursor(self):
                return _Cursor()

            def close(self):
                pass

        return _Conn()


class BaotaContractTests(unittest.TestCase):
    def test_recorded_fixtures_10_0_2_and_13_2_0_replay(self):
        for fname, exp_bt in (("bt_10_0_2.json", "10.0.2"), ("bt_13_2_0.json", "13.2.0")):
            with self.subTest(fixture=fname):
                fixture = json.loads((FIXTURES_DIR / fname).read_text("utf-8"))
                self.assertEqual(fixture["meta"]["baota_version"], exp_bt)
                with tempfile.TemporaryDirectory() as tmp:
                    base = Path(tmp).resolve()
                    wwwroot = base / "wwwroot"
                    proxy_meta = base / "proxy_project"
                    anqi_dir = wwwroot / "anqicms"
                    (anqi_dir / "template/default").mkdir(parents=True)
                    (anqi_dir / "public").mkdir(parents=True)
                    (anqi_dir / "locales").mkdir(parents=True)
                    (anqi_dir / "config.json").write_text(
                        json.dumps(fixture["anqicms"]["config_json"]), "utf-8"
                    )

                    root_map = {"/www/wwwroot/anqicms": str(anqi_dir)}
                    for dom, tpl in (("alpha.example.cn", "corp"), ("beta.example.cn", "default")):
                        sdir = wwwroot / dom
                        (sdir / "template" / tpl).mkdir(parents=True)
                        (sdir / "template" / tpl / "index.html").write_text("<html></html>", "utf-8")
                        (sdir / "public").mkdir(parents=True)
                        root_map["/www/wwwroot/" + dom] = str(sdir)

                    for sname, pjson in fixture["proxy_project_json"].items():
                        pdir = proxy_meta / sname
                        pdir.mkdir(parents=True)
                        (pdir / (sname + ".json")).write_text(json.dumps(pjson), "utf-8")

                    tables = json.loads(json.dumps(fixture["tables"]))
                    for s in tables["sites"]:
                        if s["project_type"] == "Go":
                            pc = json.loads(s["project_config"])
                            pc["project_path"] = str(anqi_dir)
                            pc["project_exe"] = str(anqi_dir / "anqicms")
                            s["path"] = str(anqi_dir)
                            s["project_config"] = json.dumps(pc)
                        else:
                            s["path"] = root_map.get(s["path"], s["path"])

                    # Simulate real AnQiCMS v3.6.6 / v3.8.0 returning 404 on /__startup
                    def fake_fetch(port, host, path="/", tls=False):
                        if path == "/__startup":
                            return 404, {}, b"404 page not found"
                        return 200, {}, b"ok"

                    rt = baota_acl.BaotaRuntime(
                        public_mod=_FixturePublic(tables),
                        pymysql_mod=_FixtureMySQL(fixture["anqicms"], root_map),
                    )
                    svc = baota_acl.PanelService(
                        StateStore(base / "state"),
                        runtime=rt,
                        wwwroot_dir=str(wwwroot),
                        allowed_roots=(str(wwwroot),),
                        backup_roots=(),
                        proxy_meta_dir=str(proxy_meta),
                        fetch=fake_fetch,
                        machine_id="fixture-node",
                    )
                    disc = svc.discover()
                    self.assertEqual(len(disc["instances"]), 1)
                    inst = disc["instances"][0]
                    self.assertEqual(inst["port"], 8001)
                    self.assertTrue(inst["running"])
                    by_id = {s["id"]: s for s in inst["sites"]}
                    self.assertEqual(by_id[2]["domain"], "www.alpha.example.cn")
                    self.assertEqual(by_id[2]["checks"], ["ok", "ok", "ok", "ok"])
                    self.assertEqual(by_id[2]["backup"]["status"], "ok")
                    # beta.example.cn uses $http_host + Baota 301 redirect metadata -> verified ok!
                    self.assertEqual(by_id[3]["domain"], "www.beta.example.cn")
                    self.assertEqual(by_id[3]["checks"], ["ok", "ok", "ok", "ok"])

    def test_capability_detection_10_0_2_vs_13_2_0_write_calls(self):
        remarks = []
        calls_13 = []
        calls_10 = []

        class _Pub(object):
            def to_dict_obj(self, d):
                return baota_acl._AttrDict(d)

        class _Db(object):
            def AddDatabase(self, get):
                remarks.append(get.ps)
                return {"status": True, "sid": get.get("sid/d", -1)}

        class _Proxy13(object):
            def create(self, get):
                remarks.append(get.remark)
                return {"status": True}

            def set_site_stop(self, get):
                # Real Baota 13.2.0 reads `get.site_name` and `get.get("status/d", 0)`!
                calls_13.append((get.site_name, get.get("status/d", -1)))
                return {"status": True}

        class _Proxy10(object):
            # Real Baota 10.0.2 has NO `set_site_stop` on `mod.project.proxy.comMod.main`!
            def create(self, get):
                return {"status": True}

        class _PanelSite10(object):
            def SiteStop(self, get):
                calls_10.append(("stop", get.id, get.name))
                return {"status": True}

            def SiteStart(self, get):
                calls_10.append(("start", get.id, get.name))
                return {"status": True}

        go_calls = []

        class _Go10(object):
            def stop_project(self, get):
                go_calls.append(("stop", get.project_name))
                # Real Baota 10.0.2 returns False when project was not running!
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
        self.assertEqual(calls_13, [("alpha.example.cn", 0), ("alpha.example.cn", 1)])

        rt10 = baota_acl.BaotaRuntime(
            public_mod=_Pub(), pymysql_mod=object(), database_cls=_Db,
            proxy_cls=_Proxy10, go_cls=_Go10, site_cls=_PanelSite10,
        )
        self.assertTrue(rt10.available)
        rt10.set_proxy_status(15, "alpha.example.cn", False)
        rt10.set_proxy_status(15, "alpha.example.cn", True)
        self.assertEqual(calls_10, [("stop", "15", "alpha.example.cn"), ("start", "15", "alpha.example.cn")])

        rt10.restart_go("anqicms_go")
        self.assertEqual(go_calls, [("stop", "anqicms_go"), ("start", "anqicms_go")])

    def test_startup_probe_handles_v366_404_and_v386_json(self):
        self.assertEqual(probe.probe_startup(8001, fetch=lambda p, h, u, t: (404, {}, b"Not Found")), (True, "ready"))
        self.assertEqual(probe.probe_startup(8001, fetch=lambda p, h, u, t: (200, {}, b'{"phase":"ready"}')), (True, "ready"))
        self.assertEqual(probe.probe_startup(8001, fetch=lambda p, h, u, t: (200, {}, b'{"phase":"running"}')), (True, "running"))
        self.assertEqual(probe.probe_startup(8001, fetch=lambda p, h, u, t: (200, {}, b'{"phase":"failed"}')), (False, "failed"))

    def test_python37_to_python313_ast_compatibility(self):
        py_files = sorted((REPO_ROOT / "anqidock").rglob("*.py")) + sorted((REPO_ROOT / "simulator").rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 8)
        for path in py_files:
            src = path.read_text("utf-8")
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if hasattr(ast, "NamedExpr") and isinstance(node, ast.NamedExpr):
                    self.fail("Python 3.8+ walrus operator forbidden in " + str(path))
                if hasattr(ast, "Match") and isinstance(node, ast.Match):
                    self.fail("Python 3.10+ match/case forbidden in " + str(path))
                if isinstance(node, ast.Attribute) and node.attr in PY39_FORBIDDEN_ATTRS:
                    self.fail("Python 3.9+ method ." + node.attr + " forbidden in " + str(path))
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, PY313_REMOVED_MODULES, str(path))
                if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, PY313_REMOVED_MODULES, str(path))


if __name__ == "__main__":
    unittest.main()
