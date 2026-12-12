"""Comprehensive unit tests for ``anqidock.dockcore.live``."""

from __future__ import annotations

import http.server
import json
import os
import stat
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from typing import Any, Optional
from unittest import mock

import anqidock.dockcore.live as live


class FakeMySQLError(Exception):
    """Simulates ``pymysql.err.OperationalError(errno, message)``."""

    def __init__(self, errno: int, message: str) -> None:
        super().__init__(errno, message)


class ReadOnlyBtQuery:
    """Simulates Baota ``public.M(table)`` while forbidding any mutating method."""

    def __init__(self, table: str, store: dict[str, Any]) -> None:
        self._table = table
        self._store = store
        self._fields: Optional[list[str]] = None

    def field(self, cols: str) -> "ReadOnlyBtQuery":
        self._fields = [c.strip() for c in cols.split(",") if c.strip()]
        # Enforce never requesting password column from databases table.
        if self._table == "databases" and self._fields and "password" in {f.lower() for f in self._fields}:
            raise AssertionError("live.py must never request password column from public.M('databases')")
        return self

    def where(self, *_args: Any, **_kwargs: Any) -> "ReadOnlyBtQuery":
        return self

    def order(self, *_args: Any, **_kwargs: Any) -> "ReadOnlyBtQuery":
        return self

    def limit(self, *_args: Any, **_kwargs: Any) -> "ReadOnlyBtQuery":
        return self

    def select(self) -> Any:
        val = self._store.get(self._table, [])
        if isinstance(val, BaseException):
            raise val
        if callable(val):
            val = val(self._fields)
        if isinstance(val, str):
            return val
        rows: list[dict[str, Any]] = []
        for item in val:
            if self._fields:
                unknown = [f for f in self._fields if f not in item and self._store.get("_strict_columns")]
                if unknown:
                    return f"error: no such column: {unknown[0]}"
                rows.append({k: item.get(k) for k in self._fields if k in item})
            else:
                rows.append(dict(item))
        return rows

    # Mutating methods strictly forbidden.
    def add(self, *_a: Any, **_kw: Any) -> None:
        raise AssertionError("Mutating public.M.add is forbidden")

    def insert(self, *_a: Any, **_kw: Any) -> None:
        raise AssertionError("Mutating public.M.insert is forbidden")

    def save(self, *_a: Any, **_kw: Any) -> None:
        raise AssertionError("Mutating public.M.save is forbidden")

    def update(self, *_a: Any, **_kw: Any) -> None:
        raise AssertionError("Mutating public.M.update is forbidden")

    def delete(self, *_a: Any, **_kw: Any) -> None:
        raise AssertionError("Mutating public.M.delete is forbidden")

    def execute(self, *_a: Any, **_kw: Any) -> None:
        raise AssertionError("Mutating public.M.execute is forbidden")


def make_fake_public(
    store: dict[str, Any],
    *,
    process_alive: Optional[bool] = None,
    sites_path: Optional[str] = None,
) -> types.ModuleType:
    mod = types.ModuleType("public")
    mod.M = lambda table: ReadOnlyBtQuery(table, store)  # type: ignore[attr-defined]
    if process_alive is not None:
        mod.process_exists = lambda _name, exe=None: process_alive  # type: ignore[attr-defined]
    if sites_path is not None:
        mod.GetConfigValue = lambda key: sites_path if key == "sites_path" else None  # type: ignore[attr-defined]

    def _forbid_shell(*_a: Any, **_kw: Any) -> None:
        raise AssertionError("public.ExecShell is strictly forbidden")

    mod.ExecShell = _forbid_shell  # type: ignore[attr-defined]
    mod.WriteFile = _forbid_shell  # type: ignore[attr-defined]
    return mod


class FakeMySQLRouter:
    """In-memory read-only MySQL simulator asserting SELECT-only queries and loopback host."""

    def __init__(self, databases: dict[str, Any]) -> None:
        self.databases = databases
        self.calls: list[dict[str, Any]] = []

    def connect(self, **kwargs: Any) -> Any:
        self.calls.append(dict(kwargs))
        if kwargs.get("local_infile") is not False:
            raise AssertionError("local_infile=False must always be enforced on pymysql.connect")
        host = kwargs.get("host", "")
        if host not in {"127.0.0.1", "::1"}:
            raise AssertionError(f"Non-loopback MySQL connection attempted: {host}")

        db_name = kwargs.get("database", "")
        entry = self.databases.get(db_name)
        if entry is None:
            raise FakeMySQLError(1049, f"Unknown database '{db_name}'")
        if isinstance(entry, BaseException):
            raise entry
        if callable(entry):
            entry = entry(kwargs)
            if isinstance(entry, BaseException):
                raise entry
        return _FakeConnection(db_name, entry)


class _FakeConnection:
    def __init__(self, db_name: str, db_data: dict[str, Any]) -> None:
        self._db_name = db_name
        self._db_data = db_data
        self.closed = False

    def cursor(self) -> "_FakeCursor":
        return _FakeCursor(self._db_name, self._db_data)

    def close(self) -> None:
        self.closed = True


class _FakeCursor:
    def __init__(self, db_name: str, db_data: dict[str, Any]) -> None:
        self._db_name = db_name
        self._db_data = db_data
        self.description: Optional[tuple[tuple[str, ...], ...]] = None
        self._rows: list[Any] = []

    def execute(self, sql: str, params: Any = None) -> int:
        stripped = sql.strip().upper()
        if not stripped.startswith("SELECT "):
            raise AssertionError(f"Non-SELECT SQL forbidden in read-only live module: {sql}")
        if "TOKEN_SECRET" in stripped:
            raise AssertionError("live.py should not SELECT token_secret from websites")

        if "FROM WEBSITES" in stripped:
            if "websites" not in self._db_data:
                raise FakeMySQLError(1146, f"Table '{self._db_name}.websites' doesn't exist")
            val = self._db_data["websites"]
            if isinstance(val, BaseException):
                raise val
            self.description = (("id",), ("name",), ("root_path",), ("mysql",), ("status",), ("parent_id",))
            if val and isinstance(val[0], dict) and not self._db_data.get("_return_dicts"):
                self._rows = [
                    (
                        r.get("id"),
                        r.get("name", ""),
                        r.get("root_path", ""),
                        r.get("mysql", ""),
                        r.get("status", 1),
                        r.get("parent_id", 0),
                    )
                    for r in val
                ]
            else:
                self._rows = list(val)
            return len(self._rows)

        if "FROM `SETTINGS`" in stripped or "FROM SETTINGS" in stripped:
            if "settings" not in self._db_data:
                raise FakeMySQLError(1146, f"Table '{self._db_name}.settings' doesn't exist")
            val = self._db_data["settings"]
            if isinstance(val, BaseException):
                raise val
            self.description = (("key",), ("value",))
            if isinstance(val, dict):
                self._rows = [(k, v) for k, v in val.items()]
            else:
                self._rows = list(val)
            return len(self._rows)

        raise AssertionError(f"Unexpected SQL query: {sql} ({params})")

    def fetchall(self) -> list[Any]:
        return list(self._rows)

    def close(self) -> None:
        pass


def _create_anqi_instance_fs(
    inst_dir: Path,
    *,
    port: int = 8001,
    db_name: str = "anqi_main",
    db_user: str = "anqi_main_u",
    db_password: str = "MainS3cr3t!8001",
    db_host: str = "127.0.0.1",
    with_binary: bool = True,
    with_locales: bool = True,
) -> Path:
    inst_dir.mkdir(parents=True, exist_ok=True)
    if with_binary:
        bin_file = inst_dir / "anqicms"
        # Even a small program is larger than its identification header.
        bin_file.write_bytes(b"\x7fELF\x02\x01\x01\x00anqicms-stub-binary".ljust(4096, b"\0"))
        try:
            os.chmod(bin_file, 0o755)
        except OSError:
            pass
    if with_locales:
        (inst_dir / "locales" / "zh-CN").mkdir(parents=True, exist_ok=True)
    (inst_dir / "template" / "default").mkdir(parents=True, exist_ok=True)
    (inst_dir / "public" / "static").mkdir(parents=True, exist_ok=True)
    cfg = {
        "mysql": {
            "database": db_name,
            "user": db_user,
            "password": db_password,
            "host": db_host,
            "port": 3306,
            "use_default": False,
        },
        "server": {
            "env": "production",
            "port": port,
            "log_level": "error",
        },
    }
    (inst_dir / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
    return inst_dir


def _create_subsite_fs(
    site_dir: Path,
    *,
    template: str = "default",
    with_template: bool = True,
    with_public: bool = True,
    non_empty_data: bool = False,
    extra_dirs: tuple[str, ...] = (),
    excluded_files: tuple[str, ...] = (),
) -> Path:
    site_dir.mkdir(parents=True, exist_ok=True)
    if with_template:
        (site_dir / "template" / template).mkdir(parents=True, exist_ok=True)
    if with_public:
        (site_dir / "public" / "uploads").mkdir(parents=True, exist_ok=True)
    (site_dir / "cache").mkdir(parents=True, exist_ok=True)
    data_dir = site_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    if non_empty_data:
        (data_dir / "local.db").write_bytes(b"sqlite-data")
    for dname in extra_dirs:
        (site_dir / dname).mkdir(parents=True, exist_ok=True)
    for fname in excluded_files:
        (site_dir / fname).write_text("excluded", encoding="utf-8")
    return site_dir


def _system_setting_json(
    base_url: str,
    *,
    template_name: str = "default",
    mobile_url: str = "",
    front_url: str = "",
    admin_url: str = "",
) -> str:
    return json.dumps(
        {
            "site_name": "Demo Site",
            "base_url": base_url,
            "front_url": front_url,
            "mobile_url": mobile_url,
            "admin_url": admin_url,
            "template_name": template_name,
        }
    )


class LiveDiscoveryTests(unittest.TestCase):
    REQUIRED_INSTANCE_KEYS = {"id", "name", "port", "running", "sites"}
    REQUIRED_SITE_KEYS = {
        "id",
        "domain",
        "db",
        "root",
        "hosts",
        "template",
        "checks",
        "issues",
        "protected",
        "proxy_id",
        "parent",
    }

    def _assert_contract_shape(self, res: dict[str, Any]) -> None:
        self.assertIsInstance(res, dict)
        self.assertIn("instances", res)
        self.assertIn("evidence", res)
        self.assertIsInstance(res["instances"], list)
        self.assertIsInstance(res["evidence"], list)
        for ev in res["evidence"]:
            self.assertIsInstance(ev, str)

        for inst in res["instances"]:
            self.assertTrue(self.REQUIRED_INSTANCE_KEYS.issubset(inst.keys()))
            self.assertIsInstance(inst["id"], str)
            self.assertGreaterEqual(len(inst["id"]), 8)
            self.assertIsInstance(inst["name"], str)
            self.assertIsInstance(inst["port"], int)
            self.assertIsInstance(inst["running"], bool)
            self.assertIsInstance(inst["sites"], list)

            for site in inst["sites"]:
                self.assertTrue(self.REQUIRED_SITE_KEYS.issubset(site.keys()))
                self.assertIsInstance(site["id"], int)
                self.assertIsInstance(site["domain"], str)
                self.assertIsInstance(site["db"], str)
                self.assertIsInstance(site["root"], str)
                self.assertIsInstance(site["hosts"], list)
                for h in site["hosts"]:
                    self.assertIsInstance(h, str)
                self.assertIsInstance(site["template"], str)
                self.assertIsInstance(site["checks"], list)
                self.assertEqual(len(site["checks"]), 4)
                for ck in site["checks"]:
                    self.assertIn(ck, {"ok", "bad", "unknown"})
                self.assertIsInstance(site["issues"], list)
                for iss in site["issues"]:
                    self.assertIsInstance(iss, str)
                self.assertIsInstance(site["protected"], bool)
                self.assertTrue(site["proxy_id"] is None or isinstance(site["proxy_id"], int))
                self.assertIsInstance(site["parent"], int)

    def test_go_binary_and_directory_resolve_to_one_panel_instance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            inst = _create_anqi_instance_fs(root / "anqicms")
            exe = inst / "anqicms"
            with exe.open("r+b") as f:
                f.truncate(84 * 1024 * 1024)
            panel = make_fake_public({"sites": [
                dict(id=2, name="panel-go", project_type="Go", path=str(exe)),
                dict(id=3, name="duplicate", project_type="Go", path=str(inst)),
            ]})
            db = FakeMySQLRouter({"anqi_main": {"websites": []}})
            probe = mock.Mock(return_value=(True, None, None))
            opts = dict(allowed_roots=[str(root)], panel_module=panel, mysql_connect=db.connect,
                        vhost_dir=None, probe_runtime=probe, machine_id="local")
            ids = set()
            for path in (None, str(inst), str(exe)):
                res = live.discover(path, 8001, **opts)
                self.assertEqual(len(res["instances"]), 1, res["evidence"])
                item = res["instances"][0]
                ids.add(item["id"])
                self.assertEqual(item["name"], "panel-go")
                self.assertEqual(item["panel_site_id"], 2)
                self.assertEqual(item["path"], str(inst))
                probe.assert_called_with(8001, str(exe))
            self.assertEqual(len(ids), 1)
            self.assertEqual(len(db.calls), 3)
            self.assertFalse(live.discover(str(exe), 9000, **opts)["instances"])
            self.assertEqual(len(db.calls), 3)

    def test_binary_reads_only_prefix_and_config_still_requires_complete_read(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inst = _create_anqi_instance_fs(Path(td).resolve() / "anqicms")
            exe = inst / "anqicms"
            for size in (64, 65, 8192):
                with exe.open("r+b") as f:
                    f.truncate(size)
                with mock.patch.object(live.os, "read", wraps=os.read) as read:
                    self.assertTrue(live._looks_like_anqi_executable(str(exe), str(inst)))
                    read.assert_called_once_with(mock.ANY, 64)
            with mock.patch.object(live.os, "read", wraps=os.read) as read:
                state, data, _ = live._read_regular_file_bounded(str(inst / "config.json"), str(inst), max_bytes=64)
                self.assertEqual((state, data), ("bad", None))
                read.assert_not_called()

    def test_rejected_program_paths_do_not_grant_parent_ownership(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            inst = _create_anqi_instance_fs(root / "anqicms")
            exe = inst / "anqicms"
            bad = inst / "anqicms-fake"
            bad.write_bytes(b"not a binary" * 10)
            bad.chmod(0o755)
            nested = _create_anqi_instance_fs(root / "site" / "uploads" / "cms")
            other = root / "other-go-service"
            other.mkdir()
            other_program = other / "server"
            other_program.write_bytes(exe.read_bytes())
            other_program.chmod(0o755)
            (other / "config.json").write_bytes((inst / "config.json").read_bytes())
            rejected = [
                bad, inst / "config.json", inst / "missing", inst / ".." / inst.name / exe.name,
                nested / exe.name, other_program,
            ]
            if os.name == "posix":
                link = inst / "anqicms-link"
                link.symlink_to(exe)
                rejected.append(link)
                no_exec = inst / "anqicms-noexec"
                no_exec.write_bytes(exe.read_bytes())
                no_exec.chmod(0o644)
                rejected.append(no_exec)
            db = mock.Mock()
            for candidate in rejected:
                panel = make_fake_public({"sites": [
                    dict(id=2, name="panel-go", project_type="Go", path=str(candidate))
                ]})
                for path in (None, str(candidate)):
                    res = live.discover(path, allowed_roots=[str(root)], panel_module=panel,
                                        vhost_dir=None, mysql_connect=db)
                    self.assertEqual(res["instances"], [], candidate)
            db.assert_not_called()

    def test_lazy_imports_and_no_subprocess_dependency(self) -> None:
        self.assertNotIn("subprocess", live.__dict__)
        # Without public or pymysql installed in sys.modules, discover() degrades cleanly without crashing.
        with mock.patch.dict(sys.modules, {"public": None, "pymysql": None}):
            res = live.discover()
            self._assert_contract_shape(res)
            self.assertEqual(res["instances"], [])
            self.assertTrue(any("public" in e for e in res["evidence"]))

    def test_lazy_sys_modules_discovery_and_four_way_reconciliation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wwwroot = Path(td) / "wwwroot"
            inst_dir = _create_anqi_instance_fs(wwwroot / "anqi", port=8001, db_name="anqi_main")
            site2_dir = _create_subsite_fs(wwwroot / "qinglan", template="corp")
            site3_dir = _create_subsite_fs(wwwroot / "shanyu", template="default")
            site4_dir = _create_subsite_fs(wwwroot / "muyun", template="default")

            bt_store = {
                "sites": [
                    {
                        "id": 10,
                        "name": "anqi",
                        "path": str(inst_dir),
                        "status": "1",
                        "project_type": "Go",
                        "project_config": json.dumps({"port": 8001, "run_file": str(inst_dir / "anqicms")}),
                    },
                    {
                        "id": 33,
                        "name": "www.qinglan.com_1",
                        "path": "",
                        "status": "1",
                        "project_type": "proxy",
                        "project_config": json.dumps(
                            {
                                "proxys": [
                                    {
                                        "proxy_dir": "/",
                                        "proxy_pass": "http://127.0.0.1:8001",
                                        "proxy_host": "www.qinglan.com",
                                        "status": 1,
                                    }
                                ]
                            }
                        ),
                    },
                    {
                        "id": 34,
                        "name": "docs.muyun.cn",
                        "path": "",
                        "status": "1",
                        "project_type": "proxy",
                        "project_config": json.dumps(
                            {
                                "proxys": [
                                    {
                                        "proxy_dir": "/",
                                        "proxy_pass": "http://127.0.0.1:8001",
                                        "proxy_host": "$http_host",
                                        "status": 1,
                                    }
                                ]
                            }
                        ),
                    },
                ],
                "domain": [
                    {"id": 1, "pid": 33, "name": "www.qinglan.com", "port": 80},
                    {"id": 2, "pid": 33, "name": "qinglan.com", "port": 80},
                    {"id": 3, "pid": 34, "name": "docs.muyun.cn", "port": 80},
                ],
                "databases": [
                    {
                        "id": 101,
                        "name": "anqi_main",
                        "username": "anqi_main_u",
                        "password": "LeakDbTablePwd!",
                    },
                    {"id": 102, "name": "qinglan", "username": "qinglan_u", "password": "LeakDbTablePwd2!"},
                    {"id": 103, "name": "shanyu", "username": "shanyu_u"},
                    {"id": 104, "name": "muyun", "username": "muyun_u"},
                ],
                "backup": [
                    {
                        "id": 501,
                        "type": 1,
                        "name": "qinglan",
                        "pid": 102,
                        "filename": "/www/backup/database/db_qinglan.sql.gz",
                        "size": 20480,
                        "addtime": "2026-12-12 03:00:00",
                    }
                ],
            }

            mysql_router = FakeMySQLRouter(
                {
                    "anqi_main": {
                        "websites": [
                            # Upstream AnqiCMS id=1 has empty mysql JSON in websites table!
                            {
                                "id": 1,
                                "name": "Default Website",
                                "root_path": str(inst_dir),
                                "mysql": "{}",
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 2,
                                "name": "青岚官网",
                                "root_path": str(site2_dir),
                                "mysql": json.dumps(
                                    {
                                        "database": "qinglan",
                                        "user": "qinglan_u",
                                        "password": "SubSecret_Qinglan_99!",
                                        "host": "127.0.0.1",
                                        "port": 3306,
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 3,
                                "name": "山语站",
                                "root_path": str(site3_dir),
                                "mysql": json.dumps(
                                    {
                                        "database": "shanyu",
                                        "user": "shanyu_u",
                                        "password": "SubSecret_Shanyu_88!",
                                        "host": "127.0.0.1",
                                        "port": 3306,
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 4,
                                "name": "暮云文档",
                                "root_path": str(site4_dir),
                                "mysql": json.dumps(
                                    {
                                        "database": "muyun",
                                        "user": "muyun_u",
                                        "password": "SubSecret_Muyun_77!",
                                        "host": "127.0.0.1",
                                        "port": 3306,
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                        ],
                        "settings": {"system": _system_setting_json("http://127.0.0.1:8001")},
                    },
                    "qinglan": {
                        "settings": {
                            "system": _system_setting_json("https://www.qinglan.com", template_name="corp")
                        }
                    },
                    "shanyu": {"settings": {"system": _system_setting_json("https://www.shanyu.cn")}},
                    "muyun": {"settings": {"system": _system_setting_json("https://docs.muyun.cn")}},
                }
            )

            fake_public = make_fake_public(bt_store, sites_path=str(wwwroot))
            fake_pymysql = types.ModuleType("pymysql")
            fake_pymysql.connect = mysql_router.connect  # type: ignore[attr-defined]

            with mock.patch.dict(sys.modules, {"public": fake_public, "pymysql": fake_pymysql}):
                res1 = live.discover(
                    vhost_dir=None,
                    backup_roots=(),
                    probe_runtime=lambda p, _b: (p == 8001, "ready", None),
                    machine_id="host-seed-01",
                )
                res2 = live.discover(
                    vhost_dir=None,
                    backup_roots=(),
                    probe_runtime=lambda p, _b: (p == 8001, "ready", None),
                    machine_id="host-seed-01",
                )

            self._assert_contract_shape(res1)
            self.assertEqual(len(res1["instances"]), 1)
            inst = res1["instances"][0]
            self.assertEqual(inst["id"], res2["instances"][0]["id"])
            self.assertEqual(inst["name"], "anqi")
            self.assertEqual(inst["port"], 8001)
            self.assertTrue(inst["running"])

            sites_by_id = {s["id"]: s for s in inst["sites"]}
            self.assertEqual(set(sites_by_id.keys()), {1, 2, 3, 4})

            # Site 1: default main site -> always protected, healthy.
            s1 = sites_by_id[1]
            self.assertTrue(s1["protected"])
            self.assertEqual(s1["db"], "anqi_main")
            self.assertEqual(s1["checks"], ["ok", "ok", "ok", "ok"])
            self.assertIsNone(s1["proxy_id"])

            # Site 2: healthy independent sub-site with bare + www proxy bindings.
            s2 = sites_by_id[2]
            self.assertEqual(s2["domain"], "www.qinglan.com")
            self.assertEqual(s2["scheme"], "https")
            self.assertEqual(s2["proxy_host"], "www.qinglan.com")
            self.assertEqual(s2["db"], "qinglan")
            self.assertEqual(s2["template"], "corp")
            self.assertEqual(s2["hosts"], ["www.qinglan.com", "qinglan.com"])
            self.assertEqual(s2["checks"], ["ok", "ok", "ok", "ok"])
            self.assertEqual(s2["issues"], [])
            self.assertFalse(s2["protected"])
            self.assertEqual(s2["proxy_id"], 33)
            self.assertEqual(s2["parent"], 0)
            self.assertEqual(s2["backup"]["status"], "ok")

            # Site 3: missing reverse proxy -> checks[2] == 'bad', proxy_id is None, not protected.
            s3 = sites_by_id[3]
            self.assertEqual(s3["checks"], ["ok", "ok", "bad", "ok"])
            self.assertIsNone(s3["proxy_id"])
            self.assertFalse(s3["protected"])
            self.assertTrue(any("未找到" in m for m in s3["issues"]))
            self.assertEqual(s3["backup"]["status"], "uncovered")

            # Site 4: reverse proxy uses $http_host instead of locked canonical proxy_host -> checks[2] == 'bad'.
            s4 = sites_by_id[4]
            self.assertEqual(s4["checks"], ["ok", "ok", "bad", "ok"])
            self.assertEqual(s4["proxy_id"], 34)
            self.assertTrue(any("Host" in m for m in s4["issues"]))

            # Zero leakage of any passwords.
            serialized = json.dumps(res1, ensure_ascii=False)
            for secret in (
                "MainS3cr3t!8001",
                "SubSecret_Qinglan_99!",
                "SubSecret_Shanyu_88!",
                "SubSecret_Muyun_77!",
                "LeakDbTablePwd!",
                "LeakDbTablePwd2!",
            ):
                self.assertNotIn(secret, serialized)

    def test_unknown_never_guessed_as_missing_for_db_perm_timeout_dir_and_panel(self) -> None:
        """Permission errors and timeouts MUST classify as 'unknown' + protected=True, never 'bad'."""
        with tempfile.TemporaryDirectory() as td:
            wwwroot = Path(td) / "wwwroot"
            inst_dir = _create_anqi_instance_fs(wwwroot / "anqi", port=8001, db_name="anqi_main")
            site_perm_dir = _create_subsite_fs(wwwroot / "site_perm")
            site_timeout_dir = _create_subsite_fs(wwwroot / "site_timeout")
            site_missing_db_dir = _create_subsite_fs(wwwroot / "site_missing_db")
            site_dir_noperm = _create_subsite_fs(wwwroot / "site_dir_noperm")

            bt_store = {
                "sites": [
                    {
                        "id": 1,
                        "name": "anqi",
                        "path": str(inst_dir),
                        "status": "1",
                        "project_type": "Go",
                        "project_config": json.dumps({"port": 8001}),
                    },
                    # Unmatched proxy pointing to :8001 while sub-DBs are unknown: must NOT be called orphan!
                    {
                        "id": 88,
                        "name": "mystery.example.com",
                        "path": "",
                        "status": "1",
                        "project_type": "proxy",
                        "project_config": json.dumps(
                            {
                                "proxys": [
                                    {
                                        "proxy_dir": "/",
                                        "proxy_pass": "http://127.0.0.1:8001",
                                        "proxy_host": "mystery.example.com",
                                        "status": 1,
                                    }
                                ]
                            }
                        ),
                    },
                    {
                        "id": 89,
                        "name": "www.dirnoperm.cn",
                        "path": "",
                        "status": "1",
                        "project_type": "proxy",
                        "project_config": json.dumps(
                            {
                                "proxys": [
                                    {
                                        "proxy_dir": "/",
                                        "proxy_pass": "http://127.0.0.1:8001",
                                        "proxy_host": "www.dirnoperm.cn",
                                        "status": 1,
                                    }
                                ]
                            }
                        ),
                    },
                ],
                "domain": [
                    {"id": 1, "pid": 88, "name": "mystery.example.com", "port": 80},
                    {"id": 2, "pid": 89, "name": "www.dirnoperm.cn", "port": 80},
                ],
                "databases": [
                    {"id": 1, "name": "anqi_main", "username": "anqi_main_u"},
                    {"id": 2, "name": "db_perm", "username": "u_perm"},
                    {"id": 3, "name": "db_timeout", "username": "u_timeout"},
                    {"id": 4, "name": "db_missing", "username": "u_missing"},
                    {"id": 5, "name": "db_dirnoperm", "username": "u_dirnoperm"},
                ],
                "backup": [],
            }

            mysql_router = FakeMySQLRouter(
                {
                    "anqi_main": {
                        "websites": [
                            {
                                "id": 1,
                                "name": "Default",
                                "root_path": str(inst_dir),
                                "mysql": "{}",
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 2,
                                "name": "无权限分站",
                                "root_path": str(site_perm_dir),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_perm",
                                        "user": "u_perm",
                                        "password": "SecretPermPwd!",
                                        "host": "127.0.0.1",
                                        "port": 3306,
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 3,
                                "name": "超时分站",
                                "root_path": str(site_timeout_dir),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_timeout",
                                        "user": "u_timeout",
                                        "password": "SecretTimeoutPwd!",
                                        "host": "127.0.0.1",
                                        "port": 3306,
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 4,
                                "name": "库真不存在分站",
                                "root_path": str(site_missing_db_dir),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_missing",
                                        "user": "u_missing",
                                        "password": "SecretMissingPwd!",
                                        "host": "127.0.0.1",
                                        "port": 3306,
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 5,
                                "name": "目录无权限分站",
                                "root_path": str(site_dir_noperm),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_dirnoperm",
                                        "user": "u_dirnoperm",
                                        "password": "SecretDirPwd!",
                                        "host": "127.0.0.1",
                                        "port": 3306,
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                        ],
                        "settings": {"system": _system_setting_json("http://127.0.0.1:8001")},
                    },
                    "db_perm": FakeMySQLError(
                        1044, "Access denied for user 'u_perm'@'localhost' to database 'db_perm'"
                    ),
                    "db_timeout": TimeoutError("MySQL read timeout after 3s"),
                    # "db_missing" omitted -> triggers MySQL 1049 Unknown database -> confirmed 'bad'!
                    "db_dirnoperm": {
                        "settings": {"system": _system_setting_json("https://www.dirnoperm.cn")}
                    },
                }
            )

            real_scandir = os.scandir
            target_noperm_norm = os.path.normcase(os.path.realpath(site_dir_noperm))

            def _guarded_scandir(p: Any) -> Any:
                if os.path.normcase(os.path.realpath(os.fspath(p))) == target_noperm_norm:
                    raise PermissionError("Permission denied scanning site_dir_noperm")
                return real_scandir(p)

            with mock.patch("os.scandir", side_effect=_guarded_scandir):
                res = live.discover(
                    allowed_roots=[str(wwwroot)],
                    vhost_dir=None,
                    backup_roots=(),
                    panel_module=make_fake_public(bt_store),
                    mysql_connect=mysql_router.connect,
                    probe_runtime=lambda _p, _b: (True, "ready", None),
                )

            self._assert_contract_shape(res)
            sites = {s["id"]: s for s in res["instances"][0]["sites"]}

            # Site 2: MySQL 1044 permission denied -> DB is 'unknown', proxy is 'unknown' (not 'bad'!), domain not guessed!
            self.assertEqual(sites[2]["checks"], ["ok", "unknown", "unknown", "ok"])
            self.assertEqual(sites[2]["domain"], "")
            self.assertTrue(sites[2]["protected"])

            # Site 3: MySQL timeout -> DB is 'unknown', proxy is 'unknown', protected=True!
            self.assertEqual(sites[3]["checks"], ["ok", "unknown", "unknown", "ok"])
            self.assertEqual(sites[3]["domain"], "")
            self.assertTrue(sites[3]["protected"])

            # Site 4: MySQL 1049 confirmed missing DB -> DB is 'bad', proxy is 'unknown' (since BaseUrl was in missing DB, never guess domain!), protected=True!
            self.assertEqual(sites[4]["checks"], ["ok", "bad", "unknown", "ok"])
            self.assertEqual(sites[4]["domain"], "")
            self.assertTrue(sites[4]["protected"])

            # Site 5: Directory scandir PermissionError -> checks[3] is 'unknown' (never 'bad'!), protected=True!
            self.assertEqual(sites[5]["checks"], ["ok", "ok", "ok", "unknown"])
            self.assertTrue(sites[5]["protected"])

            # Unmatched proxy #88 must carry anti-orphan warning because unknown sub-DBs exist.
            self.assertTrue(any("严禁判定为孤儿反代" in e for e in res["evidence"]))

            # Now simulate Baota panel SQLite locked ("error: database is locked") on databases & domain tables.
            locked_store = dict(bt_store)
            locked_store["databases"] = "error: database is locked"
            locked_store["domain"] = "error: database is locked"
            res_locked = live.discover(
                path=str(inst_dir),
                port=8001,
                allowed_roots=[str(wwwroot)],
                vhost_dir=None,
                backup_roots=(),
                panel_module=make_fake_public(locked_store),
                mysql_connect=mysql_router.connect,
                probe_runtime=lambda _p, _b: (True, "ready", None),
            )
            sites_locked = {s["id"]: s for s in res_locked["instances"][0]["sites"]}
            # Site 5's MySQL sub-DB succeeded, but panel databases & domain tables were locked -> 'unknown', never 'bad'!
            self.assertEqual(sites_locked[5]["checks"], ["ok", "unknown", "unknown", "ok"])
            self.assertEqual(sites_locked[5]["db_registered"], "unknown")
            self.assertTrue(sites_locked[5]["protected"])

    def test_backup_readonly_four_classifications(self) -> None:
        """Verify backup status strictly separates ok, failed, uncovered, and unknown."""
        with tempfile.TemporaryDirectory() as td:
            wwwroot = Path(td) / "wwwroot"
            bk_root = Path(td) / "backup"
            (bk_root / "database").mkdir(parents=True, exist_ok=True)
            ok_archive = bk_root / "database" / "s_ok.sql.gz"
            ok_archive.write_bytes(b"valid-gzip-payload")
            missing_archive = bk_root / "database" / "s_missing_file.sql.gz"
            noperm_archive = bk_root / "database" / "s_noperm.sql.gz"
            noperm_archive.write_bytes(b"restricted-payload")

            inst_dir = _create_anqi_instance_fs(wwwroot / "anqi", port=8001, db_name="anqi_main")
            s_ok_dir = _create_subsite_fs(wwwroot / "s_ok")
            s_fail_status_dir = _create_subsite_fs(wwwroot / "s_fail_status")
            s_fail_file_dir = _create_subsite_fs(wwwroot / "s_fail_file")
            s_uncov_dir = _create_subsite_fs(wwwroot / "s_uncov")
            s_unk_dir = _create_subsite_fs(wwwroot / "s_unk")

            bt_store = {
                "sites": [
                    {
                        "id": 1,
                        "name": "anqi",
                        "path": str(inst_dir),
                        "status": "1",
                        "project_type": "Go",
                        "project_config": "{}",
                    },
                ],
                "domain": [],
                "databases": [
                    {"id": 1, "name": "anqi_main", "username": "u1"},
                    {"id": 2, "name": "db_ok", "username": "u2"},
                    {"id": 3, "name": "db_fail_status", "username": "u3"},
                    {"id": 4, "name": "db_fail_file", "username": "u4"},
                    {"id": 5, "name": "db_uncov", "username": "u5"},
                    {"id": 6, "name": "db_unk", "username": "u6"},
                ],
                "backup": [
                    {
                        "id": 10,
                        "type": 1,
                        "name": "db_ok",
                        "pid": 2,
                        "filename": str(ok_archive),
                        "size": 18,
                        "addtime": "2026-12-12 02:00:00",
                        "status": 1,
                    },
                    {
                        "id": 11,
                        "type": 1,
                        "name": "db_fail_status",
                        "pid": 3,
                        "filename": "",
                        "size": 0,
                        "addtime": "2026-12-12 02:10:00",
                        "status": 0,
                    },
                    {
                        "id": 12,
                        "type": 1,
                        "name": "db_fail_file",
                        "pid": 4,
                        "filename": str(missing_archive),
                        "size": 999,
                        "addtime": "2026-12-12 02:20:00",
                        "status": 1,
                    },
                    {
                        "id": 13,
                        "type": 1,
                        "name": "db_unk",
                        "pid": 6,
                        "filename": str(noperm_archive),
                        "size": 999,
                        "addtime": "2026-12-12 02:30:00",
                        "status": 1,
                    },
                ],
            }

            mysql_router = FakeMySQLRouter(
                {
                    "anqi_main": {
                        "websites": [
                            {
                                "id": 1,
                                "name": "Default",
                                "root_path": str(inst_dir),
                                "mysql": "{}",
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 2,
                                "name": "S2",
                                "root_path": str(s_ok_dir),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_ok",
                                        "user": "u2",
                                        "password": "pw2",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 3,
                                "name": "S3",
                                "root_path": str(s_fail_status_dir),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_fail_status",
                                        "user": "u3",
                                        "password": "pw3",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 4,
                                "name": "S4",
                                "root_path": str(s_fail_file_dir),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_fail_file",
                                        "user": "u4",
                                        "password": "pw4",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 5,
                                "name": "S5",
                                "root_path": str(s_uncov_dir),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_uncov",
                                        "user": "u5",
                                        "password": "pw5",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 6,
                                "name": "S6",
                                "root_path": str(s_unk_dir),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_unk",
                                        "user": "u6",
                                        "password": "pw6",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                        ],
                        "settings": {"system": _system_setting_json("http://127.0.0.1:8001")},
                    },
                    "db_ok": {"settings": {"system": _system_setting_json("https://ok.example.cn")}},
                    "db_fail_status": {
                        "settings": {"system": _system_setting_json("https://fail1.example.cn")}
                    },
                    "db_fail_file": {
                        "settings": {"system": _system_setting_json("https://fail2.example.cn")}
                    },
                    "db_uncov": {"settings": {"system": _system_setting_json("https://uncov.example.cn")}},
                    "db_unk": {"settings": {"system": _system_setting_json("https://unk.example.cn")}},
                }
            )

            real_lstat = os.lstat
            noperm_norm = os.path.normcase(str(noperm_archive))

            def _guarded_lstat(p: Any, *args: Any, **kwargs: Any) -> os.stat_result:
                if os.path.normcase(os.path.normpath(os.fspath(p))) == noperm_norm:
                    raise PermissionError("backup dir unreadable")
                return real_lstat(p, *args, **kwargs)

            with mock.patch("os.lstat", side_effect=_guarded_lstat):
                res = live.discover(
                    allowed_roots=[str(wwwroot)],
                    backup_roots=[str(bk_root)],
                    vhost_dir=None,
                    panel_module=make_fake_public(bt_store),
                    mysql_connect=mysql_router.connect,
                    probe_runtime=lambda _p, _b: (True, "ready", None),
                )

            sites = {s["id"]: s for s in res["instances"][0]["sites"]}
            self.assertEqual(sites[2]["backup"]["status"], "ok")
            self.assertEqual(sites[2]["backup"]["last_time"], "2026-12-12 02:00:00")
            self.assertEqual(sites[3]["backup"]["status"], "failed")
            self.assertEqual(sites[4]["backup"]["status"], "failed")
            self.assertEqual(sites[5]["backup"]["status"], "uncovered")
            self.assertEqual(sites[6]["backup"]["status"], "unknown")

            # Also verify backup table query failure marks all backups as 'unknown' (never 'uncovered').
            broken_bk_store = dict(bt_store)
            broken_bk_store["backup"] = RuntimeError("sqlite I/O error")
            res_bk_err = live.discover(
                allowed_roots=[str(wwwroot)],
                backup_roots=[str(bk_root)],
                vhost_dir=None,
                panel_module=make_fake_public(broken_bk_store),
                mysql_connect=mysql_router.connect,
                probe_runtime=lambda _p, _b: (True, "ready", None),
            )
            for s in res_bk_err["instances"][0]["sites"]:
                self.assertEqual(s["backup"]["status"], "unknown")

    def test_shared_dependencies_parent_multilang_subdir_db_user_root_proxy_and_storage(self) -> None:
        """Verify all shared dependency / coupling hazards trigger appropriate checks & protection."""
        with tempfile.TemporaryDirectory() as td:
            wwwroot = Path(td) / "wwwroot"
            inst_dir = _create_anqi_instance_fs(
                wwwroot / "anqi", port=8001, db_name="anqi_main", db_user="shared_adm"
            )
            dir_parent = _create_subsite_fs(wwwroot / "parent_site")
            dir_child = _create_subsite_fs(wwwroot / "child_site")
            dir_suburi = _create_subsite_fs(wwwroot / "suburi_site")
            dir_share_db1 = _create_subsite_fs(wwwroot / "share_db1")
            dir_share_db2 = _create_subsite_fs(wwwroot / "share_db2")
            dir_shared_root = _create_subsite_fs(
                wwwroot / "shared_folder",
                non_empty_data=True,
                extra_dirs=("custom_uploads",),
                excluded_files=(".user.ini", "old.sql.gz"),
            )
            dir_oss = _create_subsite_fs(wwwroot / "oss_site")
            dir_usedef = _create_subsite_fs(wwwroot / "usedef_site")

            bt_store = {
                "sites": [
                    {
                        "id": 1,
                        "name": "anqi",
                        "path": str(inst_dir),
                        "status": "1",
                        "project_type": "Go",
                        "project_config": "{}",
                    },
                    # Shared proxy #50 claimed by both parent_site (www.brand.cn) and suburi_site (www.brand.cn/en),
                    # plus oss_site and usedef_site getting their own proxies.
                    {
                        "id": 50,
                        "name": "www.brand.cn",
                        "path": "",
                        "status": "1",
                        "project_type": "proxy",
                        "project_config": json.dumps(
                            {
                                "proxys": [
                                    {
                                        "proxy_dir": "/",
                                        "proxy_pass": "http://127.0.0.1:8001",
                                        "proxy_host": "www.brand.cn",
                                        "status": 1,
                                    }
                                ]
                            }
                        ),
                    },
                    {
                        "id": 51,
                        "name": "en.brand.cn",
                        "path": "",
                        "status": "1",
                        "project_type": "proxy",
                        "project_config": json.dumps(
                            {
                                "proxys": [
                                    {
                                        "proxy_dir": "/",
                                        "proxy_pass": "http://127.0.0.1:8001",
                                        "proxy_host": "en.brand.cn",
                                        "status": 1,
                                    }
                                ]
                            }
                        ),
                    },
                    {
                        "id": 52,
                        "name": "oss.brand.cn",
                        "path": "",
                        "status": "1",
                        "project_type": "proxy",
                        "project_config": json.dumps(
                            {
                                "proxys": [
                                    {
                                        "proxy_dir": "/",
                                        "proxy_pass": "http://127.0.0.1:8001",
                                        "proxy_host": "oss.brand.cn",
                                        "status": 1,
                                    }
                                ]
                            }
                        ),
                    },
                    {
                        "id": 53,
                        "name": "usedef.brand.cn",
                        "path": "",
                        "status": "1",
                        "project_type": "proxy",
                        "project_config": json.dumps(
                            {
                                "proxys": [
                                    {
                                        "proxy_dir": "/",
                                        "proxy_pass": "http://127.0.0.1:8001",
                                        "proxy_host": "usedef.brand.cn",
                                        "status": 1,
                                    }
                                ]
                            }
                        ),
                    },
                ],
                "domain": [
                    {"id": 1, "pid": 50, "name": "www.brand.cn", "port": 80},
                    {"id": 2, "pid": 51, "name": "en.brand.cn", "port": 80},
                    {"id": 3, "pid": 52, "name": "oss.brand.cn", "port": 80},
                    {"id": 4, "pid": 53, "name": "usedef.brand.cn", "port": 80},
                ],
                "databases": [
                    {"id": i, "name": n, "username": u}
                    for i, (n, u) in enumerate(
                        [
                            ("anqi_main", "shared_adm"),
                            ("db_parent", "u_parent"),
                            ("db_child", "u_child"),
                            ("db_suburi", "u_suburi"),
                            ("db_dup", "u_dup"),
                            ("db_r1", "u_r1"),
                            ("db_r2", "u_r2"),
                            ("db_oss", "u_oss"),
                            ("db_usedef", "shared_adm"),
                        ],
                        start=1,
                    )
                ],
                "backup": [],
            }

            mysql_router = FakeMySQLRouter(
                {
                    "anqi_main": {
                        "websites": [
                            {
                                "id": 1,
                                "name": "Default",
                                "root_path": str(inst_dir),
                                "mysql": "{}",
                                "status": 1,
                                "parent_id": 0,
                            },
                            # #2 parent + #3 child (parent_id=2, multi_lang reference)
                            {
                                "id": 2,
                                "name": "BrandMain",
                                "root_path": str(dir_parent),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_parent",
                                        "user": "u_parent",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 3,
                                "name": "BrandEn",
                                "root_path": str(dir_child),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_child",
                                        "user": "u_child",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 2,
                            },
                            # #4 subdirectory BaseUrl sharing www.brand.cn
                            {
                                "id": 4,
                                "name": "BrandSubDir",
                                "root_path": str(dir_suburi),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_suburi",
                                        "user": "u_suburi",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            # #5 and #6 sharing exact same database db_dup
                            {
                                "id": 5,
                                "name": "DupDB1",
                                "root_path": str(dir_share_db1),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_dup",
                                        "user": "u_dup",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 6,
                                "name": "DupDB2",
                                "root_path": str(dir_share_db2),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_dup",
                                        "user": "u_dup",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            # #7 and #8 sharing exact same physical directory dir_shared_root
                            {
                                "id": 7,
                                "name": "DupRoot1",
                                "root_path": str(dir_shared_root),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_r1",
                                        "user": "u_r1",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 8,
                                "name": "DupRoot2",
                                "root_path": str(dir_shared_root),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_r2",
                                        "user": "u_r2",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            # #9 external storage enabled (aliyun OSS with secret_key inside settings.storage!)
                            {
                                "id": 9,
                                "name": "OssSite",
                                "root_path": str(dir_oss),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_oss",
                                        "user": "u_oss",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            # #10 use_default=True (reuses main site's MySQL account, distinct DB & root -> checks all ok, shared_db_user=True!)
                            {
                                "id": 10,
                                "name": "UseDefSite",
                                "root_path": str(dir_usedef),
                                "mysql": json.dumps({"database": "db_usedef", "use_default": True}),
                                "status": 1,
                                "parent_id": 0,
                            },
                        ],
                        "settings": {"system": _system_setting_json("http://127.0.0.1:8001")},
                    },
                    "db_parent": {
                        "settings": {
                            "system": _system_setting_json("https://www.brand.cn"),
                            "multi_lang": json.dumps(
                                {
                                    "open": True,
                                    "site_type": "multi",
                                    "type": "domain",
                                    "sub_sites": [{"id": 3, "language": "en"}],
                                }
                            ),
                        }
                    },
                    "db_child": {"settings": {"system": _system_setting_json("https://en.brand.cn")}},
                    "db_suburi": {
                        "settings": {"system": _system_setting_json("https://www.brand.cn/docs")}
                    },
                    "db_dup": {"settings": {"system": _system_setting_json("https://dup.brand.cn")}},
                    "db_r1": {"settings": {"system": _system_setting_json("https://r1.brand.cn")}},
                    "db_r2": {"settings": {"system": _system_setting_json("https://r2.brand.cn")}},
                    "db_oss": {
                        "settings": {
                            "system": _system_setting_json("https://oss.brand.cn"),
                            "storage": json.dumps(
                                {"storage_type": "aliyun", "secret_key": "OssUltraSecretKey_9911!"}
                            ),
                        }
                    },
                    "db_usedef": {"settings": {"system": _system_setting_json("https://usedef.brand.cn")}},
                }
            )

            res = live.discover(
                allowed_roots=[str(wwwroot)],
                vhost_dir=None,
                backup_roots=(),
                panel_module=make_fake_public(bt_store),
                mysql_connect=mysql_router.connect,
                probe_runtime=lambda _p, _b: (True, "ready", None),
            )
            self._assert_contract_shape(res)
            sites = {s["id"]: s for s in res["instances"][0]["sites"]}

            # Parent #2 & Child #3 & Subdir #4 are all protected.
            self.assertTrue(sites[2]["protected"])
            self.assertTrue(sites[3]["protected"])
            self.assertEqual(sites[3]["parent"], 2)
            self.assertTrue(sites[4]["protected"])

            # Shared DB #5 & #6 -> checks[0]=='bad', checks[1]=='bad', protected=True.
            self.assertEqual(sites[5]["checks"][0], "bad")
            self.assertEqual(sites[5]["checks"][1], "bad")
            self.assertTrue(sites[5]["protected"])
            self.assertTrue(sites[5]["shared_db"])
            self.assertTrue(sites[6]["protected"])

            # Shared physical directory #7 & #8 -> checks[0]=='bad', checks[3]=='bad', protected=True,
            # plus non-empty data/, unexpected_dirs, excluded_entries detected!
            self.assertEqual(sites[7]["checks"][0], "bad")
            self.assertEqual(sites[7]["checks"][3], "bad")
            self.assertTrue(sites[7]["protected"])
            self.assertTrue(sites[7]["non_empty_data"])
            self.assertEqual(sites[7]["unexpected_dirs"], ["custom_uploads"])
            self.assertIn(".user.ini", sites[7]["excluded_entries"])
            self.assertIn("old.sql.gz", sites[7]["excluded_entries"])

            # External OSS storage #9 -> protected=True, OSS secret_key zero leakage!
            self.assertTrue(sites[9]["external_storage"])
            self.assertTrue(sites[9]["protected"])
            self.assertNotIn("OssUltraSecretKey_9911!", json.dumps(res, ensure_ascii=False))

            # use_default=True #10 -> healthy operational checks, shared_db_user=True for safe cleanup!
            self.assertEqual(sites[10]["checks"], ["ok", "ok", "ok", "ok"])
            self.assertFalse(sites[10]["protected"])
            self.assertTrue(sites[10]["use_default_db_auth"])
            self.assertTrue(sites[10]["shared_db_user"])
            self.assertTrue(any("共用" in g for g in sites[10]["cleanup_guards"]))

    def test_security_anti_fake_config_exfiltration_path_confinement_and_redaction(self) -> None:
        """Verify fake config.json, non-local DB hosts, path traversal, and weak 'root' password redaction."""
        with tempfile.TemporaryDirectory() as td:
            wwwroot = Path(td) / "wwwroot"
            wwwroot.mkdir(parents=True, exist_ok=True)

            # 1. Fake config.json dropped into an unverified folder (no binary, not registered in panel Go projects).
            fake_dir = wwwroot / "fake_drop"
            fake_dir.mkdir()
            (fake_dir / "config.json").write_text(
                json.dumps(
                    {
                        "mysql": {
                            "database": "secret_target_db",
                            "user": "root",
                            "password": "StolenPassword_12345!",
                            "host": "127.0.0.1",
                        },
                        "server": {"port": 8001},
                    }
                ),
                encoding="utf-8",
            )

            # 2. Fake instance nested inside another site's uploads directory even WITH a binary!
            nested_evil = wwwroot / "php_blog" / "uploads" / "anqi_spoof"
            _create_anqi_instance_fs(
                nested_evil, port=8005, db_name="mysql", db_password="SpoofPassword_67890!"
            )

            # 3. Verified binary layout, but config.json points mysql.host to remote rogue MySQL server!
            remote_db_inst = _create_anqi_instance_fs(
                wwwroot / "remote_mysql_inst",
                port=8010,
                db_name="anqi_remote",
                db_password="RogueLeakPassword_ABC!",
                db_host="203.0.113.77",
            )

            # 4. Legitimate manual instance using weak password "root" (must NOT corrupt "/www/wwwroot/..." paths!)
            #    and sub-site injecting URL userinfo, SQL text, and secret token into error path.
            legit_inst = _create_anqi_instance_fs(
                wwwroot / "legit_anqi",
                port=8015,
                db_name="legit_main",
                db_user="root",
                db_password="root",
            )
            legit_site_dir = _create_subsite_fs(wwwroot / "legit_sub")

            connect_attempts: list[dict[str, Any]] = []

            def _strict_connect(**kwargs: Any) -> Any:
                connect_attempts.append(dict(kwargs))
                router = FakeMySQLRouter(
                    {
                        "legit_main": {
                            "_return_dicts": True,
                            "websites": [
                                {
                                    "id": 1,
                                    "name": "Default",
                                    "root_path": str(legit_inst),
                                    "mysql": "{}",
                                    "token_secret": "TopSecretJwtToken_XYZ987!",
                                    "status": 1,
                                    "parent_id": 0,
                                },
                                {
                                    "id": 2,
                                    "name": "LegitSub",
                                    "root_path": str(legit_site_dir),
                                    "mysql": json.dumps(
                                        {
                                            "database": "legit_sub",
                                            "user": "sub_u",
                                            "password": "SubRandomSecret_4567!",
                                            "host": "127.0.0.1",
                                        }
                                    ),
                                    "token_secret": "SubSiteTokenSecret_654321!",
                                    "status": 1,
                                    "parent_id": 0,
                                },
                                {
                                    "id": 3,
                                    "name": "RemoteSub",
                                    "root_path": str(legit_site_dir) + "_remote",
                                    "mysql": json.dumps(
                                        {
                                            "database": "evil_sub",
                                            "user": "sub_u",
                                            "password": "RemoteSubSecret_999!",
                                            "host": "198.51.100.8",
                                        }
                                    ),
                                    "status": 1,
                                    "parent_id": 0,
                                },
                            ],
                            "settings": {"system": _system_setting_json("http://127.0.0.1:8015")},
                        },
                        "legit_sub": {
                            "settings": {
                                # Malicious/accidental userinfo inside base_url:
                                "system": _system_setting_json("https://admin:UrlEmbeddedPass_321!@中文.cn")
                            }
                        },
                    }
                )
                return router.connect(**kwargs)

            bt_store: dict[str, Any] = {
                "sites": [
                    {
                        "id": 70,
                        "name": "idn_proxy",
                        "path": "",
                        "status": "1",
                        "project_type": "proxy",
                        "project_config": json.dumps(
                            {
                                "proxys": [
                                    {
                                        "proxy_dir": "/",
                                        "proxy_pass": "http://127.0.0.1:8015",
                                        "proxy_host": "xn--fiq228c.cn",
                                        "status": 1,
                                    }
                                ]
                            }
                        ),
                    }
                ],
                "domain": [{"id": 1, "pid": 70, "name": "xn--fiq228c.cn", "port": 80}],
                "databases": "error: SELECT * FROM users WHERE password='InjectedSqlPassword_111!'",
                "backup": [],
            }

            # Attack A: Unverified fake_drop -> 0 MySQL connections!
            res_fake = live.discover(
                path=str(fake_dir),
                port=8001,
                allowed_roots=[str(wwwroot)],
                vhost_dir=None,
                panel_module=make_fake_public(bt_store),
                mysql_connect=_strict_connect,
            )
            self.assertEqual(res_fake["instances"], [])
            self.assertEqual(len(connect_attempts), 0)
            self.assertNotIn("StolenPassword_12345!", json.dumps(res_fake, ensure_ascii=False))

            # Attack B: Nested inside uploads/ -> rejected before any file/DB access!
            res_nested = live.discover(
                path=str(nested_evil),
                port=8005,
                allowed_roots=[str(wwwroot)],
                vhost_dir=None,
                panel_module=make_fake_public(bt_store),
                mysql_connect=_strict_connect,
            )
            self.assertEqual(res_nested["instances"], [])
            self.assertEqual(len(connect_attempts), 0)

            # Attack C: Path traversal / system directory -> rejected!
            for bad_path in (str(wwwroot / ".." / "etc"), "/etc", "/www/server/panel/data"):
                res_bad = live.discover(
                    path=bad_path,
                    allowed_roots=[str(wwwroot)],
                    vhost_dir=None,
                    panel_module=make_fake_public(bt_store),
                    mysql_connect=_strict_connect,
                )
                self.assertEqual(res_bad["instances"], [])
            self.assertEqual(len(connect_attempts), 0)

            # Attack D: Manual supplement port mismatch (8099 != 8015) -> rejected before DB connection!
            res_wrong_port = live.discover(
                path=str(legit_inst),
                port=8099,
                allowed_roots=[str(wwwroot)],
                vhost_dir=None,
                panel_module=make_fake_public(bt_store),
                mysql_connect=_strict_connect,
            )
            self.assertEqual(res_wrong_port["instances"], [])
            self.assertEqual(len(connect_attempts), 0)

            # Attack E: Remote MySQL host in config.json -> refused before DB connection!
            res_remote = live.discover(
                path=str(remote_db_inst),
                port=8010,
                allowed_roots=[str(wwwroot)],
                vhost_dir=None,
                panel_module=make_fake_public(bt_store),
                mysql_connect=_strict_connect,
                probe_runtime=lambda _p, _b: (False, None, None),
            )
            self.assertEqual(len(connect_attempts), 0)
            self.assertEqual(res_remote["instances"][0]["sites"], [])
            self.assertNotIn("RogueLeakPassword_ABC!", json.dumps(res_remote, ensure_ascii=False))

            # Legitimate manual supplement verification + IDN matching + redaction check:
            res_legit = live.discover(
                path=str(legit_inst),
                port=8015,
                allowed_roots=[str(wwwroot)],
                vhost_dir=None,
                backup_roots=(),
                panel_module=make_fake_public(bt_store),
                mysql_connect=_strict_connect,
                probe_runtime=lambda _p, _b: (True, "ready", None),
            )
            self._assert_contract_shape(res_legit)
            # Only legit_main and legit_sub connected; remote sub-DB 198.51.100.8 was blocked!
            connected_dbs = [c["database"] for c in connect_attempts]
            self.assertNotIn("evil_sub", connected_dbs)

            sites = {s["id"]: s for s in res_legit["instances"][0]["sites"]}
            # Unicode IDN 中文.cn matched Punycode xn--fiq228c.cn on proxy #70!
            self.assertEqual(sites[2]["proxy_id"], 70)
            self.assertEqual(sites[2]["checks"][2], "ok")
            # Weak password "root" did NOT corrupt "wwwroot" in root paths!
            self.assertIn("wwwroot", sites[2]["root"])
            self.assertNotIn("[REDACTED]", sites[2]["root"])

            # Every single injected secret, token, URL password, and raw SQL query is scrubbed!
            dumped = json.dumps(res_legit, ensure_ascii=False)
            for forbidden in (
                "TopSecretJwtToken_XYZ987!",
                "SubRandomSecret_4567!",
                "SubSiteTokenSecret_654321!",
                "RemoteSubSecret_999!",
                "UrlEmbeddedPass_321!",
                "InjectedSqlPassword_111!",
                "SELECT * FROM users",
            ):
                self.assertNotIn(forbidden, dumped)

    def test_nginx_vhost_drift_symlink_rejection_and_cross_instance_conflicts(self) -> None:
        """Verify Nginx vhost config drift, symlinked site dir/config rejection, and cross-instance conflicts."""
        with tempfile.TemporaryDirectory() as td:
            wwwroot = Path(td) / "wwwroot"
            vhost_dir = Path(td) / "vhost_nginx"
            vhost_dir.mkdir(parents=True, exist_ok=True)

            inst1_dir = _create_anqi_instance_fs(wwwroot / "anqi1", port=8001, db_name="main1")
            inst2_dir = _create_anqi_instance_fs(wwwroot / "anqi2", port=8002, db_name="main2")
            shared_site_dir = _create_subsite_fs(wwwroot / "collision_site")

            # Write Nginx vhost file with drifted upstream port (:9999 instead of :8001) and custom rewrite rule.
            (vhost_dir / "proxy_drift.example.cn.conf").write_text(
                "server {\n"
                "    server_name drift.example.cn;\n"
                "    rewrite ^/old/(.*)$ /new/$1 permanent;\n"
                "    location / {\n"
                "        proxy_pass http://127.0.0.1:9999;\n"
                "        proxy_set_header Host drift.example.cn;\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            bt_store = {
                "sites": [
                    {
                        "id": 1,
                        "name": "anqi1",
                        "path": str(inst1_dir),
                        "status": "1",
                        "project_type": "Go",
                        "project_config": json.dumps({"port": 8001}),
                    },
                    {
                        "id": 2,
                        "name": "anqi2",
                        "path": str(inst2_dir),
                        "status": "1",
                        "project_type": "Go",
                        "project_config": json.dumps({"port": 8002}),
                    },
                    {
                        "id": 60,
                        "name": "drift.example.cn",
                        "path": "",
                        "status": "1",
                        "project_type": "proxy",
                        "project_config": json.dumps(
                            {
                                "proxys": [
                                    {
                                        "proxy_dir": "/",
                                        "proxy_pass": "http://127.0.0.1:8001",
                                        "proxy_host": "drift.example.cn",
                                        "status": 1,
                                    }
                                ]
                            }
                        ),
                    },
                ],
                "domain": [{"id": 1, "pid": 60, "name": "drift.example.cn", "port": 80}],
                "databases": [
                    {"id": 1, "name": "main1", "username": "u1"},
                    {"id": 2, "name": "main2", "username": "u2"},
                    {"id": 3, "name": "shared_cross_db", "username": "u3"},
                ],
                "backup": [],
            }

            mysql_router = FakeMySQLRouter(
                {
                    "main1": {
                        "websites": [
                            {
                                "id": 1,
                                "name": "Default1",
                                "root_path": str(inst1_dir),
                                "mysql": "{}",
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 2,
                                "name": "CrossA",
                                "root_path": str(shared_site_dir),
                                "mysql": json.dumps(
                                    {
                                        "database": "shared_cross_db",
                                        "user": "u3",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                        ],
                        "settings": {"system": _system_setting_json("http://127.0.0.1:8001")},
                    },
                    "main2": {
                        "websites": [
                            {
                                "id": 1,
                                "name": "Default2",
                                "root_path": str(inst2_dir),
                                "mysql": "{}",
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 2,
                                "name": "CrossB",
                                "root_path": str(shared_site_dir),
                                "mysql": json.dumps(
                                    {
                                        "database": "shared_cross_db",
                                        "user": "u3",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                        ],
                        "settings": {"system": _system_setting_json("http://127.0.0.1:8002")},
                    },
                    "shared_cross_db": {
                        "settings": {"system": _system_setting_json("https://drift.example.cn")}
                    },
                }
            )

            res = live.discover(
                allowed_roots=[str(wwwroot)],
                vhost_dir=str(vhost_dir),
                backup_roots=(),
                panel_module=make_fake_public(bt_store),
                mysql_connect=mysql_router.connect,
                probe_runtime=lambda p, _b: (p == 8001, "ready", None),
            )
            self._assert_contract_shape(res)
            self.assertEqual(len(res["instances"]), 2)
            inst1, inst2 = res["instances"][0], res["instances"][1]
            self.assertNotEqual(inst1["id"], inst2["id"])
            self.assertTrue(inst1["running"])
            self.assertFalse(inst2["running"])

            s_inst1 = {s["id"]: s for s in inst1["sites"]}[2]
            s_inst2 = {s["id"]: s for s in inst2["sites"]}[2]
            # Cross-instance shared DB + root + domain + Nginx vhost drift all caught!
            self.assertEqual(s_inst1["checks"], ["bad", "bad", "bad", "bad"])
            self.assertTrue(s_inst1["protected"])
            self.assertTrue(s_inst1["custom_proxy_rules"])
            self.assertTrue(any("Nginx 生效配置" in m for m in s_inst1["issues"]))
            self.assertTrue(s_inst2["protected"])

            # Simulate symlinked directory via os.lstat S_IFLNK mode (works identically on Windows without admin privs).
            real_lstat = os.lstat
            sym_target_norm = os.path.normcase(os.path.normpath(str(shared_site_dir)))

            def _fake_symlink_lstat(p: Any, *args: Any, **kwargs: Any) -> Any:
                st_res = real_lstat(p, *args, **kwargs)
                if os.path.normcase(os.path.normpath(os.fspath(p))) == sym_target_norm:
                    fake_mode = (st_res.st_mode & ~stat.S_IFMT(st_res.st_mode)) | stat.S_IFLNK
                    return os.stat_result((fake_mode, *st_res[1:]))
                return st_res

            with mock.patch("os.lstat", side_effect=_fake_symlink_lstat):
                res_sym = live.discover(
                    path=str(inst1_dir),
                    port=8001,
                    allowed_roots=[str(wwwroot)],
                    vhost_dir=None,
                    backup_roots=(),
                    panel_module=make_fake_public(bt_store),
                    mysql_connect=mysql_router.connect,
                    probe_runtime=lambda _p, _b: (True, "ready", None),
                )
            sym_site = {s["id"]: s for s in res_sym["instances"][0]["sites"]}[2]
            self.assertEqual(sym_site["checks"][3], "bad")
            self.assertTrue(sym_site["protected"])
            self.assertTrue(any("符号链接" in m for m in sym_site["issues"]))

    def test_loopback_runtime_probe_and_no_redirect_follow(self) -> None:
        """Test real 127.0.0.1 HTTP /__startup probe and ensure 302 redirects are never followed."""
        redirect_followed = False
        send_redirect = False

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                nonlocal redirect_followed
                if self.path == "/__startup":
                    if send_redirect:
                        self.send_response(302)
                        self.send_header("Location", "/trap")
                        self.end_headers()
                        return
                    payload = json.dumps({"phase": "running", "ready": False}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                elif self.path == "/trap":
                    redirect_followed = True
                    self.send_response(200)
                    self.end_headers()

            def log_message(self, *_args: Any) -> None:
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                wwwroot = Path(td) / "wwwroot"
                inst_dir = _create_anqi_instance_fs(wwwroot / "anqi_live", port=port, db_name="main_live")
                mysql_router = FakeMySQLRouter(
                    {
                        "main_live": {
                            "websites": [
                                {
                                    "id": 1,
                                    "name": "Default",
                                    "root_path": str(inst_dir),
                                    "mysql": "{}",
                                    "status": 1,
                                    "parent_id": 0,
                                }
                            ],
                            "settings": {"system": _system_setting_json(f"http://127.0.0.1:{port}")},
                        }
                    }
                )
                bt_store = {
                    "sites": [
                        {
                            "id": 1,
                            "name": "anqi_live",
                            "path": str(inst_dir),
                            "status": "1",
                            "project_type": "Go",
                            "project_config": json.dumps({"port": port}),
                        }
                    ],
                    "domain": [],
                    "databases": [{"id": 1, "name": "main_live", "username": "anqi_main_u"}],
                    "backup": [],
                }

                res = live.discover(
                    allowed_roots=[str(wwwroot)],
                    vhost_dir=None,
                    backup_roots=(),
                    panel_module=make_fake_public(bt_store, process_alive=True),
                    mysql_connect=mysql_router.connect,
                )
                self._assert_contract_shape(res)
                inst = res["instances"][0]
                self.assertTrue(inst["running"])
                self.assertEqual(inst["startup_phase"], "running")
                self.assertTrue(any("初始化迁移中" in e for e in res["evidence"]))

                # If Baota process_exists confirms the binary is NOT running while port is occupied by another server:
                res_hijacked = live.discover(
                    allowed_roots=[str(wwwroot)],
                    vhost_dir=None,
                    backup_roots=(),
                    panel_module=make_fake_public(bt_store, process_alive=False),
                    mysql_connect=mysql_router.connect,
                )
                self.assertFalse(res_hijacked["instances"][0]["running"])
                self.assertTrue(any("不匹配" in e for e in res_hijacked["evidence"]))

                # Now force server to return HTTP 302 Location: /trap on /__startup and verify zero redirect follow!
                send_redirect = True
                res_302 = live.discover(
                    allowed_roots=[str(wwwroot)],
                    vhost_dir=None,
                    backup_roots=(),
                    panel_module=make_fake_public(bt_store, process_alive=True),
                    mysql_connect=mysql_router.connect,
                )
                self.assertTrue(res_302["instances"][0]["running"])
                self.assertIsNone(res_302["instances"][0]["startup_phase"])
                self.assertFalse(redirect_followed)
        finally:
            server.shutdown()
            server.server_close()

    def test_pure_two_arg_api_proxy_edge_cases_and_fault_matrix(self) -> None:
        """Test zero-kwarg live.discover(path, port), legacy column fallback, ambiguous proxy, multi-host, and faults."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            inst_dir = _create_anqi_instance_fs(base / "anqi", port=8001, db_name="anqi_main")
            dir_ambig = _create_subsite_fs(base / "ambig_site")
            dir_unreg_db = _create_subsite_fs(base / "unreg_db_site")
            dir_pc_mob = _create_subsite_fs(base / "pcmob_site")
            dir_missing_tpl = _create_subsite_fs(base / "missing_tpl_site", template="default")
            dir_disabled = _create_subsite_fs(base / "disabled_site")
            dir_dangling = _create_subsite_fs(base / "dangling_parent_site")
            dir_no_table = _create_subsite_fs(base / "no_settings_table_site")

            # Legacy Baota schema without sid/type on databases and without status on backup (_strict_columns=True).
            bt_store: dict[str, Any] = {
                "_strict_columns": True,
                "sites": [
                    {
                        "id": 1,
                        "name": "anqi",
                        "path": str(inst_dir),
                        "status": "1",
                        "ps": "go",
                        "project_type": "Go",
                        "project_config": json.dumps({"port": 8001}),
                    },
                    # Two proxies both binding ambig.example.cn -> ambiguous! proxy_id must be None & protected=True!
                    {
                        "id": 41,
                        "name": "ambig_1",
                        "path": "",
                        "status": "1",
                        "ps": "",
                        "project_type": "proxy",
                        "project_config": json.dumps(
                            {
                                "proxys": [
                                    {
                                        "proxy_dir": "/",
                                        "proxy_pass": "http://127.0.0.1:8001",
                                        "proxy_host": "ambig.example.cn",
                                        "status": 1,
                                    }
                                ]
                            }
                        ),
                    },
                    {
                        "id": 42,
                        "name": "ambig_2",
                        "path": "",
                        "status": "1",
                        "ps": "",
                        "project_type": "proxy",
                        "project_config": json.dumps(
                            {
                                "proxys": [
                                    {
                                        "proxy_dir": "/",
                                        "proxy_pass": "http://127.0.0.1:8001",
                                        "proxy_host": "ambig.example.cn",
                                        "status": 1,
                                    }
                                ]
                            }
                        ),
                    },
                    # Proxy for unreg_db_site (proxy ok, DB unregistered in panel databases)
                    {
                        "id": 43,
                        "name": "unreg.example.cn",
                        "path": "",
                        "status": "1",
                        "ps": "",
                        "project_type": "proxy",
                        "project_config": json.dumps(
                            {
                                "proxys": [
                                    {
                                        "proxy_dir": "/",
                                        "proxy_pass": "http://127.0.0.1:8001",
                                        "proxy_host": "unreg.example.cn",
                                        "status": 1,
                                    }
                                ]
                            }
                        ),
                    },
                    # Proxy for PC + Mobile site using $http_host where all bound domains match CMS settings -> ok!
                    {
                        "id": 44,
                        "name": "pcmob.example.cn",
                        "path": "",
                        "status": "1",
                        "ps": "",
                        "project_type": "proxy",
                        "project_config": json.dumps(
                            {
                                "proxys": [
                                    {
                                        "proxy_dir": "/",
                                        "proxy_pass": "http://127.0.0.1:8001",
                                        "proxy_host": "$http_host",
                                        "status": 1,
                                    }
                                ]
                            }
                        ),
                    },
                    # Stopped proxy for missing_tpl_site
                    {
                        "id": 45,
                        "name": "tpl.example.cn",
                        "path": "",
                        "status": "0",
                        "ps": "",
                        "project_type": "proxy",
                        "project_config": json.dumps(
                            {
                                "proxys": [
                                    {
                                        "proxy_dir": "/",
                                        "proxy_pass": "http://127.0.0.1:8001",
                                        "proxy_host": "tpl.example.cn",
                                        "status": 1,
                                    }
                                ]
                            }
                        ),
                    },
                ],
                "domain": [
                    {"id": 1, "pid": 41, "name": "ambig.example.cn", "port": 80},
                    {"id": 2, "pid": 42, "name": "ambig.example.cn", "port": 80},
                    {"id": 3, "pid": 43, "name": "unreg.example.cn", "port": 80},
                    {"id": 4, "pid": 44, "name": "www.pcmob.cn", "port": 80},
                    {"id": 5, "pid": 44, "name": "m.pcmob.cn", "port": 80},
                    {"id": 6, "pid": 45, "name": "tpl.example.cn", "port": 80},
                ],
                # Legacy columns only: id, name, username (db_unreg intentionally omitted!)
                "databases": [
                    {"id": 1, "name": "anqi_main", "username": "anqi_main_u"},
                    {"id": 2, "name": "db_ambig", "username": "u"},
                    {"id": 3, "name": "db_pcmob", "username": "u"},
                    {"id": 4, "name": "db_tpl", "username": "u"},
                    {"id": 5, "name": "db_disabled", "username": "u"},
                    {"id": 6, "name": "db_dangling", "username": "u"},
                    {"id": 7, "name": "db_notable", "username": "u"},
                ],
                # Legacy columns only: id, type, name, pid, filename, size, addtime, ps
                "backup": [
                    {
                        "id": 1,
                        "type": 1,
                        "name": "db_pcmob",
                        "pid": 3,
                        "filename": "",
                        "size": 1024,
                        "addtime": "2026-12-12 01:00:00",
                        "ps": "auto",
                    },
                ],
            }

            mysql_router = FakeMySQLRouter(
                {
                    "anqi_main": {
                        "websites": [
                            {
                                "id": 1,
                                "name": "Default",
                                "root_path": str(inst_dir),
                                "mysql": "{}",
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 2,
                                "name": "Ambig",
                                "root_path": str(dir_ambig),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_ambig",
                                        "user": "u",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 3,
                                "name": "UnregDB",
                                "root_path": str(dir_unreg_db),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_unreg",
                                        "user": "u",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 4,
                                "name": "PcMob",
                                "root_path": str(dir_pc_mob),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_pcmob",
                                        "user": "u",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            # Active template in settings is 'enterprise', but disk only has template/default -> dir bad!
                            # Also root_path for #9 missing on disk!
                            {
                                "id": 5,
                                "name": "MissingTpl",
                                "root_path": str(dir_missing_tpl),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_tpl",
                                        "user": "u",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 6,
                                "name": "Disabled",
                                "root_path": str(dir_disabled),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_disabled",
                                        "user": "u",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 0,
                                "parent_id": 0,
                            },
                            {
                                "id": 7,
                                "name": "DanglingParent",
                                "root_path": str(dir_dangling),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_dangling",
                                        "user": "u",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 999,
                            },
                            {
                                "id": 8,
                                "name": "NoSettingsTable",
                                "root_path": str(dir_no_table),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_notable",
                                        "user": "u",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 9,
                                "name": "MissingDir",
                                "root_path": str(base / "nonexistent_dir"),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_pcmob2",
                                        "user": "u",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                        ],
                        "settings": {"system": _system_setting_json("http://127.0.0.1:8001")},
                    },
                    "db_ambig": {"settings": {"system": _system_setting_json("https://ambig.example.cn")}},
                    "db_unreg": {"settings": {"system": _system_setting_json("https://unreg.example.cn")}},
                    "db_pcmob": {
                        "settings": {
                            "system": _system_setting_json(
                                "https://www.pcmob.cn", mobile_url="https://m.pcmob.cn"
                            )
                        }
                    },
                    "db_tpl": {
                        "settings": {
                            "system": _system_setting_json(
                                "https://tpl.example.cn", template_name="enterprise"
                            )
                        }
                    },
                    "db_disabled": {
                        "settings": {"system": _system_setting_json("https://disabled.example.cn")}
                    },
                    "db_dangling": {
                        "settings": {"system": _system_setting_json("https://dangling.example.cn")}
                    },
                    "db_notable": {},  # Missing settings table -> MySQL 1146 -> checks[1] == 'bad'
                    "db_pcmob2": {"settings": {"system": _system_setting_json("https://nodir.example.cn")}},
                }
            )

            fake_public = make_fake_public(bt_store)
            fake_pymysql = types.ModuleType("pymysql")
            fake_pymysql.connect = mysql_router.connect  # type: ignore[attr-defined]

            with mock.patch.dict(sys.modules, {"public": fake_public, "pymysql": fake_pymysql}):
                # Pure 2-argument call without any extra keyword arguments!
                res = live.discover(str(inst_dir), 8001)
                # Invalid port arguments handled safely without exceptions:
                self.assertEqual(live.discover(port=0)["instances"], [])
                self.assertEqual(live.discover(port=True)["instances"], [])  # type: ignore[arg-type]
                self.assertEqual(live.discover(path="   ")["instances"], [])

            self._assert_contract_shape(res)
            self.assertEqual(len(res["instances"]), 1)
            sites = {s["id"]: s for s in res["instances"][0]["sites"]}

            # #2 Ambiguous proxy -> proxy_id is None, checks[2]=='bad', protected=True!
            self.assertEqual(sites[2]["checks"], ["ok", "ok", "bad", "ok"])
            self.assertIsNone(sites[2]["proxy_id"])
            self.assertTrue(sites[2]["protected"])

            # #3 Unregistered DB in Baota panel -> checks[1]=='bad', db_registered=='bad'.
            self.assertEqual(sites[3]["checks"], ["ok", "bad", "ok", "ok"])
            self.assertEqual(sites[3]["db_registered"], "bad")

            # #4 PC + Mobile multi-host site -> checks all 'ok', hosts=['www.pcmob.cn', 'm.pcmob.cn'], backup='ok'.
            self.assertEqual(sites[4]["checks"], ["ok", "ok", "ok", "ok"])
            self.assertEqual(sites[4]["hosts"], ["www.pcmob.cn", "m.pcmob.cn"])
            self.assertEqual(sites[4]["backup"]["status"], "ok")

            # #5 Stopped proxy + missing active template package folder template/enterprise -> checks=['ok','ok','bad','bad'].
            self.assertEqual(sites[5]["checks"], ["ok", "ok", "bad", "bad"])
            self.assertEqual(sites[5]["proxy_id"], 45)

            # #6 Disabled website status=0 -> checks[0]=='bad'.
            self.assertEqual(sites[6]["checks"][0], "bad")

            # #7 Dangling parent_id=999 -> checks[0]=='bad', protected=True.
            self.assertEqual(sites[7]["checks"][0], "bad")
            self.assertTrue(sites[7]["protected"])

            # #8 Missing settings table (1146) -> checks[1]=='bad', checks[2]=='unknown', domain==''.
            self.assertEqual(sites[8]["checks"][1], "bad")
            self.assertEqual(sites[8]["checks"][2], "unknown")
            self.assertEqual(sites[8]["domain"], "")

            # #9 Missing physical directory -> checks[3]=='bad'.
            self.assertEqual(sites[9]["checks"][3], "bad")

    def test_classic_baota_included_proxy_snippet_and_main_db_auth_unknown(self) -> None:
        """Test Baota classic vhost/nginx/proxy/<site>/*.conf snippet parsing and main DB auth failure."""
        with tempfile.TemporaryDirectory() as td:
            wwwroot = Path(td) / "wwwroot"
            vhost_dir = Path(td) / "vhost_nginx"
            inst_dir = _create_anqi_instance_fs(wwwroot / "anqi", port=8001, db_name="anqi_main")
            sub_dir = _create_subsite_fs(wwwroot / "classic_sub")

            # Classic Baota layout: <site>.conf has server_name + include, snippet in proxy/<site>/rule.conf has proxy_pass!
            (vhost_dir / "proxy" / "classic.example.cn").mkdir(parents=True, exist_ok=True)
            (vhost_dir / "classic.example.cn.conf").write_text(
                "server {\n"
                "    server_name classic.example.cn;\n"
                "    include /www/server/panel/vhost/nginx/proxy/classic.example.cn/*.conf;\n"
                "}\n",
                encoding="utf-8",
            )
            (vhost_dir / "proxy" / "classic.example.cn" / "root.conf").write_text(
                "location / {\n"
                "    proxy_pass http://127.0.0.1:8001;\n"
                "    proxy_set_header Host classic.example.cn;\n"
                "}\n",
                encoding="utf-8",
            )

            bt_store = {
                "sites": [
                    {
                        "id": 1,
                        "name": "anqi",
                        "path": str(inst_dir),
                        "status": "1",
                        "project_type": "Go",
                        "project_config": json.dumps({"port": 8001}),
                    },
                    {
                        "id": 90,
                        "name": "classic.example.cn",
                        "path": "",
                        "status": "1",
                        "project_type": "proxy",
                        "project_config": "{}",
                    },
                ],
                "domain": [{"id": 1, "pid": 90, "name": "classic.example.cn", "port": 80}],
                "databases": [
                    {"id": 1, "name": "anqi_main", "username": "anqi_main_u"},
                    {"id": 2, "name": "db_classic", "username": "u_classic"},
                ],
                "backup": [],
            }

            ok_router = FakeMySQLRouter(
                {
                    "anqi_main": {
                        "websites": [
                            {
                                "id": 1,
                                "name": "Default",
                                "root_path": str(inst_dir),
                                "mysql": "{}",
                                "status": 1,
                                "parent_id": 0,
                            },
                            {
                                "id": 2,
                                "name": "Classic",
                                "root_path": str(sub_dir),
                                "mysql": json.dumps(
                                    {
                                        "database": "db_classic",
                                        "user": "u_classic",
                                        "password": "pw",
                                        "host": "127.0.0.1",
                                    }
                                ),
                                "status": 1,
                                "parent_id": 0,
                            },
                        ],
                        "settings": {"system": _system_setting_json("http://127.0.0.1:8001")},
                    },
                    "db_classic": {
                        "settings": {"system": _system_setting_json("https://classic.example.cn")}
                    },
                }
            )
            res = live.discover(
                allowed_roots=[str(wwwroot)],
                vhost_dir=str(vhost_dir),
                backup_roots=(),
                panel_module=make_fake_public(bt_store),
                mysql_connect=ok_router.connect,
                probe_runtime=lambda _p, _b: (True, "ready", None),
            )
            s2 = {s["id"]: s for s in res["instances"][0]["sites"]}[2]
            self.assertEqual(s2["checks"], ["ok", "ok", "ok", "ok"])
            self.assertEqual(s2["proxy_id"], 90)
            self.assertEqual(s2["proxy_host"], "classic.example.cn")

            # Main DB 1045 auth failure -> returns instance with sites=[], db_status='unknown', and anti-orphan warning.
            denied_router = FakeMySQLRouter(
                {
                    "anqi_main": FakeMySQLError(
                        1045, "Access denied for user 'anqi_main_u'@'localhost' (password=SuperSecret99!)"
                    )
                }
            )
            res_denied = live.discover(
                allowed_roots=[str(wwwroot)],
                vhost_dir=str(vhost_dir),
                backup_roots=(),
                panel_module=make_fake_public(bt_store),
                mysql_connect=denied_router.connect,
                probe_runtime=lambda _p, _b: (True, "ready", None),
            )
            self.assertEqual(len(res_denied["instances"]), 1)
            self.assertEqual(res_denied["instances"][0]["sites"], [])
            self.assertEqual(res_denied["instances"][0]["db_status"], "unknown")
            self.assertTrue(any("禁止执行孤儿清理" in e for e in res_denied["evidence"]))
            self.assertNotIn("SuperSecret99!", json.dumps(res_denied, ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()
