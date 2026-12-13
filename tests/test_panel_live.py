"""Full-stack integration tests for single-host live primary DB, Baota resources, and proxy activation."""

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from anqidock import anqidock_main as plugin
from anqidock.dockcore.guard import Denied
from anqidock.dockcore.ledger import Ledger
from anqidock.dockcore.panel import BtRuntime, PanelNode


def _sqlite_row_dict(cursor, row):
    if row is None or cursor.description is None:
        return None
    return {col[0]: val for col, val in zip(cursor.description, row)}


class _FakeCursor:
    def __init__(self, conn, raw):
        self._conn = conn
        self._raw = raw
        self.description = None
        self.lastrowid = 0

    def execute(self, sql, params=()):
        norm = " ".join(sql.strip().split())
        low = norm.lower()
        if not self._conn._allow_write:
            if not (low.startswith("select ") or low.startswith("show ")):
                raise AssertionError("Subsite DB must be strictly read-only, saw SQL: " + norm)
        self._conn._db_ref["queries"].append(norm)

        if low == "show tables":
            self._raw.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
            self.description = (("Tables_in_" + self._conn._db_name,),)
            return

        if low == "show columns from websites":
            self._raw.execute("PRAGMA table_info(websites)")
            rows = self._raw.fetchall()
            self._synthetic = [(r[1],) for r in rows]
            self.description = (("Field",),)
            return

        if "from information_schema.schemata" in low:
            self._synthetic = [(name,) for name in sorted(self._conn._server.dbs)]
            self.description = (("SCHEMA_NAME",),)
            return

        if "from mysql.user" in low:
            self._synthetic = [(name,) for name in sorted(self._conn._server.users)]
            self.description = (("User",),)
            return

        self._synthetic = None
        q = sql.replace("%s", "?")
        self._raw.execute(q, params)
        self.description = self._raw.description
        self.lastrowid = self._raw.lastrowid

    def fetchall(self):
        if getattr(self, "_synthetic", None) is not None:
            rows = list(self._synthetic)
            self._synthetic = None
            return rows
        return self._raw.fetchall()

    def fetchone(self):
        if getattr(self, "_synthetic", None) is not None:
            rows = self._synthetic
            self._synthetic = None
            return rows[0] if rows else None
        return self._raw.fetchone()

    def close(self):
        self._raw.close()


class _FakeConn:
    def __init__(self, server, db_name, db_ref, *, allow_write):
        self._server = server
        self._db_name = db_name
        self._db_ref = db_ref
        self._allow_write = allow_write
        self._raw = db_ref["conn"]

    def cursor(self):
        return _FakeCursor(self, self._raw.cursor())

    def commit(self):
        self._raw.commit()

    def rollback(self):
        self._raw.rollback()

    def close(self):
        # Keep the shared in-memory sqlite DB open inside server; only end uncommitted tx.
        if self._raw.in_transaction:
            self._raw.rollback()


class _FakeMySQLServer:
    def __init__(self):
        self.dbs = {}
        self.users = {}
        self.allow_write_dbs = set()
        self.fail_queries = set()

    def create_db(self, db_name, user, password, allow_write=False):
        conn = sqlite3.connect(":memory:")
        self.dbs[db_name] = {"conn": conn, "queries": []}
        self.users[user] = {"password": password, "dbs": {db_name}}
        if allow_write:
            self.allow_write_dbs.add(db_name)
        return conn

    def connect(self, *, host="127.0.0.1", port=3306, user="", password="", database="", autocommit=True, **kw):
        if database not in self.dbs:
            raise RuntimeError(1049, f"Unknown database '{database}'")
        uinfo = self.users.get(user)
        if not uinfo or uinfo["password"] != password or (database not in uinfo["dbs"] and user != "root"):
            raise RuntimeError(1045, f"Access denied for user '{user}'@'{host}'")
        allow_write = (database in self.allow_write_dbs) and (not autocommit)
        return _FakeConn(self, database, self.dbs[database], allow_write=allow_write)

    def close_all(self):
        for entry in self.dbs.values():
            entry["conn"].close()
        self.dbs.clear()


class _DictObj(dict):
    def __getattr__(self, key):
        return self.get(key)

    def __setattr__(self, key, val):
        self[key] = val


class _FakeBaotaLab:
    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.wwwroot = tmp / "www/wwwroot"
        self.vhost = tmp / "www/server/panel/vhost/nginx"
        self.proxy_meta = tmp / "www/server/proxy_project/sites"
        self.backup_root = tmp / "www/backup"
        for d in (self.wwwroot, self.vhost, self.proxy_meta, self.backup_root):
            d.mkdir(parents=True, exist_ok=True)

        self.mysql = _FakeMySQLServer()
        self.main_db = "anqi_main"
        self.main_user = "anqi_main"
        self.main_pwd = "MainSecretPass123!"
        main_conn = self.mysql.create_db(self.main_db, self.main_user, self.main_pwd, allow_write=True)
        main_conn.executescript(
            """
            CREATE TABLE websites (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_time INTEGER DEFAULT 0,
                updated_time INTEGER DEFAULT 0,
                root_path TEXT NOT NULL DEFAULT '',
                name TEXT NOT NULL DEFAULT '',
                mysql TEXT DEFAULT NULL,
                token_secret TEXT NOT NULL DEFAULT '',
                status INTEGER NOT NULL DEFAULT 0,
                parent_id INTEGER NOT NULL DEFAULT 0,
                sync_time INTEGER NOT NULL DEFAULT 0,
                language_icon TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE settings (`key` TEXT PRIMARY KEY, `value` TEXT);
            CREATE TABLE admins (id INTEGER PRIMARY KEY, user_name TEXT, password TEXT, status INTEGER);
            """
        )
        main_conn.execute(
            "INSERT INTO websites(id, root_path, name, mysql, token_secret, status, parent_id) "
            "VALUES(1, ?, 'Default Website', '{}', 'MainTokenSecretXYZ', 1, 0)",
            (str(self.wwwroot / "anqicms"),),
        )
        main_conn.execute(
            "INSERT INTO settings VALUES('system', ?)",
            (json.dumps({"site_name": "Default Primary Site", "base_url": "http://127.0.0.1:8001", "template_name": "default"}),),
        )
        main_conn.execute(
            "INSERT INTO settings VALUES('index', ?)",
            (json.dumps({"seo_title": "Primary Home"}),),
        )
        main_conn.execute("INSERT INTO admins VALUES(1, 'admin', 'hash', 1)")
        main_conn.commit()

        self.inst_dir = self.wwwroot / "anqicms"
        (self.inst_dir / "locales").mkdir(parents=True)
        (self.inst_dir / "template/default").mkdir(parents=True)
        (self.inst_dir / "public/static").mkdir(parents=True)
        (self.inst_dir / "public/static/primary.css").write_text("body{color:#111}", encoding="utf-8")
        bin_path = self.inst_dir / "anqicms"
        bin_path.write_bytes(b"\x7fELF" + b"\x00" * 128)
        if os.name == "posix":
            os.chmod(bin_path, 0o755)
        (self.inst_dir / "config.json").write_text(
            json.dumps(
                {
                    "server": {"port": 8001},
                    "mysql": {
                        "database": self.main_db,
                        "user": self.main_user,
                        "password": self.main_pwd,
                        "host": "127.0.0.1",
                        "port": 3306,
                    },
                }
            ),
            encoding="utf-8",
        )

        # Healthy neighbor site #2 and proxy-less site #3 for repair test.
        self.site_rows = [
            {
                "id": 10,
                "name": "anqicms",
                "path": str(bin_path),
                "status": "1",
                "ps": "anqicms",
                "project_type": "Go",
                "project_config": json.dumps({"project_name": "anqicms", "project_exe": str(bin_path), "port": 8001}),
            }
        ]
        self.domain_rows = []
        self.db_rows = [{"id": 1, "name": self.main_db, "username": self.main_user, "accept": "127.0.0.1", "type": "MySQL", "sid": 0}]
        self.backup_rows = []
        self._seq = 100
        self.restarts = 0
        self.faults = {}
        self.loaded_sites = {}
        self.go_running = True
        self.probe_faults = {}

        self._seed_active_site("www.alpha.cn", ["alpha.cn", "www.alpha.cn"], "alpha_cn", "alpha.cn", "Alpha Home", with_proxy=True)
        self._seed_active_site("www.beta.cn", ["beta.cn", "www.beta.cn"], "beta_cn", "beta.cn", "Beta Home", with_proxy=False)
        self._go_init_websites()

    def _seed_active_site(self, domain, hosts, db_name, dir_name, title, *, with_proxy):
        sdir = self.wwwroot / dir_name
        (sdir / "template/default/index").mkdir(parents=True)
        (sdir / "template/default/index/index.html").write_text("<h1>{{title}}</h1>", encoding="utf-8")
        (sdir / "public/static").mkdir(parents=True)
        (sdir / "public/static/app.css").write_text("/* " + db_name + " */", encoding="utf-8")

        pwd = "SubPwd_" + db_name + "_99"
        sconn = self.mysql.create_db(db_name, db_name, pwd, allow_write=False)
        self.seed_subsite_sql(db_name, domain, title, "default")
        self._seq += 1
        self.db_rows.append({"id": self._seq, "name": db_name, "username": db_name, "accept": "127.0.0.1", "type": "MySQL", "sid": 0})
        mconn = self.mysql.dbs[self.main_db]["conn"]
        mconn.execute(
            "INSERT INTO websites(root_path, name, mysql, token_secret, status, parent_id) VALUES(?, ?, ?, ?, 1, 0)",
            (
                str(sdir),
                domain,
                json.dumps({"database": db_name, "user": db_name, "password": pwd, "host": "127.0.0.1", "port": 3306, "use_default": False}),
                "Tok_" + db_name,
            ),
        )
        mconn.commit()
        if with_proxy:
            self._create_proxy_internal(hosts, "http://127.0.0.1:8001", domain)

    def seed_subsite_sql(self, db_name, base_url_or_domain, seo_title, template="default", *, admins=1, partial=False):
        conn = self.mysql.dbs[db_name]["conn"]
        conn.executescript(
            """
            DROP TABLE IF EXISTS settings;
            DROP TABLE IF EXISTS admins;
            CREATE TABLE settings (`key` TEXT PRIMARY KEY, `value` TEXT);
            """
        )
        if not partial:
            conn.execute("CREATE TABLE admins (id INTEGER PRIMARY KEY, user_name TEXT, password TEXT, status INTEGER)")
            for i in range(admins):
                conn.execute("INSERT INTO admins VALUES(?, ?, 'bcrypt', 1)", (i + 1, f"admin{i+1}"))
        base_url = base_url_or_domain if "://" in base_url_or_domain else "https://" + base_url_or_domain
        conn.execute(
            "INSERT INTO settings VALUES('system', ?)",
            (json.dumps({"site_name": seo_title, "base_url": base_url, "template_name": template}),),
        )
        conn.execute(
            "INSERT INTO settings VALUES('index', ?)",
            (json.dumps({"seo_title": seo_title}),),
        )
        conn.commit()

    def _create_proxy_internal(self, domains, proxy_pass, proxy_host):
        self._seq += 1
        pid = self._seq
        sname = domains[0]
        self.site_rows.append(
            {
                "id": pid,
                "name": sname,
                "path": str(self.wwwroot / sname),
                "status": "1",
                "ps": sname,
                "project_type": "proxy",
                "project_config": "{}",
            }
        )
        for d in domains:
            self._seq += 1
            self.domain_rows.append({"id": self._seq, "pid": pid, "name": d, "port": 80})
        meta_dir = self.proxy_meta / sname
        meta_dir.mkdir(parents=True, exist_ok=True)
        (meta_dir / f"{sname}.json").write_text(
            json.dumps(
                {
                    "site_name": sname,
                    "domain_list": domains,
                    "sub_filter": {"sub_filter_str": []},
                    "proxy_info": [
                        {
                            "proxy_type": "http",
                            "proxy_path": "/",
                            "proxy_pass": proxy_pass,
                            "proxy_host": proxy_host,
                            "sub_filter": {"sub_filter_str": []},
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        self._write_vhost(sname, domains, proxy_pass, proxy_host, enabled=True)
        return pid

    def _write_vhost(self, sname, domains, proxy_pass, proxy_host, *, enabled, ssl=False):
        conf = self.vhost / f"{sname}.conf"
        if not enabled:
            if conf.exists():
                conf.unlink()
            return
        ssl_block = "\n    ssl_certificate /etc/ssl/cert.pem;" if ssl else ""
        conf.write_text(
            f"server {{\n    listen 80;\n    server_name {' '.join(domains)};{ssl_block}\n"
            f"    location ^~ / {{\n        proxy_pass {proxy_pass};\n"
            f"        proxy_set_header Host {proxy_host};\n    }}\n}}\n",
            encoding="utf-8",
        )

    def _go_init_websites(self):
        """Simulate AnqiCMS v3.8.6 InitWebsites() including auto-migration if DB connects!"""
        mconn = self.mysql.dbs[self.main_db]["conn"]
        rows = mconn.execute("SELECT id, root_path, name, mysql, status, parent_id FROM websites ORDER BY id ASC").fetchall()
        loaded = {}
        for sid, root_path, name, raw_mysql, status, parent_id in rows:
            if sid == 1:
                loaded[1] = {"id": 1, "host": "127.0.0.1", "title": "Primary Home", "root": root_path}
                continue
            m = json.loads(raw_mysql)
            try:
                sub = self.mysql.connect(
                    user=m["user"],
                    password=m["password"],
                    database=m["database"],
                    autocommit=True,
                )
            except Exception:
                continue  # InitDB failed (e.g. empty password) -> never auto-migrates!
            try:
                cur = sub.cursor()
                cur.execute("SHOW TABLES")
                tables = {r[0] for r in cur.fetchall()}
                if "settings" not in tables:
                    # Simulate AnqiCMS AutoMigrateDB polluting an empty subsite DB if connected!
                    sub._raw.execute("CREATE TABLE polluted_automigrate (id INTEGER PRIMARY KEY)")
                    sub._raw.commit()
                    continue
                if status != 1:
                    continue
                cur.execute("SELECT `key`, `value` FROM `settings` WHERE `key` IN ('system', 'index')")
                kv = dict(cur.fetchall())
                sys_cfg = json.loads(kv.get("system", "{}"))
                idx_cfg = json.loads(kv.get("index", "{}"))
                sp_host = sys_cfg.get("base_url", "").split("://")[-1].split("/")[0].lower()
                loaded[sid] = {
                    "id": sid,
                    "host": sp_host,
                    "title": idx_cfg.get("seo_title") or sys_cfg.get("site_name") or name,
                    "root": root_path,
                }
            finally:
                sub.close()
        self.loaded_sites = loaded

    def make_public_mod(self):
        lab = self

        class _Query:
            def __init__(self, table):
                self._table = table
                self._fields = None

            def field(self, f):
                self._fields = [x.strip() for x in f.split(",")]
                if self._table == "databases" and "password" in {x.lower() for x in self._fields}:
                    raise AssertionError("Must never query databases.password")
                return self

            def order(self, o):
                return self

            def select(self):
                rows = {
                    "sites": lab.site_rows,
                    "domain": lab.domain_rows,
                    "databases": lab.db_rows,
                    "backup": lab.backup_rows,
                }[self._table]
                if not self._fields:
                    return [dict(r) for r in rows]
                return [{k: r.get(k) for k in self._fields if k in r} for r in rows]

        return SimpleNamespace(
            M=_Query,
            to_dict_obj=lambda d: _DictObj(d),
            dict_obj=_DictObj,
            GetConfigValue=lambda k: str(lab.wwwroot) if k == "sites_path" else None,
            process_exists=lambda name, exe=None: lab.go_running,
        )

    def make_runtime(self):
        lab = self

        class _FakeDatabase:
            def AddDatabase(self, args):
                db_name = args.name.strip()
                if lab.faults.get("fail_add_db") in (True, db_name):
                    lab.faults.pop("fail_add_db", None)
                    raise RuntimeError("transient db fault")
                user = args.db_user.strip()
                pwd = args.password
                assert args.address == "127.0.0.1"
                lab.mysql.create_db(db_name, user, pwd, allow_write=False)
                lab._seq += 1
                lab.db_rows.append(
                    {"id": lab._seq, "name": db_name, "username": user, "accept": "127.0.0.1", "type": "MySQL", "sid": 0}
                )
                return {"status": True, "msg": "添加成功"}

        class _FakeProxy:
            def create(self, args):
                assert isinstance(args.domains, str)
                assert isinstance(args.proxy_pass, str)
                assert isinstance(args.proxy_host, str)
                domains = [d.strip() for d in args.domains.splitlines() if d.strip()]
                if lab.faults.pop("proxy_create_fail", False):
                    return {"status": False, "msg": "模拟创建失败"}
                sdir = lab.wwwroot / domains[0]
                sdir.mkdir(parents=True, exist_ok=True)
                # Real Baota writes default boilerplate stubs and .user.ini into the site folder.
                (sdir / "index.html").write_text("welcome", encoding="utf-8")
                (sdir / "404.html").write_text("404", encoding="utf-8")
                (sdir / ".user.ini").write_text("open_basedir=/tmp", encoding="utf-8")
                lab._create_proxy_internal(domains, args.proxy_pass, args.proxy_host)
                if lab.faults.pop("proxy_lost_ack", False):
                    raise OSError("lost response after proxy create")
                return {"status": True, "msg": "反向代理项目添加成功！"}

            def set_site_stop(self, args):
                # Real Baota comMod calls .strip() on all form parameters!
                sid_str = args.site_id.strip()
                sname = args.site_name.strip()
                status_str = args.site_status.strip()
                pid = int(sid_str)
                enabled = status_str == "1"
                row = next(r for r in lab.site_rows if r["id"] == pid and r["name"] == sname)
                row["status"] = "1" if enabled else "0"
                meta = json.loads((lab.proxy_meta / sname / f"{sname}.json").read_text("utf-8"))
                rule = meta["proxy_info"][0]
                lab._write_vhost(sname, meta["domain_list"], rule["proxy_pass"], rule["proxy_host"], enabled=enabled)
                return {"code": 0, "status": True, "msg": "设置成功！"}

        class _FakeGo:
            def restart_project(self, args):
                assert args.project_name.strip() == "anqicms"
                lab.restarts += 1
                lab._go_init_websites()
                return {"status": True, "msg": "重启成功"}

        return BtRuntime(
            public_mod=self.make_public_mod(),
            pymysql_mod=SimpleNamespace(connect=self.mysql.connect),
            database_cls=_FakeDatabase,
            proxy_cls=_FakeProxy,
            go_cls=_FakeGo,
        )

    def fetch(self, port, host, path, tls):
        h = host.lower()
        if port == 8001:
            mode = self.probe_faults.get(("app", h))
            if mode == "503":
                return 503, {}, b""
            if mode == "fallback":
                return 200, {}, b"<title>Primary Home</title>"
            site = next((s for s in self.loaded_sites.values() if s["host"] == h), self.loaded_sites[1])
            if path == "/":
                return 200, {}, f"<title>{site['title']}</title>".encode("utf-8")
            if "favicon.ico" in path:
                return 400, {}, b""
            fpath = Path(site["root"]) / "public" / path.lstrip("/")
            if fpath.is_file():
                return 200, {}, fpath.read_bytes()
            return 404, {}, b""

        if port in (80, 443):
            mode = self.probe_faults.get(("nginx", h))
            if mode == "redirect":
                return 301, {"Location": "https://external.example.net/"}, b""
            if mode == "fallback":
                return 200, {}, b"<title>Primary Home</title>"
            for conf in self.vhost.glob("*.conf"):
                txt = conf.read_text("utf-8")
                m_srv = re.search(r"server_name\s+([^;]+);", txt)
                m_pass = re.search(r"proxy_pass\s+http://127\.0\.0\.1:(\d+);", txt)
                m_host = re.search(r"proxy_set_header\s+Host\s+([^;]+);", txt)
                if not (m_srv and m_pass and m_host):
                    continue
                names = {x.strip().lower() for x in m_srv.group(1).split()}
                if h in names:
                    if tls and "ssl_certificate" not in txt:
                        raise OSError("TLS not enabled")
                    return self.fetch(int(m_pass.group(1)), m_host.group(1).strip(), path, False)
            return 404, {}, b""
        return 404, {}, b""

    def node(self):
        return PanelNode(
            Ledger(self.tmp / "ledger"),
            runtime=self.make_runtime(),
            wwwroot_dir=str(self.wwwroot),
            allowed_roots=(str(self.wwwroot),),
            backup_roots=(str(self.backup_root),),
            vhost_dir=str(self.vhost),
            proxy_meta_dir=str(self.proxy_meta),
            probe_runtime=lambda port, exe: (self.go_running, "ready" if self.go_running else None, None),
            fetch=self.fetch,
            machine_id="panel-live-test-node",
            poll_interval=0.01,
            probe_retry_interval=0.01,
        )


class LivePanelIntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.lab = _FakeBaotaLab(Path(tmp.name).resolve())
        self.addCleanup(self.lab.mysql.close_all)
        self.node = self.lab.node()

    def call(self, op, **data):
        return plugin._dispatch(op, data, node=self.node)

    def _uid(self):
        return self.call("state")["instances"][0]["id"]

    def _site(self, sid):
        return next(s for s in self.call("state")["instances"][0]["sites"] if s["id"] == sid)

    def test_end_to_end_create_import_guard_and_activate(self):
        state = self.call("state")
        self.assertTrue(state["writable"])
        uid = state["instances"][0]["id"]

        # Preview with 30s inventory cache + collision detection against existing site & vhost.
        p_bad = self.call("plan", uid=uid, items=["alpha.cn", "shanyu.cn"])
        self.assertNotIn("id", p_bad)
        self.assertIn("域名已绑定", p_bad["rows"][0]["errors"])
        self.assertEqual(p_bad["rows"][1]["errors"], [])

        # Editing items within 30s reuses cached inventory without re-scanning.
        with patch.object(self.node, "inventory", side_effect=AssertionError("should use 30s cache")):
            plan = self.call("plan", uid=uid, inventory=p_bad["inventory"], items=["shanyu.cn", "shop.muyun.cn"])
        self.assertIn("id", plan)
        self.assertIn("hash", plan)

        applied = self.call("apply", id=plan["id"], hash=plan["hash"], confirmed=True)
        self.assertEqual(len(applied), 2)
        sid_a, sid_b = applied[0]["id"], applied[1]["id"]

        # Primary DB must keep status=0 and empty password; proxy stopped; stubs removed; .user.ini safe.
        mconn = self.lab.mysql.dbs[self.lab.main_db]["conn"]
        for sid, db_name, folder in ((sid_a, "shanyu_cn", "shanyu.cn"), (sid_b, "shop_muyun_cn", "shop.muyun.cn")):
            row = mconn.execute("SELECT status, mysql FROM websites WHERE id=?", (sid,)).fetchone()
            self.assertEqual(row[0], 0)
            self.assertEqual(json.loads(row[1])["password"], "")
            sdir = self.lab.wwwroot / folder
            self.assertFalse((sdir / "index.html").exists())
            self.assertTrue((sdir / ".user.ini").is_file())
            self.assertEqual(self._site(sid)["stage"], "waiting")

        # Crucial upstream contract: restarting Go before SQL import must NOT auto-migrate empty DBs!
        self.lab._go_init_websites()
        for db_name in ("shanyu_cn", "shop_muyun_cn"):
            tables = self.lab.mysql.dbs[db_name]["conn"].execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
            self.assertEqual(tables, [])

        # Cross-host migration RPCs remain disabled in panel.
        with self.assertRaisesRegex(Denied, "跨机迁移接收通道尚未在面板开放"):
            self.call("pair", uid=uid, ids=[sid_a], code="x")

        # Supply template + static assets (including favicon.ico which AnqiCMS returns 400 for).
        dir_a = self.lab.wwwroot / "shanyu.cn"
        (dir_a / "template/default/index").mkdir(parents=True)
        (dir_a / "template/default/index/index.html").write_text("<h1>A</h1>", encoding="utf-8")
        (dir_a / "public/static").mkdir(parents=True)
        (dir_a / "public/favicon.ico").write_bytes(b"ico")
        (dir_a / "public/static/shanyu.css").write_text("body{color:red}", encoding="utf-8")

        dir_b = self.lab.wwwroot / "shop.muyun.cn"
        (dir_b / "template/custom").mkdir(parents=True)
        (dir_b / "template/custom/index.html").write_text("<h1>B</h1>", encoding="utf-8")
        (dir_b / "public/uploads").mkdir(parents=True)
        (dir_b / "public/uploads/logo.png").write_bytes(b"png-bytes")

        # Partial SQL (missing admins) -> waiting.
        self.lab.seed_subsite_sql("shanyu_cn", "https://www.shanyu.cn", "Shanyu Official", partial=True)
        self.assertEqual(self._site(sid_a)["stage"], "waiting")

        # Address mismatch (bare domain / http) -> mismatch and subsite DB untouched!
        for bad_url in ("https://shanyu.cn", "http://www.shanyu.cn", "https://www.shanyu.cn/sub"):
            self.lab.seed_subsite_sql("shanyu_cn", bad_url, "Shanyu Official")
            before_q = len(self.lab.mysql.dbs["shanyu_cn"]["queries"])
            s = self._site(sid_a)
            self.assertEqual(s["stage"], "mismatch")
            self.assertEqual(s["actual_url"], bad_url)
            self.assertEqual(s["target_url"], "https://www.shanyu.cn")
            with self.assertRaises(Denied):
                act_p = self.call("review_activation", uid=uid, ids=[sid_a])
                self.call("activate", id=act_p["id"], hash=act_p["hash"], ids=[sid_a], confirmed=True)
            # Zero write queries on subsite DB!
            self.assertGreater(len(self.lab.mysql.dbs["shanyu_cn"]["queries"]), before_q)

        # Supply exact matching SQL -> both ready.
        self.lab.seed_subsite_sql("shanyu_cn", "https://www.shanyu.cn", "Shanyu Official")
        self.lab.seed_subsite_sql("shop_muyun_cn", "https://shop.muyun.cn", "Muyun Shop", template="custom")
        self.assertEqual(self._site(sid_a)["stage"], "ready")
        self.assertEqual(self._site(sid_b)["stage"], "ready")

        # Activate both in one batch -> exactly 1 Go restart, proxies enabled, Layer-1 & Layer-2 verified.
        restarts_before = self.lab.restarts
        review = self.call("review_activation", uid=uid, ids=[sid_a, sid_b])
        self.assertTrue(all(r["ready"] for r in review["rows"]))
        res = self.call("activate", id=review["id"], hash=review["hash"], ids=[sid_a, sid_b], confirmed=True)
        self.assertEqual(res, {"enabled": [sid_a, sid_b], "failed": []})
        self.assertEqual(self.lab.restarts, restarts_before + 1)

        # Reservations wiped from Ledger (no leftover subsite passwords at rest in Ledger).
        self.assertEqual(self.node.store.listing("reservation/"), [])
        self.assertFalse(self._site(sid_a)["todo"])
        self.assertEqual(self._site(sid_a)["checks"], ["ok"] * 4)
        self.assertEqual(self._site(sid_b)["checks"], ["ok"] * 4)

        # Secret redaction check across state and ledger export.
        exported = self.call("export", format="json")
        self.assertNotIn(self.lab.main_pwd, exported)
        self.assertNotIn("MainTokenSecretXYZ", exported)
        self.assertNotIn("SELECT ", exported)

    def test_prepare_partial_failure_resume_and_external_collision(self):
        uid = self._uid()
        plan = self.call("plan", uid=uid, items=["one.cn", "two.cn"])

        # Inject transient failure during DB creation of second item, then resume same plan.
        self.lab.faults["fail_add_db"] = "two_cn"
        first = self.call("apply", id=plan["id"], hash=plan["hash"], confirmed=True)
        self.assertIn("id", first[0])
        self.assertIn("error", first[1])

        # Reconstruct fresh node (simulating process restart) and retry same plan.
        self.node = self.lab.node()
        second = self.call("apply", id=plan["id"], hash=plan["hash"], confirmed=True)
        self.assertEqual(first[0], second[0])
        self.assertIn("id", second[1])
        self.assertEqual(self._site(second[1]["id"])["stage"], "waiting")

        # Fail item 0 too, then resume after process restart.
        plan_item0 = self.call("plan", uid=uid, items=["zero.cn"])
        self.lab.faults["fail_add_db"] = "zero_cn"
        res0 = self.call("apply", id=plan_item0["id"], hash=plan_item0["hash"], confirmed=True)
        self.assertIn("error", res0[0])
        self.node = self.lab.node()
        res0_retry = self.call("apply", id=plan_item0["id"], hash=plan_item0["hash"], confirmed=True)
        self.assertIn("id", res0_retry[0])

        # Lost ack on proxy creation also resumes cleanly.
        plan2 = self.call("plan", uid=uid, items=["three.cn"])
        self.lab.faults["proxy_lost_ack"] = True
        res2 = self.call("apply", id=plan2["id"], hash=plan2["hash"], confirmed=True)
        self.assertIn("error", res2[0])
        res2_retry = self.call("apply", id=plan2["id"], hash=plan2["hash"], confirmed=True)
        self.assertIn("id", res2_retry[0])

        # External collision created after plan issued must block apply.
        plan3 = self.call("plan", uid=uid, items=["four.cn"])
        (self.lab.wwwroot / "four.cn").mkdir()
        with self.assertRaisesRegex(Denied, "资源已被占用"):
            self.call("apply", id=plan3["id"], hash=plan3["hash"], confirmed=True)

    def test_activation_partial_failure_and_neighbor_rollback(self):
        uid = self._uid()
        plan = self.call("plan", uid=uid, items=["good.cn", "bad.cn"])
        created = self.call("apply", id=plan["id"], hash=plan["hash"], confirmed=True)
        sid_good, sid_bad = created[0]["id"], created[1]["id"]

        for folder, db, domain, title in (
            ("good.cn", "good_cn", "www.good.cn", "Good Site"),
            ("bad.cn", "bad_cn", "www.bad.cn", "Bad Site"),
        ):
            root = self.lab.wwwroot / folder
            (root / "template/default/index").mkdir(parents=True)
            (root / "template/default/index/index.html").write_text("ok", encoding="utf-8")
            (root / "public/static").mkdir(parents=True)
            (root / "public/static/app.css").write_text("/* " + db + " */", encoding="utf-8")
            self.lab.seed_subsite_sql(db, "https://" + domain, title)

        # Simulate bad.cn falling back to default primary site on Layer-1!
        self.lab.probe_faults[("app", "www.bad.cn")] = "fallback"
        review = self.call("review_activation", uid=uid, ids=[sid_good, sid_bad])
        res = self.call("activate", id=review["id"], hash=review["hash"], ids=[sid_good, sid_bad], confirmed=True)
        self.assertEqual(res, {"enabled": [sid_good], "failed": [sid_bad]})
        self.assertFalse(self._site(sid_good)["todo"])
        self.assertEqual(self._site(sid_bad)["stage"], "failed")

        # Verify failed site reverted to status=0, empty password, and proxy still disabled.
        mconn = self.lab.mysql.dbs[self.lab.main_db]["conn"]
        row = mconn.execute("SELECT status, mysql FROM websites WHERE id=?", (sid_bad,)).fetchone()
        self.assertEqual(row[0], 0)
        self.assertEqual(json.loads(row[1])["password"], "")
        self.assertFalse((self.lab.vhost / "bad.cn.conf").exists())

        # Fix bad.cn, recheck, and retry -> succeeds!
        self.lab.probe_faults.clear()
        self.call("recheck_site", uid=uid, site=sid_bad)
        self.assertEqual(self._site(sid_bad)["stage"], "ready")

        # Simulate neighbor regression during activation -> full rollback!
        review2 = self.call("review_activation", uid=uid, ids=[sid_bad])
        orig_restart = self.node.restart

        def restart_and_break_neighbor(u, job):
            orig_restart(u, job)
            self.lab.probe_faults[("nginx", "www.alpha.cn")] = "fallback"

        with patch.object(self.node, "restart", restart_and_break_neighbor), self.assertRaises(Exception):
            self.call("activate", id=review2["id"], hash=review2["hash"], ids=[sid_bad], confirmed=True)
        row2 = mconn.execute("SELECT status, mysql FROM websites WHERE id=?", (sid_bad,)).fetchone()
        self.assertEqual(row2[0], 0)
        self.assertEqual(json.loads(row2[1])["password"], "")
        self.assertFalse((self.lab.vhost / "bad.cn.conf").exists())

        # Clear neighbor fault and retry -> activates cleanly.
        self.lab.probe_faults.clear()
        review3 = self.call("review_activation", uid=uid, ids=[sid_bad])
        res3 = self.call("activate", id=review3["id"], hash=review3["hash"], ids=[sid_bad], confirmed=True)
        self.assertEqual(res3, {"enabled": [sid_bad], "failed": []})
        self.assertEqual(self._site(sid_bad)["checks"], ["ok"] * 4)

    def test_repair_missing_proxy_and_failure_isolation(self):
        uid = self._uid()
        beta = next(s for s in self.call("state")["instances"][0]["sites"] if s["domain"] == "www.beta.cn")
        self.assertEqual(beta["checks"], ["ok", "ok", "bad", "ok"])

        # If Layer-2 proxy verification fails during repair, newly created proxy must be stopped.
        rplan = self.call("plan", uid=uid, site=beta["id"])
        self.lab.probe_faults[("nginx", "www.beta.cn")] = "redirect"
        with self.assertRaises(Exception):
            self.call("apply", id=rplan["id"], hash=rplan["hash"], confirmed=True)
        self.assertFalse((self.lab.vhost / "www.beta.cn.conf").exists())

        # Clean up fault and repair cleanly.
        self.lab.probe_faults.clear()
        self.lab.site_rows = [r for r in self.lab.site_rows if r["name"] != "www.beta.cn"]
        rplan2 = self.call("plan", uid=uid, site=beta["id"])
        repaired = self.call("apply", id=rplan2["id"], hash=rplan2["hash"], confirmed=True)
        self.assertEqual(len(repaired), 1)
        self.assertTrue(repaired[0]["proxy_id"] > 0)
        beta_after = next(s for s in self.call("state")["instances"][0]["sites"] if s["domain"] == "www.beta.cn")
        self.assertEqual(beta_after["checks"], ["ok"] * 4)

    def test_manual_instance_persistence_and_python37_compatibility(self):
        # Remove Go project registration so auto-discover returns 0 instances; test manual discover persistence.
        self.lab.site_rows = [r for r in self.lab.site_rows if r["project_type"] != "Go"]
        self.assertEqual(self.call("state")["instances"], [])
        discovered = self.call("discover", path=str(self.lab.inst_dir), port=8001)
        self.assertEqual(len(discovered["instances"]), 1)
        # Subsequent state call finds the remembered manual instance without resupplying path.
        self.assertEqual(len(self.call("state")["instances"]), 1)

        # Verify every packaged Python file parses under Python 3.7 AST and avoids 3.8+/3.9+ stdlib helpers.
        pkg_root = Path(__file__).resolve().parents[1] / "anqidock"
        for pyfile in sorted(pkg_root.rglob("*.py")):
            src = pyfile.read_text("utf-8")
            ast.parse(src, filename=str(pyfile), feature_version=(3, 7))
            for forbidden in ("removeprefix", "removesuffix", "is_relative_to"):
                self.assertNotIn(forbidden, src, f"{pyfile} uses Python 3.9+ API {forbidden}")
