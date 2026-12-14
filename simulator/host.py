"""Canonical single-host Baota + MySQL in-memory/persistent Fake for rehearsal & tests."""

import json
from pathlib import Path

from anqidock.dockcore import baota_acl, importer, reconcile
from anqidock.dockcore.state import StateStore, private_dir

NAMES = (
    "shanyu.cn", "docs.muyun.cn", "qinglan.com", "yunting.cn", "news.yunzhou.cn",
    "shop.luming.cn", "songyu.com", "help.heyan.cn", "baihe.net", "mall.zhiyu.cn",
    "blog.nanmu.com", "xingye.cn", "en.qinglan.com", "fenglin.cn", "store.haichao.cn",
    "zhuluo.net", "go.qiushui.cn", "yuexi.cn", "lanyu.com", "wiki.shenghe.cn",
    "xiaoman.cn", "jinse.cn", "fenxiang.cn", "paper.heyue.com", "chunfeng.cn",
    "sunny.org",
)


class LabHost(object):
    """Canonical Baota + MySQL fake driving `PanelService` across rehearsal & tests."""

    def __init__(
        self,
        base_dir,
        count=26,
        instances=1,
        clock=None,
        anomalies=True,
        persist=False,
        use_bt10_stop=False,
        _raw_init=False,
    ):
        self.base = private_dir(base_dir)
        self.wwwroot = private_dir(self.base / "wwwroot")
        self.proxy_meta = private_dir(self.base / "proxy_project")
        self.meta_file = self.base / "lab_host.json"
        self.persist = bool(persist)
        self.use_bt10_stop = bool(use_bt10_stop)
        store_kwargs = {"clock": clock} if clock is not None else {}
        self.store = StateStore(self.base / "state", **store_kwargs)

        self.restarts = 0
        self.fault = None
        self.startup_status = 200
        if _raw_init:
            self.data = {"seq": 40, "sites": [], "domains": [], "databases": [], "instances": {}, "subsites": {}}
            self.service = None
            return

        if self.persist and self.meta_file.exists():
            self.data = json.loads(self.meta_file.read_text("utf-8"))
        else:
            self.data = {"seq": 40, "sites": [], "domains": [], "databases": [], "instances": {}, "subsites": {}}
            self._seed(count=count, instances=instances, anomalies=anomalies)
            self._save()
        self.service = self._build_service()

    @classmethod
    def from_fixture(cls, base_dir, fixture):
        host = cls(base_dir, count=0, anomalies=False, persist=False, _raw_init=True)
        anqi_dir = host.wwwroot / "anqicms"
        (anqi_dir / "template/default").mkdir(parents=True)
        (anqi_dir / "public").mkdir(parents=True)
        (anqi_dir / "locales").mkdir(parents=True)
        anqi = fixture["anqicms"]
        (anqi_dir / "config.json").write_text(json.dumps(anqi["config_json"]), "utf-8")

        root_map = {"/www/wwwroot/anqicms": str(anqi_dir)}
        for dom, tpl in (("alpha.example.cn", "corp"), ("beta.example.cn", "default")):
            sdir = host.wwwroot / dom
            (sdir / "template" / tpl).mkdir(parents=True)
            (sdir / "template" / tpl / "index.html").write_text("<html></html>", "utf-8")
            (sdir / "public").mkdir(parents=True)
            root_map["/www/wwwroot/" + dom] = str(sdir)

        for sname, pjson in fixture["proxy_project_json"].items():
            pdir = host.proxy_meta / sname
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

        websites = []
        passwords = {anqi["config_json"]["mysql"]["database"]: anqi["config_json"]["mysql"]["password"]}
        for w in anqi["websites"]:
            row = dict(w)
            row["root_path"] = root_map.get(row["root_path"], row["root_path"])
            if row.get("mysql"):
                cfg = json.loads(row["mysql"])
                passwords[cfg["database"]] = cfg["password"]
            websites.append(row)

        subsites = {}
        for db_name, sub in anqi["subsites"].items():
            subsites[db_name] = {
                "password": passwords.get(db_name, ""),
                "tables": list(sub.get("tables") or []),
                "admins": int(sub.get("admin_count", sub.get("admins", 0))),
                "settings": dict(sub.get("settings") or {}),
            }

        main_db = anqi["config_json"]["mysql"]["database"]
        port = int(anqi["config_json"]["server"]["port"])
        host.startup_status = int(fixture["meta"]["capabilities"].get("startup_endpoint_status", 404))
        host.data = {
            "seq": 1000,
            "sites": tables["sites"],
            "domains": tables["domain"],
            "databases": tables["databases"],
            "instances": {main_db: {"port": port, "go_name": "anqicms_go", "websites": websites}},
            "subsites": subsites,
        }
        host.service = host._build_service(machine_id="fixture-node")
        return host

    @property
    def websites(self):
        return next(iter(self.data["instances"].values()))["websites"]

    def _save(self):
        if self.persist:
            self.meta_file.write_text(json.dumps(self.data, ensure_ascii=False, indent=2), "utf-8")

    def seed_operator_import(self, dir_name, db_name, base_url, site_name, tpl="default"):
        sdir = self.wwwroot / dir_name
        (sdir / "template" / tpl).mkdir(parents=True, exist_ok=True)
        (sdir / "template" / tpl / "index.html").write_text("<html>" + site_name + "</html>", "utf-8")
        (sdir / "public/static").mkdir(parents=True, exist_ok=True)
        (sdir / "public/static/app.css").write_text("body{}", "utf-8")
        pw = self.data["subsites"].get(db_name, {}).get("password", "")
        self.data["subsites"][db_name] = {
            "password": pw,
            "tables": ["admins", "settings", "archives"],
            "admins": 1,
            "settings": {
                "system": {"base_url": base_url, "site_name": site_name, "template_name": tpl},
                "index": {"seo_title": site_name},
            },
        }
        self._save()

    def _seed(self, count, instances, anomalies):
        for n in range(instances):
            port = 8001 + n
            go_name = "anqi" + ("-" + str(n + 1) if n else "")
            anqi_dir = self.wwwroot / go_name
            (anqi_dir / "template/default").mkdir(parents=True, exist_ok=True)
            (anqi_dir / "public/static").mkdir(parents=True, exist_ok=True)
            (anqi_dir / "locales").mkdir(parents=True, exist_ok=True)
            main_db = "anqi_main" + ("_" + str(n + 1) if n else "")
            (anqi_dir / "config.json").write_text(
                json.dumps({
                    "server": {"port": port},
                    "mysql": {"database": main_db, "host": "127.0.0.1", "port": 3306, "user": main_db, "password": "pw_" + main_db},
                }),
                "utf-8",
            )
            self.data["seq"] += 1
            go_id = self.data["seq"]
            self.data["sites"].append({
                "id": go_id, "name": go_name, "path": str(anqi_dir), "status": "1", "ps": go_name,
                "project_type": "Go",
                "project_config": json.dumps({"project_name": go_name, "project_path": str(anqi_dir), "port": port}),
            })
            self.data["databases"].append({
                "id": go_id, "name": main_db, "username": main_db, "password": "pw_" + main_db,
                "accept": "127.0.0.1", "ps": "main", "type": "MySQL",
            })
            self.data["subsites"][main_db] = {
                "password": "pw_" + main_db,
                "tables": ["admins", "settings", "websites"],
                "admins": 1,
                "settings": {"system": {"base_url": "https://primary-" + str(n) + ".example.cn", "site_name": "Primary-" + str(n), "template_name": "default"}},
            }
            websites = [
                {"id": 1, "name": "Default", "root_path": str(anqi_dir), "mysql": "", "status": 1, "parent_id": 0},
            ]
            for j in range(1, count + 1):
                raw_dom = NAMES[j - 1] if (n == 0 and j <= len(NAMES)) else ("site" + str(n * 100 + j) + ".example.com")
                entry = reconcile.normalize(raw_dom)
                sdir = self.wwwroot / entry["dir"]
                (sdir / "template/default").mkdir(parents=True, exist_ok=True)
                (sdir / "template/default/index.html").write_text("<main>" + entry["domain"] + "</main>", "utf-8")
                (sdir / "public/static").mkdir(parents=True, exist_ok=True)
                (sdir / "public/static/site.css").write_text("main{display:block}", "utf-8")

                self.data["seq"] += 1
                db_id = self.data["seq"]
                pw = "pw_" + entry["db"]
                self.data["databases"].append({
                    "id": db_id, "name": entry["db"], "username": entry["db"], "password": pw,
                    "accept": "127.0.0.1", "ps": entry["remark"], "type": "MySQL",
                })
                self.data["subsites"][entry["db"]] = {
                    "password": pw,
                    "tables": ["admins", "settings", "archives"],
                    "admins": 1,
                    "settings": {"system": {"base_url": entry["scheme"] + "://" + entry["domain"], "site_name": "Site-" + entry["domain"], "template_name": "default"}},
                }
                websites.append({
                    "id": j + 1,
                    "name": entry["domain"],
                    "root_path": str(sdir),
                    "mysql": json.dumps({"database": entry["db"], "user": entry["db"], "password": pw, "host": "127.0.0.1", "port": 3306, "use_default": False}),
                    "status": 1,
                    "parent_id": 0,
                })
                if anomalies and n == 0 and j == 1:
                    continue
                proxy_host = "$http_host" if (anomalies and n == 0 and j == 2) else entry["domain"]
                self._add_proxy_record(entry["hosts"], "http://127.0.0.1:" + str(port), proxy_host, entry["remark"])
            self.data["instances"][main_db] = {"port": port, "go_name": go_name, "websites": websites}

    def _add_proxy_record(self, dlist, proxy_pass, proxy_host, remark):
        self.data["seq"] += 1
        pid = self.data["seq"]
        sname = dlist[0]
        sdir = self.wwwroot / sname
        (sdir / "proxy_cache_dir").mkdir(parents=True, exist_ok=True)
        (sdir / "index.html").write_text("baota default", "utf-8")
        self.data["sites"].append({
            "id": pid, "name": sname, "path": str(sdir), "status": "1",
            "ps": remark, "project_type": "proxy", "project_config": "{}",
        })
        for idx, d in enumerate(dlist):
            self.data["domains"].append({"id": pid * 100 + idx, "pid": pid, "name": d, "port": 80})
        pdir = self.proxy_meta / sname
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / (sname + ".json")).write_text(json.dumps({
            "site_name": sname,
            "domain_list": dlist,
            "proxy_info": [{"proxy_path": "/", "proxy_pass": proxy_pass, "proxy_host": proxy_host, "proxy_status": True}],
        }), "utf-8")
        return pid

    def _fetch(self, port, host, path="/", tls=False):
        if path == "/__startup":
            if self.fault == "startup_failed":
                return 200, {}, b'{"phase":"failed"}'
            if self.startup_status == 404:
                return 404, {}, b"404 page not found"
            return 200, {}, b'{"phase":"ready"}'
        return 200, {}, b"ok"

    def _build_service(self, machine_id="local-simulator"):
        lab = self

        class _Pub(object):
            def to_dict_obj(self, d):
                return baota_acl._AttrDict(d)

            def M(self, table):
                src = {"sites": lab.data["sites"], "domain": lab.data["domains"], "databases": lab.data["databases"]}.get(table, [])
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
                lab.data["seq"] += 1
                name = get["name"].strip().lower()
                pw = get["password"]
                lab.data["databases"].append({
                    "id": lab.data["seq"], "name": name, "username": get.db_user,
                    "password": pw, "accept": "127.0.0.1", "ps": get.ps, "type": "MySQL",
                })
                lab.data["subsites"][name] = {"password": pw, "tables": [], "admins": 0, "settings": {}}
                lab._save()
                if lab.fault == "crash_after_db":
                    lab.fault = None
                    raise OSError("lost_db_ack")
                return {"status": True}

            def DeleteDatabase(self, get):
                db_id = int(get.id)
                db_name = str(get.name or "").strip().lower()
                found = [
                    d for d in lab.data["databases"]
                    if int(d.get("id", -1)) == db_id and str(d.get("name") or "").strip().lower() == db_name
                ]
                if not found:
                    return {"status": False, "msg": "数据库不存在"}
                lab.data["databases"][:] = [d for d in lab.data["databases"] if int(d.get("id", -1)) != db_id]
                lab.data["subsites"].pop(db_name, None)
                lab._save()
                return {"status": True, "msg": "DEL_SUCCESS"}

        def _delete_lab_proxy(proxy_id, site_name, remove_dir=False):
            pid = int(proxy_id)
            row = next((s for s in lab.data["sites"] if int(s.get("id", -1)) == pid), None)
            if row is None:
                return {"status": False, "msg": "指定站点不存在"}
            lab.data["sites"][:] = [s for s in lab.data["sites"] if int(s.get("id", -1)) != pid]
            lab.data["domains"][:] = [d for d in lab.data["domains"] if int(d.get("pid", -1)) != pid]
            meta_dir = lab.proxy_meta / str(site_name)
            if meta_dir.exists():
                importer._rmtree_safe(meta_dir)
            if remove_dir:
                target = lab.wwwroot / str(site_name)
                if target.exists():
                    importer._rmtree_safe(target)
            lab._save()
            return {"status": True, "msg": "DEL_SUCCESS"}

        class _ProxyBase(object):
            def create(self, get):
                dlist = [x.strip() for x in get.domains.splitlines() if x.strip()]
                lab._add_proxy_record(dlist, get.proxy_pass, get.proxy_host, get.remark)
                lab._save()
                if lab.fault == "crash_after_proxy":
                    lab.fault = None
                    raise OSError("crash_after_proxy")
                return {"status": True}

        class _Proxy10(_ProxyBase):
            def DeleteSite(self, get):
                # Mirror Baota 10.0.2 DeleteSite returning None due to its trailing `dp` NameError.
                _delete_lab_proxy(get.id, get.webname, remove_dir=(str(get.get("path") or "0") == "1"))
                return None

        class _Proxy13(_ProxyBase):
            def set_site_stop(self, get):
                st = str(get.get("status/d", 0))
                for s in lab.data["sites"]:
                    if s["name"] == get.site_name:
                        s["status"] = st
                lab._save()
                return {"status": True}

            def delete(self, get):
                return _delete_lab_proxy(
                    get.id,
                    get.site_name,
                    remove_dir=(int(get.get("remove_path/d", 0)) == 1),
                )

        class _PanelSite10(object):
            def SiteStop(self, get):
                for s in lab.data["sites"]:
                    if str(s["id"]) == str(get.id):
                        s["status"] = "0"
                lab._save()
                return {"status": True}

            def SiteStart(self, get):
                for s in lab.data["sites"]:
                    if str(s["id"]) == str(get.id):
                        s["status"] = "1"
                lab._save()
                return {"status": True}

            def DeleteSite(self, get):
                return _delete_lab_proxy(get.id, get.webname, remove_dir=(str(get.get("path") or "0") == "1"))

        class _Go(object):
            def stop_project(self, get):
                return {"status": True}

            def start_project(self, get):
                lab.restarts += 1
                if lab.fault == "fail_restart":
                    lab.fault = "startup_failed"
                return {"status": True}

        def _is_registered_subsite(name):
            low = str(name or "").strip().lower()
            for inst in lab.data["instances"].values():
                for w in inst.get("websites") or []:
                    raw_m = w.get("mysql")
                    if isinstance(raw_m, str) and raw_m.strip():
                        try:
                            cfg = json.loads(raw_m)
                        except ValueError:
                            cfg = {}
                        if str((cfg or {}).get("database") or "").strip().lower() == low:
                            return True
            return False

        class _MySQL(object):
            def connect(self, **kw):
                db_name = kw["database"]
                is_main = db_name in lab.data["instances"]
                if not is_main:
                    sub = lab.data["subsites"].get(db_name)
                    if sub is None:
                        raise Exception(1049, "Unknown database")
                    if sub.get("password") and kw.get("password") != sub["password"]:
                        raise Exception(1045, "Access denied")

                class _Cur(object):
                    def __init__(self):
                        self.description = None
                        self._rows = []
                        self.lastrowid = 0

                    def execute(self, sql, params=()):
                        up = sql.strip().upper()
                        if not is_main:
                            sub = lab.data["subsites"][db_name]
                            if up.startswith(("SELECT ", "SHOW ")):
                                if up == "SHOW FULL TABLES":
                                    self.description = [("Tables",), ("Table_type",)]
                                    self._rows = [(t, "BASE TABLE") for t in (sub.get("tables") or ())]
                                elif up == "SHOW TABLES":
                                    self.description = [("Tables",)]
                                    self._rows = [(t,) for t in (sub.get("tables") or ())]
                                elif "FROM `ADMINS`" in up:
                                    self.description = [("cnt",)]
                                    self._rows = [(int(sub.get("admins") or 0),)]
                                elif "FROM `SETTINGS`" in up:
                                    self.description = [("key",), ("value",)]
                                    self._rows = [(k, json.dumps(v)) for k, v in (sub.get("settings") or {}).items()]
                                return

                            assert not _is_registered_subsite(db_name), "Subsite DB write forbidden: " + sql
                            if up.startswith("SET FOREIGN_KEY_CHECKS"):
                                return
                            if up.startswith(("DROP TABLE ", "DROP VIEW ")):
                                tbl_raw = sql.split("EXISTS", 1)[-1].strip().strip("`")
                                tbl_clean = tbl_raw.replace("``", "`")
                                cur_tbls = [t for t in (sub.get("tables") or ()) if t.lower() != tbl_clean.lower()]
                                sub["tables"] = cur_tbls
                                if not cur_tbls:
                                    sub["admins"] = 0
                                    sub["settings"] = {}
                                lab._save()
                                return
                            if up.startswith("UPDATE `SETTINGS`") and params:
                                sub.setdefault("settings", {})["system"] = json.loads(params[0])
                                lab._save()
                                return
                            raise AssertionError("Subsite DB write forbidden: " + sql)

                        inst_rec = lab.data["instances"][db_name]
                        if up.startswith("SHOW COLUMNS FROM WEBSITES"):
                            self.description = [("Field",)]
                            self._rows = [(c,) for c in ("id", "name", "root_path", "mysql", "token_secret", "status", "parent_id", "created_time", "updated_time")]
                        elif up.startswith("SELECT ID FROM WEBSITES WHERE ID ="):
                            self.description = [("id",)]
                            self._rows = [(r["id"],) for r in inst_rec["websites"] if r["id"] == params[0]]
                        elif up.startswith("SELECT ") and "FROM WEBSITES" in up:
                            self.description = [("id",), ("name",), ("root_path",), ("mysql",), ("status",), ("parent_id",)]
                            self._rows = [dict(r) for r in inst_rec["websites"]]
                        elif up.startswith("INSERT INTO WEBSITES"):
                            lab.data["seq"] += 1
                            cols = [c.strip(" `") for c in sql.split("(", 1)[1].split(")", 1)[0].split(",")]
                            rec = dict(zip(cols, params))
                            rec["id"] = lab.data["seq"]
                            inst_rec["websites"].append(rec)
                            self.lastrowid = rec["id"]
                            lab._save()
                        elif up.startswith("DELETE FROM WEBSITES"):
                            wid = int(params[0])
                            inst_rec["websites"][:] = [r for r in inst_rec["websites"] if int(r["id"]) != wid]
                            lab._save()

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

        class _LabRuntime(baota_acl.BaotaRuntime):
            def import_subsite_sql(self, sub_mysql, sql_path, temp_dir, timeout=120):
                db_name = str(sub_mysql.get("database") or "").strip()
                sub = lab.data["subsites"].get(db_name)
                if sub is None:
                    raise reconcile.Denied("目标数据库不存在")
                if sub.get("password") and sub_mysql.get("password") != sub["password"]:
                    raise reconcile.Denied("数据库密码认证失败")
                if lab.fault == "fail_sql_import":
                    lab.fault = None
                    sub["tables"] = ["partial_dirty_table"]
                    lab._save()
                    raise baota_acl.SqlImportInterrupted("模拟导库中途失败")
                info = importer.inspect_sql_file(sql_path, db_name)
                sys_cfg = dict(info.get("raw_system") or {
                    "base_url": info.get("source_url") or "",
                    "template_name": info.get("active_template") or "default",
                })
                sub["tables"] = list(info["tables"])
                sub["admins"] = 1
                sub["settings"] = {"system": sys_cfg}
                lab._save()

        rt = _LabRuntime(
            public_mod=_Pub(),
            pymysql_mod=_MySQL(),
            database_cls=_Db,
            proxy_cls=_Proxy10 if self.use_bt10_stop else _Proxy13,
            go_cls=_Go,
            site_cls=_PanelSite10 if self.use_bt10_stop else None,
        )
        return baota_acl.PanelService(
            self.store,
            runtime=rt,
            wwwroot_dir=str(self.wwwroot),
            allowed_roots=(str(self.wwwroot),),
            proxy_meta_dir=str(self.proxy_meta),
            fetch=self._fetch,
            machine_id=machine_id,
            poll_interval=0.05,
        )
