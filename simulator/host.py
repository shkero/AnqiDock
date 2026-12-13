"""Single-host persistent rehearsal backend reusing production `PanelService`."""

import json
from pathlib import Path

from anqidock.dockcore import baota_acl
from anqidock.dockcore.domains import normalize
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
    """Lightweight disk-persisted Baota + MySQL double feeding the real `PanelService`."""

    def __init__(self, base_dir, count=26, instances=1, clock=None, anomalies=True):
        self.base = private_dir(base_dir)
        self.wwwroot = private_dir(self.base / "wwwroot")
        self.proxy_meta = private_dir(self.base / "proxy_project")
        self.dbs_dir = private_dir(self.base / "dbs")
        self.meta_file = self.base / "lab_host.json"
        store_kwargs = {"clock": clock} if clock is not None else {}
        self.store = StateStore(self.base / "state", **store_kwargs)

        if self.meta_file.exists():
            self.data = json.loads(self.meta_file.read_text("utf-8"))
        else:
            self.data = {"seq": 40, "sites": [], "domains": [], "databases": [], "instances": {}}
            self._seed(count=count, instances=instances, anomalies=anomalies)
            self._save()
        self.live_ports = {}
        self._refresh_all_go()
        self.service = self._build_service()

    def _save(self):
        self.meta_file.write_text(json.dumps(self.data, ensure_ascii=False, indent=2), "utf-8")

    def db_file(self, db_name):
        return self.dbs_dir / (db_name.lower() + ".json")

    def write_subsite_db(self, db_name, base_url, site_name, template="default", empty=False):
        payload = (
            {"tables": [], "admins": 0, "settings": {}}
            if empty
            else {
                "tables": ["admins", "settings", "archives"],
                "admins": 1,
                "settings": {
                    "system": {"base_url": base_url, "site_name": site_name, "template_name": template},
                    "index": {"seo_title": site_name},
                },
            }
        )
        self.db_file(db_name).write_text(json.dumps(payload, ensure_ascii=False, indent=2), "utf-8")

    def _read_subsite_db(self, db_name):
        p = self.db_file(db_name)
        if not p.is_file():
            return None
        return json.loads(p.read_text("utf-8"))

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
            primary_domain = "primary-" + str(n) + ".example.cn"
            self.write_subsite_db(main_db, "https://" + primary_domain, "Primary-" + str(n))
            websites = [
                {"id": 1, "name": "Default", "root_path": str(anqi_dir), "mysql": "", "status": 1, "parent_id": 0},
            ]
            for j in range(1, count + 1):
                raw_dom = NAMES[j - 1] if (n == 0 and j <= len(NAMES)) else ("site" + str(n * 100 + j) + ".example.com")
                entry = normalize(raw_dom)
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
                self.write_subsite_db(entry["db"], entry["scheme"] + "://" + entry["domain"], "Site-" + entry["domain"])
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
            "ssl_info": {"ssl_status": True},
            "proxy_info": [{"proxy_path": "/", "proxy_pass": proxy_pass, "proxy_host": proxy_host, "proxy_status": True}],
        }), "utf-8")
        return pid

    def _refresh_all_go(self):
        for main_db, info in self.data["instances"].items():
            routes = {}
            for row in info["websites"]:
                if int(row.get("status", 0)) != 1:
                    continue
                db_name = main_db if int(row["id"]) == 1 else json.loads(row["mysql"])["database"]
                sub = self._read_subsite_db(db_name)
                if sub and "settings" in (sub.get("tables") or ()):
                    sys_s = (sub.get("settings") or {}).get("system") or {}
                    burl = str(sys_s.get("base_url") or "")
                    host = burl.split("://", 1)[-1].split("/", 1)[0].lower()
                    if host:
                        routes[host] = str(sys_s.get("site_name") or host)
            self.live_ports[int(info["port"])] = routes

    def _fetch(self, port, host, path="/", tls=False):
        h = host.lower()
        if path == "/__startup":
            return 200, {}, b'{"phase":"ready"}'
        if int(port) in self.live_ports:
            routes = self.live_ports[int(port)]
            default_marker = next(iter(routes.values()), "Primary")
            marker = routes.get(h, default_marker)
            return 200, {}, ("<html>" + marker + "</html>").encode("utf-8")
        for s in self.data["sites"]:
            if s["project_type"] != "proxy":
                continue
            s_doms = [d["name"].lower() for d in self.data["domains"] if d["pid"] == s["id"]]
            if h in s_doms:
                if str(s["status"]) != "1":
                    return 200, {}, b"<html>bt-stop.html</html>"
                meta = json.loads((self.proxy_meta / s["name"] / (s["name"] + ".json")).read_text("utf-8"))
                pinfo = meta["proxy_info"][0]
                u_port = int(pinfo["proxy_pass"].rsplit(":", 1)[1])
                ph = pinfo["proxy_host"].lower()
                eff = h if ph.startswith("$") else ph
                routes = self.live_ports.get(u_port, {})
                default_marker = next(iter(routes.values()), "Primary")
                return 200, {}, ("<html>" + routes.get(eff, default_marker) + "</html>").encode("utf-8")
        return 404, {}, b"not found"

    def _build_service(self):
        lab = self

        class _Pub(object):
            def to_dict_obj(self, d):
                return baota_acl._AttrDict(d)

            def M(self, table):
                src = {"sites": lab.data["sites"], "domain": lab.data["domains"], "databases": lab.data["databases"], "backup": []}[table]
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
                lab.data["databases"].append({
                    "id": lab.data["seq"], "name": name, "username": get.db_user,
                    "password": get["password"], "accept": "127.0.0.1", "ps": get.ps, "type": "MySQL",
                })
                lab.write_subsite_db(name, "", "", empty=True)
                lab._save()
                return {"status": True}

        class _Proxy(object):
            def create(self, get):
                dlist = [x.strip() for x in get.domains.splitlines() if x.strip()]
                lab._add_proxy_record(dlist, get.proxy_pass, get.proxy_host, get.remark)
                lab._save()
                return {"status": True}

            def set_site_stop(self, get):
                st = str(get.get("status/d", 0))
                for s in lab.data["sites"]:
                    if s["name"] == get.site_name:
                        s["status"] = st
                lab._save()
                return {"status": True}

        class _Go(object):
            def stop_project(self, get):
                return {"status": True}

            def start_project(self, get):
                lab._refresh_all_go()
                return {"status": True}

        class _MySQL(object):
            def connect(self, **kw):
                db_name = kw["database"]
                is_main = db_name in lab.data["instances"]
                if not is_main and lab._read_subsite_db(db_name) is None:
                    raise Exception(1049, "Unknown database")

                class _Cur(object):
                    def __init__(self):
                        self.description = None
                        self._rows = []
                        self.lastrowid = 0

                    def execute(self, sql, params=()):
                        up = sql.strip().upper()
                        if not is_main:
                            sub = lab._read_subsite_db(db_name)
                            if up == "SHOW TABLES":
                                self.description = [("Tables",)]
                                self._rows = [(t,) for t in (sub.get("tables") or ())]
                            elif "FROM `ADMINS`" in up:
                                self.description = [("cnt",)]
                                self._rows = [(int(sub.get("admins") or 0),)]
                            elif "FROM `SETTINGS`" in up:
                                self.description = [("key",), ("value",)]
                                self._rows = [(k, json.dumps(v)) for k, v in (sub.get("settings") or {}).items()]
                            return
                        inst_rec = lab.data["instances"][db_name]
                        if up.startswith("SHOW COLUMNS FROM WEBSITES"):
                            self.description = [("Field",)]
                            self._rows = [(c,) for c in ("id", "name", "root_path", "mysql", "token_secret", "status", "parent_id", "created_time", "updated_time")]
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

        rt = baota_acl.BaotaRuntime(
            public_mod=_Pub(),
            pymysql_mod=_MySQL(),
            database_cls=_Db,
            proxy_cls=_Proxy,
            go_cls=_Go,
        )
        return baota_acl.PanelService(
            self.store,
            runtime=rt,
            wwwroot_dir=str(self.wwwroot),
            allowed_roots=(str(self.wwwroot),),
            backup_roots=(),
            proxy_meta_dir=str(self.proxy_meta),
            fetch=self._fetch,
            machine_id="local-simulator",
        )
