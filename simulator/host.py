"""An isolated control plane. Only paths under this host's private scratch tree are touched."""

from contextlib import closing
import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
from urllib.parse import urlsplit

from anqidock.dockcore import probe
from anqidock.dockcore.domains import normalize
from anqidock.dockcore.guard import digest, folder, require
from anqidock.dockcore.ledger import Ledger, private_dir


def _seed_sqlite_site(db_path, domain, template="default", marker="site", blank=False, scheme="https"):
    if db_path.exists():
        db_path.unlink()
    if blank:
        db_path.touch(mode=0o600)
        return
    with closing(sqlite3.connect(str(db_path))) as conn, conn:
        conn.execute("CREATE TABLE site_settings(setting_key TEXT PRIMARY KEY, setting_value TEXT)")
        base_url = scheme + "://" + domain
        for k, v in (("base_url", base_url), ("template_name", template), ("marker", marker)):
            conn.execute("INSERT INTO site_settings VALUES(?,?)", (k, v))


def _inspect_sqlite_site(db_path):
    with closing(sqlite3.connect(str(db_path))) as conn:
        rows = dict(conn.execute("SELECT setting_key, setting_value FROM site_settings").fetchall())
    base_url = rows["base_url"]
    host = urlsplit(base_url).hostname or ""
    return {
        "base_url": base_url,
        "domain": host,
        "template": rows.get("template_name", ""),
        "marker": rows.get("marker", "site"),
        "digest": digest(rows),
    }


def _scan_lab_files(root):
    manifest = {}
    exceptions = []
    total = 0
    for p in sorted(Path(root).rglob("*")):
        if p.is_symlink():
            exceptions.append(p.name)
            continue
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            if rel.startswith(("cache/", "logs/")) or rel == ".user.ini":
                continue
            data = p.read_bytes()
            total += len(data)
            manifest[rel] = hashlib.sha256(data).hexdigest()
    return {"manifest": manifest, "exceptions": exceptions, "excluded": [], "public_excluded_archives": [], "bytes": total}

NAMES = (
    "shanyu.cn",
    "docs.muyun.cn",
    "qinglan.com",
    "yunting.cn",
    "news.yunzhou.cn",
    "shop.luming.cn",
    "songyu.com",
    "help.heyan.cn",
    "baihe.net",
    "mall.zhiyu.cn",
    "blog.nanmu.com",
    "xingye.cn",
    "en.qinglan.com",
    "fenglin.cn",
    "store.haichao.cn",
    "zhuluo.net",
    "go.qiushui.cn",
    "yuexi.cn",
    "lanyu.com",
    "wiki.shenghe.cn",
    "xiaoman.cn",
    "jinse.cn",
    "fenxiang.cn",
    "paper.heyue.com",
    "chunfeng.cn",
    "sunny.org",
)


def proxies(state, hosts):
    return [p for p in state["proxies"].values() if set(p["hosts"]) & set(hosts)]


def matches(p, record, port):
    return (
        sorted(p["hosts"]) == sorted(record["hosts"])
        and p["port"] == port
        and p["host"] == record["domain"]
        and p["enabled"]
        and not p["custom"]
        and p["upstream"] == "127.0.0.1"
        and p["nginx_ok"]
    )


def records(state):
    return [s for i in state["instances"].values() for s in i["records"].values()]


def proxy_for(state, row, port):
    ps = proxies(state, row["hosts"])
    require(len(ps) == 1 and matches(ps[0], row, port), "反代属性或项目归属不唯一")
    return ps[0]


class Host:
    def __init__(self, base, label, clock, instances=1, count=3, target=False, anomalies=False):
        self.store = Ledger(base, clock)
        self.base = self.store.base
        self.volumes = private_dir(self.base / "volumes")
        self.stage = private_dir(self.base / "stage")
        self.faults = {}
        if self.store.get("host") is None:
            state = dict(
                id=secrets.token_hex(16),
                label=label,
                instances={},
                dbs={},
                accounts=[],
                paths={},
                proxies={},
                serial=100 if target else 40,
                free=10**11,
                backups={},
                traffic={},
                writes={},
                problems={},
                panel_open=False,
                whitelist=[],
                route="direct",
                version="fixture/v1",
            )
            for n in range(instances):
                uid = digest([state["id"], n])[:24]
                inst = dict(
                    id=uid,
                    name=("anqi2" if target else "anqi") + ("-" + str(n + 1) if n else ""),
                    port=8001 + n,
                    running=True,
                    version="3.8.6",
                    records={},
                    restarts=[],
                    next=200 if target else 2,
                )
                state["instances"][uid] = inst
                for j in range(count + 1):
                    if j == 0:
                        domain = "primary-" + label + str(n) + ".cn"
                    elif target:
                        domain = "neighbor" + str(n * 100 + j) + ".net"
                    elif not n and count == 3:
                        domain = chr(96 + j) + ".example.com"
                    elif n == 0 and j <= len(NAMES):
                        domain = NAMES[j - 1]
                    else:
                        domain = "site" + str(n * 100 + j) + ".example.com"
                    entry = normalize(domain)
                    self._seed(state, inst, entry, j == 0)
                    if anomalies and not n and j in (1, 2):
                        ps = proxies(state, entry["hosts"])
                        if j == 1:
                            del state["proxies"][str(ps[0]["id"])]
                        else:
                            ps[0]["host"] = "$http_host"
            self.store.put("host", state)
        self.id = self.state()["id"]

    def state(self):
        return self.store.get("host")

    def mutate(self, fn):
        with self.store.tx() as db:
            state = self.store.read(db, "host")
            result = fn(state)
            self.store.save(db, "host", state)
        return result

    def instance(self, uid):
        inst = self.state()["instances"].get(uid)
        require(inst, "所选实例不再可用")
        return inst

    def volume(self, generation):
        require(re.fullmatch("[0-9a-f]{32}", generation), "无效快照代次")
        path = self.volumes / generation
        require(path.resolve() == path and not path.is_symlink() and not path.is_mount(), "代次路径异常")
        return path

    def _seed(self, state, inst, row, primary=False):
        gen = secrets.token_hex(16)
        self.blank(gen, row, fixture=True)
        sid = self.publish(state, inst["id"], row, gen, "fixture", 0, primary, True)
        state["backups"][row["db"]] = dict(status="success", time=self.store.now() - 3600)
        return sid

    def blank(self, gen, row, fixture=False, password=None):
        path = private_dir(self.volume(gen))
        files = path / "files"
        for d in ["template/default", "public/uploads", "public/static", "cache", "logs"]:
            (files / d).mkdir(exist_ok=True, parents=True)
        marker = "site-" + gen
        (files / "template/default/index.html").write_text("<main>{{content}}</main>", encoding="utf-8")
        if fixture:
            (files / "public/uploads/sample.bin").write_bytes(marker.encode())
        (files / "public/static/site.css").write_text(
            "/* " + gen + " */ main{display:block}", encoding="utf-8"
        )
        (files / "robots.txt").write_text("User-agent: *", encoding="utf-8")
        (files / "logs/app.log").write_bytes(b"")
        if not (path / "data.db").exists():
            _seed_sqlite_site(
                path / "data.db",
                row["domain"],
                "default",
                marker,
                blank=not fixture,
                scheme=row["scheme"],
            )

    @staticmethod
    def publish(state, uid, row, gen, owner, parent, primary=False, with_proxy=False):
        inst = state["instances"][uid]
        require(
            row["root"] not in state["paths"]
            and row["db"] not in state["dbs"]
            and row["db"] not in state["accounts"]
            and not proxies(state, row["hosts"])
            and not any(set(row["hosts"]) & set(s["hosts"]) for s in records(state)),
            "发布前资源已被占用",
        )
        sid = 1 if primary else inst["next"]
        if not primary:
            inst["next"] += 1
        record = {k: row[k] for k in ("domain", "scheme", "db", "hosts", "root")}
        record.update(
            id=sid,
            owner=owner,
            parent=parent,
            enabled=True,
            isolated=not (primary or with_proxy or owner == "blank"),
            callbacks=False,
            tasks=False,
            external=False,
            engine="InnoDB",
            cross_db=False,
            special=False,
            ddl=False,
        )
        inst["records"][str(sid)] = record
        state["dbs"][row["db"]] = dict(gen=gen, account=row["db"], registered=True, local=True)
        state["accounts"].append(row["db"])
        state["paths"][row["root"]] = gen
        state["backups"][row["db"]] = dict(status="uncovered")
        state["traffic"][row["db"]] = state["writes"][row["db"]] = 0
        if with_proxy:
            Host.new_proxy(state, record, inst["port"])
        return sid

    @staticmethod
    def remove_proxy(state, pid, *, remove_path):
        require(remove_path == 0 and not state["proxies"][str(pid)]["enabled"], "必须先停转发并保留目录")
        del state["proxies"][str(pid)]

    @staticmethod
    def new_proxy(state, row, port):
        state["serial"] += 1
        pid = state["serial"]
        state["proxies"][str(pid)] = dict(
            id=pid,
            host=row["domain"],
            hosts=row["hosts"],
            port=port,
            enabled=True,
            custom=False,
            nginx_ok=True,
            upstream="127.0.0.1",
        )

    def ensure_proxy(self, uid, row, before):
        port = self.instance(uid)["port"]
        if not proxies(self.state(), row["hosts"]):

            def create(state):
                require(not proxies(state, row["hosts"]), "域名已绑定，拒绝重复创建")
                self.new_proxy(state, row, port)
                if self.faults.get("ambiguous"):
                    self.new_proxy(state, row, port)

            try:
                self.mutate(create)
                if self.faults.pop("lost_ack", False):
                    raise ConnectionError()
            except ConnectionError:
                pass  # Only a unique before/after diff can resolve this ambiguity.
        p = proxy_for(self.state(), row, port)
        require(p["id"] not in before, "不可认领既有反代项目")
        return p["id"]

    def inventory(self):
        state = self.state()
        hosts = [h for p in state["proxies"].values() for h in p["hosts"]]
        hosts.extend(h for site in records(state) for h in site["hosts"])
        return dict(
            hosts=set(hosts),
            db=set(state["dbs"]),
            roots=set(state["paths"]),
            accounts=set(state["accounts"]),
        )

    @staticmethod
    def _reserved(state, inst, row):
        """A disabled project name alone is never a reservation."""
        ref = row.get("reservation")
        if not ref:
            return False
        data = state["dbs"].get(row["db"])
        ps = proxies(state, row["hosts"])
        return (
            ref["uid"] == inst["id"] and ref["id"] == row["id"] and ref["port"] == inst["port"]
            and ref["mapping"] == Host._mapping(row)
            and not row["enabled"] and row["isolated"] and not row["tasks"] and not row["callbacks"]
            and not row["external"] and not row["special"] and row["parent"] == 0
            and data and data["gen"] == ref["gen"] == state["paths"].get(row["root"])
            and data["local"] and data["registered"] and data["account"] == row["db"]
            and state["accounts"].count(row["db"]) == 1
            and sum(s["db"] == row["db"] or s["root"] == row["root"]
                    or bool(set(s["hosts"]) & set(row["hosts"])) for s in records(state)) == 1
            and len(ps) == 1 and ps[0]["id"] == ref["proxy"] and not ps[0]["enabled"]
            and matches(dict(ps[0], enabled=True), row, inst["port"])
        )

    @staticmethod
    def _mapping(row):
        return digest([row[k] for k in ("domain", "scheme", "hosts", "root", "db")])

    def prepared(self, uid, job, index, mapping):
        st = self.state()
        inst = st["instances"][uid]
        for row in inst["records"].values():
            ref = row.get("reservation", {})
            if ref.get("job") == job and ref["index"] == index:
                require(self._reserved(st, inst, row) and ref["mapping"] == self._mapping(mapping),
                        "待导入站点归属已变化")
                return dict(id=row["id"], domain=row["domain"], proxy_id=ref["proxy"])
        return None

    def prepare(self, uid, job, index, mapping):
        # The lab publishes the panel records and disabled websites row in a single
        # transaction. A deterministic private volume survives an interrupted attempt.
        if self.faults.get("prepare") == index:
            raise OSError("offline fixture")
        gen = digest([self.id, uid, job, index])[:32]
        base = private_dir(self.volume(gen))
        root = base / "files"
        if not root.exists():
            root.mkdir(mode=0o700)
        require(root.resolve() == root and root.is_dir() and not root.is_mount()
                and not any(root.iterdir()), "目录已占用")
        db = base / "data.db"
        if not db.exists():
            db.touch(mode=0o600, exist_ok=False)
        require(not db.is_symlink() and db.is_file() and db.stat().st_nlink == 1
                and db.stat().st_size == 0, "数据库已占用")

        def reserve(st):
            inst = st["instances"][uid]
            sid = self.publish(st, uid, mapping, gen, job, 0)
            row = inst["records"][str(sid)]
            row["enabled"] = False
            self.new_proxy(st, row, inst["port"])
            pid = st["serial"]
            st["proxies"][str(pid)]["enabled"] = False
            row["reservation"] = dict(job=job, index=index, id=sid, uid=uid, gen=gen,
                                      mapping=self._mapping(row), port=inst["port"], proxy=pid,
                                      inode=[root.stat().st_dev, root.stat().st_ino])
            require(self._reserved(st, inst, row), "未能验证停用状态")

        self.mutate(reserve)
        if self.faults.pop("lost_ack", False):
            raise ConnectionError()

    def _pending(self, st, inst, row):
        ref = row["reservation"]
        target = row["scheme"] + "://" + row["domain"]
        site = dict(id=row["id"], domain=row["domain"], hosts=row["hosts"], root=row["root"],
                    scheme=row["scheme"], parent=row["parent"], db=row["db"], template="",
                    proxy_id=ref["proxy"], proxy_host=row["domain"], upstream_port=inst["port"],
                    target_url=target, actual_url="", checks=["ok"] * 4, issues=[], protected=True)

        def result(stage, progress, index=None, status="bad"):
            if index is not None:
                site["checks"][index] = status
                site["issues"].append(progress)
            return dict(site, stage=stage, progress=progress)

        if not self._reserved(st, inst, row):
            return result("incomplete", "登记、账号、目录或反代归属已变化，请核对资源。", 0)
        if st["problems"].get(row["db"]):
            return result("incomplete", "无法读取数据库，请检查连接和权限。", 1, "unknown")
        try:
            base = self.volume(ref["gen"])
            root, db = base / "files", base / "data.db"
            if not db.is_file() or db.is_symlink() or db.stat().st_nlink != 1:
                return result("incomplete", "数据库不存在或归属已变化。", 1)
            if (not root.is_dir() or root.is_symlink() or root.is_mount()
                    or [root.stat().st_dev, root.stat().st_ino] != ref["inode"]):
                return result("incomplete", "网站目录缺失或已被替换。", 3)
            files = all((root / sub).is_dir() and not (root / sub).is_symlink()
                        for sub in ("template", "public"))
            if not db.stat().st_size:
                return result("waiting", "已检测到网站文件，数据库还没有业务表。" if files
                              else "文件和 SQL 待导入。")
            info = _inspect_sqlite_site(db)
            site["template"] = info["template"]
            actual = info["base_url"]
            url = urlsplit(actual)
            if url.username is not None or url.query or url.fragment or not url.hostname:
                return result("mismatch", "库内地址含无效字段，请在外部核对。")
            site["actual_url"] = actual
            if actual != target or info["domain"] != row["domain"]:
                return result("mismatch", "地址不一致，已暂停启用。请在外部核对后重新检查。")
            if not files:
                return result("waiting", "已检测到业务表，请检查 template/ 和 public/ 的解压层级。")
            content = _scan_lab_files(root)
            if content["exceptions"]:
                return result("incomplete", "目录含链接或未核实内容，请核对后重试。", 3, "unknown")
            manifest = content["manifest"]
            if "template/" + info["template"] + "/index.html" not in manifest:
                return result("waiting", "未找到启用模板的首页文件，请检查解压层级。")
            if not any(p in manifest for p in ("public/static/site.css", "public/uploads/sample.bin")):
                return result("waiting", "缺少可用于验站的静态资源。")
        except (OSError, ValueError, KeyError, sqlite3.Error):
            return result("incomplete", "无法核实文件或业务表，请在导入完成后重试。", 1, "unknown")
        if ref.get("failed"):
            return result("failed", "验站未通过，反代仍停用。请核对入口和站点内容。")
        return result("ready", "文件、业务表和地址已核对。")

    def verify_isolated(self, uid, sid):
        # Stage an isolated route for this probe only. No persisted exposure.
        stage = self.state()
        inst = stage["instances"][uid]
        row = inst["records"][str(sid)]
        require(self._reserved(stage, inst, row), "预留资源已变化")
        row["enabled"] = True
        stage["proxies"][str(row["reservation"]["proxy"])]["enabled"] = True
        try:
            return self.verify(uid, sid, state=stage)
        except sqlite3.Error:
            raise ValueError("无法读取站点内容") from None

    def commit_activation(self, uid, passed, failed, sample):
        def apply(st):
            inst = st["instances"][uid]
            for sid in passed + failed:
                row = inst["records"][str(sid)]
                require(self._reserved(st, inst, row), "验站期间资源已变化")
                if sid in failed:
                    row["reservation"]["failed"] = True
                    continue
                ref = row.pop("reservation")
                row.update(enabled=True, isolated=False, imported=True)
                st["proxies"][str(ref["proxy"])]["enabled"] = True
            for sid in sample + passed:
                self.verify(uid, sid, state=st)
        self.mutate(apply)

    def recheck(self, uid, sid):
        with self.store.lock(uid):
            def apply(st):
                row = st["instances"][uid]["records"].get(str(sid))
                require(row, "站点不存在")
                if "reservation" in row:
                    row["reservation"].pop("failed", None)
            self.mutate(apply)

    def inspect(self, state, inst, s):
        if "reservation" in s:
            return self._pending(state, inst, s)
        checks, issues = ["ok"] * 4, []

        def issue(index, text, status="bad"):
            checks[index] = status
            issues.append(text)

        data = state["dbs"].get(s["db"])
        problem = state["problems"].get(s["db"])
        template, domain, actual = "", s["domain"], None
        if not inst["running"] or not s["enabled"]:
            issue(0, "站点未启用")
        if problem in ("denied", "timeout"):
            issue(1, "子库读取无权限" if problem == "denied" else "子库读取超时", "unknown")
        elif not data:
            issue(1, "数据库不存在")
        else:
            try:
                actual = _inspect_sqlite_site(self.volume(data["gen"]) / "data.db")
                domain, template = actual["domain"], actual["template"]
                if domain != s["domain"] or not template:
                    issue(1, "子库地址或模板不符")
                if not data["registered"] or not data["local"]:
                    issue(1, "宝塔登记或账号范围异常")
            except Exception:
                issue(1, "子库核对失败", "unknown")
        ps = proxies(state, s["hosts"])
        if not ps:
            issue(2, "缺少反代")
        elif len(ps) != 1 or not matches(ps[0], s, inst["port"]):
            issue(2, "Host 不符" if len(ps) == 1 and ps[0]["host"] != domain else "规则冲突")
        try:
            path = self.volume(state["paths"][s["root"]]) / "files"
            if path.is_symlink() or not all(
                (path / d).is_dir() and not (path / d).is_symlink() for d in ("template", "public")
            ):
                issue(3, "目录结构异常")
            if data and data["gen"] != state["paths"][s["root"]]:
                issue(3, "目录代次不符")
        except KeyError:
            issue(3, "目录缺失")
        except Exception:
            issue(3, "目录核对失败", "unknown")
        related = [x for x in records(state) if x["db"] == s["db"] or x["root"] == s["root"]]
        protected = s["id"] == 1 or len(related) != 1 or "unknown" in checks or s["special"]
        if len(related) != 1 or s["special"]:
            issue(0, "共享或特殊依赖待核对", "unknown")
        return dict(
            id=s["id"],
            domain=domain,
            db=s["db"],
            hosts=s["hosts"],
            root=s["root"],
            parent=s["parent"],
            template=template,
            checks=checks,
            issues=issues,
            protected=protected,
            proxy_id=ps[0]["id"] if len(ps) == 1 else None,
            proxy_host=ps[0]["host"] if len(ps) == 1 else "",
            scheme=s["scheme"],
        )

    def discover(self):
        state = self.state()
        result = []
        for inst in state["instances"].values():
            info = {k: inst[k] for k in ("id", "name", "port", "running", "version")}
            info["sites"] = [
                dict(self.inspect(state, inst, s), backup=state["backups"].get(s["db"]))
                for s in sorted(inst["records"].values(), key=lambda r: r["id"])
            ]
            result.append(info)
        return dict(instances=sorted(result, key=lambda i: i["port"]), evidence=[])

    def resources(self, uid, sid):
        state = self.state()
        inst = state["instances"][uid]
        record = inst["records"][str(sid)]
        data = state["dbs"][record["db"]]
        gen = state["paths"][record["root"]]
        require(data["gen"] == gen and data["registered"] and data["local"], "目录与数据库归属异常")
        base = self.volume(gen)
        root = base / "files"
        require(
            not root.is_symlink()
            and root.is_dir()
            and not root.is_mount()
            and not (base / "data.db").is_symlink()
            and (base / "data.db").is_file()
            and (base / "data.db").stat().st_nlink == 1,
            "站点路径或数据库文件异常",
        )
        site = _inspect_sqlite_site(base / "data.db")
        require(site["domain"] == record["domain"], "子库规范地址已变化")
        files = _scan_lab_files(root)
        asset = (
            "public/uploads/sample.bin"
            if "public/uploads/sample.bin" in files["manifest"]
            else "public/static/site.css"
        )
        return dict(
            gen=gen,
            account=data["account"],
            db_hash=site["digest"],
            files_hash=digest(files["manifest"]),
            template=site["template"],
            excluded=files["excluded"],
            exceptions=files["exceptions"],
            public_archives=files["public_excluded_archives"],
            size=files["bytes"] + (base / "data.db").stat().st_size,
            asset=files["manifest"][asset],
            asset_path=asset,
            marker_hash=digest(site["marker"]),
            inode=[root.stat().st_dev, root.stat().st_ino],
        )

    def verify(self, uid, sid, expected=None, candidate=None, *, state=None):
        if state is None:
            state = self.state()
        inst = state["instances"][uid]
        row = inst["records"][str(sid)]
        require(inst["running"] and row["enabled"], "站点尚未就绪")
        p = proxy_for(state, row, inst["port"])
        obs = self.resources(uid, sid)
        data_path = self.volume(candidate or obs["gen"])
        site = _inspect_sqlite_site(data_path / "data.db")
        if candidate:
            manifest = _scan_lab_files(data_path / "files")["manifest"]
            obs.update(
                db_hash=site["digest"],
                files_hash=digest(manifest),
                marker_hash=digest(site["marker"]),
                template=site["template"],
                asset=manifest[obs["asset_path"]],
            )
        if expected:
            require(
                all(
                    obs[k] == expected[k]
                    for k in ("db_hash", "files_hash", "asset", "marker_hash", "template")
                ),
                "目标内容与快照不符",
            )
        require(site["domain"] == row["domain"] and not state["problems"].get(row["db"]), "目标库回读失败")
        mode = self.faults.get("probe", {}).get(sid)

        def fetch(port, host, path, tls):
            if mode == "503":
                return 503, {}, b""
            if mode == "redirect":
                return 301, {"Location": "https://source.example.net/"}, b""
            if mode == "fallback":
                return 200, {}, b"default site"
            if host not in p["hosts"] or port not in (80, 443, p["port"]):
                return 404, {}, b""
            if path == "/":
                return 200, {}, ("<main>" + site["marker"] + "</main>").encode()
            if path == obs["asset_path"][6:]:
                return 200, {}, (data_path / "files" / obs["asset_path"]).read_bytes()
            return 404, {}, b""

        probe.verify(
            inst["port"],
            row["hosts"],
            row["domain"],
            site["marker"].encode(),
            obs["asset_path"][6:],
            obs["asset"],
            fetch=fetch,
            require_https=row["scheme"] == "https",
        )
        return digest([self.id, uid, sid, obs["db_hash"], obs["files_hash"], p["id"]])

    def sample_neighbors(self, uid, excluded, required=False):
        """Select a known-good neighbor before any change; never switch samples after a failure."""
        state = self.state()
        inst = state["instances"][uid]
        others = sorted(
            r["id"] for r in inst["records"].values() if r["id"] not in excluded and r["id"] != 1 and r["enabled"]
        )
        healthy = [
            sid
            for sid in others
            if self.inspect(state, inst, inst["records"][str(sid)])["checks"] == ["ok"] * 4
        ]
        require(healthy or (not others and not required), "没有可用于验收的健康既有邻站")
        sample = [1] + healthy[:1]
        self.neighbors(uid, sample)
        return sample

    def neighbors(self, uid, sample):
        inst = self.instance(uid)
        for sid in sample:
            require(str(sid) in inst["records"], "预检选定的邻站不再存在")
            self.verify(uid, sid)
        return True

    def restart(self, uid, key):
        def apply(state):
            inst = state["instances"][uid]
            if key not in inst["restarts"]:
                inst["restarts"].append(key)

        self.mutate(apply)

    def remove_files(self, ref):
        root = ref["root"]
        require(root == "/www/wwwroot/" + folder(root.split("/")[-1]), "危险目录")
        meta = ref["resources"]
        base = self.volume(meta["gen"])
        path = base / "files"
        require(not path.is_symlink() and not path.is_mount(), "拒绝链接或挂载点")
        if path.exists():
            require(meta["inode"] == [path.stat().st_dev, path.stat().st_ino], "目录身份已变化")
            report = _scan_lab_files(path)
            require(
                not report["exceptions"]
                and digest(report["manifest"]) == meta["files_hash"]
                and report["excluded"] == meta["excluded"],
                "目录有未处置例外或内容发生变化",
            )
            # No user string is used as a physical deletion path.
            shutil.rmtree(path)
