"""Bilateral plan approval and restart-safe migration orchestration."""

import re
import secrets
import shutil
from contextlib import contextmanager

from . import channel, probe, snapshot, transfer
from .guard import Denied, digest, identifier, require
from .ledger import private_dir
from .pairing import Gate
from .planning import build, check_fresh, plan_hash, read_source, WRITERS

PENDING = "PENDING_CUTOVER"
FINAL = {"ARCHIVED", "DONE"}


def failure_message(exc, mapping):
    """Allowlist failure classes and probe coordinates. Never report nested exception text."""
    if isinstance(exc, Denied):
        return str(exc)
    if isinstance(exc, probe.ProbeError):
        reasons = {
            probe.ProbeNotReadyError: "仍在初始化",
            probe.ProbeRedirectError: "拒绝跟随重定向",
            probe.ProbeContentError: "正文特征不符，可能回落至其他站点",
            probe.ProbeAssetError: "静态资源摘要不符",
            probe.ProbeTransportError: "回环连接失败",
        }
        host = exc.host if exc.host in mapping["hosts"] else "主站或邻站"
        port = str(exc.port) if type(exc.port) is int else "?"
        status = " · HTTP " + str(exc.status) if type(exc.status) is int else ""
        return f"{host} (:{port}){status} · " + reasons.get(type(exc), "回环校验失败")
    if isinstance(exc, transfer.TransferError):
        return "文件清单、分块完整性或安全边界校验失败"
    if isinstance(exc, snapshot.SnapshotError):
        return "数据库快照结构、行数或摘要校验失败"
    if isinstance(exc, OSError):
        return "读写或连接中断，请检查权限、网络与剩余空间"
    return "步骤中断或证据不符，请核对后续跑"


def find(job, sid):
    row = next((r for r in job["rows"] if r["id"] == sid), None)
    require(row is not None, "站点不属于本批次")
    return row


class Migration:
    def __init__(self, source, target):
        self.src, self.dst = source, target
        self.store = source.store
        self.gate = Gate(target.store, target.id)
        self.interrupt = None
        self.chunk_size = 256 * 1024
        self.transport = lambda session: session.receive

    def save(self, j):
        j["closed"] = all(r["phase"] in FINAL for r in j["rows"])
        self.store.put("job/" + j["id"], j)
        self.dst.store.put("job/" + j["id"], j)

    def job(self, key, token=...):
        j = self.store.get("job/" + key)
        require(j and j["source"] == self.src.id and j["target"] == self.dst.id, "任务或主机指纹不匹配")
        require(token is ... or j["hash"] == token, "计划版本已失效，请刷新")
        require(plan_hash(j) == j["hash"], "计划内容与核准指纹不符")
        return j

    @contextmanager
    def locked(self, j):
        with self.store.lock(j["uid"]), self.dst.store.lock(j["dest"]):
            yield self.job(j["id"], j["hash"])

    def available(self, uid, ids):
        for other in self.store.listing("job/"):
            if other["uid"] == uid:
                require(
                    not any(r["id"] in ids and r["phase"] not in FINAL for r in other["rows"]),
                    "分站已有活动迁移任务",
                )

    def receive(self, uid, sites, quota):
        self.dst.instance(uid)
        return self.gate.issue(uid, sites, quota)

    def _authorize(self, j, code, key=None, consent=False):
        state = self.dst.state()
        if state["route"] != "direct":
            self.gate.api.authorize(
                j["id"],
                dict(
                    reason=state["route"],
                    version=state["version"],
                    verified=state["route"] == "version_route_blocked",
                ),
                consent,
                state["panel_open"],
                self.src.id in state["whitelist"],
                key,
            )
            j["channel"] = "signed"
        else:
            j["channel"] = "direct"
            self.gate.api.clear(j["id"])
            require(not key, "直连模式无需面板密钥")
        try:
            return self.gate.consume(code, j["id"], self.src.id, j["uid"], j["ids"], j.get("peak", 0))
        except Exception:
            self.gate.api.clear(j["id"])
            raise

    def pair(self, uid, ids, code, stopped=False, key=None, consent=False):
        require(
            type(ids) is list and ids and all(type(i) is int and i > 1 for i in ids),
            "默认主站或无效站点不能迁出",
        )
        self.src.instance(uid)
        with self.store.lock(uid):
            self.available(uid, ids)
            j = dict(
                id=secrets.token_hex(12),
                source=self.src.id,
                target=self.dst.id,
                uid=uid,
                ids=list(ids),
                names={},
                revision=0,
                started=False,
                stopped=stopped is True,
                writers=list(WRITERS),
                created=self.store.now(),
                closed=False,
            )
            g = self._authorize(j, code, key, consent)
            j.update(dest=g["instance"], quota=g["quota"])
            try:
                self._submit(j)
            except Exception:
                self.gate.revoke(j["id"])
                raise
            return j

    def _transition(self, j, action):
        if j["channel"] == "signed" and action == "submit":
            self.gate.api.sign(j["id"], "submit", self.store.now())
        return self.gate.transition(j["id"], action, j["hash"], j["revision"], j["ids"], j["peak"])

    def _submit(self, j):
        rows, total, peak = build(
            self.src, self.dst, j["uid"], j["dest"], j["ids"], j["names"], j["quota"], j["stopped"]
        )
        target = self.dst.instance(j["dest"])
        j.update(
            rows=rows,
            total=total,
            peak=peak,
            revision=j["revision"] + 1,
            impact=dict(
                version=target["version"],
                port=target["port"],
                sample=self.dst.sample_neighbors(j["dest"], [], required=True),
                neighbors=len(target["records"]),
                restarts=1,
            ),
        )
        j["hash"] = plan_hash(j)
        self._transition(j, "submit")
        self.save(j)

    def rename(self, job, token, sid, db):
        with self.locked(self.job(job, token)) as j:
            require(not j["started"], "已启动的计划不能更改")
            find(j, sid)
            j["names"][str(sid)] = identifier(db)
            self._submit(j)
            return j

    def reauthorize(self, job, code, key=None, consent=False):
        with self.locked(self.job(job)) as j:
            require(not j["closed"], "任务已归档")
            self._authorize(j, code, key, consent)
            for row in j["rows"]:
                row.pop("receipt", None)
                if row["phase"] == "RECHECKED":
                    row["phase"] = "WRITABLE"
            try:
                self._transition(j, "submit")
                self.save(j)
            except Exception:
                self.gate.revoke(job)
                raise
            return j

    def approve(self, job, token, confirmed):
        with self.locked(self.job(job, token)) as j:
            require(confirmed is True and not j["closed"], "须目标管理员确认")
            if not j["started"]:
                check_fresh(self.src, self.dst, j)
            self.dst.store.event(job, j["revision"], 0, "approve", "intent", token)
            self._transition(j, "approve")
            require(self.gate.check(job, token)["approved"], "目标核准未生效")
            self.dst.store.event(job, j["revision"], 0, "approve", "verified", token)

    def confirm(self, job, token, confirmed):
        with self.locked(self.job(job, token)) as j:
            require(confirmed is True and not j["closed"], "请先核对清单并显式确认")
            if not j["started"]:
                check_fresh(self.src, self.dst, j)
            self.store.event(job, j["revision"], 0, "start", "intent", token)
            grant = self.gate.check(job, token)
            require(not (grant["started"] and j["started"]), "当前计划已经启动，请从检查点继续")
            self._transition(j, "start")
            self._hit("start_ack", 0)
            self.gate.check(job, token, True)
            j["started"] = True
            for r in j["rows"]:
                if r["phase"] == "PREFLIGHT":
                    r["phase"] = "QUEUED"
            self.save(j)
            self.store.event(job, j["revision"], 0, "start", "verified", token)

    def _check(self, j, method="status"):
        grant = self.gate.check(j["id"], j["hash"], True)
        require(
            j["started"]
            and plan_hash(j) == j["hash"]
            and grant["instance"] == j["dest"]
            and grant["ids"] == sorted(j["ids"])
            and grant["origin"] == j["uid"]
            and grant["source"] == self.src.id
            and grant["quota"] >= j["peak"],
            "授权范围已变化",
        )
        if j["channel"] == "signed":
            self.gate.api.sign(j["id"], method, self.store.now())
        return grant

    def _hit(self, step, sid):
        if self.interrupt:
            self.interrupt(step, sid)

    def _step(self, j, row, step, expected, apply, read, node=None):
        self._check(j)
        ledger = (node or self.dst).store
        ledger.perform(
            j["id"],
            row.get("run", j["revision"]),
            row["id"],
            step,
            expected,
            apply,
            read,
            lambda s: self._hit(s, row["id"]),
        )

    def _snapshot(self, j, r):
        sid, gen, origin = r["id"], r["generation"], r["source"]
        source = self.src.volume(origin["resources"]["gen"])
        stage = private_dir(self.src.stage / gen)
        expected = origin["resources"]

        def apply():
            require(read_source(self.src, j["uid"], sid) == origin, "源站已变化，请重新预检")
            if not (stage / "data.bin").exists():
                snapshot.dump_site(source / "data.db", stage / "data.bin")
            transfer.pack(source / "files", stage / "files.tgz")
            require(read_source(self.src, j["uid"], sid) == origin, "快照期间源站有变化")
            files = {
                name: [transfer.sha256_file(stage / name), (stage / name).stat().st_size]
                for name in ("data.bin", "files.tgz")
            }
            require(sum(x[1] for x in files.values()) <= expected["size"] * 2 + 1048576, "快照超过预检空间")
            self.store.put(
                "snapshot/" + gen,
                dict(files=files, bound=digest(origin), stride=self.chunk_size, ts=self.store.now()),
            )

        def read():
            return self.store.get("snapshot/" + gen, {}).get("bound")

        self._step(j, r, "snapshot", digest(origin), apply, read, self.src)
        manifest = self.store.get("snapshot/" + gen)
        require(manifest and manifest["bound"] == digest(origin), "快照代次已变化")
        r["snapshot_at"] = manifest["ts"]
        r["stride"] = manifest["stride"]
        return manifest["files"]

    def _ship(self, j, r, manifest):
        gen = r["generation"]
        source, target = self.src.stage / gen, private_dir(self.dst.stage / gen)
        total = sum(v[1] for v in manifest.values())

        def send():
            session = channel.Session(self.gate, j["id"], r["id"], gen, manifest, r["stride"])
            try:
                stream(session, self.transport(session))
            finally:
                session.close()

        def stream(session, post):
            done = 0
            for name, (checksum, size) in manifest.items():
                path = target / name
                require(transfer.sha256_file(source / name) == checksum, "源快照校验失败，禁止跨代续传")
                status = transfer.get_receive_status(path)
                seen = set()
                if status:
                    require(
                        status["generation"] == gen and status["full_sha256"] == checksum,
                        "传输代次或摘要变化",
                    )
                    seen = set(status["received_indices"])
                    if not status["completed"] and status["received_bytes"] == size:
                        self._check(j, "chunk")
                        transfer.recover_finalization(path, gen, checksum, size)
                with (source / name).open("rb") as f:
                    i = 0
                    while True:
                        data = f.read(r["stride"])
                        if not data:
                            break
                        self._check(j, "chunk")
                        require(not self.store.get("pause/" + j["id"]), "任务已暂停")
                        if i not in seen:
                            post(session.frame(channel.FILES.index(name), i, data))
                            self._hit("chunk", r["id"])
                        done += len(data)
                        progress = done * 100 // total
                        if progress != r["percent"]:
                            r["percent"] = progress
                            self.save(j)
                        i += 1

        def read():
            return all(
                (target / name).is_file() and transfer.sha256_file(target / name) == v[0]
                for name, v in manifest.items()
            )

        self._step(j, r, "transfer", True, send, read)
        require(read(), "目标暂存文件不完整")
        r["percent"] = 100

    def _stage(self, j, r):
        manifest = self._snapshot(j, r)
        self._ship(j, r, manifest)
        r["step"] = "import"
        self.save(j)
        gen = r["generation"]
        stage, volume = self.dst.stage / gen, private_dir(self.dst.volume(gen))
        expected = r["source"]["resources"]
        limit = expected["size"] * 2 + 1048576

        def apply():
            self._hit("before_import", r["id"])
            if not (volume / "data.db").exists():
                snapshot.restore_site(stage / "data.bin", volume / "data.db", limit)
            if not (volume / "files").exists():
                transfer.unpack(stage / "files.tgz", volume / "files", limit)

        def read():
            if not (volume / "data.db").exists() or not (volume / "files").exists():
                return False
            actual = snapshot.inspect_site(volume / "data.db")
            files = transfer.scan(volume / "files")
            return (
                actual["digest"] == expected["db_hash"]
                and digest(files["manifest"]) == expected["files_hash"]
                and not files["exceptions"]
                and actual["domain"] == r["mapping"]["domain"]
            )

        self._step(j, r, "import", True, apply, read)
        require(read(), "导入后摘要不一致")

    def _mount(self, j, r):
        target = r["mapping"]
        parent = find(j, target["parent"]).get("new_id") if target["parent"] else 0
        require(parent is not None, "父站尚未成功挂载")

        def apply():
            self.dst.mutate(
                lambda st: self.dst.publish(st, j["dest"], target, r["generation"], j["id"], parent)
            )

        def read():
            inst = self.dst.instance(j["dest"])
            matches = [
                u
                for u in inst["records"].values()
                if u["owner"] == j["id"]
                and u["db"] == target["db"]
                and u["root"] == target["root"]
                and u["parent"] == parent
            ]
            if len(matches) == 1:
                r["new_id"] = matches[0]["id"]
                return self.dst.resources(j["dest"], r["new_id"])["gen"]

        self._step(j, r, "mount", r["generation"], apply, read)
        require(read() == r["generation"], "目标挂载归属异常")
        self.save(j)

    def _accept(self, j, r):
        sid, dest = r["new_id"], j["dest"]
        if "before" not in r:
            r["before"] = [p["id"] for p in self.dst.state()["proxies"].values()]
            self.save(j)

        def read():
            inst = self.dst.instance(dest)
            actual = self.dst.inspect(self.dst.state(), inst, inst["records"][str(sid)])
            if actual["checks"] == ["ok"] * 4 and actual["proxy_id"] not in r["before"]:
                r["proxy_id"] = actual["proxy_id"]
                return True
            return False

        self._step(
            j, r, "proxy", True, lambda: self.dst.ensure_proxy(dest, r["mapping"], r["before"]), read
        )
        require(read(), "反代归属或四端回读异常")
        self._check(j, "verify")
        self._hit("before_verify", r["id"])
        proof = self.dst.verify(dest, sid, r["source"]["resources"])
        self.dst.neighbors(dest, j["impact"]["sample"])
        self._check(j)
        self.dst.store.event(j["id"], j["revision"], r["id"], "verify", "verified", proof)
        r.update(
            phase=PENDING,
            accepted=self.store.now(),
            proof=proof,
            step="verify",
            error="",
            isolation=self.dst.resources(dest, sid),
            locked=False,
            written=False,
        )

    def _failed(self, j, r, exc):
        r["error"] = failure_message(exc, r["mapping"])
        self.store.event(
            j["id"], j["revision"], r["id"], r.get("step", "verify"), "failed", type(exc).__name__
        )
        self.save(j)

    def _release_stage(self, j, r, gen):
        """Only discard payloads after durable acceptance. Keep ledger hashes for audit."""
        require(
            r["phase"] == PENDING
            and r["accepted"]
            and re.fullmatch("[0-9a-f]{32}", gen)
            and gen == r["isolation"]["gen"],
            "尚不能释放该代次的暂存文件",
        )
        for node in (self.src, self.dst):
            directory = node.stage / gen
            if directory.resolve() != directory or directory.is_symlink() or directory.is_mount():
                node.store.event(j["id"], j["revision"], r["id"], "retire", "blocked", gen)
                continue
            if directory.is_dir():
                node.store.event(j["id"], j["revision"], r["id"], "retire", "intent", gen)
                try:
                    shutil.rmtree(directory)
                except OSError:
                    node.store.event(j["id"], j["revision"], r["id"], "retire", "failed", gen)
                else:
                    node.store.event(j["id"], j["revision"], r["id"], "retire", "verified", gen)

    def run(self, job):
        """Execute outside the HTTP request. On worker loss, resume from durable checkpoints."""
        with self.locked(self.job(job)) as j:
            waiting = []
            try:
                self._check(j)
                for r in j["rows"]:
                    if r["phase"] not in ("QUEUED", "IMPORTING"):
                        continue
                    if self.store.get("pause/" + job):
                        break
                    r.update(phase="IMPORTING", step="transfer", error="")
                    self.save(j)
                    try:
                        self._stage(j, r)
                        r["step"] = "mount"
                        self._mount(j, r)
                        waiting.append(r)
                    except Exception as exc:
                        self._failed(j, r, exc)
                if waiting:
                    key = job + "-mount"
                    try:
                        self._step(
                            j,
                            {"id": 0},
                            "restart",
                            True,
                            lambda: self.dst.restart(j["dest"], key),
                            lambda: key in self.dst.instance(j["dest"])["restarts"],
                        )
                    except Exception as exc:
                        for r in waiting:
                            self._failed(j, r, exc)
                        return
                for r in waiting:
                    try:
                        r["step"] = "verify"
                        self.save(j)
                        self._accept(j, r)
                    except Exception as exc:
                        self._failed(j, r, exc)
                    self.save(j)
                    if r["phase"] == PENDING:
                        self._release_stage(j, r, r["generation"])
            finally:
                self.gate.api.clear(job)
