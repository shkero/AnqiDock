"""Local-only role separation and background job execution for the offline lab."""

import threading
import time
from concurrent.futures import ThreadPoolExecutor

from anqidock.dockcore.guard import Denied, number, require
from anqidock.dockcore.handoff import Handoff
from anqidock.dockcore.local import LocalPlans
from anqidock.dockcore.views import catalog, job_view
from .host import Host


class Lab:
    def __init__(self, directory, count=26, instances=1, clock=time.time, anomalies=True, *, fixture_transfer=False):
        self.fixture_transfer = fixture_transfer
        self.src = Host(
            directory / "source", "web-01", clock, instances=instances, count=count, anomalies=anomalies
        )
        self.dst = Host(directory / "target", "web-02", clock, count=2, target=True)
        self.flow = Handoff(self.src, self.dst)
        self.queue = ThreadPoolExecutor(max_workers=2, thread_name_prefix="anqidock")
        self.workers = set()
        self.mutex = threading.Lock()
        for job in self.src.store.listing("job/"):
            if (
                self.fixture_transfer and job["started"]
                and not job["closed"]
                and job["channel"] == "direct"
                and not self.src.store.get("pause/" + job["id"])
                and any(r["phase"] in ("QUEUED", "IMPORTING") and not r["error"] for r in job["rows"])
            ):
                self.submit(job["id"])

    def close(self):
        self.queue.shutdown(wait=True)
        self.flow.gate.api.close()

    def submit(self, job):
        with self.mutex:
            require(job not in self.workers, "此任务正在执行")
            self.workers.add(job)
        self.queue.submit(self._work, job)

    def _work(self, job):
        try:
            self.src.store.put("worker/" + job, "")
            self.flow.run(job)
        except Exception as exc:
            self.src.store.put(
                "worker/" + job, str(exc) if isinstance(exc, Denied) else "任务中断，请重新核对"
            )
        finally:
            with self.mutex:
                self.workers.discard(job)

    def state(self, role, full):
        receiver = role == "target"
        node = self.dst if receiver else self.src
        jobs = []
        for x in node.store.listing("job/"):
            j = job_view(self.flow, x, receiver)
            j.update(working=x["id"] in self.workers, error=self.src.store.get("worker/" + x["id"], ""))
            jobs.append(j)
        now = node.store.now()
        route = self.dst.state()
        data = dict(
            mode=role,
            now=now,
            writable=True,
            fixture_transfer=self.fixture_transfer,
            jobs=jobs,
            windows=self.flow.gate.windows() if receiver else [],
        )
        if route["route"] == "version_route_blocked":
            data["restriction"] = dict(
                version=route["version"],
                confirmed=route["panel_open"] and self.src.id in route["whitelist"],
            )
        if full:
            data.update(catalog(node.discover(), now, jobs if not receiver else []))
        return data

    def request(self, role, op, data):
        require(role in ("source", "target") and type(data) is dict, "无效身份或请求")
        receiver = role == "target"
        node = self.dst if receiver else self.src
        action = self.flow
        if op in ("state", "poll"):
            return self.state(role, op == "state")
        if op == "export":
            return node.store.export(data["format"])
        if op == "plan":
            return LocalPlans(node).plan(data["uid"], items=data.get("items"), site=data.get("site"))
        if op == "recheck_site":
            node.recheck(data["uid"], number(data["site"], 2, 2**32 - 1))
            return self.state(role, True)
        if op == "review_activation":
            return LocalPlans(node).review(data["uid"], data["ids"])
        if op == "activate":
            return LocalPlans(node).activate(data["id"], data["hash"], data["ids"], data.get("confirmed"))
        if op == "apply":
            return LocalPlans(node).execute(data["id"], data["hash"], data.get("confirmed"))
        job = data.get("job")
        confirmed = data.get("confirmed") is True
        token = data.get("hash")
        sid = data.get("site")
        if sid is not None:
            number(sid, 2, 2**32 - 1)
        if op == "log":
            return [
                e
                for store in (self.src.store, self.dst.store)
                for e in store.events(job)
                if e["site"] in (0, sid)
            ]
        if receiver:
            require(confirmed, "请在目标端确认")
            if op == "issue":
                return dict(
                    code=action.receive(
                        data["uid"], data["sites"], number(data["mb"], 1, 1024 * 1024) * 1048576
                    )
                )
            if op == "approve":
                return action.approve(job, token, confirmed)
            if op == "revoke":
                return action.gate.revoke(job)
            raise Denied("接收端禁止发起源端操作")
        if op in ("pair", "reauthorize"):
            key = bytearray(data.pop("key", "").encode())
            try:
                if op == "pair":
                    result = action.pair(
                        data["uid"],
                        data["ids"],
                        data["code"],
                        data.get("stopped"),
                        key,
                        data.get("consent"),
                    )
                else:
                    result = action.reauthorize(job, data["code"], key, data.get("consent"))
                return {"id": result["id"]}
            except Exception:
                key[:] = bytes(len(key))
                raise
        if op in ("start", "resume", "cleanup", "cleanup_batch", "resync", "resync_preview"):
            require(self.fixture_transfer, "仅支持迁移预检，分站库保持只读")
            src = action.job(job)
            inst = self.src.instance(src["uid"])
            require(not any(inst["records"].get(str(i), {}).get("imported") for i in src["ids"]),
                    "手工导入的分站库禁止写入或清理")
        if op == "rename":
            action.rename(job, token, sid, data["db"])
            return
        if op == "resync_preview":
            return action.resync_preview(job, sid)
        if op == "review":
            return action.review(job, sid)
        require(confirmed, "需要确认当前操作")
        if op == "start":
            action.confirm(job, token, confirmed)
            if any(r["phase"] in ("QUEUED", "IMPORTING") for r in action.job(job)["rows"]):
                self.src.store.put("pause/" + job, False)
                self.submit(job)
        elif op in ("pause", "resume"):
            current = action.job(job, token)
            action._check(current)
            self.src.store.put("pause/" + job, op == "pause")
            if op == "resume":
                self.submit(job)
        elif op == "resync":
            action.resync(job, sid, data["token"], data["stopped"], confirmed)
        elif op == "enable":
            action.enable(job, sid, token, confirmed)
        elif op == "recheck":
            return action.recheck(job, sid, data.get("dns"))
        elif op == "cleanup":
            action.cleanup(job, sid, data["token"], confirmed, data.get("backup_ack"))
        elif op == "cleanup_batch":
            action.cleanup_batch(job, data["reviews"], confirmed)
        elif op == "archive":
            action.archive(job, sid, confirmed)
        elif op == "cancel":
            with action.locked(action.job(job, token)) as j:
                require(not j["started"], "已执行的任务不能整批撤销")
                for row in j["rows"]:
                    row["phase"] = "ARCHIVED"
                action.save(j)
                action.gate.revoke(job)
        else:
            raise Denied("不支持的管理操作")
