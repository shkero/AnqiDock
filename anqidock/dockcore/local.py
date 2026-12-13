"""Two-phase local plans. The production adapter exposes no executor until verified."""

from contextlib import contextmanager
import secrets

from .domains import preview
from .guard import Denied, digest, require


def repair_plan(site, port):
    require(
        not site["protected"]
        and site["checks"] == ["ok", "ok", "bad", "ok"]
        and site["proxy_id"] is None
        and site["hosts"]
        and site["domain"] in site["hosts"],
        "仅支持补建缺失反代，复杂规则和不确定归属请人工核对",
    )
    return dict(
        domain=site["domain"],
        hosts=site["hosts"],
        root=site["root"],
        db=site["db"],
        proxy_host=site["domain"],
        upstream="127.0.0.1:" + str(port),
        errors=[],
    )


class LocalPlans:
    def __init__(self, node):
        self.node = node
        self.store = node.store

    def _read(self, uid, items=None, site=None):
        inst = self.node.instance(uid)
        require(inst["running"], "实例没有运行")
        if site is None:
            return preview(items, self.node.inventory())
        row = inst["records"].get(str(site))
        require(row, "登记已变更")
        actual = self.node.inspect(self.node.state(), inst, row)
        return [repair_plan(actual, inst["port"])]

    @staticmethod
    def _impact(inst):
        active = {sid: {k: row[k] for k in ("id", "domain", "hosts", "db", "root", "scheme")}
                  for sid, row in inst["records"].items() if row["enabled"]}
        return len(active), digest(active)

    def _issue(self, uid, rows, kind, site=None):
        job = secrets.token_hex(12)
        inst = self.node.instance(uid)
        plan = dict(
            id=job, uid=uid, host=self.node.id, kind=kind, site=site, rows=rows,
            port=inst["port"], expires=self.store.now() + 300, finished=False,
        )
        if kind == "activate":
            plan["neighbors"], plan["impact"] = self._impact(inst)
        plan["hash"] = digest(plan)
        self.store.put("local/" + job, plan)
        return plan

    def plan(self, uid, items=None, site=None):
        rows = self._read(uid, items, site)
        if any(r["errors"] for r in rows):
            return dict(rows=rows)
        return self._issue(uid, rows, "prepare" if site is None else "repair", site)

    def _load(self, job, token, confirmed, kinds):
        plan = self.store.get("local/" + job) if isinstance(job, str) else None
        require(
            confirmed is True and plan and plan.get("kind") in kinds and not plan["finished"]
            and plan["host"] == self.node.id and job == plan["id"]
            and digest({k: v for k, v in plan.items() if k != "hash"}) == token == plan["hash"]
            and plan["expires"] > self.store.now(),
            "计划已失效，请重新检查",
        )
        inst = self.node.instance(plan["uid"])
        require(inst["running"] and inst["port"] == plan["port"], "实例已变化，请重新检查")
        return plan

    def execute(self, job, token, confirmed):
        kinds = {"prepare", "repair"}
        uid = self._load(job, token, confirmed, kinds)["uid"]
        with self.store.lock(uid):
            plan = self._load(job, token, confirmed, kinds)
            if plan["kind"] == "repair":
                require(plan["rows"] == self._read(uid, site=plan["site"]), "反代归属已变化")
                results = [self._repair(job, uid, plan["site"], plan["rows"][0])]
            else:
                results = self._prepare(job, uid, plan["rows"])
            if not any(r.get("error") for r in results):
                plan["finished"] = True
                self.store.put("local/" + job, plan)
            return results

    @contextmanager
    def _resuming(self, uid, job):
        if hasattr(self.node, "resuming"):
            with self.node.resuming(uid, job):
                yield
        else:
            yield

    def _prepare(self, job, uid, rows):
        # Retry only this job's reservations. Never infer ownership from a matching name.
        existing = [self.node.prepared(uid, job, i, row) for i, row in enumerate(rows)]
        todo = [row for row, done in zip(rows, existing) if done is None]
        if todo:
            items = [dict(url=r["domain"], scheme=r["scheme"], db=r["db"], dir=r["dir"],
                          hosts=r["hosts"]) for r in todo]
            with self._resuming(uid, job):
                require(todo == self._read(uid, items), "资源已被占用，请重新核对")
        results = []
        for i, row in enumerate(rows):
            self.store.event(job, 1, i, "publish", "intent", row)
            try:
                if not existing[i]:
                    self.node.prepare(uid, job, i, row)
            except (Denied, OSError):
                self.store.event(job, 1, i, "publish", "failed", row)
            result = self.node.prepared(uid, job, i, row)
            if result:
                self.store.event(job, 1, i, "publish", "verified", result)
            else:
                result = dict(domain=row["domain"], error="资源未建齐，请核对后重试")
            results.append(result)
        return results

    def _repair(self, job, uid, sid, row):
        before = [p["id"] for p in self.node.state()["proxies"].values()]
        self.store.event(job, 1, sid, "proxy", "intent", [before, row])
        pid = self.node.ensure_proxy(uid, row, before)
        inst = self.node.instance(uid)
        current = self.node.inspect(self.node.state(), inst, inst["records"][str(sid)])
        require(current["checks"] == ["ok"] * 4 and current["proxy_id"] == pid, "反代创建后回读不一致")
        self.store.put("proxy/" + uid + "/" + str(sid), pid)
        proof = self.node.verify(uid, sid)
        self.store.event(job, 1, sid, "proxy", "verified", [pid, proof])
        return dict(id=sid, proxy_id=pid, domain=row["domain"])

    def _candidates(self, uid, ids):
        require(type(ids) is list and 1 <= len(ids) <= 100 and
                all(type(s) is int and s > 1 for s in ids) and len(set(ids)) == len(ids), "启用清单无效")
        state = self.node.state()
        inst = state["instances"][uid]
        require(inst["running"], "实例未就绪")
        rows = []
        for sid in ids:
            record = inst["records"].get(str(sid))
            require(record, "站点已变化，请重新巡检")
            site = self.node.inspect(state, inst, record)
            ready = site.get("stage") == "ready" and site["checks"] == ["ok"] * 4
            rows.append(dict(id=sid, domain=site["domain"], db=site["db"], root=site["root"],
                             target_url=site.get("target_url"), actual_url=site.get("actual_url"),
                             progress=site.get("progress"), ready=ready,
                             signature=digest([site, self.node.resources(uid, sid)]) if ready else None))
        return rows

    def review(self, uid, ids):
        return self._issue(uid, self._candidates(uid, ids), "activate")

    def activate(self, job, token, ids, confirmed):
        uid = self._load(job, token, confirmed, {"activate"})["uid"]
        with self.store.lock(uid):
            plan = self._load(job, token, confirmed, {"activate"})
            rows = self._candidates(uid, ids)
            current = {r["id"]: r for r in plan["rows"]}
            require(all(r["ready"] and r == current.get(r["id"]) for r in rows),
                    "站点内容或范围已变化，请重新检查")
            inst = self.node.instance(uid)
            impact = plan["neighbors"], plan["impact"]
            require(self._impact(inst) == impact, "同实例站点范围已变化，请重新检查")
            sample = self.node.sample_neighbors(uid, ids)
            self.store.event(job, 1, 0, "enable", "intent", rows)
            # One explicit consent authorizes one batch, never a second attempt or an expanded scope.
            plan["finished"] = True
            self.store.put("local/" + job, plan)
            if hasattr(self.node, "stage_activation"):
                self.node.stage_activation(uid, ids)
            try:
                self.node.restart(uid, job)
                passed, failed = [], []
                for r in rows:
                    sid = r["id"]
                    try:
                        self.node.verify_isolated(uid, sid)
                        passed.append(sid)
                    except (OSError, ValueError, KeyError):
                        failed.append(sid)
                        self.store.event(job, 1, sid, "verify", "failed", r)
                self.node.neighbors(uid, sample)
                require(rows == self._candidates(uid, ids), "验站期间资源已变化，未开放反代")
                require(self._impact(self.node.instance(uid)) == impact, "同实例站点范围已变化，未开放反代")
                outcome = self.node.commit_activation(uid, passed, failed, sample)
                if isinstance(outcome, dict):
                    passed = list(outcome.get("enabled", passed))
                    failed = list(outcome.get("failed", failed))
            except Exception:
                if hasattr(self.node, "abort_activation"):
                    self.node.abort_activation(uid, ids, job)
                raise
            self.store.event(job, 1, 0, "enable", "verified", passed)
            return dict(enabled=passed, failed=failed)
