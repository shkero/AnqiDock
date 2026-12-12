"""Two-phase local plans. The production adapter exposes no executor until verified."""

import secrets

from .domains import preview
from .guard import digest, require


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

    def plan(self, uid, items=None, site=None):
        rows = self._read(uid, items, site)
        job = secrets.token_hex(12)
        plan = dict(
            id=job,
            uid=uid,
            host=self.node.id,
            site=site,
            rows=rows,
            expires=self.store.now() + 300,
            finished=False,
        )
        plan["hash"] = digest(plan)
        self.store.put("local/" + job, plan)
        return plan

    def execute(self, job, token, confirmed):
        plan = self.store.get("local/" + job)
        require(
            confirmed is True
            and plan
            and plan["host"] == self.node.id
            and job == plan["id"]
            and digest({k: v for k, v in plan.items() if k != "hash"}) == token
            and token == plan["hash"]
            and plan["expires"] > self.store.now()
            and not plan["finished"],
            "请重新预检并确认最新计划",
        )
        uid, site = plan["uid"], plan["site"]
        results = []
        with self.store.lock(uid):
            require(not self.store.get("local/" + job)["finished"], "此计划已完成")
            items = (
                [
                    dict(url=r["domain"], scheme=r["scheme"], db=r["db"], dir=r["dir"], hosts=r["hosts"])
                    for r in plan["rows"]
                ]
                if site is None
                else None
            )
            require(
                not any(r["errors"] for r in plan["rows"]) and plan["rows"] == self._read(uid, items, site),
                "资源冲突或计划已发生变化",
            )
            for idx, row in enumerate(plan["rows"]):
                sid = site
                password = None
                if sid is None:
                    gen = secrets.token_hex(16)
                    password = secrets.token_urlsafe(18)
                    self._initialize(job, uid, idx, gen, row, password)
                    sid = next(
                        s["id"] for s in self.node.instance(uid)["records"].values() if s["db"] == row["db"]
                    )
                before = [p["id"] for p in self.node.state()["proxies"].values()]
                self.store.event(job, 1, sid, "proxy", "intent", [before, row])
                pid = self.node.ensure_proxy(uid, row, before)
                inst = self.node.instance(uid)
                current = self.node.inspect(self.node.state(), inst, inst["records"][str(sid)])
                require(
                    current["checks"] == ["ok"] * 4 and current["proxy_id"] == pid, "反代创建后回读不一致"
                )
                self.store.put("proxy/" + uid + "/" + str(sid), pid)
                proof = self.node.verify(uid, sid)
                self.store.event(job, 1, sid, "proxy", "verified", [pid, proof])
                results.append(dict(id=sid, proxy_id=pid, domain=row["domain"]))
                if password:
                    results[-1].update(admin="admin", initial=password)
            plan["finished"] = True
            self.store.put("local/" + job, plan)
        return results

    def _initialize(self, job, uid, idx, gen, row, password):
        def apply():
            self.node.blank(gen, row, password=password)
            self.node.mutate(lambda st: self.node.publish(st, uid, row, gen, "blank", 0))

        def read():
            state = self.node.state()
            data = state["dbs"].get(row["db"], {})
            require(
                data.get("registered")
                and data.get("local")
                and data.get("account") == row["db"]
                and data.get("gen") == gen,
                "新站子库或专属账号登记未回读",
            )
            return state["paths"].get(row["root"])

        self.store.perform(job, 1, idx, "initialize", gen, apply, read)
