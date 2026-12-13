"""Single-host local rehearsal service."""

import time

from anqidock.dockcore.guard import Denied, number, require
from anqidock.dockcore.local import LocalPlans
from anqidock.dockcore.views import catalog
from .host import Host


class Lab:
    def __init__(self, directory, count=26, instances=1, clock=time.time, anomalies=True):
        self.src = Host(
            directory / "source", "web-01", clock, instances=instances, count=count, anomalies=anomalies
        )

    def close(self):
        pass

    def state(self, full=True):
        now = self.src.store.now()
        data = dict(mode="source", now=now, writable=True, jobs=[], windows=[])
        if full:
            data.update(catalog(self.src.discover(), now))
        return data

    def request(self, role, op, data):
        require(role == "source" and type(data) is dict, "无效身份或请求")
        node = self.src
        if op in ("state", "poll"):
            return self.state(op == "state")
        if op == "export":
            return node.store.export(data["format"])
        if op == "plan":
            return LocalPlans(node).plan(data["uid"], items=data.get("items"), site=data.get("site"))
        if op == "recheck_site":
            node.recheck(data["uid"], number(data["site"], 2, 2**32 - 1))
            return self.state(True)
        if op == "review_activation":
            return LocalPlans(node).review(data["uid"], data["ids"])
        if op == "activate":
            return LocalPlans(node).activate(data["id"], data["hash"], data["ids"], data.get("confirmed"))
        if op == "apply":
            return LocalPlans(node).execute(data["id"], data["hash"], data.get("confirmed"))
        raise Denied("仅支持本机站点巡检、创建、导入核对与启用")
