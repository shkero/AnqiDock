"""Independent, manual handoff. This code never edits DNS or accepts remote cleanup commands."""

import secrets

from . import snapshot, transfer
from .guard import digest, folder, require
from .migration import Migration, PENDING, find
from .pairing import fresh_equal
from .planning import read_source


STEPS = ("stop", "detach", "refresh", "remove_proxy", "remove_db", "remove_dir")


def measured_zero(counters, db):
    count = counters.get(db)
    return type(count) is int and count == 0


class Handoff(Migration):
    def _target(self, j, r, isolated=False):
        self._check(j, "verify")
        inst = self.dst.instance(j["dest"])
        site = inst["records"].get(str(r["new_id"]))
        m = r["mapping"]
        require(
            site
            and site["owner"] == j["id"]
            and all(site[k] == m[k] for k in ("db", "root", "hosts", "domain")),
            "目标站归属已变化",
        )
        actual = self.dst.inspect(self.dst.state(), inst, site)
        require(
            actual["checks"] == ["ok"] * 4 and actual["proxy_id"] == r["proxy_id"], "目标四端回读不一致"
        )
        data = self.dst.resources(j["dest"], r["new_id"])
        require(data["gen"] == r["isolation"]["gen"], "目标快照代次有变")
        if r.get("written"):
            key = "lock/" + r["generation"]
            require(
                site.get("isolated") is False
                and self.store.get(key) is True
                and self.dst.store.get(key) is True,
                "接写状态无法确认，请人工核对",
            )
        if isolated:
            require(
                r.get("locked") is False
                and site.get("isolated") is True
                and data == r["isolation"]
                and not self.dst.store.get("lock/" + r["generation"])
                and not self.store.get("lock/" + r["generation"])
                and measured_zero(self.dst.state()["writes"], m["db"]),
                "目标已接写、有新数据或隔离状态不明，禁止覆盖",
            )
        return data

    def resync_preview(self, job, sid):
        j = self.job(job)
        r = find(j, sid)
        require(r["phase"] in (PENDING, "RESYNCING"), "仅待切流的隔离站可申请全量同步")
        if r["phase"] == "RESYNCING" and self._swapped(j, r):
            self._candidate_guard(j, r)
        else:
            self._target(j, r, True)
        src = read_source(self.src, j["uid"], sid)
        require(
            src["metadata"] == r["source"]["metadata"] and not src["resources"]["exceptions"],
            "源站身份或例外目录已变化",
        )
        require(
            src["resources"]["size"] * 5 + 1048576 <= min(j["quota"], self.dst.state()["free"]),
            "重同步空间不足",
        )
        if r.get("candidate"):
            require(src == r["candidate"]["source"], "停写期间源站已变化，需人工核对")
        return dict(
            token=digest([job, j["hash"], r["isolation"], src]),
            size=src["resources"]["size"],
            domain=src["domain"],
            excluded=src["resources"]["excluded"],
        )

    def _swapped(self, j, r):
        return self.dst.resources(j["dest"], r["new_id"])["gen"] == r["candidate"]["generation"]

    def _candidate_guard(self, j, r):
        self._check(j)
        candidate = r["candidate"]
        require(
            self.dst.store.recorded(j["id"], candidate["run"], r["id"], "replace", "intent"),
            "未找到该代次的替换意图",
        )
        rec = self.dst.instance(j["dest"])["records"][str(r["new_id"])]
        require(
            rec["owner"] == j["id"]
            and rec.get("isolated") is True
            and r.get("locked") is False
            and measured_zero(self.dst.state()["writes"], rec["db"]),
            "目标接写状态变化，停止重同步",
        )

    def resync(self, job, sid, token, stopped, confirmed):
        with self.locked(self.job(job)) as j:
            require(
                stopped is True and confirmed is True and token == self.resync_preview(job, sid)["token"],
                "请停写并确认当前全量重同步计划",
            )
            r = find(j, sid)
            if not r.get("candidate"):
                run = r.get("last_run", j["revision"]) + 1
                candidate = dict(
                    id=sid,
                    generation=secrets.token_hex(16),
                    run=run,
                    percent=0,
                    source=read_source(self.src, j["uid"], sid),
                    mapping=r["mapping"],
                )
                r.update(
                    last_run=run,
                    accepted=None,
                    proof=None,
                    error="",
                    candidate=candidate,
                    phase="RESYNCING",
                    step="transfer",
                )
                r.pop("receipt", None)
                self.save(j)
            candidate = r["candidate"]
            self._stage(j, candidate)
            if self._swapped(j, r):
                self._candidate_guard(j, r)
            else:
                self._target(j, r, True)
            require(read_source(self.src, j["uid"], sid) == candidate["source"], "重同步期间源站有新写入")
            proof = self.dst.verify(
                j["dest"], r["new_id"], candidate["source"]["resources"], candidate=candidate["generation"]
            )

            def swap(state):
                m = r["mapping"]
                rec = state["instances"][j["dest"]]["records"][str(r["new_id"])]
                require(
                    rec["isolated"] is True
                    and state["paths"][m["root"]] == r["isolation"]["gen"]
                    and state["dbs"][m["db"]]["gen"] == r["isolation"]["gen"],
                    "隔离或归属有变",
                )
                state["paths"][m["root"]] = candidate["generation"]
                state["dbs"][m["db"]]["gen"] = candidate["generation"]

            self._step(
                j,
                candidate,
                "replace",
                candidate["generation"],
                lambda: self.dst.mutate(swap),
                lambda: self.dst.resources(j["dest"], r["new_id"])["gen"],
            )
            self._candidate_guard(j, r)
            self.dst.verify(j["dest"], r["new_id"], candidate["source"]["resources"])
            r.update(
                baseline=candidate["source"],
                accepted=self.store.now(),
                proof=proof,
                error="",
                phase=PENDING,
                isolation=self.dst.resources(j["dest"], r["new_id"]),
                snapshot_at=candidate["snapshot_at"],
            )
            del r["candidate"]
            self.save(j)
            self._release_stage(j, r, candidate["generation"])

    def enable(self, job, sid, token, confirmed):
        with self.locked(self.job(job, token)) as j:
            r = find(j, sid)
            require(
                confirmed is True and r["phase"] in (PENDING, "ENABLING") and r["accepted"] and r["proof"],
                "未通过验站或尚未确认交接",
            )
            origin = r.get("baseline", r["source"])
            require(read_source(self.src, j["uid"], sid) == origin, "源站已有新内容，请停写并全量重同步")
            if r["phase"] == PENDING:
                self._target(j, r, True)
                r.update(locked=True, phase="ENABLING")
                self.save(j)
            else:
                require(self._target(j, r) == r["isolation"], "目标状态有变化，请人工核对")
            key = "lock/" + r["generation"]
            for node in [self.src, self.dst]:
                self._step(
                    j,
                    r,
                    "lock",
                    True,
                    lambda n=node: n.store.put(key, True),
                    lambda n=node: n.store.get(key),
                    node,
                )
            self._finish_enable(j, r)

    def _finish_enable(self, j, r):
        key = "lock/" + r["generation"]
        require(self.store.get(key) and self.dst.store.get(key), "接写锁状态未知，需人工核对")

        def apply(state):
            rec = state["instances"][j["dest"]]["records"][str(r["new_id"])]
            require(rec["owner"] == j["id"], "目标归属异常")
            rec["isolated"] = False

        self._step(
            j,
            r,
            "enable",
            False,
            lambda: self.dst.mutate(apply),
            lambda: self.dst.instance(j["dest"])["records"][str(r["new_id"])]["isolated"],
        )
        r.update(phase="WRITABLE", written=True)
        self.save(j)

    def recheck(self, job, sid, dns):
        with self.locked(self.job(job)) as j:
            r = find(j, sid)
            require(
                dns is True
                and r["phase"] in ("WRITABLE", "RECHECKED", "CLEANING")
                and r.get("locked")
                and r.get("written"),
                "需先完成接写交接并确认外部 DNS 已切换",
            )
            r.pop("receipt", None)
            if r["phase"] != "CLEANING":
                r["phase"] = "WRITABLE"
            self.save(j)
            self._guard(j, r, j["ids"])
            self._target(j, r)
            challenge = secrets.token_hex(32)
            g = self.gate.check(job, j["hash"], True)

            def probe():
                actual = self.dst.verify(j["dest"], r["new_id"])
                self.dst.neighbors(j["dest"], j["impact"]["sample"])
                return actual

            evidence = probe()
            expected = digest([challenge, job, sid, j["dest"], g["binding"], j["hash"], evidence])
            answer = self.gate.attest(job, sid, j["hash"], challenge, probe)
            require(fresh_equal(expected, answer), "目标挑战回执与当前批次不符")
            r["receipt"] = dict(
                bound=digest([answer, sid, job, j["dest"]]),
                ts=self.store.now(),
                expires=min(g["expires"], self.store.now() + 120),
                target=evidence,
            )
            if r["phase"] != "CLEANING":
                r["phase"] = "RECHECKED"
            self.store.event(job, j["revision"], sid, "recheck", "verified", r["receipt"]["bound"])
            self.save(j)
            return self.review(job, sid)

    def _fresh(self, j, r):
        receipt = r.get("receipt", {})
        require(
            r["phase"] in ("RECHECKED", "CLEANING")
            and receipt.get("expires", 0) > self.store.now()
            and r["locked"]
            and r["written"],
            "目标复验已失效，请重新复验",
        )
        self._target(j, r)
        require(self.dst.verify(j["dest"], r["new_id"]) == receipt["target"], "目标复验后状态已变化")

    def _guard(self, j, r, retiring=()):
        ref = r.get("baseline", r["source"])
        sid, meta = ref["id"], ref["resources"]
        state = self.src.state()
        inst = state["instances"][j["uid"]]

        def started(name):
            return self.store.recorded(j["id"], j["revision"], sid, name, "intent")

        def completed(name):
            return self.store.recorded(j["id"], j["revision"], sid, name)

        require(
            self.src.id == ref["host"] and ref["instance"] == j["uid"] and sid != 1,
            "主机、实例或分站指纹不符",
        )
        require(ref["root"] == "/www/wwwroot/" + folder(ref["root"].split("/")[-1]), "源目录越界")
        rec = inst["records"].get(str(sid))
        db = state["dbs"].get(ref["db"])
        gen = state["paths"].get(ref["root"])
        proxy = state["proxies"].get(str(ref["proxy_id"]))
        require(
            not (completed("stop") and proxy and proxy["enabled"])
            and not (completed("detach") and rec is not None)
            and not (completed("remove_proxy") and proxy is not None)
            and not (completed("remove_db") and db is not None)
            and not (completed("remove_dir") and gen is not None),
            "已核销资源重新出现，禁止继续",
        )
        require(
            measured_zero(state["traffic"], ref["db"])
            and measured_zero(state["writes"], ref["db"])
            and not state["problems"].get(ref["db"]),
            "源站有残余访问、新写入或检测结果不明",
        )
        require(
            (rec is None and started("detach")) or (rec and digest(rec) == ref["metadata"]),
            "源站登记已变化",
        )
        require(
            (proxy is None and started("remove_proxy"))
            or (
                proxy
                and proxy["host"] == ref["domain"]
                and proxy["hosts"] == ref["hosts"]
                and proxy["port"] == ref["port"]
                and proxy["upstream"] == "127.0.0.1"
                and not proxy["custom"]
                and proxy["nginx_ok"]
                and (proxy["enabled"] or started("stop"))
            ),
            "反代项目归属已变化",
        )
        require(
            not any(
                set(p["hosts"]) & set(ref["hosts"]) and p["id"] != ref["proxy_id"]
                for p in state["proxies"].values()
            ),
            "源站域名被额外绑定",
        )
        require(
            (db is None and started("remove_db"))
            or (
                db
                and db["gen"] == meta["gen"]
                and db["registered"]
                and db["local"]
                and db["account"] == meta["account"]
            ),
            "源库或专属账号归属已变化",
        )
        require((gen is None and started("remove_dir")) or gen == meta["gen"], "源站目录归属已变化")
        require(
            not any(
                s is not rec
                and (
                    s["root"] == ref["root"]
                    or s["db"] == ref["db"]
                    or (instance["id"] == j["uid"] and s["parent"] == sid and s["id"] not in retiring)
                )
                for instance in state["instances"].values()
                for s in instance["records"].values()
            ),
            "仍有共享引用或子站未解除",
        )
        require(
            not any(k != ref["root"] and g == meta["gen"] for k, g in state["paths"].items())
            and not any(k != ref["db"] and d["gen"] == meta["gen"] for k, d in state["dbs"].items()),
            "物理资源已被复用",
        )
        base = self.src.volume(meta["gen"])
        root, path = base / "files", base / "data.db"
        if root.exists() or root.is_symlink():
            require(
                not root.is_symlink()
                and not root.is_mount()
                and [root.stat().st_dev, root.stat().st_ino] == meta["inode"],
                "目录已被替换",
            )
            scan = transfer.scan(root)
            require(
                not scan["exceptions"]
                and scan["excluded"] == meta["excluded"]
                and digest(scan["manifest"]) == meta["files_hash"],
                "目录有例外或新写入，需人工核对",
            )
        else:
            require(started("remove_dir"), "站点目录消失")
        if path.exists() or path.is_symlink():
            require(
                not path.is_symlink()
                and path.stat().st_nlink == 1
                and snapshot.inspect_site(path)["digest"] == meta["db_hash"],
                "源库发生新写入或归属异常",
            )
        else:
            require(started("remove_db"), "源库消失")
        return ref, state

    def review(self, job, sid):
        j = self.job(job)
        r = find(j, sid)
        self._fresh(j, r)
        ref, state = self._guard(j, r, j["ids"])
        db = ref["db"]
        account = ref["resources"]["account"]
        shared = r.get("approved_shared", False) or any(
            k != db and d["account"] == account for k, d in state["dbs"].items()
        )
        pending = [s for s in STEPS if not self.store.recorded(job, j["revision"], sid, s)]
        view = dict(
            host=self.src.id,
            instance=j["uid"],
            domain=ref["domain"],
            id=sid,
            db=db,
            account=account,
            shared=shared,
            root=ref["root"],
            proxy=ref["proxy_id"],
            excluded=ref["resources"]["excluded"],
            exceptions=ref["resources"]["exceptions"],
            public_archives=ref["resources"].get("public_archives", []),
            backup=state["backups"].get(db, {"status": "unknown"}),
            traffic=state["traffic"].get(db, 0),
            writes=state["writes"].get(db, 0),
            pending=pending,
            expires=r["receipt"]["expires"],
        )
        now = self.store.now()
        require(view["expires"] > now, "复验已到期，请重新复验")
        return dict(view, token=digest([job, j["hash"], r["receipt"]["bound"], view]), checked_at=now)

    def cleanup(self, job, sid, token, confirmed, backup_ack=False):
        return self.cleanup_batch(job, [{"site": sid, "token": token, "backup_ack": backup_ack}], confirmed)

    def cleanup_batch(self, job, reviews, confirmed):
        """Every site needs a separate fresh review. Share one route refresh per approved set."""
        with self.locked(self.job(job)) as j:
            require(confirmed is True and type(reviews) is list and reviews, "请逐站核对并二次确认")
            ids = sorted(item["site"] for item in reviews)
            require(len(set(ids)) == len(ids), "核销站点重复")
            scope = digest([job, j["revision"], ids])
            pending = {}
            for item in reviews:
                sid = item["site"]
                r = find(j, sid)
                view = self.review(job, sid)
                require(fresh_equal(view["token"], item["token"]), "清源清单已变化，请再次核对")
                require(
                    view["backup"]["status"] == "success" or item.get("backup_ack") is True,
                    "请确认知悉备份缺失、失败或未知的风险",
                )
                require(r.get("retirement", scope) == scope, "恢复必须选择原核准的清源批次")
                require(r.get("approved_shared", view["shared"]) == view["shared"], "账号排他性有变化")
                self._guard(j, r, ids)
                if "sample" not in r:
                    r["sample"] = self.src.sample_neighbors(j["uid"], j["ids"])
                r.update(phase="CLEANING", approved_shared=view["shared"], retirement=scope)
                pending[sid] = view["pending"]
            self.save(j)
            # Children detach first. No database or directory is retired before all proxies stop.
            batch = [r for r in reversed(j["rows"]) if r["id"] in ids]
            for name in STEPS:
                for r in batch:
                    if name not in pending[r["id"]]:
                        continue
                    self._fresh(j, r)
                    ref, _ = self._guard(j, r, ids if name == "stop" else ())
                    self._retire(j, r, ref, name, r["approved_shared"])
                    self._hit("after_" + name, r["id"])
            for r in batch:
                r.update(phase="DONE", finished=self.store.now())
                r.pop("receipt", None)
            self.save(j)
            if j["closed"]:
                self.gate.revoke(job)

    def _retire(self, j, r, ref, step, shared):
        uid, sid = j["uid"], str(ref["id"])
        pid, db, root = str(ref["proxy_id"]), ref["db"], ref["root"]
        meta = ref["resources"]
        base = self.src.volume(meta["gen"])
        key = j["id"] + "-retire-" + r["retirement"]

        def change(state):
            rows = state["instances"][uid]["records"]
            if step == "stop":
                state["proxies"][pid]["enabled"] = False
            elif step == "detach":
                record = rows.get(sid)
                require(
                    record and record["id"] == ref["id"] and record["db"] == db and record["root"] == root,
                    "三重条件未唯一命中",
                )
                del rows[sid]
            elif step == "remove_proxy":
                self.src.remove_proxy(state, int(pid), remove_path=0)
            elif step == "remove_db":
                account = meta["account"]
                other = any(k != db and d["account"] == account for k, d in state["dbs"].items())
                require(shared or not other, "账号归属有变化")
                if (base / "data.db").exists():
                    (base / "data.db").unlink()
                state["dbs"].pop(db, None)
                if not shared and account in state["accounts"]:
                    state["accounts"].remove(account)
            elif step == "remove_dir":
                self.src.remove_files(ref)
                state["paths"].pop(root, None)

        def apply():
            require(r["receipt"]["expires"] > self.store.now(), "目标复验已到期，暂停后续核销")
            if step == "refresh":
                if key not in self.src.instance(uid)["restarts"]:
                    self.src.restart(uid, key)
            else:
                self.src.mutate(change)

        def read():
            state = self.src.state()
            if step == "stop":
                return not state["proxies"][pid]["enabled"]
            if step == "detach":
                return sid not in state["instances"][uid]["records"]
            if step == "refresh":
                return key in state["instances"][uid]["restarts"] and self.src.neighbors(uid, r["sample"])
            if step == "remove_proxy":
                return (
                    pid not in state["proxies"]
                    and root in state["paths"]
                    and (base / "files").is_dir()
                    and all(p["nginx_ok"] for p in state["proxies"].values())
                )
            if step == "remove_db":
                return (
                    db not in state["dbs"]
                    and not (base / "data.db").exists()
                    and (meta["account"] in state["accounts"]) == shared
                )
            return root not in state["paths"] and not (base / "files").exists()

        self._step(j, r, step, True, apply, read, self.src)

    def archive(self, job, sid, confirmed):
        with self.locked(self.job(job)) as j:
            row = find(j, sid)
            require(
                confirmed is True and row["phase"] in ("PREFLIGHT", PENDING, "WRITABLE", "RECHECKED"),
                "当前步骤不能归档",
            )
            require(j["started"] or len(j["rows"]) == 1, "预检中请按整批撤销")
            row.update(phase="ARCHIVED", finished=self.store.now())
            self.store.event(job, j["revision"], sid, "archive", "verified", j["hash"])
            self.save(j)
            if j["closed"]:
                self.gate.revoke(job)
