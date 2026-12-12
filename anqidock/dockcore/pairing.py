"""Target-side state machine. These methods are not generic network dispatchers."""

import hashlib
import hmac
import secrets
import threading

from .guard import Denied, digest, number, require


class TemporaryAPI:
    """Simulation of an explicitly approved, process-scoped panel signing session."""

    def __init__(self):
        self._keys = {}
        self._expiry = {}
        self._lock = threading.RLock()

    def authorize(self, job, evidence, consent, panel_open, whitelisted, key):
        require(
            evidence.get("reason") == "version_route_blocked"
            and evidence.get("version")
            and evidence.get("verified") is True,
            "仅已实测的面板版本路由限制允许申请临时通道",
        )
        require(
            consent is True and panel_open is True and whitelisted is True,
            "须当次授权并由目标管理员手动确认面板 API 与出口 IP 白名单",
        )
        require(isinstance(key, bytearray) and 16 <= len(key) <= 256, "临时授权无效")
        with self._lock:
            self.clear(job)
            self._keys[job] = key
            timer = threading.Timer(3600, self.clear, args=(job, key))
            timer.daemon = True
            self._expiry[job] = timer
            timer.start()

    def sign(self, job, method, now):
        with self._lock:
            require(
                method in {"submit", "chunk", "status", "verify"} and job in self._keys,
                "临时签名通道需要重新授权",
            )
            inner = hashlib.md5(self._keys[job]).hexdigest()
            return hashlib.md5((str(now) + inner).encode("ascii")).hexdigest()

    def clear(self, job, expected=None):
        with self._lock:
            # A previous grant's timer must not erase a replacement.
            if expected is not None and self._keys.get(job) is not expected:
                return
            key = self._keys.pop(job, None)
            if key is not None:
                key[:] = bytes(len(key))
                self._expiry.pop(job).cancel()

    def close(self):
        with self._lock:
            for job in list(self._keys):
                self.clear(job)

    def has(self, job):
        with self._lock:
            return job in self._keys


class Gate:
    def __init__(self, store, host):
        self.store = store
        self.host = host
        self.api = TemporaryAPI()

    def issue(self, instance, sites, quota, ttl=600):
        number(sites, 1, 100)
        number(quota, 1, 1 << 44)
        number(ttl, 1, 600)
        code = secrets.token_urlsafe(32)
        with self.store.tx() as db:
            db.execute("UPDATE tickets SET revoked=1 WHERE instance=? AND consumed IS NULL", (instance,))
            db.execute(
                "INSERT INTO tickets VALUES(?,?,?,?,?,?,NULL,0)",
                (digest(code), self.host, instance, self.store.now() + ttl, sites, quota),
            )
        return code

    def windows(self):
        with self.store.tx(False) as db:
            return [
                dict(row)
                for row in db.execute(
                    "SELECT instance,sites,quota,expires FROM tickets WHERE consumed IS NULL "
                    "AND revoked=0 AND expires>?",
                    (self.store.now(),),
                )
            ]

    def consume(self, code, job, source, origin, ids, footprint):
        require(source != self.host, "源机与目标机指纹相同，禁止自迁")
        require(
            type(code) is str and len(code) == 43 and ids and len(set(ids)) == len(ids),
            "接收码或站点范围无效",
        )
        key = "grant/" + job
        binding = digest([source, origin, sorted(ids), self.host, job])
        with self.store.tx() as db:
            ticket = db.execute(
                "SELECT * FROM tickets WHERE hash=? AND host=? AND revoked=0 "
                "AND consumed IS NULL AND expires>?",
                (digest(code), self.host, self.store.now()),
            ).fetchone()
            require(ticket is not None, "接收码已失效、已使用或不匹配，请重新授权")
            require(
                len(ids) <= ticket["sites"] and 0 <= footprint <= ticket["quota"],
                "超出目标端站数或容量上限",
            )
            old = self.store.read(db, key)
            require(
                not old or (old["binding"] == binding and old["instance"] == ticket["instance"]),
                "续传必须绑定原实例和原站点清单",
            )
            db.execute("UPDATE tickets SET consumed=? WHERE hash=?", (binding, digest(code)))
            grant = dict(
                binding=binding,
                instance=ticket["instance"],
                source=source,
                origin=origin,
                ids=sorted(ids),
                target=self.host,
                job=job,
                quota=ticket["quota"],
                expires=self.store.now() + 3600,
                approved=False,
                started=False,
                plan=None,
                revoked=False,
            )
            self.store.save(db, key, grant)
        return grant

    def active(self, grant):
        valid = bool(
            grant
            and not grant["revoked"]
            and grant["expires"] > self.store.now()
            and grant["target"] == self.host
        )
        if grant and not valid:
            self.api.clear(grant["job"])
        return valid

    def check(self, job, plan=None, started=False):
        grant = self.store.get("grant/" + job)
        require(self.active(grant), "需要重新授权")
        if plan is not None:
            require(grant["plan"] == plan, "计划版本已变更，请重新核准")
        if started:
            require(grant["started"] and grant["approved"], "目标核准与源端确认尚未完成")
        return grant

    def transition(self, job, action, plan, revision, ids, footprint):
        key = "grant/" + job
        with self.store.tx() as db:
            g = self.store.read(db, key)
            require(
                self.active(g) and sorted(ids) == g["ids"] and 0 <= footprint <= g["quota"],
                "授权已失效或范围不匹配",
            )
            if action == "submit":
                require(not g["started"] and revision > g.get("revision", 0), "不能覆盖已执行的计划")
                g.update(plan=plan, approved=False, revision=revision)
            elif (
                action == "start"
                and g["started"]
                and g["approved"]
                and plan == g["plan"]
                and revision == g["revision"]
            ):
                # A reply can be lost between remote commit and source acknowledgement.
                return g
            else:
                require(
                    plan == g["plan"] and revision == g["revision"] and not g["started"],
                    "计划已变更或执行，请重新核对",
                )
                if action == "approve":
                    g["approved"] = True
                elif action == "start" and g["approved"]:
                    g["started"] = True
                else:
                    raise Denied("请先在目标端核准当前计划")
            self.store.save(db, key, g)
        return g

    def revoke(self, job=None):
        with self.store.tx() as db:
            if job is None:
                db.execute("UPDATE tickets SET revoked=1 WHERE consumed IS NULL")
            else:
                g = self.store.read(db, "grant/" + job)
                if g:
                    g.update(revoked=True, approved=False, started=False)
                    self.store.save(db, "grant/" + job, g)
                self.api.clear(job)

    def attest(self, job, site, plan, challenge, probe):
        """Fresh online evidence, bound to a one-time challenge on the source."""
        grant = self.check(job, plan, True)
        require(site in grant["ids"], "复验超出核准范围")
        evidence = probe()
        require(evidence, "目标回环复验失败")
        self.check(job, plan, True)
        return digest([challenge, job, site, grant["instance"], grant["binding"], plan, evidence])


def fresh_equal(expected, actual):
    return bool(expected and actual and hmac.compare_digest(expected, actual))
