"""Minimal private JSON state store and instance lock (zero passwords stored).

Compatible with Python 3.7 through Python 3.13+.
"""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import threading
import time

from .reconcile import Denied, require

try:
    import fcntl
except ImportError:
    fcntl = None

_LOCK_GUARD = threading.Lock()
_ACTIVE_SCOPES = set()
_AUDIT_PHASES = {
    "prepare": ("pending", "分站资源已准备，等待导入"),
    "import": ("imported", "已导入站点包与数据库"),
    "activate": ("enabled", "写入主库并刷新实例"),
    "repair": ("repaired", "已恢复宝塔原生反代"),
    "rollback": ("rolled_back", "验站未通过，已回退主库登记"),
    "cleanup": ("cleaned", "已从主库移除残留登记"),
    "delete": ("deleted", "已删除分站及关联反代、数据库与目录"),
}


def private_dir(path):
    target = Path(path).absolute()
    require(not target.is_symlink() and target.resolve() == target, "私有目录路径异常")
    target.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(str(target), 0o700)
    return target


def _write_atomic_0600(path, doc):
    text = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    tmp = path.with_name(path.name + ".tmp." + str(os.getpid()) + "." + str(threading.get_ident()))
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp), flags, 0o600)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        os.write(fd, text.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(str(tmp), str(path))
    if os.name == "posix":
        os.chmod(str(path), 0o600)


class StateStore(object):
    def __init__(self, base_dir, clock=time.time):
        self.base = private_dir(base_dir)
        self.path = self.base / "state.json"
        self.clock = clock
        self._guard = threading.RLock()
        if not self.path.exists():
            self._save({"seq": 100000, "manual": {}, "pending": [], "audit": []})

    def now(self):
        return int(self.clock())

    def _load(self):
        if not self.path.exists():
            return {"seq": 100000, "manual": {}, "pending": [], "audit": []}
        require(not self.path.is_symlink(), "状态文件路径异常")
        raw = self.path.read_text("utf-8")
        data = json.loads(raw) if raw.strip() else {}
        return {
            "seq": int(data.get("seq", 100000)),
            "manual": dict(data.get("manual") or {}),
            "pending": list(data.get("pending") or []),
            "audit": list(data.get("audit") or []),
        }

    def _save(self, doc):
        _write_atomic_0600(self.path, doc)

    @contextmanager
    def lock(self, scope):
        tag = hashlib.sha256(str(scope).encode("utf-8")).hexdigest()[:16]
        lock_path = str(self.base / ("lock-" + tag + ".lck"))
        with _LOCK_GUARD:
            if lock_path in _ACTIVE_SCOPES:
                raise Denied("实例正在执行另一项变更，请稍后再试")
            _ACTIVE_SCOPES.add(lock_path)
        fd = None
        locked = False
        try:
            if fcntl is not None:
                flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(lock_path, flags, 0o600)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                except OSError:
                    raise Denied("实例正在执行另一项变更，请稍后再试") from None
            yield
        finally:
            if fd is not None:
                if locked:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                try:
                    os.close(fd)
                except OSError:
                    pass
            with _LOCK_GUARD:
                _ACTIVE_SCOPES.discard(lock_path)

    def remember_manual(self, uid, path, port):
        if not path or not isinstance(port, int) or not (1 <= port <= 65535):
            return
        with self._guard:
            doc = self._load()
            doc["manual"][str(uid)] = {"uid": str(uid), "path": str(path), "port": int(port)}
            self._save(doc)

    def manual_entries(self):
        with self._guard:
            return list(self._load()["manual"].values())

    def pending_for(self, uid=None):
        with self._guard:
            items = self._load()["pending"]
            if uid is None:
                return [dict(x) for x in items]
            return [dict(x) for x in items if x.get("uid") == uid]

    def find_pending(self, uid, sid):
        for item in self.pending_for(uid):
            if int(item.get("id", 0)) == int(sid):
                return item
        return None

    def upsert_pending(self, entry):
        with self._guard:
            doc = self._load()
            record = dict(entry)
            if not record.get("id"):
                doc["seq"] = int(doc["seq"]) + 1
                record["id"] = doc["seq"]
            for idx, cur in enumerate(doc["pending"]):
                if cur.get("uid") == record.get("uid") and (
                    cur.get("id") == record.get("id") or cur.get("domain") == record.get("domain")
                ):
                    record["id"] = cur["id"]
                    doc["pending"][idx] = record
                    break
            else:
                doc["pending"].append(record)
            self._save(doc)
            return dict(record)

    def remove_pending(self, uid, sid):
        with self._guard:
            doc = self._load()
            doc["pending"] = [
                x for x in doc["pending"]
                if not (x.get("uid") == uid and int(x.get("id", 0)) == int(sid))
            ]
            self._save(doc)

    @staticmethod
    def _event(row):
        step = row.get("step")
        if step not in _AUDIT_PHASES:
            return None
        ok_phase, default_detail = _AUDIT_PHASES[step]
        phase = row.get("phase")
        rollback_event = step in ("import", "rollback") and phase in ("rolled_back", "rollback_failed")
        partial_delete = step == "delete" and phase == "delete_partial"
        if phase not in (ok_phase, "failed") and not rollback_event and not partial_delete:
            return None
        domain = str(row.get("domain") or "")
        if not re.fullmatch(r"[a-zA-Z0-9._-]{1,253}", domain):
            domain = ""
        raw_detail = str(row.get("detail") or "").strip()
        is_safe_detail = (
            bool(raw_detail)
            and len(raw_detail) <= 80
            and not any(tok in raw_detail.lower() for tok in ("=", "select", "password", "token", "<", ">"))
        )
        if phase == "rollback_failed":
            detail = "回退未确认完成，请核对分站数据库和目录" if step == "import" else "回退未确认完成，请核对主库登记、反代和实例状态"
        elif phase == "delete_partial":
            detail = "主库登记已移除，部分关联资源待人工核对"
        elif step == "import" and phase == "rolled_back":
            detail = "导入未完成，已回退，可重新导入"
        elif phase == "failed":
            detail = raw_detail if is_safe_detail else ("导入未完成，未写入分站数据" if step == "import" else "操作未完成，请重新检查")
        elif is_safe_detail:
            detail = raw_detail
        else:
            detail = default_detail
        return dict(
            ts=int(row.get("ts") or 0),
            instance=str(row.get("instance") or ""),
            site=int(row.get("site") or 0),
            step=step,
            phase=phase,
            domain=domain,
            detail=detail,
        )

    def audit(self, step, uid, site_id, phase, domain="", detail=""):
        event = self._event(dict(
            ts=self.now(), instance=uid, site=site_id, step=step,
            phase=phase, domain=domain, detail=detail,
        ))
        require(event is not None, "操作记录类型无效")
        with self._guard:
            doc = self._load()
            doc["audit"] = doc["audit"][-49:] + [event]
            self._save(doc)

    def recent_audit(self):
        with self._guard:
            rows = self._load()["audit"]
        events = []
        for row in reversed(rows):
            event = self._event(row)
            if event:
                events.append(event)
            if len(events) == 20:
                break
        return events
