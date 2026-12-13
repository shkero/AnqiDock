"""Minimal private JSON state store and non-blocking instance file lock.

Stores zero database passwords or credentials; only manual instance hints,
pending deferred-registration site specs, and bounded sanitized audit events.
Compatible with Python 3.7 through Python 3.13+.
"""

from contextlib import contextmanager
import re
import json
import os
from pathlib import Path
import stat
import threading
import time

from .guard import Denied, canonical, digest, require

try:
    import fcntl
except ImportError:
    fcntl = None

try:
    import msvcrt
except ImportError:
    msvcrt = None

_PROCESS_LOCKS_GUARD = threading.Lock()
_ACTIVE_SCOPES = set()


def private_dir(path):
    target = Path(path).absolute()
    require(not target.is_symlink() and target.resolve() == target, "私有目录路径异常")
    target.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = target.lstat()
    require(stat.S_ISDIR(st.st_mode), "私有目录无效")
    if os.name == "posix":
        os.chmod(str(target), 0o700)
    return target


def _write_atomic_0600(path, text):
    tmp = path.with_name(path.name + ".tmp." + str(os.getpid()) + "." + str(threading.get_ident()))
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp), flags, 0o600)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        data = text.encode("utf-8")
        os.write(fd, data)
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
        st = self.path.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "状态文件无效")
        raw = self.path.read_text("utf-8")
        data = json.loads(raw) if raw.strip() else {}
        return {
            "seq": int(data.get("seq", 100000)),
            "manual": dict(data.get("manual") or {}),
            "pending": list(data.get("pending") or []),
            "audit": list(data.get("audit") or []),
        }

    def _save(self, doc):
        _write_atomic_0600(self.path, canonical(doc))

    @contextmanager
    def lock(self, scope):
        lock_file = self.base / ("lock-" + digest(scope)[:16] + ".lck")
        scope_key = str(lock_file)
        with _PROCESS_LOCKS_GUARD:
            if scope_key in _ACTIVE_SCOPES:
                raise Denied("实例正在执行另一项变更，请稍后再试")
            _ACTIVE_SCOPES.add(scope_key)
        fd = None
        locked_os = False
        try:
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(scope_key, flags, 0o600)
            if fcntl is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked_os = True
                except OSError:
                    raise Denied("实例正在执行另一项变更，请稍后再试") from None
            elif msvcrt is not None:
                try:
                    os.write(fd, b"1")
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    locked_os = True
                except OSError:
                    raise Denied("实例正在执行另一项变更，请稍后再试") from None
            yield
        finally:
            if fd is not None:
                try:
                    if locked_os:
                        if fcntl is not None:
                            fcntl.flock(fd, fcntl.LOCK_UN)
                        elif msvcrt is not None:
                            os.lseek(fd, 0, os.SEEK_SET)
                            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
                try:
                    os.close(fd)
                except OSError:
                    pass
            with _PROCESS_LOCKS_GUARD:
                _ACTIVE_SCOPES.discard(scope_key)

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
            replaced = False
            for idx, cur in enumerate(doc["pending"]):
                if (
                    cur.get("uid") == record.get("uid")
                    and (cur.get("id") == record.get("id") or cur.get("domain") == record.get("domain"))
                ):
                    record["id"] = cur["id"]
                    doc["pending"][idx] = record
                    replaced = True
                    break
            if not replaced:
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
        phases = {
            "prepare": "pending",
            "activate": "enabled",
            "repair": "repaired",
            "rollback": "rolled_back",
            "cleanup": "cleaned",
        }
        step = row.get("step")
        if step not in phases:
            return None
        phase = row.get("phase")
        if phase == "verified":
            phase = phases[step]
        if phase not in (phases[step], "failed"):
            return None
        # Never forward raw exception messages, SQL, legacy summaries or credentials.
        domain = str(row.get("domain") or "")
        if not re.fullmatch(r"[a-zA-Z0-9._-]{1,253}", domain):
            domain = ""
        detail = str(row.get("detail") or "")
        if not re.fullmatch(
            r"空库 [a-zA-Z0-9_]{1,64} · (?:目录与|停用|暂停态)反代|恢复 :[0-9]{1,5} 宝塔原生反代|已从主库移除残留登记|已清理失效待办记录",
            detail,
        ):
            detail = {
                "prepare": "分站资源已准备，等待导入",
                "activate": "写入主库并刷新实例",
                "repair": "已恢复宝塔原生反代",
                "rollback": "验站未通过，已回退主库登记",
                "cleanup": "已从主库移除残留登记",
            }[step]
        if phase == "failed":
            detail = "操作未完成，请重新检查"
        return dict(ts=int(row.get("ts") or 0), instance=str(row.get("instance") or ""),
                    site=int(row.get("site") or 0), step=step, phase=phase, domain=domain, detail=detail)

    def audit(self, step, uid, site_id, phase, summary="", domain="", detail=""):
        event = self._event(dict(ts=self.now(), instance=uid, site=site_id, step=step,
                                 phase=phase, domain=domain, detail=detail))
        require(event is not None, "操作记录类型无效")
        with self._guard:
            doc = self._load()
            doc["audit"] = doc["audit"][-199:] + [event]
            self._save(doc)

    def recent_audit(self):
        with self._guard:
            rows = self._load()["audit"]
        events = []
        for row in reversed(rows):
            try:
                event = self._event(row)
            except (TypeError, ValueError, AttributeError, OverflowError):
                continue
            if event:
                events.append(event)
            if len(events) == 20:
                break
        return events
