"""Private ledger. A separate SQLite lock file survives worker crashes without stale PIDs."""

import csv
import io
import json
import os
import re
import sqlite3
import stat
import time
from contextlib import contextmanager
from pathlib import Path

from .guard import Denied, canonical, digest, require


SCHEMA = """
CREATE TABLE IF NOT EXISTS docs(k TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tickets(
    hash TEXT PRIMARY KEY, host TEXT, instance TEXT, expires INTEGER, sites INTEGER,
    quota INTEGER, consumed TEXT, revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS journal(
    seq INTEGER PRIMARY KEY, ts INTEGER, job TEXT, revision INTEGER, site INTEGER,
    step TEXT, phase TEXT, evidence TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS verified_effect ON journal(job,revision,site,step,phase)
    WHERE phase = 'verified' AND step NOT IN ('pair','approve','start','recheck','revoke','pause');
DROP INDEX IF EXISTS done_once;
"""
STEPS = {
    "create_db",
    "initialize",
    "proxy",
    "snapshot",
    "transfer",
    "import",
    "mount",
    "restart",
    "verify",
    "replace",
    "lock",
    "enable",
    "stop",
    "detach",
    "refresh",
    "remove_proxy",
    "remove_db",
    "remove_dir",
    "approve",
    "start",
    "recheck",
    "pair",
    "revoke",
    "archive",
    "pause",
    "retire",
    "publish",
    "repair",
    "resync",
}


def private_dir(path):
    path = Path(path).absolute()
    require(not path.is_symlink() and path.resolve() == path, "私有目录路径异常")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(stat.S_ISDIR(path.lstat().st_mode), "私有目录无效")
    if os.name == "posix":
        os.chmod(path, 0o700)
    return path


def _open(path, timeout):
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and not path.is_symlink(), "账本路径异常")
        if os.name == "posix":
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    db = sqlite3.connect(str(path), timeout=timeout, isolation_level=None)
    db.row_factory = sqlite3.Row
    return db


class Ledger:
    def __init__(self, path, clock=time.time):
        self.base = private_dir(path)
        self.path = self.base / "ledger.sqlite"
        self.clock = clock
        db = _open(self.path, 5)
        try:
            db.executescript(SCHEMA)
        finally:
            db.close()

    def now(self):
        return int(self.clock())

    @contextmanager
    def tx(self, write=True):
        db = _open(self.path, 5)
        try:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
            db.commit()
        finally:
            db.close()

    @contextmanager
    def lock(self, instance):
        db = _open(self.base / ("lock-" + digest(instance) + ".sqlite"), 0)
        try:
            try:
                db.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError:
                raise Denied("实例正在执行另一项变更，请稍后再试") from None
            yield
        finally:
            db.close()

    @staticmethod
    def read(db, key, default=None):
        row = db.execute("SELECT body FROM docs WHERE k=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    @staticmethod
    def save(db, key, value):
        db.execute("INSERT OR REPLACE INTO docs VALUES(?,?)", (key, canonical(value)))

    def get(self, key, default=None):
        with self.tx(False) as db:
            return self.read(db, key, default)

    def put(self, key, value):
        with self.tx() as db:
            self.save(db, key, value)

    def delete(self, key):
        with self.tx() as db:
            db.execute("DELETE FROM docs WHERE k=?", (key,))

    def listing(self, prefix):
        with self.tx(False) as db:
            return [
                json.loads(r[0])
                for r in db.execute(
                    "SELECT body FROM docs WHERE substr(k,1,?)=? ORDER BY rowid DESC", (len(prefix), prefix)
                )
            ]

    def event(self, job, rev, site, step, phase, evidence):
        require(
            step in STEPS
            and phase in {"intent", "verified", "failed", "blocked"}
            and re.fullmatch("[a-f0-9]{16,64}", job)
            and type(site) is int
            and type(rev) is int,
            "审计字段无效",
        )
        with self.tx() as db:
            db.execute(
                "INSERT OR IGNORE INTO journal VALUES(NULL,?,?,?,?,?,?,?)",
                (self.now(), job, rev, site, step, phase, digest(evidence)),
            )

    def recorded(self, job, rev, site, step, phase="verified"):
        with self.tx(False) as db:
            return (
                db.execute(
                    "SELECT 1 FROM journal WHERE job=? AND revision=? AND site=? AND step=? AND phase=?",
                    (job, rev, site, step, phase),
                ).fetchone()
                is not None
            )

    def perform(self, job, rev, site, step, expected, apply, observe, interrupt=None):
        """Never repeat a verified step. Recover lost acknowledgements via ownership readback."""
        key = (job, rev, site, step)
        if self.recorded(*key):
            return
        pending = self.recorded(*key, "intent")
        self.event(*key, "intent", expected)
        try:
            if not pending or observe() != expected:
                apply()
                if interrupt:
                    interrupt(step)
            result = observe()
            require(result == expected, "操作后回读与计划不符，已中止")
        except Exception as exc:
            self.event(*key, "failed", type(exc).__name__)
            raise
        self.event(*key, "verified", result)

    def events(self, job=None):
        with self.tx(False) as db:
            return [
                dict(x)
                for x in db.execute(
                    "SELECT * FROM journal WHERE (? IS NULL OR job=?) ORDER BY seq", (job, job)
                )
            ]

    def _audit_rows(self, job):
        """Correlate immutable endpoints and assigned IDs. Do not export the job documents."""
        rows = self.events(job)
        scopes = {}
        with self.tx(False) as db:
            for row in rows:
                jid = row["job"]
                if jid not in scopes:
                    doc = self.read(db, "job/" + jid) or self.read(db, "local/" + jid, {})
                    ids = (
                        doc.get("source", doc.get("host")),
                        doc.get("uid"),
                        doc.get("target"),
                        doc.get("dest"),
                    )
                    fingerprints = [
                        s if isinstance(s, str) and re.fullmatch("[a-f0-9]{16,64}", s) else None
                        for s in ids
                    ]
                    matches = {r["id"]: r for r in doc.get("rows", []) if "source" in r and "id" in r}
                    scopes[jid] = fingerprints, matches
                (src, origin, dst, dest), matches = scopes[jid]
                match = matches.get(row["site"], {})
                row.update(source_host=src, source_instance=origin, target_host=dst, target_instance=dest)
                for field, value in (
                    ("source_proxy", match.get("source", {}).get("proxy_id")),
                    ("target_site", match.get("new_id")),
                    ("target_proxy", match.get("proxy_id")),
                ):
                    row[field] = value if type(value) is int and value > 0 else None
        return rows

    def export(self, fmt, job=None):
        rows = self._audit_rows(job)
        if fmt == "json":
            return canonical(rows)
        require(fmt == "csv", "未知导出格式")
        buf = io.StringIO(newline="")
        columns = (
            "seq ts job revision site step phase evidence source_host source_instance "
            "target_host target_instance source_proxy target_site target_proxy"
        )
        writer = csv.DictWriter(buf, fieldnames=columns.split())
        writer.writeheader()
        writer.writerows(rows)
        return "\ufeff" + buf.getvalue()

    def uninstall(self):
        with self.tx() as db:
            for row in db.execute("SELECT body FROM docs WHERE k LIKE 'job/%'"):
                require(json.loads(row[0]).get("closed") is True, "仍有活动任务，禁止卸载")
            db.execute("DELETE FROM tickets")
            db.execute("DELETE FROM docs WHERE k LIKE 'grant/%' OR k LIKE 'challenge/%'")
