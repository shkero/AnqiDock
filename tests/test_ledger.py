import json
import os
import secrets
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from anqidock.dockcore.guard import Denied
from anqidock.dockcore.ledger import Ledger
from anqidock.dockcore.pairing import Gate, TemporaryAPI


class SecurityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.now = 100
        self.store = Ledger(Path(temp.name) / "state", lambda: self.now)
        self.gate = Gate(self.store, "target")
        self.job = secrets.token_hex(12)

    def test_atomic_single_use_and_revoke(self):
        gate = self.gate
        code = gate.issue("anqi2", 1, 8192)
        with self.assertRaises(Denied):
            gate.consume(code, self.job, "target", "anqi", [2], 1)
        with self.assertRaises(Denied):
            gate.consume(code, self.job, "source", "anqi", [2, 3], 1)

        def consume(i):
            try:
                return gate.consume(code, self.job, "source", "anqi", [2], 4096)
            except Denied:
                return None

        with ThreadPoolExecutor(max_workers=6) as pool:
            self.assertEqual(sum(bool(x) for x in pool.map(consume, range(12))), 1)
        self.assertFalse(gate.windows())
        self.assertNotIn(code.encode(), self.store.path.read_bytes())
        gate.transition(self.job, "submit", "v1", 1, [2], 4000)
        with self.assertRaises(Denied):
            gate.transition(self.job, "start", "v1", 1, [2], 4000)
        gate.transition(self.job, "approve", "v1", 1, [2], 4000)
        gate.transition(self.job, "submit", "v2", 2, [2], 4000)
        with self.assertRaises(Denied):
            gate.transition(self.job, "start", "v2", 2, [2], 4000)
        gate.revoke(self.job)
        with self.assertRaises(Denied):
            gate.check(self.job)
        new = gate.issue("anqi2", 2, 8192)
        with self.assertRaises(Denied):
            gate.consume(new, self.job, "source", "anqi", [3], 1)
        self.now += 600
        with self.assertRaises(Denied):
            gate.consume(new, self.job, "source", "anqi", [2], 1)

    def test_scoped_temporary_signature(self):
        allow = dict(reason="version_route_blocked", verified=True, version="offline/v1")
        api = self.gate.api
        key = bytearray(secrets.token_hex(20).encode())
        original = bytes(key)
        for cause in ["timeout", "tls", "expired", "refused"]:
            with self.assertRaises(Denied):
                api.authorize(self.job, dict(allow, reason=cause), True, True, True, key)
        for flags in [(False, True, True), (True, False, True), (True, True, False)]:
            with self.assertRaises(Denied):
                api.authorize(self.job, allow, *flags, key)
        api.authorize(self.job, allow, True, True, True, key)
        self.assertEqual(len(api.sign(self.job, "chunk", 111)), 32)
        with self.assertRaises(Denied):
            api.sign(self.job, "delete", 111)
        with self.assertRaises(Denied):
            TemporaryAPI().sign(self.job, "chunk", 111)
        self.gate.revoke(self.job)
        self.assertFalse(any(key))
        self.assertNotIn(original, self.store.path.read_bytes())

    def test_independent_lock_and_lost_ack(self):
        store = self.store
        with store.lock("a"), store.lock("b"), self.assertRaises(Denied):
            store.lock("a").__enter__()
        if os.name == "posix":
            self.assertEqual(store.path.stat().st_mode & 0o777, 0o600)
        effects = []

        def crash(step):
            raise ConnectionError("lost")

        args = (self.job, 1, 2, "proxy", 1, lambda: effects.append(True), lambda: len(effects))
        with self.assertRaises(ConnectionError):
            store.perform(*args, interrupt=crash)
        Ledger(store.base).perform(*args)
        store.perform(*args)
        self.assertEqual(len(effects), 1)
        self.assertTrue(store.export("csv").startswith("\ufeff"))
        self.assertEqual(json.loads(store.export("json"))[-1]["phase"], "verified")
        store.put("job/" + self.job, {"closed": False})
        with self.assertRaises(Denied):
            store.uninstall()
        store.put("job/" + self.job, {"closed": True})
        self.gate.issue("a", 1, 1)
        store.uninstall()
        self.assertFalse(self.gate.windows())
