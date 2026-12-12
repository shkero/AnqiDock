"""Assert operator-facing state, persistent side effects and restart boundaries together."""

import json
import secrets
import tempfile
import unittest
from pathlib import Path

from anqidock.dockcore.rpc import respond
from simulator.__main__ import state_path
from simulator.service import Lab


class ServiceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.path = state_path(self.home / "lab")
        self.now = 1900000000
        self.open_lab()

    def open_lab(self):
        self.lab = Lab(self.path, count=3, clock=lambda: self.now, anomalies=False, fixture_transfer=True)
        self.addCleanup(self.lab.close)
        self.uid = next(iter(self.lab.src.state()["instances"]))
        self.dest = next(iter(self.lab.dst.state()["instances"]))

    def source(self, op, **data):
        return self.lab.request("source", op, data)

    def target(self, op, **data):
        return self.lab.request("target", op, data)

    def issue(self):
        return self.target("issue", uid=self.dest, sites=1, mb=10, confirmed=True)["code"]

    def pair(self, **data):
        return self.source("pair", uid=self.uid, ids=[3], code=self.issue(), **data)["id"]

    def current(self):
        return self.source("poll")["jobs"][0]

    def test_only_reopen_marked_state_and_preserve_site_data(self):
        self.assertEqual(self.path, state_path(self.path))
        with self.assertRaises(ValueError):
            state_path(self.home)
        sid = self.lab.src.id
        self.lab.close()
        self.open_lab()
        self.assertEqual(self.lab.src.id, sid)
        self.assertEqual(len(self.source("state")["instances"][0]["sites"]), 4)

    def test_pairing_visibility_and_role_checks(self):
        initial = self.lab.dst.state()
        self.assertFalse(self.source("state")["jobs"])
        job = self.pair()
        j = self.current()
        self.assertTrue(j["paired"])
        self.assertIn("web-02", j["peer"])
        self.assertIn("web-01", self.target("poll")["jobs"][0]["peer"])
        params = dict(job=job, hash=j["hash"], confirmed=True)
        for role, op in [
            ("source", "approve"),
            ("target", "start"),
            ("target", "cleanup"),
            ("source", "issue"),
            ("source", "start"),
            ("target", "apply_sql"),
        ]:
            self.assertFalse(respond(self.lab.request, role, op, params)["ok"])
        self.assertEqual(self.lab.dst.state(), initial)
        self.target("revoke", **params)
        for role in ("target", "source"):
            result = self.lab.request(role, "state", {})["jobs"][0]
            self.assertFalse(result["paired"])
            self.assertNotIn("peer", result)
        self.source("reauthorize", job=job, code=self.issue())
        self.assertFalse(self.current()["approved"])
        self.assertEqual(self.lab.dst.state(), initial)

    def test_failed_acceptance_stays_in_middle_and_receipt_expiry_locks_both_ends(self):
        job = self.pair()
        params = dict(job=job, hash=self.current()["hash"], confirmed=True)
        self.target("approve", **params)
        next_id = self.lab.dst.instance(self.dest)["next"]
        self.lab.dst.faults["probe"] = {next_id: "fallback"}
        self.source("start", **params)
        self.lab.close()
        row = self.current()["rows"][0]
        self.assertEqual((row["percent"], row["lane"], row["cleanable"]), (100, 1, False))
        self.assertIn("正文", row["error"])
        self.open_lab()
        self.source("resume", **params)
        self.lab.close()
        self.assertEqual(self.current()["rows"][0]["lane"], 2)
        self.assertFalse(self.current()["rows"][0]["cleanable"])
        self.source("enable", site=3, **params)
        review = self.source("recheck", site=3, dns=True, **params)
        self.assertTrue(self.current()["rows"][0]["cleanable"])
        self.now += 120
        before = self.lab.src.state()
        self.assertFalse(self.current()["rows"][0]["cleanable"])
        result = respond(self.lab.request, "source", "cleanup", dict(params, site=3, token=review["token"]))
        self.assertFalse(result["ok"])
        self.assertEqual(before, self.lab.src.state())

    def restriction(self):
        self.lab.dst.mutate(
            lambda st: st.update(
                route="version_route_blocked", panel_open=True, whitelist=[self.lab.src.id]
            )
        )

    def test_signed_cancel_and_expiry_remove_credentials(self):
        self.restriction()
        secret = secrets.token_hex(24)
        job = self.pair(key=secret, consent=True)
        self.assertTrue(self.lab.flow.gate.api.has(job))
        self.now += 3600
        self.assertFalse(self.current()["paired"])
        self.assertFalse(self.lab.flow.gate.api.has(job))
        self.source("reauthorize", job=job, key=secret, consent=True, code=self.issue())
        self.assertTrue(self.current()["paired"])
        self.source("cancel", job=job, hash=self.current()["hash"], confirmed=True)
        self.assertFalse(self.lab.flow.gate.api.has(job))
        self.assertTrue(self.current()["closed"])
        self.assertFalse(self.current()["paired"])
        self.assertNotIn(secret, json.dumps(self.source("state")))
        self.assertNotIn(secret, json.dumps(self.target("state")))
        for item in self.home.rglob("*"):
            if item.is_file():
                self.assertNotIn(secret.encode(), item.read_bytes())

    def test_repeated_fresh_challenges_preserve_distinct_export_evidence(self):
        job = self.pair()
        token = self.current()["hash"]
        self.lab.flow.approve(job, token, True)
        self.lab.flow.confirm(job, token, True)
        self.lab.flow.run(job)
        self.lab.flow.enable(job, 3, token, True)
        first = self.lab.flow.recheck(job, 3, True)
        second = self.lab.flow.recheck(job, 3, True)
        self.assertNotEqual(first["token"], second["token"])
        exported = self.source("export", format="json")
        checks = [e for e in json.loads(exported) if e["step"] == "recheck"]
        self.assertEqual(len(checks), 2)
        self.assertNotEqual(checks[0]["evidence"], checks[1]["evidence"])
        self.assertEqual(checks[1]["target_instance"], self.dest)
        self.assertEqual(checks[0]["source_host"], self.lab.src.id)
        self.assertEqual(checks[0]["source_proxy"], 43)
        self.assertEqual(checks[1]["target_site"], self.current()["rows"][0]["new_id"])
        csv = self.source("export", format="csv")
        self.assertTrue(csv.startswith("\ufeffseq,"))
        for data in (csv, exported):
            self.assertNotIn(first["token"], data)
            self.assertNotIn(second["token"], data)
            self.assertNotIn("/www/", data)
            self.assertNotIn("b_example_com", data)

    def test_signed_completion_erases_key_before_process_exit(self):
        self.restriction()
        job = self.pair(key=secrets.token_hex(24), consent=True)
        params = dict(job=job, hash=self.current()["hash"], confirmed=True)
        self.target("approve", **params)
        self.lab.flow.confirm(job, params["hash"], True)
        self.lab.flow.run(job)
        self.assertFalse(self.lab.flow.gate.api.has(job))
        self.assertFalse(self.current()["paired"])
        self.assertEqual(self.current()["rows"][0]["phase"], "PENDING_CUTOVER")
        self.assertFalse(self.current()["rows"][0]["cleanable"])
