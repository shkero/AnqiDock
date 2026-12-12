"""Cross-check immutable scope, on-disk resources, operator projections and recovery."""

import json
import secrets
from unittest.mock import patch

from anqidock.dockcore.guard import Denied
from anqidock.dockcore.handoff import Handoff
from anqidock.dockcore.local import LocalPlans
from anqidock.dockcore.views import catalog, job_view
from tests.test_workflow import Fixture, fingerprint


class AcceptanceTests(Fixture):
    def view(self, target=False):
        return job_view(self.engine, self.engine.job(self.job), target)

    def sites(self):
        current = catalog(self.a.discover(), self.now, [self.view()])
        return {s["id"]: s for s in current["instances"][0]["sites"]}

    def test_new_site_between_pair_and_approval_never_joins_selection(self):
        plan = self.pair()
        actions = LocalPlans(self.a)
        extra = actions.plan(self.uid, ["new.example.com"])
        created = actions.execute(extra["id"], extra["hash"], True)[0]
        original = fingerprint(self.a)
        self.assertEqual(plan["ids"], [3])
        self.assertEqual([r["id"] for r in self.view(True)["rows"]], [3])
        self.assertIsNone(self.sites()[created["id"]]["job"])
        self.engine.approve(self.job, self.token, True)
        self.engine.confirm(self.job, self.token, True)
        self.engine = Handoff(self.a, self.b)
        self.engine.run(self.job)
        self.assertEqual(fingerprint(self.a), original)
        self.assertNotIn("new_example_com", self.b.state()["dbs"])
        self.assertEqual([i for i, s in self.sites().items() if s["pending"]], [3])
        self.engine.archive(self.job, 3, True)
        self.assertEqual(self.view()["rows"][0]["lane"], -1)
        self.assertFalse(any(s["pending"] for s in self.sites().values()))
        self.assertEqual(fingerprint(self.a), original)

    def test_same_host_alias_and_main_site_refused_before_any_business_write(self):
        original = fingerprint(self.a)
        alias = Handoff(self.a, self.a)
        code = alias.receive(self.uid, 1, 1024**3)
        for selection in ([1], [3], [3, 3]):
            with self.assertRaises(Denied):
                alias.pair(self.uid, selection, code)
        self.assertEqual(fingerprint(self.a), original)
        self.assertFalse(self.a.store.listing("job/"))
        self.assertEqual(len(alias.gate.windows()), 1)

    def test_existing_target_proxy_cannot_be_claimed_during_approval(self):
        self.pair()
        self.b.mutate(lambda s: self.b.new_proxy(s, self.row()["mapping"], 8001))
        before = fingerprint(self.b)
        for _ in range(2):
            with self.assertRaises(Denied):
                self.engine.approve(self.job, self.token, True)
            self.assertFalse(self.view(True)["approved"])
            self.assertEqual(self.view()["rows"][0]["lane"], 0)
            self.assertEqual(fingerprint(self.b), before)
            self.engine = Handoff(self.a, self.b)

    def test_neighbor_must_pass_even_after_byte_transfer_and_proxy_creation(self):
        self.pair()
        neighbor = self.engine.job(self.job)["impact"]["sample"][1]
        original = fingerprint(self.a)
        self.engine.approve(self.job, self.token, True)
        self.engine.confirm(self.job, self.token, True)
        self.b.faults["probe"] = {neighbor: "fallback"}
        self.engine.run(self.job)
        blocked = self.view()["rows"][0]
        self.assertEqual((blocked["lane"], blocked["percent"]), (1, 100))
        self.assertIn("邻站", blocked["error"])
        self.assertFalse(blocked["cleanable"])
        count = len(self.b.state()["proxies"])
        self.b.faults.clear()
        self.engine = Handoff(self.a, self.b)
        self.engine.run(self.job)
        self.assertEqual(self.view()["rows"][0]["lane"], 2)
        self.assertEqual(len(self.b.state()["proxies"]), count)
        self.assertEqual(fingerprint(self.a), original)

    def test_injected_provider_secrets_never_reach_jobs_events_or_files(self):
        value = secrets.token_urlsafe(26)
        raw = json.dumps({"database": "private_schema", "password": value})
        message = "SELECT secret_blob FROM business_table " + raw
        before = fingerprint(self.a)
        with patch.object(self.b, "ensure_proxy", side_effect=RuntimeError(message)):
            self.start()
        self.assertEqual(self.view()["rows"][0]["lane"], 1)
        self.assertFalse(self.view()["rows"][0]["cleanable"])
        for v in (self.view(), self.view(True)):
            self.assertNotIn(value, json.dumps(v))
            self.assertNotIn("business_table", json.dumps(v))
        self.engine = Handoff(self.a, self.b)
        self.engine.run(self.job)
        self.assertEqual(self.view()["rows"][0]["lane"], 2)
        self.assertEqual(fingerprint(self.a), before)
        for node in (self.a, self.b):
            for fmt in ("json", "csv"):
                output = node.store.export(fmt)
                self.assertNotIn(value, output)
                self.assertNotIn("business_table", output)
        for path in self.root.rglob("*"):
            if path.is_file():
                self.assertNotIn(value.encode(), path.read_bytes())
                self.assertNotIn(b"business_table", path.read_bytes())
