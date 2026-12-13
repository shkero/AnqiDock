"""Controller security boundary, read-only fallback, and deterministic ZIP build tests."""

import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

from anqidock import anqidock_main as plugin
from anqidock.dockcore import baota_acl
from anqidock.dockcore.rpc import respond
from anqidock.dockcore.state import StateStore
from scripts.build import MANIFEST, build, verify


class PanelControllerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp_dir = Path(tmp.name)
        self.ro_service = baota_acl.PanelService(
            StateStore(self.tmp_dir / "state"),
            runtime=baota_acl.BaotaRuntime(panel_dir=str(self.tmp_dir / "nonexistent_panel")),
        )
        self.session = {"login": True}
        self.request = SimpleNamespace(
            method="POST",
            path="/plugin",
            scheme="https",
            host="panel.example.org",
            args={"action": "a", "name": "anqidock", "s": "manage"},
            form={"op": "bootstrap"},
            headers={"Origin": "https://panel.example.org", "X-AnqiDock": "1"},
        )

    def call(self):
        with patch.object(plugin, "_get_service", return_value=self.ro_service):
            return respond(plugin._management, self.request, self.session)

    def test_panel_auth_origin_csrf_and_readonly_fallback(self):
        self.assertEqual([m for m in vars(plugin.anqidock_main) if not m.startswith("_")], ["manage"])
        self.session.clear()
        self.assertFalse(self.call()["ok"])

        self.session["login"] = True
        self.request.path = "/anqidock/manage.json"
        self.assertFalse(self.call()["ok"])

        self.request.path = "/plugin"
        csrf = self.call()["data"]["csrf"]

        self.request.form = {"op": "state"}
        self.assertFalse(self.call()["ok"])

        self.request.headers["X-AnqiDock-CSRF"] = csrf
        state = self.call()["data"]
        self.assertFalse(state["writable"])

        self.request.headers["Origin"] = "https://evil.example.org"
        self.assertFalse(self.call()["ok"])
        self.request.headers["Origin"] = "https://panel.example.org"

        for blocked_op in ("export", "apply", "review_activation", "activate", "recheck_site", "remove_stale", "unknown_op"):
            self.request.form = {"op": blocked_op}
            res = self.call()
            self.assertFalse(res["ok"])

    def test_recent_audit_is_bounded_and_sanitized(self):
        store = self.ro_service.store
        for n in range(21):
            store.audit("activate", "u", n, "verified", summary="password=secret",
                        domain="www.abc.com", detail="token=secret")
        for op in ("state", "discover"):
            events = plugin._dispatch(op, {}, service=self.ro_service)["audit"]
            self.assertEqual(len(events), 20)
            self.assertEqual(events[0]["site"], 20)
            self.assertEqual(events[0]["phase"], "enabled")
            self.assertIn("写入主库", events[0]["detail"])
            self.assertNotIn("secret", store.path.read_text("utf-8"))
        doc = store._load()
        doc["audit"] = [{"step": "repair", "phase": "verified", "evidence": "legacy", "site": 1}]
        store._save(doc)
        self.assertEqual(store.recent_audit()[0]["phase"], "repaired")
        self.assertNotIn("legacy", str(store.recent_audit()))

    def test_preview_inventory_cache_and_failure_sanitization(self):
        with patch.object(self.ro_service, "inventory", return_value={"hosts": set(), "db": set(), "accounts": {"one_cn"}, "roots": set()}) as inv_mock:
            data = {"uid": "local", "items": ["one.cn"]}
            first = plugin._dispatch("plan", data, service=self.ro_service)
            self.assertNotIn("hash", first)
            self.assertIn("账号冲突", first["rows"][0]["errors"])
            data["inventory"] = first["inventory"]
            data["items"] = [{"url": "one.cn", "db": "other_cn"}]
            second = plugin._dispatch("plan", data, service=self.ro_service)
            self.assertEqual(second["rows"][0]["errors"], [])
            self.assertEqual(inv_mock.call_count, 1)

        secret = secrets.token_urlsafe(24)
        res = respond(lambda: (_ for _ in ()).throw(RuntimeError("SELECT x FROM y " + secret)))
        self.assertFalse(res["ok"])
        self.assertNotIn(secret, json.dumps(res))
        self.assertNotIn("SELECT", json.dumps(res))

    def test_deterministic_zip_build_and_release_reload_isolation(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            pkg1 = root / "anqidock.zip"
            pkg2 = root / "second.zip"
            sha = build(pkg1)
            self.assertEqual(sha, build(pkg2))
            self.assertEqual(verify(pkg1), sha)
            with zipfile.ZipFile(pkg1) as zf:
                self.assertIsNone(zf.testzip())
                files = {n for n in zf.namelist() if not n.endswith("/")}
                self.assertEqual(files, {"anqidock/" + n for n in MANIFEST})
                self.assertEqual(zf.getinfo("anqidock/install.sh").external_attr >> 16 & 0o777, 0o755)
                self.assertFalse(any("idna" in f or "simulator" in f or "public_suffix" in f for f in zf.namelist()))
                js = zf.read("anqidock/static/app.js")
                for forbidden in (b"localStorage", b"sessionStorage", b"indexedDB", b"document.cookie"):
                    self.assertNotIn(forbidden, js)
                zf.extractall(root)

            subprocess.run(
                [
                    sys.executable, "-I", "-B", "-c",
                    """
import json, runpy, sys
from pathlib import Path
sys.modules["dockcore"] = None
before = list(sys.path)
cur = runpy.run_path("anqidock_main.py")
assert "anqidock_main" in cur and sys.path == before
cur["baota_acl"].old_marker = True
info = json.loads(Path("info.json").read_text("utf-8"))
info["versions"] = "99.99.99"
Path("info.json").write_text(json.dumps(info), "utf-8")
upd = runpy.run_path("anqidock_main.py")
assert upd["VERSION"] == "99.99.99"
assert not hasattr(upd["baota_acl"], "old_marker")
assert sys.path == before
""",
                ],
                cwd=root / "anqidock",
                check=True,
            )

    @unittest.skipUnless(os.name == "posix", "Linux install script")
    def test_install_upgrade_and_safe_uninstall(self):
        with tempfile.TemporaryDirectory() as d:
            panel = Path(d) / "panel"
            plugin_dir = panel / "plugin/anqidock"
            pkg = Path(d) / "anqidock.zip"
            build(pkg)
            for action in ("install", "upgrade"):
                with zipfile.ZipFile(pkg) as zf:
                    zf.extractall(panel / "plugin")
                for f in (plugin_dir / "install.sh", plugin_dir / "lifecycle.py"):
                    f.write_text(f.read_text("utf-8").replace("/www/server/panel", str(panel)), "utf-8")
                subprocess.run(["sh", str(plugin_dir / "install.sh"), action], check=True, capture_output=True)
                store = StateStore(panel / "data/anqidock")
                if action == "install":
                    store.remember_manual("u1", "/www/wwwroot/anqi", 8001)
                self.assertEqual(len(store.manual_entries()), 1)
            subprocess.run(["sh", str(plugin_dir / "install.sh"), "uninstall"], check=True, capture_output=True)
            self.assertFalse(plugin_dir.exists())
            self.assertEqual(len(StateStore(panel / "data/anqidock").manual_entries()), 1)


if __name__ == "__main__":
    unittest.main()
