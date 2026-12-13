"""Controller security boundary, ZIP build, frontend static contract, and HTTP smoke tests."""

import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import urlencode
import urllib.request
import zipfile

from anqidock import anqidock_main as plugin
from anqidock.dockcore import baota_acl
from anqidock.dockcore.state import StateStore
from scripts.build import MANIFEST, build, verify
from simulator.__main__ import make_server
from simulator.host import LabHost

REPO_ROOT = Path(__file__).resolve().parents[1]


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
            return plugin.respond(plugin._management, self.request, self.session)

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

        for blocked_op in ("apply", "activate", "recheck_site", "remove_stale", "review_activation", "poll", "unknown_op"):
            self.request.form = {"op": blocked_op}
            self.assertFalse(self.call()["ok"])

    def test_recent_audit_is_bounded_and_sanitized(self):
        store = self.ro_service.store
        for n in range(21):
            store.audit("activate", "u", n, "enabled", domain="www.abc.com", detail="password=secret")
        for op in ("state", "discover"):
            events = plugin._dispatch(op, {}, service=self.ro_service)["audit"]
            self.assertEqual(len(events), 20)
            self.assertEqual(events[0]["site"], 20)
            self.assertEqual(events[0]["phase"], "enabled")
            self.assertIn("写入主库", events[0]["detail"])
            self.assertNotIn("secret", store.path.read_text("utf-8"))

        store.audit("repair", "u", 1, "repaired", domain="x.cn", detail="SELECT * FROM users token=123")
        self.assertEqual(store.recent_audit()[0]["detail"], "已恢复宝塔原生反代")

    def test_preview_and_failure_sanitization(self):
        with patch.object(self.ro_service, "inventory", return_value={"hosts": set(), "db": set(), "accounts": {"one_cn"}, "roots": set()}):
            res = plugin._dispatch("plan", {"uid": "local", "items": ["one.cn"]}, service=self.ro_service)
            self.assertIn("账号冲突", res["rows"][0]["errors"])
            self.assertIn("notice", res)

        secret = secrets.token_urlsafe(24)
        err_res = plugin.respond(lambda: (_ for _ in ()).throw(RuntimeError("SELECT x FROM y " + secret)))
        self.assertFalse(err_res["ok"])
        self.assertNotIn(secret, json.dumps(err_res))
        self.assertNotIn("SELECT", json.dumps(err_res))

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
                inst_sh = plugin_dir / "install.sh"
                inst_sh.write_text(inst_sh.read_text("utf-8").replace("/www/server/panel", str(panel)), "utf-8")
                subprocess.run(["sh", str(inst_sh), action], check=True, capture_output=True)
                store = StateStore(panel / "data/anqidock")
                if action == "install":
                    store.remember_manual("u1", "/www/wwwroot/anqi", 8001)
                self.assertEqual(len(store.manual_entries()), 1)
            subprocess.run(["sh", str(plugin_dir / "install.sh"), "uninstall"], check=True, capture_output=True)
            self.assertFalse(plugin_dir.exists())
            self.assertEqual(len(StateStore(panel / "data/anqidock").manual_entries()), 1)

    def test_frontend_static_contract_and_simulator_http_smoke(self):
        js = (REPO_ROOT / "anqidock/static/app.js").read_text("utf-8")
        html = (REPO_ROOT / "anqidock/index.html").read_text("utf-8")

        for forbidden in ("localStorage", "sessionStorage", "indexedDB", "document.cookie", "/rpc/", "review_activation"):
            self.assertNotIn(forbidden, js)

        rpc_ops = {
            op
            for first_arg in re.findall(r'\b(?:rpc|refresh)\(\s*([^,)]+)', js)
            for op in re.findall(r'"([a-z_]+)"', first_arg)
        }
        self.assertEqual(
            rpc_ops,
            {"bootstrap", "state", "discover", "plan", "apply", "recheck_site", "activate", "remove_stale"},
        )

        defined_icons = set(re.findall(r'id="ad-icon-([a-z-]+)"', html))
        used_icons = set(re.findall(r'\bicon\(\s*"([a-z-]+)"\s*\)', js))
        for cond_call in re.findall(r'\bicon\(([^()]+)\)', js):
            used_icons.update(re.findall(r'"([a-z-]+)"', cond_call))
        used_icons.update({"globe", "database", "folder"})
        self.assertTrue(used_icons <= defined_icons, "Missing SVG icons: " + str(used_icons - defined_icons))

        host = LabHost(self.tmp_dir / "http_lab", count=3, instances=1, anomalies=True)
        with make_server(host) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base_url = "http://127.0.0.1:" + str(server.server_port)
            try:
                with urllib.request.urlopen(base_url + "/", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertIn('id="anqidock"', r.read().decode("utf-8"))
                with urllib.request.urlopen(base_url + "/anqidock/static/app.js?v=0.5.0", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertIn("/plugin?action=a", r.read().decode("utf-8"))

                def post_plugin(op, payload, csrf_token=None):
                    headers = {"Origin": base_url, "X-AnqiDock": "1"}
                    if csrf_token:
                        headers["X-AnqiDock-CSRF"] = csrf_token
                    body = urlencode({"op": op, "payload": json.dumps(payload)}).encode("utf-8")
                    req = urllib.request.Request(
                        base_url + "/plugin?action=a&s=manage&name=anqidock",
                        data=body,
                        headers=headers,
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return json.loads(resp.read().decode("utf-8"))

                boot = post_plugin("bootstrap", {})
                self.assertTrue(boot["ok"])
                csrf = boot["data"]["csrf"]

                st = post_plugin("state", {}, csrf_token=csrf)
                self.assertTrue(st["ok"])
                self.assertTrue(st["data"]["writable"])
                uid = st["data"]["instances"][0]["id"]

                plan = post_plugin("plan", {"uid": uid, "items": ["fresh.cn"]}, csrf_token=csrf)
                self.assertTrue(plan["ok"])
                self.assertEqual(plan["data"]["rows"][0]["domain"], "www.fresh.cn")
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()
