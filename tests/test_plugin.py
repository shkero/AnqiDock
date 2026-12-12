import json
import os
import secrets
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from anqidock import anqidock_main as plugin
from anqidock.dockcore.ledger import Ledger
from anqidock.dockcore.pairing import Gate
from anqidock.dockcore.rpc import respond
from scripts.build import build, verify, MANIFEST


class PanelTests(unittest.TestCase):
    def setUp(self):
        self.session = {"login": True}
        self.request = SimpleNamespace(
            method="POST",
            path="/plugin",
            scheme="https",
            host="panel.example.org",
            args=dict(action="a", name="anqidock", s="manage"),
            form={"op": "bootstrap"},
            headers={"Origin": "https://panel.example.org", "X-AnqiDock": "1"},
        )

    def call(self):
        return respond(plugin._management, self.request, self.session)

    def test_panel_csrf_readonly(self):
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
        with patch.object(plugin.live, "discover", return_value={"instances": [], "evidence": ["checked"]}):
            state = self.call()["data"]
            self.assertFalse(state["writable"])
            self.assertFalse(state["windows"])
        self.request.headers["Origin"] = "https://other.example.org"
        self.assertFalse(self.call()["ok"])
        self.request.headers["Origin"] = "https://panel.example.org"
        for op in [
            "issue",
            "apply",
            "review_activation",
            "activate",
            "pair",
            "start",
            "approve",
            "cleanup",
            "run",
            "resync",
            "rename",
            "exec",
        ]:
            self.request.form = {"op": op}
            result = self.call()
            self.assertFalse(result["ok"])
            self.assertIn("仅支持巡检和预览", result["message"])

    def test_manual_instance_preview_revalidates_ownership_and_blocks_directory_exceptions(self):
        instance = dict(
            id="local",
            name="anqi",
            port=8001,
            running=True,
            sites=[
                dict(
                    id=2,
                    domain="b.example.com",
                    hosts=["b.example.com"],
                    db="b",
                    root="/www/wwwroot/b",
                    proxy_id=53,
                    protected=False,
                    issues=["发现非空 data/"],
                    non_empty_data=True,
                    checks=["ok"] * 4,
                )
            ],
        )
        data = dict(path="/www/wwwroot/anqi", port=8001, uid="local", items=["b.example.com"])
        with patch.object(plugin.live, "discover", return_value={"instances": [instance]}) as discover:
            result = plugin._dispatch("plan", data)
            self.assertEqual(discover.call_args.args, (data["path"], 8001))
            self.assertIn("inventory", discover.call_args.kwargs)
            self.assertIn("域名已绑定", result["rows"][0]["errors"])
            result = plugin._dispatch("discover", data)
        site = result["instances"][0]["sites"][0]
        self.assertTrue(site["review_needed"])
        self.assertTrue(site["protected"])
        self.assertFalse(site["bad"])
        self.assertFalse(site["eligible"])

    def test_panel_preview_snapshot_is_scoped_ephemeral_and_not_an_approval(self):
        instance = dict(id="local", name="anqi", port=8001, running=True, sites=[])
        data = dict(uid="local", items=["one.cn"])
        def discovery(path, port, inventory):
            inventory["accounts"].add("one_cn")
            return dict(instances=[instance])

        with patch.object(plugin.live, "discover", side_effect=discovery) as discover:
            result = plugin._dispatch("plan", data)
            self.assertNotIn("hash", result)
            self.assertIn("账号冲突", result["rows"][0]["errors"])
            data["inventory"] = result["inventory"]
            data["items"] = [dict(url="one.cn", db="other_cn")]
            self.assertEqual(plugin._dispatch("plan", data)["rows"][0]["errors"], [])
            self.assertEqual(discover.call_count, 1)
            plugin._dispatch("plan", dict(data, path="/www/wwwroot/demo", port=8001))
            self.assertEqual(discover.call_count, 2)
            with patch.object(plugin.time, "monotonic", return_value=plugin.time.monotonic() + 31):
                plugin._dispatch("plan", data)
                self.assertEqual(discover.call_count, 3)

    def test_failure_sanitization(self):
        secret = secrets.token_urlsafe(32)

        def explode():
            raise RuntimeError("SELECT private FROM x " + secret)

        result = respond(explode)
        self.assertFalse(result["ok"])
        self.assertNotIn(secret, json.dumps(result))
        self.assertNotIn("SELECT", json.dumps(result))
        self.assertFalse(
            respond(plugin._dispatch, "discover", {"path": "/etc", "port": -1})
            .get("data", {})
            .get("instances")
        )

    def test_build_and_plugin_loader(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            package = root / "anqidock.zip"
            second = root / "another.zip"
            sha = build(package)
            self.assertEqual(sha, build(second))
            self.assertEqual(verify(package), sha)
            second.with_suffix(".zip.sha256").write_bytes(b"invalid")
            with self.assertRaises(ValueError):
                verify(second)
            second.write_bytes(b"damaged")
            with self.assertRaises(ValueError):
                verify(second)
            self.assertEqual(second.read_bytes(), b"damaged")
            with zipfile.ZipFile(package) as z:
                self.assertIsNone(z.testzip())
                self.assertEqual(
                    set(n for n in z.namelist() if not n.endswith("/")), {"anqidock/" + n for n in MANIFEST}
                )
                self.assertEqual(z.getinfo("anqidock/install.sh").external_attr >> 16 & 0o777, 0o755)
                self.assertFalse(any("simulator/" in f or "design-assets" in f for f in z.namelist()))
                info = json.loads(z.read("anqidock/info.json"))
                self.assertEqual(info["name"], "anqidock")
                html = z.read("anqidock/index.html").decode()
                for asset in ("app.css", "app.js"):
                    self.assertIn(asset + "?v=" + info["versions"], html)
                self.assertTrue(z.read("anqidock/icon.png").startswith(b"\x89PNG"))
                self.assertNotIn(b"\r", z.read("anqidock/install.sh"))
                js = z.read("anqidock/static/app.js")
                for word in [b"localStorage", b"sessionStorage", b"indexedDB", b"document.cookie"]:
                    self.assertNotIn(word, js)
                z.extractall(root)
            subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    "-c",
                    """
import json, runpy, sys
from pathlib import Path
sys.modules["dockcore"] = None
before = list(sys.path)
current = runpy.run_path("anqidock_main.py")
assert "anqidock_main" in current
assert sys.path == before
current["live"].old_release = True
info = json.loads(Path("info.json").read_text("utf-8"))
info["versions"] = "99.99.99"
Path("info.json").write_text(json.dumps(info), "utf-8")
updated = runpy.run_path("anqidock_main.py")
assert updated["VERSION"] == "99.99.99"
assert not hasattr(updated["live"], "old_release")
assert current["live"] is not updated["live"]
assert sys.path == before and sys.modules["dockcore"] is None
""",
                ],
                cwd=root / "anqidock",
                check=True,
            )

    @unittest.skipUnless(os.name == "posix", "Linux install script")
    def test_install_upgrade_safe_uninstall(self):
        with tempfile.TemporaryDirectory() as d:
            panel = Path(d) / "panel"
            plugin_dir = panel / "plugin/anqidock"
            package = Path(d) / "anqidock.zip"
            build(package)
            sentinel = Path(d) / "wwwroot/a.example.com/keepme"
            sentinel.parent.mkdir(parents=True)
            sentinel.write_bytes(b"site-data")
            for action in ("install", "upgrade"):
                with zipfile.ZipFile(package) as z:
                    z.extractall(panel / "plugin")
                # Map the installation prefix into the isolated temporary panel tree.
                for file in [plugin_dir / "install.sh", plugin_dir / "lifecycle.py"]:
                    file.write_text(
                        file.read_text("utf-8").replace("/www/server/panel", str(panel)), "utf-8"
                    )
                script = plugin_dir / "install.sh"
                subprocess.run(["sh", script, action], check=True, capture_output=True)
                store = Ledger(panel / "data/anqidock")
                if action == "install":
                    store.put("keep", 123)
                self.assertEqual(store.get("keep"), 123)
                self.assertEqual(store.path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(store.base.stat().st_mode & 0o777, 0o700)
            store.put("job/active", {"closed": False})
            gate = Gate(store, "test")
            gate.issue("uid", 1, 1024)
            blocked = subprocess.run(["sh", script, "uninstall"], capture_output=True)
            self.assertNotEqual(blocked.returncode, 0)
            self.assertTrue(script.is_file())
            store.put("job/active", {"closed": True})
            subprocess.run(["sh", script, "uninstall"], check=True, capture_output=True)
            self.assertFalse(plugin_dir.exists())
            self.assertFalse(gate.windows())
            self.assertEqual(store.get("keep"), 123)
            self.assertEqual(sentinel.read_bytes(), b"site-data")
