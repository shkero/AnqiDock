"""Regression for the site patterns observed on the 14-site panel, using synthetic names."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from anqidock.dockcore import live, transfer
from anqidock.dockcore.views import catalog


class CatalogTests(unittest.TestCase):
    def test_extra_root_material_limits_migration_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp).resolve()
            root = parent / "demo.cn"
            for name in ("template/default", "public", ".well-known", "proxy_cache_dir", "data/statistic"):
                (root / name).mkdir(parents=True)
            (root / "robots.txt").write_text("test")
            (root / "data/statistic/visits").write_text("ignored")
            def inspect():
                return live._reconcile_site_directory(
                    site_id=2, raw_root=str(root), instance_real_dir=str(parent / "cms"),
                    template="default", template_known=True,
                    allowed_roots=(str(parent),), single_level_roots=(str(parent),))

            self.assertFalse(inspect()["extra_files"])
            scan = transfer.scan(root)
            self.assertEqual(list(scan["manifest"]), ["robots.txt"])
            self.assertFalse(scan["exceptions"])
            (root / "operator-notes").write_text("private")
            directory = inspect()
            self.assertTrue(directory["extra_files"])
            self.assertEqual(directory["state"], "ok")
            row = dict(id=2, checks=["ok"] * 4, extra_files=True)
            site = catalog(dict(instances=[dict(id="inst", name="cms", running=True,
                                                port=8001, sites=[row])]), 1)["instances"][0]["sites"][0]
            self.assertFalse(site["bad"])
            self.assertFalse(site["eligible"])
            self.assertTrue(site["review_needed"])
            (root / "data/backup").mkdir()
            self.assertEqual(transfer.scan(root)["exceptions"], ["data", "operator-notes"])

    def proxy(self, domain, host, port=8001, reference=None, replacements=None):
        rules, custom = live._extract_proxy_rules_from_config(
            dict(proxy_pass=f"http://127.0.0.1:{port}", proxy_host=host,
                 sub_filter={"sub_filter_str": replacements or []}), 1)
        p = dict(id=7, domains=[domain, domain[4:]], rules=rules, custom_rules=custom)
        return live._reconcile_proxy_for_site(
            site_id=2, domain=domain, cms_hosts=[domain], instance_port=8001,
            panel_go_site=None, panel_snap=dict(sites_state="ok", domains_state="ok", proxies=[p]),
            reference=reference,
        )

    def test_panel_patterns(self):
        rows = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for i in range(14):
                domain = f"www.s{i}.cn"
                folder = root / domain[4:]
                for name in [".well-known", "proxy_cache_dir", "data/statistic", "template/default", "public"]:
                    (folder / name).mkdir(parents=True)
                if i < 2:
                    (folder / "data/backup").mkdir()
                directory = live._reconcile_site_directory(
                    site_id=i+2, raw_root=str(folder), instance_real_dir=str(root / "cms"),
                    template="default", template_known=True,
                    allowed_roots=(str(root),), single_level_roots=(str(root),))
                p = self.proxy(domain, domain if i < 10 else "$http_host")
                self.assertFalse(p["custom_rules"])
                rows.append(dict(id=i+2, domain=domain, checks=["ok", "ok", p["state"], directory["state"]],
                                 unexpected_dirs=directory["unexpected_dirs"],
                                 non_empty_data=directory["non_empty_data"], issues=p["issues"]))
        result = catalog(dict(instances=[dict(id="i", name="cms", running=True, port=8001, sites=rows)]), 1)
        sites = result["instances"][0]["sites"]
        self.assertEqual(sum(r["bad"] for r in sites), 0)
        self.assertEqual(sum(r["unknown"] for r in sites), 4)
        self.assertEqual(sum(r["eligible"] for r in sites), 8)
        self.assertEqual(sum(r["review_needed"] for r in sites), 2)
        self.assertTrue(all(not r["eligible"] for r in sites if r["unknown"] or r["review_needed"]))

    def test_passthrough_needs_all_entries_and_independent_evidence(self):
        domain = "www.site.cn"
        def fetch(port, host, path, tls):
            if port == 80 and host == "site.cn":
                return 301, {"Location": "https://" + domain + path}, b""
            return 200, {}, b"unique marker" if path == "/" else b"asset"
        ref = dict(marker=b"unique marker", asset="/a.css", sha256=hashlib.sha256(b"asset").hexdigest(),
                   fetch=fetch)
        self.assertEqual(self.proxy(domain, "$host", reference=ref)["state"], "ok")
        self.assertEqual(self.proxy(domain, "$host", 8012)["state"], "bad")
        self.assertTrue(self.proxy(domain, domain, replacements=[{"x": "y"}])["custom_rules"])
        for bad in [(200, {}, b"default site"), (302, {"Location": "https://else.cn/"}, b"")]:
            def wrong(port, host, path, tls):
                return bad if host == "site.cn" else fetch(port, host, path, tls)
            ref["fetch"] = wrong
            self.assertEqual(self.proxy(domain, "$http_host", reference=ref)["state"], "bad")
