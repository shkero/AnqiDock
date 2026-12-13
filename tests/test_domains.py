import unittest

from anqidock.dockcore.domains import normalize, preview
from anqidock.dockcore.guard import Denied


class DomainTests(unittest.TestCase):
    def test_normalize_table(self):
        cases = [
            ("http://EXAMPLE.com.cn/a", "www.example.com.cn", ["example.com.cn", "www.example.com.cn"], "http", "example.com.cn", "example_com_cn"),
            ("例子.中国", "www.xn--fsqu00a.xn--fiqs8s", ["xn--fsqu00a.xn--fiqs8s", "www.xn--fsqu00a.xn--fiqs8s"], "https", "xn--fsqu00a.xn--fiqs8s", "xn__fsqu00a_xn__fiqs8s"),
            ("新站.cn", "www.xn--efvy48b.cn", ["xn--efvy48b.cn", "www.xn--efvy48b.cn"], "https", "xn--efvy48b.cn", "xn__efvy48b_cn"),
            ("shop.example.com.cn", "shop.example.com.cn", ["shop.example.com.cn"], "https", "shop.example.com.cn", "shop_example_com_cn"),
            ("foo.github.io", "www.foo.github.io", ["foo.github.io", "www.foo.github.io"], "https", "foo.github.io", "foo_github_io"),
            ("www.city.kawasaki.jp", "www.city.kawasaki.jp", ["city.kawasaki.jp", "www.city.kawasaki.jp"], "https", "city.kawasaki.jp", "city_kawasaki_jp"),
            ({"url": "a.cn", "hosts": ["www.a.cn"], "db": "site"}, "www.a.cn", ["www.a.cn"], "https", "a.cn", "site"),
        ]
        for raw, exp_domain, exp_hosts, exp_scheme, exp_dir, exp_db in cases:
            with self.subTest(raw=raw):
                got = normalize(raw)
                self.assertEqual(got["domain"], exp_domain)
                self.assertEqual(got["hosts"], exp_hosts)
                self.assertEqual(got["proxy_host"], exp_domain)
                self.assertEqual(got["scheme"], exp_scheme)
                self.assertEqual(got["dir"], exp_dir)
                self.assertEqual(got["db"], exp_db)

    def test_remark_independent_of_directory_override(self):
        for url, expected in (("abc.com", "abc.com"), ("www.abc.com", "abc.com"), ("ts.abc.com", "ts.abc.com")):
            row = preview([{"url": url, "dir": "custom"}], {})[0]
            self.assertEqual(row["remark"], expected)
            self.assertEqual(row["dir"], "custom")

    def test_batch_conflicts_and_overrides(self):
        rows = preview(
            ["example.com", "WWW.example.com", "b.cn", "c.cn", "a" * 33 + ".com", "a" * 34 + ".cn"],
            {"accounts": {"b_cn"}, "roots": {"/www/wwwroot/c.cn"}},
        )
        self.assertTrue(all(x["errors"] for x in rows))
        self.assertIn("库名冲突", rows[-1]["errors"])

    def test_invalid_inputs(self):
        for item in [
            "",
            "com.cn",
            "co.uk",
            "kawasaki.jp",
            "*.cn",
            "a.bogus-tld",
            "127.0.0.1",
            "example.com:80",
            "https://u:p@a.cn",
            "ftp://x.cn",
            "a.b.ck..",
            "a.b\\c.com",
            {"url": "example.com", "dir": ".."},
            {"url": "a.cn", "db": "root"},
            {"url": "a.cn", "hosts": ["a.cn"]},
            {"url": "a.cn", "sql": "x"},
        ]:
            with self.subTest(item=item), self.assertRaises(Denied):
                normalize(item)
