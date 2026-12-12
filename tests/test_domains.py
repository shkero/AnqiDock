import unittest
from anqidock.dockcore.domains import normalize, preview
from anqidock.dockcore.guard import Denied


class DomainTests(unittest.TestCase):
    def test_idna_psl(self):
        root = normalize("http://EXAMPLE.com.cn/a")
        self.assertEqual(root["hosts"], ["example.com.cn", "www.example.com.cn"])
        self.assertEqual(root["proxy_host"], "www.example.com.cn")
        self.assertEqual(root["scheme"], "http")
        self.assertEqual(normalize("例子.中国")["domain"], "www.xn--fsqu00a.xn--fiqs8s")
        self.assertEqual(normalize("faß.de")["domain"], "www.xn--fa-hia.de")
        self.assertEqual(normalize("shop.example.com.cn")["hosts"], ["shop.example.com.cn"])
        self.assertEqual(normalize("foo.github.io")["domain"], "www.foo.github.io")
        self.assertEqual(normalize("www.city.kawasaki.jp")["dir"], "city.kawasaki.jp")
        self.assertEqual(normalize("a.b.ck")["domain"], "www.a.b.ck")

    def test_batch(self):
        rows = preview(
            ["example.com", "WWW.example.com", "b.cn", "c.cn", "a" * 33 + ".com", "a" * 34 + ".cn"],
            {"accounts": {"b_cn"}, "roots": {"/www/wwwroot/c.cn"}},
        )
        self.assertTrue(all(x["errors"] for x in rows))
        self.assertIn("库名冲突", rows[-1]["errors"])
        self.assertEqual(normalize({"url": "a.cn", "hosts": ["www.a.cn"], "db": "site"})["db"], "site")

    def test_invalid(self):
        for item in [
            "com.cn",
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
