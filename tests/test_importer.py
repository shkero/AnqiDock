"""Tests for chunked tenant hydration pipeline: archive sanitization, SQL security, URL rehoming, and rollback."""

import gzip
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from anqidock.dockcore import baota_acl, importer
from anqidock.dockcore.reconcile import Denied
from simulator.host import LabHost


def _make_sql(base_url="http://127.0.0.1:8001", tpl="corp", mobile_url="http://127.0.0.1:8001/m", extra=""):
    sys_json = json.dumps({
        "base_url": base_url,
        "site_name": "LocalDev",
        "template_name": tpl,
        "mobile_url": mobile_url,
        "front_url": base_url,
    }, ensure_ascii=False).replace("'", "\\'")
    return (
        extra
        + "DROP TABLE IF EXISTS `admins`;\n"
        + "CREATE TABLE `admins` (`id` int NOT NULL AUTO_INCREMENT, `user_name` varchar(64), PRIMARY KEY (`id`));\n"
        + "INSERT INTO `admins` VALUES (1, 'admin');\n"
        + "DROP TABLE IF EXISTS `settings`;\n"
        + "CREATE TABLE `settings` (`id` int NOT NULL AUTO_INCREMENT, `key` varchar(64), `value` longtext, PRIMARY KEY (`id`));\n"
        + "INSERT INTO `settings` (`id`, `key`, `value`) VALUES (1, 'system', '" + sys_json + "');\n"
    ).encode("utf-8")


def _upload_and_commit(svc, uid, sid, arc_name, arc_bytes, sql_tuple=None, chunk_size=4096):
    files = [{"slot": "archive", "name": arc_name, "size": len(arc_bytes)}]
    if sql_tuple is not None:
        files.append({"slot": "sql", "name": sql_tuple[0], "size": len(sql_tuple[1])})
    sess = svc.import_init({"uid": uid, "site": sid, "files": files})
    up_id = sess["upload_id"]
    for pos in range(0, len(arc_bytes), chunk_size):
        svc.import_chunk({
            "uid": uid, "site": sid, "upload_id": up_id, "slot": "archive", "offset": pos,
        }, arc_bytes[pos:pos + chunk_size])
    if sql_tuple is not None:
        sbytes = sql_tuple[1]
        for pos in range(0, len(sbytes), chunk_size):
            svc.import_chunk({
                "uid": uid, "site": sid, "upload_id": up_id, "slot": "sql", "offset": pos,
            }, sbytes[pos:pos + chunk_size])
    report = svc.import_preflight({"uid": uid, "site": sid, "upload_id": up_id})
    res = svc.import_commit({"uid": uid, "site": sid, "upload_id": up_id, "confirmed": True})
    return report, res


class ImporterTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp_path = Path(tmp.name)

    def _new_waiting(self, domain="alpha.cn", tag="main"):
        clock_val = [1700000000]
        host = LabHost(self.tmp_path / tag, count=0, anomalies=False, clock=lambda: clock_val[0])
        svc = host.service
        uid = svc.discover()["instances"][0]["id"]
        rows = svc.preview_plan({"uid": uid, "items": [domain]})["rows"]
        sid = svc.apply({"uid": uid, "kind": "prepare", "rows": rows, "confirmed": True})[0]["id"]
        return host, svc, uid, sid, clock_val

    def test_dual_file_gbk_zip_purification_rehome_and_activate(self):
        h, svc, uid, sid, _ = self._new_waiting("alpha.cn", "dual")
        site_dir = h.wwwroot / "alpha.cn"
        # Protect pre-existing Baota .user.ini & proxy_cache_dir stub
        (site_dir / ".user.ini").write_text("open_basedir=/www/wwwroot/alpha.cn/:/tmp/", "utf-8")

        gbk_raw = "测试图".encode("gbk")
        placeholder = b"my_local_build/public/uploads/" + (b"X" * len(gbk_raw)) + b".txt"
        gbk_target = b"my_local_build/public/uploads/" + gbk_raw + b".txt"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("my_local_build/public/static/style.css", "body{color:#111}")
            # Placeholder has same byte length & flag_bits & ~0x800 (exact Windows non-UTF8 GBK ZIP layout)
            zf.writestr(placeholder.decode("ascii"), "hello-gbk")
            zf.writestr("my_local_build/template/corp/index.html", "<h1>Corp</h1>")
            zf.writestr("my_local_build/baidu_verify_abc123.html", "verify-ok")
            # Local dev artifacts that MUST be stripped & reported
            zf.writestr("my_local_build/anqicms.exe", b"MZ\x90\x00binary")
            zf.writestr("my_local_build/config.json", '{"mysql":{"password":"local-secret"}}')
            zf.writestr("my_local_build/.user.ini", "evil_basedir=/etc/")
            zf.writestr("my_local_build/.git/HEAD", "ref: refs/heads/main")
            zf.writestr("__MACOSX/._foo", b"\x00\x05\x16\x07")
        arc_bytes = buf.getvalue().replace(placeholder, gbk_target)
        sql_bytes = _make_sql(base_url="http://127.0.0.1:8001", tpl="corp", mobile_url="http://127.0.0.1:8001/m")

        report, commit_res = _upload_and_commit(svc, uid, sid, "local_build.zip", arc_bytes, ("alpha.sql", sql_bytes))
        self.assertEqual(report["mode"], "dual")
        self.assertEqual(report["strip_prefix"], "my_local_build")
        self.assertIn("config.json", report["filtered"])
        self.assertIn("anqicms.exe", report["filtered"])
        self.assertIn(".user.ini", report["filtered"])
        self.assertIn(".git/", report["filtered"])
        self.assertEqual(report["target_url"], "https://www.alpha.cn")
        self.assertEqual(commit_res["template"], "corp")

        # Verify cleaned placement & preserved BaoTa files
        self.assertTrue((site_dir / "template/corp/index.html").is_file())
        self.assertTrue((site_dir / "public/uploads/测试图.txt").is_file())
        self.assertTrue((site_dir / "baidu_verify_abc123.html").is_file())
        self.assertFalse((site_dir / "config.json").exists())
        self.assertFalse((site_dir / "anqicms.exe").exists())
        self.assertFalse((site_dir / ".git").exists())
        self.assertEqual((site_dir / ".user.ini").read_text("utf-8"), "open_basedir=/www/wwwroot/alpha.cn/:/tmp/")

        # Rehomed DB URL & ready stage
        sub_sys = h.data["subsites"]["alpha_cn"]["settings"]["system"]
        self.assertEqual(sub_sys["base_url"], "https://www.alpha.cn")
        self.assertEqual(sub_sys["mobile_url"], "")
        self.assertEqual(sub_sys["front_url"], "")

        site = next(s for s in svc.discover()["instances"][0]["sites"] if s["id"] == sid)
        self.assertEqual(site["stage"], "ready")
        self.assertEqual(site["checks"], ["ok", "ok", "ok", "ok"])

        act = svc.activate_sites({"uid": uid, "ids": [sid], "confirmed": True})
        self.assertEqual(act, {"enabled": [sid], "failed": []})
        self.assertEqual(len(h.websites), 2)
        self.assertEqual(svc.store.recent_audit()[0]["step"], "activate")
        self.assertNotIn("local-secret", svc.store.path.read_text("utf-8"))

    def test_single_bundle_targz_with_embedded_sql_gz(self):
        _, svc, uid, sid, _ = self._new_waiting("bundle.cn", "bundle")
        buf = io.BytesIO()
        sql_gz = gzip.compress(_make_sql(base_url="http://old.demo.local", tpl="default", mobile_url=""))
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for rel, content in (
                ("export/root/public/static/app.js", b"console.log(1)"),
                ("export/root/template/default/index.html", b"<html>ok</html>"),
                ("export/root/site_backup.sql.gz", sql_gz),
            ):
                info = tarfile.TarInfo(rel)
                info.size = len(content)
                tf.addfile(info, io.BytesIO(content))

        report, _ = _upload_and_commit(svc, uid, sid, "site_full.tar.gz", buf.getvalue())
        self.assertEqual(report["mode"], "single_bundle")
        self.assertEqual(report["strip_prefix"], "export/root")
        self.assertEqual(report["embedded_sql"], "export/root/site_backup.sql.gz")

        sdir = Path(self.tmp_path / "bundle/wwwroot/bundle.cn")
        self.assertTrue((sdir / "template/default/index.html").is_file())
        self.assertFalse((sdir / "site_backup.sql.gz").exists())
        site = next(s for s in svc.discover()["instances"][0]["sites"] if s["id"] == sid)
        self.assertEqual(site["stage"], "ready")

    def test_security_rejections_zip_slip_symlinks_sql_and_template_mismatch(self):
        h, svc, uid, sid, _ = self._new_waiting("sec.cn", "sec")
        sql_ok = _make_sql(tpl="default")

        # 1) Zip-Slip path traversal
        z_slip = io.BytesIO()
        with zipfile.ZipFile(z_slip, "w") as zf:
            zf.writestr("public/a.css", "a{}")
            zf.writestr("template/default/index.html", "ok")
            zf.writestr("../../outside.txt", "pwned")
        with self.assertRaises(Denied):
            _upload_and_commit(svc, uid, sid, "slip.zip", z_slip.getvalue(), ("ok.sql", sql_ok))
        self.assertFalse((self.tmp_path / "outside.txt").exists())

        # 2) Symlink inside TAR
        t_sym = io.BytesIO()
        with tarfile.open(fileobj=t_sym, mode="w:gz") as tf:
            for rel, data in (("public/a.css", b"a"), ("template/default/index.html", b"hi")):
                ti = tarfile.TarInfo(rel)
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            sym = tarfile.TarInfo("public/leak")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/etc/passwd"
            tf.addfile(sym)
        with self.assertRaises(Denied):
            _upload_and_commit(svc, uid, sid, "sym.tar.gz", t_sym.getvalue(), ("ok.sql", sql_ok))

        # 3) Multiple SQL files inside single bundle -> refuse ambiguous selection
        z_multi_sql = io.BytesIO()
        with zipfile.ZipFile(z_multi_sql, "w") as zf:
            zf.writestr("public/a.css", "a{}")
            zf.writestr("template/default/index.html", "ok")
            zf.writestr("backup.sql", sql_ok)
            zf.writestr("install.sql", sql_ok)
        with self.assertRaises(Denied):
            _upload_and_commit(svc, uid, sid, "multi.zip", z_multi_sql.getvalue())

        # 4) Dangerous SQL directives & cross-DB prefix & template mismatch
        z_clean = io.BytesIO()
        with zipfile.ZipFile(z_clean, "w") as zf:
            zf.writestr("public/a.css", "a{}")
            zf.writestr("template/default/index.html", "ok")
        clean_bytes = z_clean.getvalue()

        for bad_prefix in (
            "USE `other_db`;\n",
            "CREATE DATABASE `evil`;\n",
            "GRANT ALL PRIVILEGES ON *.* TO 'a'@'localhost';\n",
            "/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */\n",
            "\\! id\n",
            "INSERT INTO `other_db`.`admins` VALUES (2, 'x');\n",
        ):
            bad_sql = _make_sql(tpl="default", extra=bad_prefix)
            with self.subTest(bad_sql=bad_prefix.strip()):
                with self.assertRaises(Denied):
                    _upload_and_commit(svc, uid, sid, "clean.zip", clean_bytes, ("bad.sql", bad_sql))

        # 5) Unbackticked column `user` or `trigger` in CREATE TABLE should STILL pass!
        safe_col_sql = _make_sql(
            tpl="default",
            extra="CREATE TABLE `logs` (`id` int, user varchar(32), trigger_name varchar(32));\n",
        )
        # Mismatched template check first
        with self.assertRaises(Denied):
            _upload_and_commit(svc, uid, sid, "clean.zip", clean_bytes, ("tpl_miss.sql", _make_sql(tpl="missing_tpl")))

        # Valid col names pass!
        _, ok_commit = _upload_and_commit(svc, uid, sid, "clean.zip", clean_bytes, ("ok_cols.sql", safe_col_sql))
        self.assertEqual(ok_commit["template"], "default")

    def test_create_only_precondition_and_compensating_rollback(self):
        h, svc, uid, sid, _ = self._new_waiting("rb.cn", "rb")
        z_clean = io.BytesIO()
        with zipfile.ZipFile(z_clean, "w") as zf:
            zf.writestr("public/a.css", "a{}")
            zf.writestr("template/default/index.html", "ok")
        arc_bytes = z_clean.getvalue()
        sql_bytes = _make_sql(tpl="default")

        # Simulate SQL import crash mid-way -> compensating transaction drops partial table & files
        h.fault = "fail_sql_import"
        with self.assertRaises(Denied):
            _upload_and_commit(svc, uid, sid, "site.zip", arc_bytes, ("db.sql", sql_bytes))

        self.assertEqual(h.data["subsites"]["rb_cn"]["tables"], [])
        self.assertFalse((h.wwwroot / "rb.cn/template").exists())
        self.assertEqual(svc.store.recent_audit()[0]["step"], "import")
        self.assertEqual(svc.store.recent_audit()[0]["phase"], "rolled_back")
        site_after_fail = next(s for s in svc.discover()["instances"][0]["sites"] if s["id"] == sid)
        self.assertEqual(site_after_fail["stage"], "waiting")

        # Retry immediately after rollback -> succeeds cleanly!
        _upload_and_commit(svc, uid, sid, "site.zip", arc_bytes, ("db.sql", sql_bytes))
        svc.activate_sites({"uid": uid, "ids": [sid], "confirmed": True})

        # Create-Only Precondition: once activated (or if files exist), import_init must refuse
        with self.assertRaises(Denied):
            svc.import_init({"uid": uid, "site": sid, "files": [{"slot": "archive", "name": "a.zip", "size": 10}]})

        # Also reject pre-existing business file in waiting directory
        rows2 = svc.preview_plan({"uid": uid, "items": ["occupied.cn"]})["rows"]
        sid2 = svc.apply({"uid": uid, "kind": "prepare", "rows": rows2, "confirmed": True})[0]["id"]
        (h.wwwroot / "occupied.cn/precious.txt").write_text("keep", "utf-8")
        with self.assertRaises(Denied):
            svc.import_init({"uid": uid, "site": sid2, "files": [{"slot": "archive", "name": "a.zip", "size": 10}]})
        self.assertEqual((h.wwwroot / "occupied.cn/precious.txt").read_text("utf-8"), "keep")

    def test_preserve_manual_files_on_retry_and_commit(self):
        h, svc, uid, sid, _ = self._new_waiting()
        root = h.wwwroot / "alpha.cn"
        rows = [svc.store.find_pending(uid, sid)]
        for name in ("index.html", "404.html", "502.html", ".htaccess"):
            with self.subTest(name=name):
                path = root / name
                path.write_text("custom", "utf-8")
                result = svc.apply({"uid": uid, "rows": rows, "confirmed": True})
                self.assertEqual(result[0]["id"], sid)
                with self.assertRaisesRegex(Denied, "已有文件"):
                    svc.import_commit({"uid": uid, "site": sid, "upload_id": "0" * 32, "confirmed": True})
                self.assertEqual(path.read_text("utf-8"), "custom")
                path.unlink()

    def test_main_registration_blocks_waiting_import(self):
        h, svc, uid, sid, _ = self._new_waiting()
        p = svc.store.find_pending(uid, sid)
        h.websites.append(dict(id=2, name=p["domain"], root_path=p["root"], status=1, parent_id=0,
                               mysql=json.dumps({"database": p["db"], "user": p["db"]})))
        with self.assertRaisesRegex(Denied, "主库已登记"):
            svc.import_init({"uid": uid, "site": sid, "files": []})

    def test_import_failure_stages(self):
        h, svc, uid, sid, _ = self._new_waiting()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("public/a.css", "a{}")
            zf.writestr("template/corp/index.html", "ok")
            zf.writestr("backup.sql", _make_sql())

        def commit():
            _upload_and_commit(svc, uid, sid, "site.zip", buf.getvalue())

        with patch.object(svc, "_rollback_import_sql", return_value=False) as rollback:
            with patch.object(baota_acl.shutil, "disk_usage") as usage:
                for free_bytes in (0, 1024):
                    usage.return_value.free = free_bytes
                    with self.assertRaisesRegex(Denied, "空间不足"):
                        commit()
                    self.assertEqual(list(svc.uploads.base.iterdir()), [])
            with patch.object(importer, "extract_archive_to_staging", side_effect=OSError()):
                with self.assertRaisesRegex(Denied, "未写入分站数据"):
                    commit()
            self.assertEqual(svc.store.recent_audit()[0]["phase"], "failed")
            self.assertEqual(svc.store.recent_audit()[0]["detail"], "导入未完成，未写入分站数据")
            self.assertEqual(list(svc.uploads.base.iterdir()), [])
            with patch.object(svc.runtime, "import_subsite_sql", side_effect=Denied("缺少客户端")):
                with self.assertRaisesRegex(Denied, r"^缺少客户端$"):
                    commit()
            self.assertEqual(svc.store.recent_audit()[0]["phase"], "failed")
            self.assertEqual(list(svc.uploads.base.iterdir()), [])
            rollback.assert_not_called()
            h.fault = "fail_sql_import"
            with self.assertRaisesRegex(Denied, "回退未确认"):
                commit()
            rollback.assert_called_once()
            self.assertEqual(svc.store.recent_audit()[0]["phase"], "rollback_failed")
            self.assertEqual(list(svc.uploads.base.iterdir()), [])

    def test_upload_session_ttl_gc(self):
        _, svc, uid, sid, clock_val = self._new_waiting("gc.cn", "gc")
        sess = svc.import_init({
            "uid": uid, "site": sid,
            "files": [{"slot": "archive", "name": "a.zip", "size": 100}],
        })
        up_dir = svc.uploads.base / sess["upload_id"]
        self.assertTrue(up_dir.is_dir())
        clock_val[0] += importer.SESSION_TTL + 10
        svc.uploads.sweep_expired()
        self.assertFalse(up_dir.exists())

    def test_baota_runtime_import_subsite_sql_defaults_extra_file_and_cleanup(self):
        rt = baota_acl.BaotaRuntime(panel_dir=str(self.tmp_path / "no_panel"))
        sql_file = self.tmp_path / "dump.sql"
        sql_file.write_bytes(_make_sql(tpl="default"))
        temp_dir = self.tmp_path / "sess"
        temp_dir.mkdir(mode=0o700)
        secret_pw = 'P@ss"w\\ord!99'
        sub_mysql = {"host": "127.0.0.1", "port": 3306, "database": "sub_a", "user": "sub_a", "password": secret_pw}

        seen = {}

        def fake_run(cmd, stdin=None, stdout=None, stderr=None, shell=None, timeout=None):
            seen["cmd"] = list(cmd)
            seen["shell"] = shell
            cnf_arg = cmd[1]
            self.assertTrue(cnf_arg.startswith("--defaults-extra-file="))
            cnf_file = Path(cnf_arg.split("=", 1)[1])
            seen["cnf_exists_during_run"] = cnf_file.is_file()
            seen["cnf_text"] = cnf_file.read_text("utf-8")
            if os.name == "posix":
                seen["cnf_mode"] = os.lstat(str(cnf_file)).st_mode & 0o777
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        with patch.object(baota_acl.os.path, "isfile", side_effect=lambda p: str(p) == "/www/server/mysql/bin/mysql" or os.path.exists(p) and not os.path.isdir(p)):
            with patch.object(baota_acl.subprocess, "run", side_effect=fake_run):
                rt.import_subsite_sql(sub_mysql, sql_file, temp_dir)

        self.assertFalse(seen["shell"])
        self.assertEqual(seen["cmd"][0], "/www/server/mysql/bin/mysql")
        self.assertIn("--binary-mode", seen["cmd"])
        self.assertIn("--local-infile=0", seen["cmd"])
        self.assertIn("--default-character-set=utf8mb4", seen["cmd"])
        self.assertEqual(seen["cmd"][-1], "sub_a")
        self.assertTrue(seen["cnf_exists_during_run"])
        self.assertIn('password="P@ss\\"w\\\\ord!99"', seen["cnf_text"])
        if os.name == "posix":
            self.assertEqual(seen["cnf_mode"], 0o600)
        self.assertEqual(list(temp_dir.iterdir()), [])

        # Failure / timeout MUST still unlink cnf file and NEVER leak password in message
        with patch.object(baota_acl.os.path, "isfile", side_effect=lambda p: str(p) == "/www/server/mysql/bin/mysql" or os.path.exists(p) and not os.path.isdir(p)):
            with patch.object(baota_acl.subprocess, "run", side_effect=subprocess.TimeoutExpired(["mysql"], 120)):
                with self.assertRaises(Denied) as ctx:
                    rt.import_subsite_sql(sub_mysql, sql_file, temp_dir)
                self.assertNotIn(secret_pw, str(ctx.exception))
        self.assertEqual(list(temp_dir.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
