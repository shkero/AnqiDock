"""Unit tests for anqidock.dockcore.transfer."""

from __future__ import annotations

import concurrent.futures
import hashlib
import io
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from anqidock.dockcore import transfer


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _can_create_symlinks(tmp_dir: Path) -> bool:
    src = tmp_dir / "_sym_probe_src.txt"
    dst = tmp_dir / "_sym_probe_dst.txt"
    src.write_bytes(b"x")
    try:
        os.symlink(src, dst)
        return True
    except (OSError, NotImplementedError):
        return False
    finally:
        for p in (dst, src):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass


class TestScanAndPack(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_directory_publish_retries_only_transient_windows_denial(self):
        stage, dest = self.base / "stage", self.base / "dest"
        _write(stage / "content", b"verified")
        rename = os.rename
        denied = PermissionError("temporarily busy")
        denied.winerror = 5
        with patch.object(os, "rename", side_effect=PermissionError) as move:
            with self.assertRaises(PermissionError):
                transfer._atomic_publish_directory(stage, dest)
            self.assertEqual(move.call_count, 1)
        with patch.object(os, "rename", side_effect=denied) as move, patch.object(transfer.time, "sleep"):
            with self.assertRaises(PermissionError):
                transfer._atomic_publish_directory(stage, dest)
            self.assertEqual(move.call_count, 6)

        def transient(old, new):
            if move.call_count == 1:
                raise denied
            rename(old, new)

        with patch.object(os, "rename", side_effect=transient) as move:
            transfer._atomic_publish_directory(stage, dest)
        self.assertEqual((dest / "content").read_bytes(), b"verified")

    def test_directory_publish_stops_if_destination_appears_during_backoff(self):
        stage, dest = self.base / "stage", self.base / "dest"
        stage.mkdir()
        denied = PermissionError("sharing violation")
        denied.winerror = 32
        with (
            patch.object(os, "rename", side_effect=denied) as move,
            patch.object(transfer.time, "sleep", side_effect=lambda _: _write(dest / "other", b"existing")),
        ):
            with self.assertRaises(transfer.TransferSecurityError):
                transfer._atomic_publish_directory(stage, dest)
            self.assertEqual(move.call_count, 1)
        self.assertEqual((dest / "other").read_bytes(), b"existing")

    def _build_sample_site(self, root: Path) -> dict[str, bytes]:
        included = {
            "template/default/index.html": b"<html><body>site-b-template</body></html>",
            "public/static/css/app.css": b"body{color:#111}",
            "public/uploads/2026/01/logo.png": b"\x89PNG\r\n\x1a\nfake-png-data",
            "robots.txt": b"User-agent: *\nAllow: /\n",
            "sitemap.xml": b"<urlset></urlset>",
            "baidu_verify_codeva-abc123.html": b"verify-token",
            "google0123456789abcdef.html": b"google-site-verification",
            "BingSiteAuth.xml": b"<users><user>1</user></users>",
        }
        for rel, content in included.items():
            _write(root / rel, content)

        # Forced-excluded directories and files
        _write(root / "cache/page.cache", b"cached")
        _write(root / "logs/runtime.log", b"log line")
        _write(root / "public/cache/thumb.tmp", b"nested cache")
        _write(root / "public/uploads/old-backup.zip", b"PK\x03\x04zip")
        _write(root / "public/uploads/db.sql.gz", b"sql dump")
        _write(root / "template/debug.log", b"template log")
        _write(root / ".user.ini", b"open_basedir=/www/wwwroot/site")
        _write(root / "backup.tar.gz", b"tarball")
        _write(root / "dump.sql", b"SELECT 1;")
        _write(root / "old.7z", b"7z")
        _write(root / "archive.rar", b"rar")

        # Exceptions: non-empty data/, unexpected dir, unexpected root file
        _write(root / "data/custom.sqlite", b"sqlite-data")
        _write(root / "custom_extra/readme.txt", b"extra")
        _write(root / "config.json", b'{"secret":"nope"}')
        return included

    def test_scan_whitelist_excluded_and_exceptions(self) -> None:
        site = self.base / "site_b"
        included = self._build_sample_site(site)

        res = transfer.scan(site)

        expected_manifest = {k: _sha256(v) for k, v in included.items()}
        self.assertEqual(res["manifest"], expected_manifest)
        self.assertEqual(res["bytes"], sum(len(v) for v in included.values()))

        # Excluded checks
        for item in (
            "cache",
            "logs",
            "public/cache",
            "public/uploads/old-backup.zip",
            "public/uploads/db.sql.gz",
            "template/debug.log",
            ".user.ini",
            "backup.tar.gz",
            "dump.sql",
            "old.7z",
            "archive.rar",
        ):
            self.assertIn(item, res["excluded"])

        self.assertIn("public/uploads/old-backup.zip", res["public_excluded_archives"])

        # Exceptions checks
        self.assertIn("data", res["exceptions"])
        self.assertIn("custom_extra", res["exceptions"])
        self.assertIn("config.json", res["exceptions"])

    def test_nested_mount_is_not_scanned(self):
        root = self.base / "site"
        external = root / "public" / "uploads"
        _write(external / "attachment", b"private")
        with patch.object(os.path, "ismount", side_effect=lambda p: Path(p) == external):
            report = transfer.scan(root)
        self.assertFalse(report["manifest"])
        self.assertEqual(report["exception_reasons"]["public/uploads"], "mount")

    def test_empty_data_dir_is_not_an_exception(self) -> None:
        site = self.base / "site_empty_data"
        _write(site / "template/index.html", b"hello")
        (site / "data").mkdir(parents=True, exist_ok=True)

        res = transfer.scan(site)
        self.assertEqual(res["exceptions"], [])
        self.assertIn("data", res["excluded"])

    def test_scan_detects_hardlink_as_exception(self) -> None:
        site = self.base / "site_hardlink"
        outside = self.base / "outside_secret.txt"
        outside.write_bytes(b"secret")
        _write(site / "template/index.html", b"ok")
        (site / "public").mkdir(parents=True, exist_ok=True)
        link_target = site / "public/linked.txt"
        os.link(outside, link_target)

        res = transfer.scan(site)
        self.assertNotIn("public/linked.txt", res["manifest"])
        self.assertIn("public/linked.txt", res["exceptions"])
        self.assertEqual(res["exception_reasons"]["public/linked.txt"], "hardlink")

    def test_scan_detects_symlink_inside_and_rejects_symlink_root(self) -> None:
        if not _can_create_symlinks(self.base):
            self.skipTest("OS user lacks symlink creation privilege")

        site = self.base / "site_sym"
        outside = self.base / "outside.txt"
        outside.write_bytes(b"secret")
        _write(site / "template/index.html", b"ok")
        (site / "public").mkdir(parents=True, exist_ok=True)
        os.symlink(outside, site / "public/evil.txt")

        res = transfer.scan(site)
        self.assertNotIn("public/evil.txt", res["manifest"])
        self.assertIn("public/evil.txt", res["exceptions"])
        self.assertEqual(res["exception_reasons"]["public/evil.txt"], "symlink")

        sym_root = self.base / "site_root_link"
        os.symlink(site, sym_root)
        with self.assertRaises(transfer.TransferSecurityError):
            transfer.scan(sym_root)
        with self.assertRaises(transfer.TransferSecurityError):
            transfer.pack(sym_root, self.base / "out.tar.gz")

    def test_pack_and_unpack_roundtrip(self) -> None:
        site = self.base / "site_pack"
        included = self._build_sample_site(site)
        archive = self.base / "site_pack.tar.gz"

        pack_info = transfer.pack(site, archive)
        self.assertTrue(archive.is_file())
        self.assertEqual(pack_info["file_count"], len(included))

        # Inspect raw tar archive: MUST contain ONLY whitelisted regular files
        with tarfile.open(archive, "r:gz") as tf:
            names = sorted(m.name for m in tf.getmembers())
        self.assertEqual(names, sorted(included.keys()))

        dest = self.base / "restored_site"
        unpack_info = transfer.unpack(
            archive,
            dest,
            max_bytes=pack_info["bytes"],
            expected_sha256=pack_info["archive_sha256"],
        )
        self.assertEqual(unpack_info["bytes"], pack_info["bytes"])
        self.assertEqual(unpack_info["manifest"], pack_info["manifest"])

        for rel, expected_data in included.items():
            self.assertEqual((dest / rel).read_bytes(), expected_data)
        self.assertFalse((dest / "cache").exists())
        self.assertFalse((dest / "data").exists())
        self.assertFalse((dest / ".user.ini").exists())
        self.assertFalse((dest / "config.json").exists())

    def test_unpack_into_existing_empty_and_nonempty_dest(self) -> None:
        site = self.base / "src"
        _write(site / "template/a.html", b"v1")
        archive = self.base / "v1.tar.gz"
        transfer.pack(site, archive)

        # Pre-existing empty dest
        dest_empty = self.base / "dest_empty"
        dest_empty.mkdir()
        transfer.unpack(archive, dest_empty, max_bytes=1024)
        self.assertEqual((dest_empty / "template/a.html").read_bytes(), b"v1")

        # Resynchronization needs a new generation and cannot replace live files.
        _write(dest_empty / "stale.txt", b"old")
        _write(site / "template/a.html", b"v2-updated")
        archive2 = self.base / "v2.tar.gz"
        transfer.pack(site, archive2)
        with self.assertRaises(transfer.TransferSecurityError):
            transfer.unpack(archive2, dest_empty, max_bytes=1024)
        self.assertEqual((dest_empty / "template/a.html").read_bytes(), b"v1")
        self.assertEqual((dest_empty / "stale.txt").read_bytes(), b"old")


class TestUnpackSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_custom_tar(self, name: str, members: list[tuple[tarfile.TarInfo, bytes]]) -> Path:
        path = self.base / name
        with tarfile.open(path, "w:gz") as tf:
            for info, data in members:
                if info.isfile():
                    info.size = len(data)
                    tf.addfile(info, io.BytesIO(data))
                else:
                    tf.addfile(info)
        return path

    def test_rejects_traversal_absolute_backslash_drive(self) -> None:
        bad_names = [
            "../escape.txt",
            "config.json",
            "data/mysql",
            "public/.user.ini",
            "template/old.sql.gz",
            "public/logs/trace",
            "public/test:stream",
            "template/../../escape.txt",
            "/etc/passwd",
            "template\\evil.txt",
            "..\\evil.txt",
            "C:/windows/evil.txt",
            "C:evil.txt",
        ]
        dest = self.base / "safe_dest"
        _write(dest / "keep.txt", b"untouched")

        for idx, bad_name in enumerate(bad_names):
            info = tarfile.TarInfo(name=bad_name)
            info.type = tarfile.REGTYPE
            arc = self._make_custom_tar(f"bad_{idx}.tar.gz", [(info, b"pwn")])
            with self.assertRaises(transfer.TransferSecurityError, msg=bad_name):
                transfer.unpack(arc, dest, max_bytes=10_000)
            # Pre-existing destination must remain completely untouched
            self.assertEqual((dest / "keep.txt").read_bytes(), b"untouched")

    def test_rejects_symlink_hardlink_device_and_fifo(self) -> None:
        dest = self.base / "safe_dest"
        cases = [
            ("sym", tarfile.SYMTYPE, "/etc/passwd"),
            ("lnk", tarfile.LNKTYPE, "template/a.html"),
            ("chr", tarfile.CHRTYPE, ""),
            ("blk", tarfile.BLKTYPE, ""),
            ("fifo", tarfile.FIFOTYPE, ""),
        ]
        for label, mtype, linkname in cases:
            info = tarfile.TarInfo(name=f"public/{label}")
            info.type = mtype
            info.linkname = linkname
            arc = self._make_custom_tar(f"special_{label}.tar.gz", [(info, b"")])
            with self.assertRaises(transfer.TransferSecurityError, msg=label):
                transfer.unpack(arc, dest, max_bytes=10_000)
            self.assertFalse(dest.exists())

    def test_rejects_duplicate_members(self) -> None:
        m1 = tarfile.TarInfo(name="template/a.html")
        m1.type = tarfile.REGTYPE
        m2 = tarfile.TarInfo(name="template/a.html")
        m2.type = tarfile.REGTYPE
        arc = self._make_custom_tar("dup.tar.gz", [(m1, b"first"), (m2, b"second")])
        dest = self.base / "dup_dest"
        with self.assertRaises(transfer.TransferSecurityError):
            transfer.unpack(arc, dest, max_bytes=10_000)
        self.assertFalse(dest.exists())

    def test_rejects_exceeding_max_bytes_and_leaves_no_staging(self) -> None:
        m = tarfile.TarInfo(name="public/big.bin")
        m.type = tarfile.REGTYPE
        arc = self._make_custom_tar("big.tar.gz", [(m, b"A" * 5000)])
        dest = self.base / "quota_dest"
        with self.assertRaises(transfer.TransferQuotaError):
            transfer.unpack(arc, dest, max_bytes=1024)
        self.assertFalse(dest.exists())
        leftovers = [p for p in self.base.iterdir() if ".unpack-" in p.name]
        self.assertEqual(leftovers, [])

    def test_rejects_corrupted_truncated_archive_and_bad_expected_sha(self) -> None:
        bad_arc = self.base / "corrupt.tar.gz"
        bad_arc.write_bytes(b"\x1f\x8b\x08\x00truncated-garbage")
        dest = self.base / "corrupt_dest"
        with self.assertRaises(transfer.TransferIntegrityError):
            transfer.unpack(bad_arc, dest, max_bytes=10_000)
        self.assertFalse(dest.exists())

        site = self.base / "good_src"
        _write(site / "template/ok.html", b"hello")
        good_arc = self.base / "good.tar.gz"
        transfer.pack(site, good_arc)
        with self.assertRaises(transfer.TransferIntegrityError):
            transfer.unpack(good_arc, dest, max_bytes=10_000, expected_sha256="0" * 64)
        self.assertFalse(dest.exists())

    def test_zero_byte_receive_and_abort_receive(self) -> None:
        dest = self.base / "empty.bin"
        empty_sha = _sha256(b"")
        self.assertTrue(transfer.receive(dest, "gen-empty", 0, b"", empty_sha, 0, empty_sha, 0))
        self.assertEqual(dest.read_bytes(), b"")

        # Abort in-progress transfer cleans staging and allows clean restart
        dest2 = self.base / "abortable.bin"
        p0, p1 = b"abc", b"def"
        full = p0 + p1
        self.assertFalse(
            transfer.receive(dest2, "gen-1", 0, p0, _sha256(p0), len(full), _sha256(full), 100)
        )
        transfer.abort_receive(dest2)
        self.assertIsNone(transfer.get_receive_status(dest2))
        self.assertFalse(dest2.exists())
        self.assertFalse(
            transfer.receive(dest2, "gen-2", 0, p0, _sha256(p0), len(full), _sha256(full), 100)
        )
        self.assertTrue(transfer.receive(dest2, "gen-2", 1, p1, _sha256(p1), len(full), _sha256(full), 100))
        self.assertEqual(dest2.read_bytes(), full)


class TestChunkedReceive(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_resumable_receive_across_restart(self) -> None:
        payload = b"Chunk0-header|" + (b"B" * 4096) + b"|Chunk2-footer"
        chunks = [payload[:14], payload[14:4110], payload[4110:]]
        total = len(payload)
        full_sha = _sha256(payload)
        dest = self.base / "private" / "site_b.tar.gz"

        # Phase 1: receive chunks 0 and 1
        self.assertFalse(
            transfer.receive(dest, "gen-1", 0, chunks[0], _sha256(chunks[0]), total, full_sha, total * 2)
        )
        self.assertFalse(dest.exists())
        self.assertFalse(
            transfer.receive(dest, "gen-1", 1, chunks[1], _sha256(chunks[1]), total, full_sha, total * 2)
        )
        self.assertFalse(dest.exists())

        # Simulate process restart: clear in-memory lock/limiter registries
        transfer._THREAD_LOCKS.clear()
        transfer._RATE_LIMITERS.clear()

        status = transfer.get_receive_status(dest)
        self.assertIsNotNone(status)
        self.assertEqual(status["received_indices"], [0, 1])
        self.assertEqual(status["received_bytes"], len(chunks[0]) + len(chunks[1]))
        self.assertFalse(status["completed"])

        # Phase 2: resume with final chunk 2
        done = transfer.receive(dest, "gen-1", 2, chunks[2], _sha256(chunks[2]), total, full_sha, total * 2)
        self.assertTrue(done)
        self.assertTrue(dest.is_file())
        self.assertEqual(dest.read_bytes(), payload)

        status_done = transfer.get_receive_status(dest)
        self.assertTrue(status_done["completed"])

    def test_replay_and_cross_generation_rejected(self) -> None:
        p0, p1 = b"hello-", b"world!"
        full = p0 + p1
        total = len(full)
        full_sha = _sha256(full)
        dest = self.base / "artifact.tar.gz"

        self.assertFalse(transfer.receive(dest, "gen-A", 0, p0, _sha256(p0), total, full_sha, 1024))

        # Replaying chunk 0 (even with exact same bytes) must fail
        with self.assertRaises(transfer.TransferReplayError):
            transfer.receive(dest, "gen-A", 0, p0, _sha256(p0), total, full_sha, 1024)

        # Cross-generation chunk while gen-A is active must fail
        with self.assertRaises(transfer.TransferGenerationError):
            transfer.receive(dest, "gen-B", 1, p1, _sha256(p1), total, full_sha, 1024)

        # Tampering total_bytes or full_sha256 on same generation must fail
        with self.assertRaises(transfer.TransferGenerationError):
            transfer.receive(dest, "gen-A", 1, p1, _sha256(p1), total + 1, full_sha, 1024)
        with self.assertRaises(transfer.TransferGenerationError):
            transfer.receive(dest, "gen-A", 1, p1, _sha256(p1), total, "0" * 64, 1024)

        # Finish gen-A cleanly
        self.assertTrue(transfer.receive(dest, "gen-A", 1, p1, _sha256(p1), total, full_sha, 1024))

        # Post-completion replay of gen-A must fail
        with self.assertRaises(transfer.TransferReplayError):
            transfer.receive(dest, "gen-A", 0, p0, _sha256(p0), total, full_sha, 1024)

        # Unapproved new generation overwrite must fail by default
        with self.assertRaises(transfer.TransferGenerationError):
            transfer.receive(dest, "gen-B", 0, p0, _sha256(p0), total, full_sha, 1024)

    def test_recovery_between_persisted_chunk_and_progress_index(self):
        dest = self.base / "resumable"
        sha = _sha256(b"abcdef")
        args = (dest, "original", 0, b"abc", _sha256(b"abc"), 6, sha, 6)
        write = transfer._write_json_atomic

        def lose_index(path, state):
            if state["received_bytes"]:
                raise ConnectionError("lost journal update")
            write(path, state)

        with patch.object(transfer, "_write_json_atomic", side_effect=lose_index):
            with self.assertRaises(ConnectionError):
                transfer.receive(*args)
        self.assertEqual(transfer.get_receive_status(dest)["received_bytes"], 0)
        with self.assertRaises(transfer.TransferGenerationError):
            transfer.receive(dest, "newer", *args[2:])
        with self.assertRaises(transfer.TransferIntegrityError):
            transfer.receive(dest, "original", 0, b"bad", _sha256(b"bad"), 6, sha, 6)
        self.assertFalse(transfer.receive(*args))
        self.assertTrue(transfer.receive(dest, "original", 1, b"def", _sha256(b"def"), 6, sha, 6))
        self.assertEqual(dest.read_bytes(), b"abcdef")

    def test_publish_race_never_overwrites_another_destination(self):
        dest = self.base / "racing"
        sha = _sha256(b"intended")
        link = os.link

        def claim(first, second):
            Path(second).write_bytes(b"other")
            link(first, second)

        with patch.object(os, "link", side_effect=claim):
            with self.assertRaises(FileExistsError):
                transfer.receive(dest, "original", 0, b"intended", sha, 8, sha, 8)
        self.assertEqual(dest.read_bytes(), b"other")

    def test_lost_assembly_and_preexisting_file(self):
        from unittest.mock import patch

        dest = self.base / "stage.bin"
        payload = b"complete"
        sha = _sha256(payload)
        dest.write_bytes(b"other task")
        args = (dest, "original", 0, payload, sha, len(payload), sha, 100)
        with self.assertRaises(transfer.TransferGenerationError):
            transfer.receive(*args)
        self.assertEqual(dest.read_bytes(), b"other task")
        dest.unlink()
        with patch.object(transfer, "_finalize", side_effect=ConnectionError):
            with self.assertRaises(ConnectionError):
                transfer.receive(*args)
        with self.assertRaises(transfer.TransferReplayError):
            transfer.receive(*args)
        with self.assertRaises(transfer.TransferGenerationError):
            transfer.recover_finalization(dest, "other", sha, len(payload))
        transfer.recover_finalization(dest, "original", sha, len(payload))
        self.assertEqual(dest.read_bytes(), payload)

    def test_truncation_corrupt_full_sha_and_disk_tamper_defenses(self) -> None:
        p0, p1 = b"part-zero", b"part-one!"
        full = p0 + p1
        total = len(full)
        full_sha = _sha256(full)
        dest = self.base / "trunc.tar.gz"

        # Truncated chunk (wrong chunk_sha256)
        with self.assertRaises(transfer.TransferIntegrityError):
            transfer.receive(dest, "gen-1", 0, p0[:-1], _sha256(p0), total, full_sha, 1024)
        self.assertFalse(dest.exists())

        # Valid chunk hashes but wrong full_sha256 must NOT publish dest
        dest_bad_full = self.base / "bad_full.tar.gz"
        wrong_full_sha = _sha256(b"different-content")
        self.assertFalse(
            transfer.receive(dest_bad_full, "gen-1", 0, p0, _sha256(p0), total, wrong_full_sha, 1024)
        )
        with self.assertRaises(transfer.TransferIntegrityError):
            transfer.receive(dest_bad_full, "gen-1", 1, p1, _sha256(p1), total, wrong_full_sha, 1024)
        self.assertFalse(dest_bad_full.exists())

        # Truncation of staged chunk on disk between restarts must be caught on finalize
        dest_disk_tamper = self.base / "disk_tamper.tar.gz"
        self.assertFalse(
            transfer.receive(dest_disk_tamper, "gen-1", 0, p0, _sha256(p0), total, full_sha, 1024)
        )
        staged_chunk0 = transfer._chunk_file_path(transfer._default_stage_dir(dest_disk_tamper), 0)
        staged_chunk0.write_bytes(p0[:-2])  # simulate disk truncation
        with self.assertRaises(transfer.TransferIntegrityError):
            transfer.receive(dest_disk_tamper, "gen-1", 1, p1, _sha256(p1), total, full_sha, 1024)
        self.assertFalse(dest_disk_tamper.exists())

        # Non-contiguous index gap must fail closed
        dest_gap = self.base / "gap.tar.gz"
        with self.assertRaises(transfer.TransferIntegrityError):
            transfer.receive(dest_gap, "gen-1", 1, full, _sha256(full), total, full_sha, 1024)
        self.assertFalse(dest_gap.exists())

    def test_quota_and_rate_limiter(self) -> None:
        data = b"X" * 100
        dest = self.base / "quota_file.bin"
        with self.assertRaises(transfer.TransferQuotaError):
            transfer.receive(dest, "gen-q", 0, data, _sha256(data), 100, _sha256(data), quota=50)

        # Deterministic virtual clock test for RateLimiter
        now = [0.0]
        sleeps: list[float] = []

        def fake_clock() -> float:
            return now[0]

        def fake_sleep(dt: float) -> None:
            sleeps.append(dt)
            now[0] += dt

        limiter = transfer.RateLimiter(
            bytes_per_second=100.0,
            burst_bytes=100,
            clock=fake_clock,
            sleeper=fake_sleep,
        )
        # First 100 bytes fit burst immediately
        self.assertEqual(limiter.acquire(100), 0.0)
        # Next 50 bytes require 0.5s wait
        waited = limiter.acquire(50)
        self.assertAlmostEqual(waited, 0.5, places=6)
        self.assertEqual(len(sleeps), 1)
        # Non-blocking when bucket empty raises TransferRateLimitError
        with self.assertRaises(transfer.TransferRateLimitError):
            limiter.acquire(10, block=False)

        # Integrate rate_limiter into receive()
        p0, p1 = b"A" * 100, b"B" * 100
        full = p0 + p1
        limiter2 = transfer.RateLimiter(
            bytes_per_second=100.0,
            burst_bytes=100,
            clock=fake_clock,
            sleeper=fake_sleep,
        )
        before_sleeps = len(sleeps)
        self.assertFalse(
            transfer.receive(
                dest, "gen-rl", 0, p0, _sha256(p0), 200, _sha256(full), 1000, rate_limiter=limiter2
            )
        )
        self.assertTrue(
            transfer.receive(
                dest, "gen-rl", 1, p1, _sha256(p1), 200, _sha256(full), 1000, rate_limiter=limiter2
            )
        )
        self.assertGreater(len(sleeps), before_sleeps)
        self.assertEqual(dest.read_bytes(), full)

    def test_concurrent_chunk_delivery_and_replay_race(self) -> None:
        chunk_count = 16
        chunks = [f"chunk-{i:02d}-".encode("ascii") + (bytes([i]) * 256) for i in range(chunk_count)]
        full = b"".join(chunks)
        total = len(full)
        full_sha = _sha256(full)
        dest = self.base / "concurrent.bin"

        def send_chunk(i: int) -> bool:
            return transfer.receive(
                dest,
                "gen-concurrent",
                i,
                chunks[i],
                _sha256(chunks[i]),
                total,
                full_sha,
                total * 2,
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            # Submit out of order concurrently
            order = list(reversed(range(chunk_count)))
            results = list(pool.map(send_chunk, order))

        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), chunk_count - 1)
        self.assertEqual(dest.read_bytes(), full)

        # Concurrent replay race on a fresh transfer: exactly 1 succeeds, others get TransferReplayError
        dest2 = self.base / "race_replay.bin"
        p0, p1 = b"first-part", b"second-part"
        full2 = p0 + p1

        def send_dup(_: int) -> str:
            try:
                transfer.receive(dest2, "gen-race", 0, p0, _sha256(p0), len(full2), _sha256(full2), 1024)
                return "ok"
            except transfer.TransferReplayError:
                return "replay"

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(send_dup, range(6)))

        self.assertEqual(outcomes.count("ok"), 1)
        self.assertEqual(outcomes.count("replay"), 5)

    def test_end_to_end_pack_stream_receive_unpack(self) -> None:
        src = self.base / "e2e_src"
        _write(src / "template/home.html", b"<h1>AnqiCMS Site</h1>")
        _write(src / "public/static/app.js", b"console.log('ok');")
        _write(src / "robots.txt", b"User-agent: *\n")
        _write(src / "cache/temp.dat", b"ignore me")

        arc_src = self.base / "e2e_src.tar.gz"
        pack_res = transfer.pack(src, arc_src)

        arc_dst = self.base / "e2e_recv" / "received.tar.gz"
        total_bytes = pack_res["archive_bytes"]
        full_sha = pack_res["archive_sha256"]

        done = False
        for idx, data, csha in transfer.iter_chunks(arc_src, chunk_size=128):
            done = transfer.receive(
                arc_dst, "gen-e2e", idx, data, csha, total_bytes, full_sha, total_bytes * 2
            )
        self.assertTrue(done)
        self.assertEqual(transfer.sha256_file(arc_dst), full_sha)

        final_site = self.base / "e2e_final_site"
        unpacked = transfer.unpack(
            arc_dst, final_site, max_bytes=pack_res["bytes"] + 1024, expected_sha256=full_sha
        )
        self.assertEqual(unpacked["manifest"], pack_res["manifest"])
        self.assertFalse((final_site / "cache").exists())


if __name__ == "__main__":
    unittest.main()
