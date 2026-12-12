"""Unit tests for anqidock.dockcore.snapshot."""

from __future__ import annotations

from datetime import date, datetime, timezone
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock

from anqidock.dockcore import snapshot


def _rewrite_snapshot_lines(
    src: Path,
    dest: Path,
    transform,
    *,
    recompute_footer: bool = True,
) -> Path:
    """Test helper to tamper with a valid NDJSON snapshot with optional footer recomputation."""
    lines = src.read_text(encoding="utf-8").splitlines()
    records = [json.loads(line) for line in lines]
    records = transform(records)

    hasher = hashlib.sha256()
    payload_bytes = 0
    out_chunks: list[bytes] = []

    if recompute_footer and records and records[-1].get("type") == "footer":
        body = records[:-1]
        footer = dict(records[-1])
        for rec in body:
            raw = (json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            hasher.update(raw)
            payload_bytes += len(raw)
            out_chunks.append(raw)
        if "sha256" in footer:
            footer["sha256"] = hasher.hexdigest()
        if "payload_bytes" in footer and footer.get("_keep_payload_bytes") is not True:
            footer["payload_bytes"] = payload_bytes
        footer.pop("_keep_payload_bytes", None)
        out_chunks.append(
            (json.dumps(footer, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        )
    else:
        for rec in records:
            out_chunks.append(
                (json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            )

    dest.write_bytes(b"".join(out_chunks))
    return dest


class FakeMySQLCursor:
    """Minimal injectable PEP 249 cursor for read-only MySQL preflight/export tests."""

    def __init__(self, conn: FakeMySQLConnection) -> None:
        self._conn = conn
        self._rows: list[tuple] = []
        self._idx = 0
        self.closed = False

    def execute(self, sql: str, params=None) -> None:
        self._conn.executed.append((sql, params))
        sql_upper = sql.strip().upper()

        if sql_upper.startswith("SET SESSION TRANSACTION ISOLATION LEVEL"):
            self._rows = []
            self._idx = 0
            return
        if sql_upper.startswith("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY"):
            if self._conn.fail_start_tx:
                raise RuntimeError("consistent snapshot unsupported")
            self._conn.in_tx = True
            self._rows = []
            self._idx = 0
            return

        if "INFORMATION_SCHEMA.TABLES" in sql_upper:
            if self._conn.fail_query == "tables":
                raise PermissionError("access denied on TABLES")
            tables = (
                self._conn.tx_tables
                if (self._conn.in_tx and self._conn.tx_tables is not None)
                else self._conn.tables
            )
            self._rows = list(tables)
            self._idx = 0
            return

        if "INFORMATION_SCHEMA.COLUMNS" in sql_upper:
            if self._conn.fail_query == "columns":
                raise PermissionError("access denied on COLUMNS")
            cols = (
                self._conn.tx_columns
                if (self._conn.in_tx and self._conn.tx_columns is not None)
                else self._conn.columns
            )
            self._rows = list(cols)
            self._idx = 0
            return

        if "INFORMATION_SCHEMA.TRIGGERS" in sql_upper:
            if self._conn.fail_query == "triggers":
                raise PermissionError("access denied on TRIGGERS")
            self._rows = list(self._conn.triggers)
            self._idx = 0
            return

        if "INFORMATION_SCHEMA.VIEWS" in sql_upper:
            if self._conn.fail_query == "views":
                raise PermissionError("access denied on VIEWS")
            self._rows = list(self._conn.views)
            self._idx = 0
            return

        if "INFORMATION_SCHEMA.EVENTS" in sql_upper:
            if self._conn.fail_query == "events":
                raise PermissionError("access denied on EVENTS")
            self._rows = list(self._conn.events)
            self._idx = 0
            return

        if "INFORMATION_SCHEMA.PROCESSLIST" in sql_upper:
            if self._conn.fail_query == "processlist":
                raise PermissionError("PROCESS privilege required")
            self._rows = list(self._conn.processlist)
            self._idx = 0
            return

        if sql_upper.startswith("SELECT ") and " FROM `" in sql:
            for table_name, data_rows in self._conn.table_data.items():
                if f".`{table_name}`" in sql:
                    if self._conn.fail_select_table == table_name:
                        raise RuntimeError("ER_TABLE_DEF_CHANGED (1412)")
                    self._rows = list(data_rows)
                    self._idx = 0
                    return
            self._rows = []
            self._idx = 0
            return

        raise AssertionError(f"Unexpected SQL executed on fake MySQL connection: {sql}")

    def fetchall(self) -> list[tuple]:
        out = self._rows[self._idx :]
        self._idx = len(self._rows)
        return out

    def fetchmany(self, size: int = 1) -> list[tuple]:
        end = min(len(self._rows), self._idx + size)
        out = self._rows[self._idx : end]
        self._idx = end
        return out

    def fetchone(self):
        if self._idx >= len(self._rows):
            return None
        row = self._rows[self._idx]
        self._idx += 1
        return row

    def close(self) -> None:
        self.closed = True


class FakeMySQLConnection:
    """Injectable fake DB-API 2.0 connection representing a MySQL server."""

    def __init__(
        self,
        *,
        paramstyle: str = "format",
        tables: list[tuple] | None = None,
        columns: list[tuple] | None = None,
        triggers: list[tuple] | None = None,
        views: list[tuple] | None = None,
        events: list[tuple] | None = None,
        processlist: list[tuple] | None = None,
        table_data: dict[str, list[tuple]] | None = None,
        tx_tables: list[tuple] | None = None,
        tx_columns: list[tuple] | None = None,
        fail_query: str | None = None,
        fail_start_tx: bool = False,
        fail_select_table: str | None = None,
    ) -> None:
        self.paramstyle = paramstyle
        self.tables = (
            tables
            if tables is not None
            else [
                ("articles", "InnoDB", 2, 16384, 0),
                ("settings", "InnoDB", 2, 16384, 0),
            ]
        )
        self.columns = (
            columns
            if columns is not None
            else [
                ("articles", "id", "bigint", "NO", "PRI"),
                ("articles", "title", "varchar", "NO", ""),
                ("articles", "payload", "blob", "YES", ""),
                ("articles", "price", "decimal", "YES", ""),
                ("articles", "created_at", "datetime", "YES", ""),
                ("settings", "k", "varchar", "NO", "PRI"),
                ("settings", "v", "text", "NO", ""),
            ]
        )
        self.triggers = triggers or []
        self.views = views or []
        self.events = events or []
        self.processlist = processlist or []
        self.table_data = (
            table_data
            if table_data is not None
            else {
                "articles": [
                    (
                        1,
                        "Hello Site B",
                        b"\x00\x01\xffbin",
                        Decimal("19.95"),
                        datetime(2026, 12, 12, 10, 30, 0, tzinfo=timezone.utc),
                    ),
                    (
                        2,
                        "Second Post",
                        None,
                        Decimal("0.00"),
                        date(2026, 12, 12),
                    ),
                ],
                "settings": [
                    ("base_url", "https://b.example.com"),
                    ("template", "corp-blue"),
                ],
            }
        )
        self.tx_tables = tx_tables
        self.tx_columns = tx_columns
        self.fail_query = fail_query
        self.fail_start_tx = fail_start_tx
        self.fail_select_table = fail_select_table
        self.executed: list[tuple[str, object]] = []
        self.in_tx = False
        self.rollback_count = 0

    def cursor(self) -> FakeMySQLCursor:
        return FakeMySQLCursor(self)

    def rollback(self) -> None:
        self.in_tx = False
        self.rollback_count += 1


class TestSQLiteSimulatorLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_seed_multisite_and_inspect_no_credential_leak(self) -> None:
        db_a = self.tmp / "site_a.db"
        db_b = self.tmp / "site_b.db"
        db_c = self.tmp / "site_c.db"

        snapshot.seed(db_a, "a.example.com", "default", "marker-a-v1")
        snapshot.seed(db_b, "b.example.com", "corp-blue", "marker-b-v1")
        snapshot.seed(db_c, "c.example.com.cn", "default", "marker-c-v1")

        info_a = snapshot.inspect_site(db_a)
        info_b = snapshot.inspect_site(db_b)
        info_c = snapshot.inspect_site(db_c)

        for info, dom, tpl, mk in (
            (info_a, "a.example.com", "default", "marker-a-v1"),
            (info_b, "b.example.com", "corp-blue", "marker-b-v1"),
            (info_c, "c.example.com.cn", "default", "marker-c-v1"),
        ):
            self.assertEqual(info["domain"], dom)
            self.assertEqual(info["template"], tpl)
            self.assertEqual(info["marker"], mk)
            self.assertIsInstance(info["digest"], str)
            self.assertEqual(len(info["digest"]), 64)
            self.assertGreaterEqual(info["admin_count"], 1)
            self.assertGreaterEqual(info["article_count"], 1)
            self.assertGreaterEqual(info["attachment_count"], 1)

        self.assertEqual(len({info_a["digest"], info_b["digest"], info_c["digest"]}), 3)

        # Verify actual DB secrets exist internally but NEVER leak through inspect_site().
        conn = sqlite3.connect(str(db_b))
        try:
            pw_hash = conn.execute("SELECT password_hash FROM admins").fetchone()[0]
            tok_secret = conn.execute(
                "SELECT setting_value FROM site_settings WHERE setting_key='token_secret'"
            ).fetchone()[0]
            articles_text = " ".join(r[0] for r in conn.execute("SELECT body FROM articles").fetchall())
        finally:
            conn.close()

        self.assertIn("marker-b-v1", articles_text)
        serialized = json.dumps(info_b)
        self.assertNotIn(pw_hash, serialized)
        self.assertNotIn(tok_secret, serialized)
        self.assertNotIn("pbkdf2_sha256", serialized)
        self.assertNotIn("password", serialized.lower())
        self.assertNotIn("token_secret", serialized.lower())

    def test_digest_tracks_marker_admin_secret_and_all_tables(self) -> None:
        db = self.tmp / "site.db"
        snapshot.seed(db, "track.example.com", "theme1", "m-001")
        initial = snapshot.inspect_site(db)

        # 1. Business write via set_marker
        snapshot.set_marker(db, "m-002")
        after_marker = snapshot.inspect_site(db)
        self.assertEqual(after_marker["marker"], "m-002")
        self.assertEqual(after_marker["domain"], "track.example.com")
        self.assertEqual(after_marker["template"], "theme1")
        self.assertNotEqual(after_marker["digest"], initial["digest"])

        # 2. Admin password_hash change must change digest (and still not leak)
        conn = sqlite3.connect(str(db))
        try:
            conn.execute(
                "UPDATE admins SET password_hash = ? WHERE id = 1",
                ("pbkdf2_sha256$120000$deadbeef$0123456789abcdef",),
            )
            conn.commit()
        finally:
            conn.close()
        after_admin = snapshot.inspect_site(db)
        self.assertNotEqual(after_admin["digest"], after_marker["digest"])
        self.assertNotIn("deadbeef", json.dumps(after_admin))

        # 3. Secret setting change must change digest (and still not leak)
        conn = sqlite3.connect(str(db))
        try:
            conn.execute(
                "UPDATE site_settings SET setting_value = ? WHERE setting_key = 'token_secret'",
                ("SUPER_SECRET_TOKEN_XYZ_999",),
            )
            conn.commit()
        finally:
            conn.close()
        after_secret = snapshot.inspect_site(db)
        self.assertNotEqual(after_secret["digest"], after_admin["digest"])
        self.assertNotIn("SUPER_SECRET_TOKEN_XYZ_999", json.dumps(after_secret))

        # 4. Storage, template, and attachment changes all alter digest
        prev_digest = after_secret["digest"]
        for sql in (
            "UPDATE storage_config SET max_upload_mb = 50 WHERE id = 1",
            "UPDATE template_config SET layout_variant = 'wide' WHERE id = 1",
            "UPDATE attachments SET size_bytes = 99999 WHERE id = 1",
        ):
            conn = sqlite3.connect(str(db))
            try:
                conn.execute(sql)
                conn.commit()
            finally:
                conn.close()
            cur_info = snapshot.inspect_site(db)
            self.assertNotEqual(cur_info["digest"], prev_digest)
            prev_digest = cur_info["digest"]

    def test_dump_chunked_transfer_and_restore_roundtrip(self) -> None:
        src_db = self.tmp / "src_b.db"
        snap_src = self.tmp / "src_b.snap"
        snap_dst = self.tmp / "dst_b.snap"
        dst_db = self.tmp / "target_nested" / "dst_b.db"

        snapshot.seed(src_db, "b.example.com", "corp-blue", "marker-initial")
        snapshot.set_marker(src_db, "marker-before-cutover")
        src_before_bytes = src_db.read_bytes()
        src_info = snapshot.inspect_site(src_db)

        export_res = snapshot.dump_site(src_db, snap_src)
        self.assertTrue(export_res.consistent_tx)
        self.assertEqual(export_res.engine, snapshot.ENGINE_SQLITE_SIMULATOR)
        # Source DB is untouched by read-only dump.
        self.assertEqual(src_db.read_bytes(), src_before_bytes)

        # Snapshot is structured NDJSON, NOT SQLite binary and NOT raw SQL.
        raw_snap = snap_src.read_bytes()
        self.assertFalse(raw_snap.startswith(b"SQLite format 3\x00"))
        self.assertNotIn(b"CREATE TABLE", raw_snap)
        self.assertNotIn(b"INSERT INTO", raw_snap)

        # Simulate chunked transport transfer (137-byte chunks) to target.
        with snap_src.open("rb") as rf, snap_dst.open("wb") as wf:
            while True:
                chunk = rf.read(137)
                if not chunk:
                    break
                wf.write(chunk)

        # Exact max_bytes succeeds; max_bytes - 1 fails!
        with self.assertRaises(snapshot.SnapshotLimitError):
            snapshot.restore_site(snap_dst, dst_db, max_bytes=len(raw_snap) - 1)
        self.assertFalse(dst_db.exists())

        restored_info = snapshot.restore_site(snap_dst, dst_db, max_bytes=len(raw_snap))
        inspected_dst = snapshot.inspect_site(dst_db)
        self.assertEqual(restored_info, src_info)
        self.assertEqual(inspected_dst, src_info)

    def test_seed_and_restore_never_overwrite_existing_db(self) -> None:
        src_db = self.tmp / "src.db"
        existing_db = self.tmp / "existing.db"
        snap_file = self.tmp / "src.snap"

        snapshot.seed(src_db, "src.example.com", "tpl1", "m-src")
        snapshot.seed(existing_db, "keep.example.com", "tpl2", "m-keep")
        existing_before = existing_db.read_bytes()
        existing_info_before = snapshot.inspect_site(existing_db)

        with self.assertRaises(snapshot.SnapshotExistsError):
            snapshot.seed(existing_db, "overwrite.example.com", "tpl3", "m-bad")
        self.assertEqual(existing_db.read_bytes(), existing_before)

        snapshot.dump_site(src_db, snap_file)
        with self.assertRaises(snapshot.SnapshotExistsError):
            snapshot.restore_site(snap_file, existing_db, max_bytes=1024 * 1024)

        self.assertEqual(existing_db.read_bytes(), existing_before)
        self.assertEqual(snapshot.inspect_site(existing_db), existing_info_before)


class TestSQLiteSimulatorSecurityRejections(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.src_db = self.tmp / "good.db"
        self.good_snap = self.tmp / "good.snap"
        snapshot.seed(self.src_db, "good.example.com", "tpl-good", "m-good")
        snapshot.dump_site(self.src_db, self.good_snap)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_reject_sqlite_binary_as_snapshot_payload(self) -> None:
        dst_db = self.tmp / "should_not_exist.db"
        with self.assertRaises(snapshot.SnapshotFormatError):
            snapshot.restore_site(self.src_db, dst_db, max_bytes=10 * 1024 * 1024)
        self.assertFalse(dst_db.exists())

    def test_reject_raw_sql_payloads(self) -> None:
        samples = [
            "CREATE TABLE evil (id INT);\nINSERT INTO evil VALUES (1);\n",
            "-- MySQL dump 10.13\nDROP TABLE IF EXISTS admins;\n",
            "PRAGMA writable_schema=ON;\n",
            "ATTACH DATABASE '/tmp/pwn.db' AS pwn;\n",
        ]
        for idx, sql_text in enumerate(samples):
            bad_file = self.tmp / f"raw_{idx}.sql"
            bad_file.write_text(sql_text, encoding="utf-8")
            dst_db = self.tmp / f"raw_dst_{idx}.db"
            with self.assertRaises(snapshot.RawSQLRejectedError) as ctx:
                snapshot.restore_site(bad_file, dst_db, max_bytes=1024 * 1024)
            # Must not echo raw SQL body in error message.
            self.assertNotIn("DROP TABLE", str(ctx.exception))
            self.assertNotIn("ATTACH DATABASE", str(ctx.exception))
            self.assertFalse(dst_db.exists())

    def test_reject_malformed_json_truncation_trailing_and_tampering(self) -> None:
        # 1. Invalid UTF-8
        bad_utf8 = self.tmp / "bad_utf8.snap"
        bad_utf8.write_bytes(b"\xff\xfe\xfa\n")
        with self.assertRaises(snapshot.SnapshotFormatError):
            snapshot.restore_site(bad_utf8, self.tmp / "d1.db", max_bytes=1024 * 1024)

        # 2. Truncated (drop footer)
        trunc = self.tmp / "trunc.snap"
        lines = self.good_snap.read_text(encoding="utf-8").splitlines()
        trunc.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
        with self.assertRaises(snapshot.SnapshotFormatError):
            snapshot.restore_site(trunc, self.tmp / "d2.db", max_bytes=1024 * 1024)

        # 3. Trailing garbage after footer
        trailing = self.tmp / "trailing.snap"
        trailing.write_bytes(self.good_snap.read_bytes() + b'{"type":"extra"}\n')
        with self.assertRaises(snapshot.SnapshotFormatError):
            snapshot.restore_site(trailing, self.tmp / "d3.db", max_bytes=1024 * 1024)

        # 4. Same-length tampered row without updating sha256 hits SHA-256 verification
        tampered = _rewrite_snapshot_lines(
            self.good_snap,
            self.tmp / "tampered.snap",
            lambda recs: [
                (
                    {**r, "values": [r["values"][0], "xome", *r["values"][2:]]}
                    if r.get("type") == "row" and r.get("table") == "articles" and r["values"][0] == 1
                    else r
                )
                for r in recs
            ],
            recompute_footer=False,
        )
        with self.assertRaises(snapshot.SnapshotFormatError):
            snapshot.restore_site(tampered, self.tmp / "d4.db", max_bytes=1024 * 1024)

        # 5. Duplicate JSON keys
        dup_key = self.tmp / "dup_key.snap"
        dup_key.write_text('{"type":"header","type":"header"}\n', encoding="utf-8")
        with self.assertRaises(snapshot.SnapshotFormatError):
            snapshot.restore_site(dup_key, self.tmp / "d5.db", max_bytes=1024 * 1024)

        # 6. NaN constant in JSON
        nan_file = self.tmp / "nan.snap"
        nan_file.write_text('{"type":"header","x":NaN}\n', encoding="utf-8")
        with self.assertRaises(snapshot.SnapshotFormatError):
            snapshot.restore_site(nan_file, self.tmp / "d6.db", max_bytes=1024 * 1024)

        # 7. Unterminated last line
        unterm = self.tmp / "unterm.snap"
        unterm.write_bytes(self.good_snap.read_bytes().rstrip(b"\n"))
        with self.assertRaises(snapshot.SnapshotFormatError):
            snapshot.restore_site(unterm, self.tmp / "d7.db", max_bytes=1024 * 1024)

        # 8. Excessive JSON nesting depth
        deep = self.tmp / "deep.snap"
        deep.write_text('{"type":"header","x":[[[[[[[1]]]]]]]}\n', encoding="utf-8")
        with self.assertRaises(snapshot.SnapshotFormatError):
            snapshot.restore_site(deep, self.tmp / "d8.db", max_bytes=1024 * 1024)

        # 9. Single unterminated line exceeding max_bytes
        long_line = self.tmp / "long_line.snap"
        long_line.write_bytes(b"{" + b"a" * 512)
        with self.assertRaises(snapshot.SnapshotLimitError):
            snapshot.restore_site(long_line, self.tmp / "d9.db", max_bytes=256)

    def test_reject_exaggerated_rows_and_bytes(self) -> None:
        # 1. Invalid max_bytes values
        for bad_limit in (0, -10, True, False, "1024"):
            with self.assertRaises(snapshot.SnapshotLimitError):
                snapshot.restore_site(self.good_snap, self.tmp / "x.db", max_bytes=bad_limit)  # type: ignore[arg-type]

        # 2. Exaggerated table_end.row_count (even with recomputed SHA-256)
        bad_table_rows = _rewrite_snapshot_lines(
            self.good_snap,
            self.tmp / "bad_table_rows.snap",
            lambda recs: [
                (
                    {**r, "row_count": 999999}
                    if r.get("type") == "table_end" and r.get("name") == "articles"
                    else r
                )
                for r in recs
            ],
            recompute_footer=True,
        )
        with self.assertRaises(snapshot.SnapshotLimitError):
            snapshot.restore_site(bad_table_rows, self.tmp / "r1.db", max_bytes=1024 * 1024)

        # 3. Exaggerated footer.total_rows
        bad_total_rows = _rewrite_snapshot_lines(
            self.good_snap,
            self.tmp / "bad_total_rows.snap",
            lambda recs: [({**r, "total_rows": 999999} if r.get("type") == "footer" else r) for r in recs],
            recompute_footer=True,
        )
        with self.assertRaises(snapshot.SnapshotLimitError):
            snapshot.restore_site(bad_total_rows, self.tmp / "r2.db", max_bytes=1024 * 1024)

        # 4. Exaggerated footer.payload_bytes
        bad_payload_bytes = _rewrite_snapshot_lines(
            self.good_snap,
            self.tmp / "bad_payload_bytes.snap",
            lambda recs: [
                (
                    {**r, "payload_bytes": 999999999, "_keep_payload_bytes": True}
                    if r.get("type") == "footer"
                    else r
                )
                for r in recs
            ],
            recompute_footer=True,
        )
        with self.assertRaises(snapshot.SnapshotLimitError):
            snapshot.restore_site(bad_payload_bytes, self.tmp / "r3.db", max_bytes=1024 * 1024)

        # 5. Actual streamed rows exceeding max_rows
        with self.assertRaises(snapshot.SnapshotLimitError):
            snapshot.restore_site(
                self.good_snap,
                self.tmp / "r4.db",
                max_bytes=1024 * 1024,
                max_rows=3,
            )
        self.assertFalse((self.tmp / "r4.db").exists())

    def test_reject_unacceptable_table_structures_and_cells(self) -> None:
        # 1. Extra unauthorized table declared in header
        extra_table = _rewrite_snapshot_lines(
            self.good_snap,
            self.tmp / "extra_table.snap",
            lambda recs: [
                ({**r, "tables": [*r["tables"], "evil_table"]} if r.get("type") == "header" else r)
                for r in recs
            ],
            recompute_footer=True,
        )
        with self.assertRaises(snapshot.SnapshotSchemaError):
            snapshot.restore_site(extra_table, self.tmp / "s1.db", max_bytes=1024 * 1024)

        # 2. Altered column structure on admins table
        bad_col = _rewrite_snapshot_lines(
            self.good_snap,
            self.tmp / "bad_col.snap",
            lambda recs: [
                (
                    {
                        **r,
                        "columns": [
                            *r["columns"],
                            {"name": "backdoor", "type": "TEXT", "not_null": False, "primary_key": False},
                        ],
                    }
                    if r.get("type") == "table" and r.get("name") == "admins"
                    else r
                )
                for r in recs
            ],
            recompute_footer=True,
        )
        with self.assertRaises(snapshot.SnapshotSchemaError):
            snapshot.restore_site(bad_col, self.tmp / "s2.db", max_bytes=1024 * 1024)

        # 3. Wrong cell type (bool masquerading as INTEGER)
        bad_cell = _rewrite_snapshot_lines(
            self.good_snap,
            self.tmp / "bad_cell.snap",
            lambda recs: [
                (
                    {**r, "values": [r["values"][0], *r["values"][1:5], True]}
                    if r.get("type") == "row" and r.get("table") == "admins"
                    else r
                )
                for r in recs
            ],
            recompute_footer=True,
        )
        with self.assertRaises(snapshot.SnapshotSchemaError):
            snapshot.restore_site(bad_cell, self.tmp / "s3.db", max_bytes=1024 * 1024)

        # 4. Path traversal inside attachments.rel_path
        bad_rel_path = _rewrite_snapshot_lines(
            self.good_snap,
            self.tmp / "bad_rel_path.snap",
            lambda recs: [
                (
                    {**r, "values": [r["values"][0], "public/../../etc/passwd", *r["values"][2:]]}
                    if r.get("type") == "row" and r.get("table") == "attachments" and r["values"][0] == 1
                    else r
                )
                for r in recs
            ],
            recompute_footer=True,
        )
        with self.assertRaises(snapshot.SnapshotSchemaError):
            snapshot.restore_site(bad_rel_path, self.tmp / "s4.db", max_bytes=1024 * 1024)

        # 5. Source SQLite DB tampered with unauthorized table or trigger blocks dump_site/inspect_site
        tampered_db = self.tmp / "tampered_schema.db"
        snapshot.seed(tampered_db, "tamper.example.com", "tpl1", "m1")
        conn = sqlite3.connect(str(tampered_db))
        try:
            conn.execute("CREATE TABLE rogue (id INTEGER PRIMARY KEY)")
            conn.commit()
        finally:
            conn.close()
        with self.assertRaises(snapshot.SnapshotSchemaError):
            snapshot.inspect_site(tampered_db)
        with self.assertRaises(snapshot.SnapshotSchemaError):
            snapshot.dump_site(tampered_db, self.tmp / "tampered_out.snap")

        # 6. Missing canonical table in snapshot
        missing_table = _rewrite_snapshot_lines(
            self.good_snap,
            self.tmp / "missing_table.snap",
            lambda recs: [
                r
                for r in recs
                if not (
                    (r.get("type") in ("table", "table_end") and r.get("name") == "template_config")
                    or (r.get("type") == "row" and r.get("table") == "template_config")
                )
            ],
            recompute_footer=True,
        )
        with self.assertRaises(snapshot.SnapshotSchemaError):
            snapshot.restore_site(missing_table, self.tmp / "s5.db", max_bytes=1024 * 1024)

        # 7. IDNA/Unicode domain roundtrip works cleanly
        idna_db = self.tmp / "idna_src.db"
        idna_snap = self.tmp / "idna.snap"
        idna_dst = self.tmp / "idna_dst.db"
        snapshot.seed(idna_db, "中文.example.com.cn", "corp-zh", "中文标记-v1")
        snapshot.dump_site(idna_db, idna_snap)
        manifest = snapshot.validate_snapshot_file(
            idna_snap, expect_engine=snapshot.ENGINE_SQLITE_SIMULATOR
        )
        self.assertEqual(manifest["table_count"], len(snapshot.SIMULATOR_SCHEMA))
        snapshot.restore_site(idna_snap, idna_dst, max_bytes=1024 * 1024)
        self.assertEqual(snapshot.inspect_site(idna_dst), snapshot.inspect_site(idna_db))

        trigger_db = self.tmp / "trigger_schema.db"
        snapshot.seed(trigger_db, "trig.example.com", "tpl1", "m1")
        conn = sqlite3.connect(str(trigger_db))
        try:
            conn.execute("CREATE TRIGGER rogue_trig AFTER INSERT ON articles BEGIN SELECT 1; END")
            conn.commit()
        finally:
            conn.close()
        with self.assertRaises(snapshot.SnapshotSchemaError):
            snapshot.dump_site(trigger_db, self.tmp / "trig_out.snap")

    def test_reject_malformed_and_unsafe_paths(self) -> None:
        # Non-Path types
        with self.assertRaises(snapshot.SnapshotPathError):
            snapshot.inspect_site(str(self.src_db))  # type: ignore[arg-type]
        with self.assertRaises(snapshot.SnapshotPathError):
            snapshot.restore_site(str(self.good_snap), self.tmp / "p1.db", max_bytes=1024 * 1024)  # type: ignore[arg-type]

        # Empty, dot, traversal, NUL, colon ADS, directory
        bad_paths = [
            Path(""),
            Path("."),
            Path(".."),
            self.tmp / "sub" / ".." / "escape.db",
            self.tmp / "bad\x00name.db",
            self.tmp / "ads.db:hidden",
            self.tmp,
        ]
        for bp in bad_paths:
            with self.assertRaises(snapshot.SnapshotPathError):
                snapshot.restore_site(self.good_snap, bp, max_bytes=1024 * 1024)

        # dump_site refusing dest == db
        with self.assertRaises(snapshot.SnapshotPathError):
            snapshot.dump_site(self.src_db, self.src_db)

        # Symlink rejection (real symlink when permitted, plus mocked check for restricted Windows)
        link_path = self.tmp / "link_snap.snap"
        try:
            os.symlink(self.good_snap, link_path)
        except OSError:
            with mock.patch.object(Path, "is_symlink", return_value=True):
                with self.assertRaises(snapshot.SnapshotPathError):
                    snapshot.restore_site(self.good_snap, self.tmp / "sym.db", max_bytes=1024 * 1024)
        else:
            with self.assertRaises(snapshot.SnapshotPathError):
                snapshot.restore_site(link_path, self.tmp / "sym.db", max_bytes=1024 * 1024)

        # Ensure failed restore leaves no stray temp files in directory
        stray_temps = list(self.tmp.glob(".anqidock-restore-*"))
        self.assertEqual(stray_temps, [])


class TestMySQLReadOnlyPreflightAndExport(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_clean_innodb_preflight_and_streaming_export(self) -> None:
        conn = FakeMySQLConnection()
        report = snapshot.preflight_mysql_database(conn, "site_b_db")
        self.assertTrue(report.passed)
        self.assertFalse(report.blocked)
        self.assertEqual(len(report.tables), 2)
        self.assertEqual(report.non_transactional_tables, ())
        self.assertEqual(report.triggers, ())
        self.assertEqual(report.views, ())
        self.assertEqual(report.events, ())
        self.assertEqual(report.ddl_risks, ())

        dest = self.tmp / "mysql_b.snap"
        res = snapshot.export_mysql_snapshot(
            conn,
            "site_b_db",
            dest,
            batch_size=1,
            preflight_report=report,
        )
        self.assertTrue(res.consistent_tx)
        self.assertEqual(res.engine, snapshot.ENGINE_MYSQL_READONLY)
        self.assertEqual(res.table_count, 2)
        self.assertEqual(res.total_rows, 4)
        self.assertEqual(conn.rollback_count, 1)
        self.assertFalse(conn.in_tx)

        # Verify single-transaction read-only sequence and zero mutating SQL.
        executed_sql = [sql for sql, _ in conn.executed]
        self.assertIn("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ", executed_sql)
        self.assertIn("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY", executed_sql)
        for sql in executed_sql:
            upper = sql.strip().upper()
            for forbidden in ("INSERT ", "UPDATE ", "DELETE ", "CREATE ", "DROP ", "ALTER "):
                self.assertFalse(upper.startswith(forbidden), f"Unexpected mutating SQL: {sql}")

        # Verify exported file validates cleanly and rejects SQLite simulator restore.
        manifest = snapshot.validate_snapshot_file(
            dest,
            expect_engine=snapshot.ENGINE_MYSQL_READONLY,
        )
        self.assertEqual(manifest["total_rows"], 4)
        self.assertEqual(manifest["table_count"], 2)
        self.assertEqual(manifest["sha256"], res.sha256)

        with self.assertRaises(snapshot.SnapshotFormatError):
            snapshot.restore_site(dest, self.tmp / "wrong_engine.db", max_bytes=1024 * 1024)

    def test_qmark_paramstyle_supported(self) -> None:
        conn = FakeMySQLConnection(paramstyle="qmark")
        report = snapshot.preflight_mysql_database(conn, "site_qmark")
        self.assertTrue(report.passed)
        # Ensure placeholders used '?' rather than '%s'
        table_queries = [sql for sql, _ in conn.executed if "information_schema.TABLES" in sql]
        self.assertTrue(table_queries)
        self.assertIn("TABLE_SCHEMA = ?", table_queries[0])

    def test_preflight_blocks_non_innodb_triggers_views_events_ddl_and_errors(self) -> None:
        # 1. Non-transactional engine (MyISAM)
        conn_myisam = FakeMySQLConnection(
            tables=[
                ("articles", "InnoDB", 2, 16384, 0),
                ("legacy_logs", "MyISAM", 50, 8192, 0),
            ],
            columns=[
                ("articles", "id", "bigint", "NO", "PRI"),
                ("legacy_logs", "id", "bigint", "NO", "PRI"),
            ],
        )
        rep = snapshot.preflight_mysql_database(conn_myisam, "site_myisam")
        self.assertTrue(rep.blocked)
        self.assertEqual(rep.non_transactional_tables, ("legacy_logs",))
        self.assertIn("NON_TRANSACTIONAL_ENGINE", {b.code for b in rep.blockers})
        with self.assertRaises(snapshot.SnapshotPreflightError):
            snapshot.export_mysql_snapshot(conn_myisam, "site_myisam", self.tmp / "m.snap")
        self.assertFalse((self.tmp / "m.snap").exists())

        # 2. Trigger with cross-schema SQL must block AND never leak SQL body/secret
        conn_trig = FakeMySQLConnection(
            triggers=[
                (
                    "tr_audit",
                    "articles",
                    "AFTER",
                    "INSERT",
                    "INSERT INTO other_db.audit VALUES (NEW.id, 'TOP_SECRET_CRED_987')",
                )
            ]
        )
        rep_trig = snapshot.preflight_mysql_database(conn_trig, "site_b")
        self.assertTrue(rep_trig.blocked)
        self.assertIn("CROSS_DB_TRIGGER", {b.code for b in rep_trig.blockers})
        self.assertNotIn("TOP_SECRET_CRED_987", json.dumps(rep_trig.to_dict()))
        self.assertNotIn("INSERT INTO", json.dumps(rep_trig.to_dict()))

        # 3. View with cross-schema definition must block AND never leak SQL
        conn_view = FakeMySQLConnection(
            views=[("v_all", "DEFINER", "SELECT * FROM master_db.users WHERE pw='SECRET_VW'")]
        )
        rep_view = snapshot.preflight_mysql_database(conn_view, "site_b")
        self.assertTrue(rep_view.blocked)
        self.assertIn("CROSS_DB_VIEW", {b.code for b in rep_view.blockers})
        self.assertNotIn("SECRET_VW", json.dumps(rep_view.to_dict()))

        # 4. Scheduled event must block
        conn_event = FakeMySQLConnection(events=[("ev_cleanup", "ENABLED", "RECURRING")])
        rep_event = snapshot.preflight_mysql_database(conn_event, "site_b")
        self.assertTrue(rep_event.blocked)
        self.assertIn("EVENTS_PRESENT", {b.code for b in rep_event.blockers})

        # 5. Active DDL & metadata lock in PROCESSLIST must block AND never leak raw query SQL
        conn_ddl = FakeMySQLConnection(
            processlist=[
                (
                    77,
                    "site_b",
                    "Query",
                    "Waiting for table metadata lock",
                    "ALTER TABLE articles ADD COLUMN secret_col VARCHAR(64) DEFAULT 'PW_DDL'",
                )
            ]
        )
        rep_ddl = snapshot.preflight_mysql_database(conn_ddl, "site_b")
        self.assertTrue(rep_ddl.blocked)
        self.assertIn("ACTIVE_DDL_RISK", {b.code for b in rep_ddl.blockers})
        self.assertNotIn("PW_DDL", json.dumps(rep_ddl.to_dict()))

        # 6. Empty database blocks by default
        conn_empty = FakeMySQLConnection(tables=[], columns=[])
        rep_empty = snapshot.preflight_mysql_database(conn_empty, "site_empty")
        self.assertTrue(rep_empty.blocked)
        self.assertIn("EMPTY_DATABASE", {b.code for b in rep_empty.blockers})

        # 7. Query failure / permission error fails closed (default-block)
        for failing in ("tables", "triggers", "views", "events", "processlist"):
            conn_err = FakeMySQLConnection(fail_query=failing)
            rep_err = snapshot.preflight_mysql_database(conn_err, "site_err")
            self.assertTrue(rep_err.blocked, f"Expected failure on {failing} to block")
            self.assertIn("PREFLIGHT_QUERY_FAILED", {b.code for b in rep_err.blockers})

    def test_reject_untrusted_sql_identifiers_and_ddl_drift(self) -> None:
        conn = FakeMySQLConnection()
        for bad_db in ("site_b; DROP TABLE x", "site`b", "site b", "", "../etc"):
            with self.assertRaises(snapshot.SnapshotPreflightError):
                snapshot.preflight_mysql_database(conn, bad_db)
        self.assertEqual(conn.executed, [])

        # Malicious table name returned by information_schema is blocked before SELECT.
        conn_bad_ident = FakeMySQLConnection(
            tables=[("articles`; DROP TABLE x--", "InnoDB", 1, 1024, 0)],
            columns=[("articles`; DROP TABLE x--", "id", "int", "NO", "PRI")],
        )
        rep_bad = snapshot.preflight_mysql_database(conn_bad_ident, "site_b")
        self.assertTrue(rep_bad.blocked)
        self.assertIn("INVALID_IDENTIFIER", {b.code for b in rep_bad.blockers})
        with self.assertRaises(snapshot.SnapshotPreflightError):
            snapshot.export_mysql_snapshot(conn_bad_ident, "site_b", self.tmp / "x.snap")

        # Even a forged passing report with unsafe table name is rejected before touching DB.
        forged_report = snapshot.MySQLPreflightReport(
            database="site_b",
            passed=True,
            tables=(
                snapshot.MySQLTableInfo(
                    name="bad`name",
                    engine="InnoDB",
                    estimated_rows=1,
                    data_bytes=100,
                    index_bytes=0,
                    columns=(snapshot.ColumnSpec("id", "INT", True, True),),
                ),
            ),
            non_transactional_tables=(),
            triggers=(),
            views=(),
            events=(),
            ddl_risks=(),
            findings=(),
        )
        fresh_conn = FakeMySQLConnection()
        with self.assertRaises(snapshot.SnapshotPreflightError):
            snapshot.export_mysql_snapshot(
                fresh_conn, "site_b", self.tmp / "forged.snap", preflight_report=forged_report
            )
        self.assertEqual(fresh_conn.executed, [])

        # Mid-transaction DDL drift (column added after preflight) aborts export cleanly.
        conn_drift = FakeMySQLConnection(
            tx_columns=[
                ("articles", "id", "bigint", "NO", "PRI"),
                ("articles", "title", "varchar", "NO", ""),
                ("articles", "payload", "blob", "YES", ""),
                ("articles", "price", "decimal", "YES", ""),
                ("articles", "created_at", "datetime", "YES", ""),
                ("articles", "unexpected_new_col", "int", "YES", ""),
                ("settings", "k", "varchar", "NO", "PRI"),
                ("settings", "v", "text", "NO", ""),
            ]
        )
        with self.assertRaises(snapshot.SnapshotDDLRiskError):
            snapshot.export_mysql_snapshot(conn_drift, "site_b", self.tmp / "drift.snap")
        self.assertEqual(conn_drift.rollback_count, 1)
        self.assertFalse((self.tmp / "drift.snap").exists())

        # Transaction start failure aborts export cleanly.
        conn_tx_fail = FakeMySQLConnection(fail_start_tx=True)
        with self.assertRaises(snapshot.SnapshotExportError):
            snapshot.export_mysql_snapshot(conn_tx_fail, "site_b", self.tmp / "txfail.snap")
        self.assertFalse((self.tmp / "txfail.snap").exists())

        # Mid-stream ER_TABLE_DEF_CHANGED failure aborts, rolls back, and cleans up temp file.
        conn_mid_fail = FakeMySQLConnection(fail_select_table="articles")
        with self.assertRaises(snapshot.SnapshotExportError):
            snapshot.export_mysql_snapshot(conn_mid_fail, "site_b", self.tmp / "midfail.snap")
        self.assertEqual(conn_mid_fail.rollback_count, 1)
        self.assertFalse((self.tmp / "midfail.snap").exists())

        # Export exceeding max_bytes or max_rows aborts and leaves no destination file.
        conn_lim = FakeMySQLConnection()
        with self.assertRaises(snapshot.SnapshotLimitError):
            snapshot.export_mysql_snapshot(conn_lim, "site_b", self.tmp / "lim_bytes.snap", max_bytes=120)
        self.assertFalse((self.tmp / "lim_bytes.snap").exists())

        with self.assertRaises(snapshot.SnapshotLimitError):
            snapshot.export_mysql_snapshot(conn_lim, "site_b", self.tmp / "lim_rows.snap", max_rows=2)
        self.assertFalse((self.tmp / "lim_rows.snap").exists())

    def test_mysql_write_is_hard_locked_and_raw_sql_rejected(self) -> None:
        self.assertTrue(snapshot.MYSQL_WRITE_LOCKED)
        conn = FakeMySQLConnection()
        with self.assertRaises(snapshot.MySQLWriteLockedError):
            snapshot.restore_mysql_snapshot(conn, "site_b", self.tmp / "any.snap")
        with self.assertRaises(snapshot.MySQLWriteLockedError):
            snapshot.import_mysql_snapshot(conn, "site_b", self.tmp / "any.snap")
        self.assertEqual(conn.executed, [])

        with self.assertRaises(snapshot.RawSQLRejectedError) as ctx:
            snapshot.reject_raw_sql("DROP TABLE secret_users;")
        self.assertNotIn("secret_users", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
