import io
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from openpyxl import Workbook

import services.dataset_service as ds_svc
from services.sql_validation import SQLValidationError, parse_read_only_select


class UserDatasetServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="nl2sql_ds_test_"))
        self.patcher = patch.object(ds_svc, "USER_DATASETS_DIR", self.tmp_dir)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_csv_upload_query_and_tenant_isolation(self):
        csv_bytes = b"Department,Salary\nEngineering,120000\nSales,95000\n"
        rec = ds_svc.upload_user_dataset("user_a", "team_salaries.csv", csv_bytes, dataset_name="Team Salaries")
        self.assertEqual(rec["source_type"], "csv")
        self.assertEqual(rec["tables"], ["team_salaries"])

        # User B cannot see, query, or delete User A's dataset
        self.assertEqual(ds_svc.list_user_datasets("user_b"), [])
        self.assertFalse(ds_svc.delete_user_dataset("user_b", rec["id"]))
        with self.assertRaises(ds_svc.DatasetServiceError):
            ds_svc.get_owned_dataset_context("user_b", rec["id"])

        # User A can query read-only
        engine_factory, schema_text, allowed_tables = ds_svc.get_owned_dataset_context("user_a", rec["id"])
        self.assertIn("team_salaries", schema_text)
        self.assertEqual(allowed_tables, {"team_salaries"})

        engine = engine_factory()
        try:
            df = ds_svc.execute_readonly_sqlite_query(
                engine,
                "SELECT department, salary FROM team_salaries ORDER BY salary DESC",
                allowed_tables=frozenset(allowed_tables),
                max_rows=50,
            )
            self.assertEqual(len(df), 2)
            self.assertEqual(df.iloc[0]["department"], "Engineering")
        finally:
            engine.dispose()

        with self.assertRaises(SQLValidationError):
            parse_read_only_select(
                "DELETE FROM team_salaries",
                allowed_tables=frozenset(allowed_tables),
                dialect="sqlite",
            )

        self.assertTrue(ds_svc.delete_user_dataset("user_a", rec["id"]))
        self.assertEqual(ds_svc.list_user_datasets("user_a"), [])

    def test_excel_multisheet_upload_creates_tables(self):
        wb = Workbook()
        ws1 = wb.active
        ws1.title = "Orders Q1"
        ws1.append(["region", "amount"])
        ws1.append(["West", 500])
        ws2 = wb.create_sheet("Regions")
        ws2.append(["region", "manager"])
        ws2.append(["West", "Priya"])
        buf = io.BytesIO()
        wb.save(buf)

        rec = ds_svc.upload_user_dataset("user_a", "sales.xlsx", buf.getvalue())
        self.assertEqual(rec["source_type"], "xlsx")
        self.assertEqual(sorted(rec["tables"]), ["orders_q1", "regions"])

    def test_rejects_invalid_sqlite_file(self):
        with self.assertRaises(ds_svc.DatasetServiceError):
            ds_svc.upload_user_dataset("user_a", "fake.db", b"not a sqlite file")

    def test_excel_rejects_corrupt_zip_excessive_sheets_and_uncompressed_size(self):
        with self.assertRaises(ds_svc.DatasetServiceError) as ctx_bad:
            ds_svc.upload_user_dataset("user_a", "corrupt.xlsx", b"PK\x03\x04not-a-real-zip")
        self.assertIn("archive", str(ctx_bad.exception).lower())

        # Excessive sheet count
        wb_many = Workbook()
        wb_many.active.title = "Sheet0"
        for i in range(1, ds_svc.MAX_XLSX_SHEETS + 1):
            wb_many.create_sheet(f"Sheet{i}")
        buf_many = io.BytesIO()
        wb_many.save(buf_many)
        with self.assertRaises(ds_svc.DatasetServiceError) as ctx_sheets:
            ds_svc.upload_user_dataset("user_a", "many.xlsx", buf_many.getvalue())
        self.assertIn("sheet count", str(ctx_sheets.exception).lower())

        # Uncompressed size guard (patch limit low to keep test fast and tiny)
        wb_small = Workbook()
        ws = wb_small.active
        ws.append(["a"])
        ws.append(["hello world"])
        buf_small = io.BytesIO()
        wb_small.save(buf_small)
        with patch.object(ds_svc, "MAX_XLSX_UNCOMPRESSED_BYTES", 10):
            with self.assertRaises(ds_svc.DatasetServiceError) as ctx_size:
                ds_svc.upload_user_dataset("user_a", "bomb.xlsx", buf_small.getvalue())
        self.assertIn("uncompressed", str(ctx_size.exception).lower())

    def test_parquet_enforces_column_and_uncompressed_size_bounds(self):
        import duckdb

        with tempfile.NamedTemporaryFile(suffix=".parquet", delete=False) as tmp_pq:
            pq_path = Path(tmp_pq.name)
        try:
            dcon = duckdb.connect(":memory:")
            try:
                dcon.execute(
                    f"COPY (SELECT 1 AS c1, 2 AS c2, 3 AS c3, 4 AS c4) TO '{pq_path.as_posix()}' (FORMAT PARQUET)"
                )
            finally:
                dcon.close()
            pq_bytes = pq_path.read_bytes()
        finally:
            pq_path.unlink(missing_ok=True)

        # Valid parquet within limits imports cleanly
        rec = ds_svc.upload_user_dataset("user_pq", "metrics.parquet", pq_bytes)
        self.assertEqual(rec["source_type"], "parquet")
        self.assertEqual(rec["tables"], ["metrics"])

        with patch.object(ds_svc, "MAX_PARQUET_COLUMNS", 3):
            with self.assertRaises(ds_svc.DatasetServiceError) as ctx_cols:
                ds_svc.upload_user_dataset("user_pq", "wide.parquet", pq_bytes)
        self.assertIn("column count", str(ctx_cols.exception).lower())

        with patch.object(ds_svc, "MAX_PARQUET_UNCOMPRESSED_BYTES", 1):
            with self.assertRaises(ds_svc.DatasetServiceError) as ctx_mem:
                ds_svc.upload_user_dataset("user_pq", "big.parquet", pq_bytes)
        self.assertIn("uncompressed", str(ctx_mem.exception).lower())

    def test_metadata_corrupt_json_preserved_and_concurrent_uploads_atomic(self):
        from concurrent.futures import ThreadPoolExecutor

        user_dir = ds_svc._safe_user_dir("user_meta")
        meta_file = user_dir / "datasets.json"
        meta_file.write_text("{corrupt json", encoding="utf-8")

        with self.assertRaises(ds_svc.DatasetServiceError):
            ds_svc.list_user_datasets("user_meta")

        with self.assertRaises(ds_svc.DatasetServiceError):
            ds_svc.upload_user_dataset("user_meta", "new.csv", b"a,b\n1,2\n")

        # Existing corrupt metadata file must not be wiped, and no orphan .db should remain
        self.assertEqual(meta_file.read_text(encoding="utf-8"), "{corrupt json")
        self.assertEqual(list(user_dir.glob("*.db")), [])

        # Concurrent uploads to a clean user preserve every record and leave no temp files
        def _upload(i: int):
            return ds_svc.upload_user_dataset("user_conc", f"ds_{i}.csv", f"k,v\n{i},{i*2}\n".encode())

        with ThreadPoolExecutor(max_workers=8) as pool:
            recs = list(pool.map(_upload, range(8)))

        listed = ds_svc.list_user_datasets("user_conc")
        self.assertEqual({r["id"] for r in listed}, {r["id"] for r in recs})
        self.assertEqual(list(ds_svc._safe_user_dir("user_conc").glob(".datasets_*.tmp")), [])

    def test_url_import_google_sheets_redirects_ssrf_and_direct_csv(self):
        from services.ai_providers import ProviderCallError, _http_post_json, pinned_https_get_bytes

        def _fake_getaddrinfo(host, *_args, **_kwargs):
            mapping = {
                "docs.google.com": [(2, 1, 6, "", ("142.250.190.14", 443))],
                "doc-01-sheets.googleusercontent.com": [(2, 1, 6, "", ("172.217.16.1", 443))],
                "cdn.example.com": [(2, 1, 6, "", ("93.184.216.34", 443))],
                "rebind.example.com": [(2, 1, 6, "", ("10.0.0.5", 443))],
            }
            return mapping.get(host, [(2, 1, 6, "", ("93.184.216.34", 443))])

        def _make_resp(status: int, *, location: str = "", body: bytes = b""):
            r = MagicMock(status=status)
            r.getheader.side_effect = lambda k: location if k.lower() == "location" else ""
            r.read.return_value = body
            return r

        with patch("socket.getaddrinfo", side_effect=_fake_getaddrinfo):
            # 1. Successful Google Sheets 307 redirect -> googleusercontent.com with DNS pinning & no auth headers
            conns = []
            for resp in (
                _make_resp(307, location="https://doc-01-sheets.googleusercontent.com/export?id=abc"),
                _make_resp(200, body=b"city,revenue\nMumbai,5000\n"),
            ):
                c = MagicMock()
                c.getresponse.return_value = resp
                conns.append(c)
            with patch("services.ai_providers._PinnedHTTPSConnection", side_effect=conns) as mock_cls:
                rec = ds_svc.import_url_dataset("user_gs", "https://docs.google.com/spreadsheets/d/abc123/edit#gid=0")
                self.assertEqual(rec["tables"], ["edit"])
                self.assertEqual(mock_cls.call_count, 2)
                self.assertEqual(mock_cls.call_args_list[0].kwargs["pinned_ip"], "142.250.190.14")
                self.assertEqual(mock_cls.call_args_list[1].kwargs["pinned_ip"], "172.217.16.1")
                for c in conns:
                    sent_headers = c.request.call_args.kwargs["headers"]
                    self.assertNotIn("Authorization", sent_headers)
                    self.assertNotIn("Cookie", sent_headers)

            # 2. Multiple valid redirects (3 hops <= 3) succeed
            conns_3 = []
            for resp in (
                _make_resp(302, location="https://cdn.example.com/hop1"),
                _make_resp(302, location="https://cdn.example.com/hop2"),
                _make_resp(307, location="https://cdn.example.com/final.csv"),
                _make_resp(200, body=b"a,b\n1,2\n"),
            ):
                c = MagicMock()
                c.getresponse.return_value = resp
                conns_3.append(c)
            with patch("services.ai_providers._PinnedHTTPSConnection", side_effect=conns_3):
                rec3 = ds_svc.import_url_dataset("user_gs", "https://example.com/start.csv")
                self.assertEqual(rec3["tables"], ["start_csv"])

            # 3. Direct CSV import (0 redirects) works
            c_dir = MagicMock()
            c_dir.getresponse.return_value = _make_resp(200, body=b"item,qty\nPen,10\n")
            with patch("services.ai_providers._PinnedHTTPSConnection", return_value=c_dir):
                rec_dir = ds_svc.import_url_dataset("user_gs", "https://cdn.example.com/items.csv")
                self.assertEqual(rec_dir["tables"], ["items_csv"])

            # 4. Redirect to private IP, localhost, HTTP downgrade, loop, and >3 redirects all blocked
            for bad_loc in (
                "https://rebind.example.com/internal.csv",
                "https://localhost/admin.csv",
                "http://cdn.example.com/downgrade.csv",
            ):
                c_bad = MagicMock()
                c_bad.getresponse.return_value = _make_resp(302, location=bad_loc)
                with patch("services.ai_providers._PinnedHTTPSConnection", return_value=c_bad):
                    with self.assertRaises(ds_svc.DatasetServiceError):
                        ds_svc.import_url_dataset("user_gs", "https://example.com/start.csv")

            # Redirect loop
            c_loop1 = MagicMock()
            c_loop1.getresponse.return_value = _make_resp(302, location="https://cdn.example.com/hop1")
            c_loop2 = MagicMock()
            c_loop2.getresponse.return_value = _make_resp(302, location="https://example.com/start.csv")
            with patch("services.ai_providers._PinnedHTTPSConnection", side_effect=[c_loop1, c_loop2]):
                with self.assertRaises(ds_svc.DatasetServiceError) as ctx_loop:
                    ds_svc.import_url_dataset("user_gs", "https://example.com/start.csv")
                self.assertIn("loop", str(ctx_loop.exception).lower())

            # More than 3 redirects blocked
            conns_4 = []
            for idx in range(4):
                c = MagicMock()
                c.getresponse.return_value = _make_resp(302, location=f"https://cdn.example.com/h{idx}")
                conns_4.append(c)
            with patch("services.ai_providers._PinnedHTTPSConnection", side_effect=conns_4):
                with self.assertRaises(ds_svc.DatasetServiceError) as ctx_many:
                    ds_svc.import_url_dataset("user_gs", "https://example.com/start.csv")
                self.assertIn("Too many redirects", str(ctx_many.exception))

            # 5. Default pinned_https_get_bytes(max_redirects=0) and AI provider _http_post_json still reject redirects
            c_ai = MagicMock()
            c_ai.getresponse.return_value = _make_resp(302, location="https://cdn.example.com/other")
            with patch("services.ai_providers._PinnedHTTPSConnection", return_value=c_ai):
                with self.assertRaises(ProviderCallError):
                    pinned_https_get_bytes("https://example.com/a", max_bytes=1024)
                with self.assertRaises(ProviderCallError):
                    _http_post_json("https://example.com/v1/chat", headers={"Authorization": "Bearer sk-x"}, payload={}, timeout_seconds=5.0)

    def test_unsupported_extension_lists_all_allowed_extensions(self):
        with self.assertRaises(ds_svc.DatasetServiceError) as ctx:
            ds_svc.upload_user_dataset("user_ext", "notes.txt", b"hello")
        msg = str(ctx.exception)
        for ext in ds_svc.ALLOWED_EXTENSIONS:
            self.assertIn(ext, msg)

    def test_upload_and_url_import_sanitize_internal_exceptions(self):
        with patch.object(ds_svc.pd, "read_csv", side_effect=RuntimeError("/secret/internal/path boom")):
            with self.assertRaises(ds_svc.DatasetServiceError) as ctx_up:
                ds_svc.upload_user_dataset("user_err", "data.csv", b"a,b\n1,2\n")
        self.assertNotIn("/secret/internal/path", str(ctx_up.exception))
        self.assertNotIn("boom", str(ctx_up.exception))
        self.assertIn("data.csv", str(ctx_up.exception))

        with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
            with patch("services.ai_providers.pinned_https_get_bytes", side_effect=OSError("/etc/ssl/private detail")):
                with self.assertRaises(ds_svc.DatasetServiceError) as ctx_url:
                    ds_svc.import_url_dataset("user_err", "https://example.com/data.csv")
        self.assertNotIn("/etc/ssl/private", str(ctx_url.exception))
        self.assertNotIn("detail", str(ctx_url.exception))

    def test_safe_user_dir_avoids_collisions_for_special_chars(self):
        d_plain = ds_svc._safe_user_dir("usera")
        d_dot = ds_svc._safe_user_dir("user.a")
        d_slash = ds_svc._safe_user_dir("user/a")
        d_colon = ds_svc._safe_user_dir("user:a")
        d_literal_hash = ds_svc._safe_user_dir(d_dot.name)

        self.assertEqual(d_plain.name, "usera")
        self.assertEqual(len({d_plain, d_dot, d_slash, d_colon, d_literal_hash}), 5)
        self.assertEqual(d_dot, ds_svc._safe_user_dir("user.a"))

        with self.assertRaises(ds_svc.DatasetServiceError):
            ds_svc._safe_user_dir("...")

    def test_safe_user_dir_avoids_case_insensitive_collisions(self):
        d_lower = ds_svc._safe_user_dir("usera")
        d_mixed = ds_svc._safe_user_dir("UserA")
        d_upper = ds_svc._safe_user_dir("USERA")
        d_uuid = ds_svc._safe_user_dir("550e8400-e29b-41d4-a716-446655440000")

        self.assertEqual(d_lower.name, "usera")
        self.assertEqual(d_uuid.name, "550e8400-e29b-41d4-a716-446655440000")
        self.assertNotEqual(d_mixed, d_lower)
        self.assertNotEqual(d_mixed.name.lower(), d_lower.name.lower())
        self.assertNotEqual(d_mixed.name.lower(), d_upper.name.lower())
        self.assertEqual(d_mixed, ds_svc._safe_user_dir("UserA"))

    def test_validate_xlsx_zip_rejects_oversized_workbook_xml(self):
        import zipfile

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("xl/workbook.xml", b"<workbook>" + b" " * (5 * 1024 * 1024 + 16) + b"</workbook>")
        with self.assertRaises(ds_svc.DatasetServiceError) as ctx:
            ds_svc._validate_xlsx_zip(buf.getvalue())
        self.assertIn("5 mb", str(ctx.exception).lower())

    def test_med18_execute_readonly_sqlite_query_rejects_non_positive_max_rows(self):
        csv_bytes = b"id,val\n1,a\n2,b\n"
        rec = ds_svc.upload_user_dataset("user_lim", "rows.csv", csv_bytes)
        engine_factory, _, allowed_tables = ds_svc.get_owned_dataset_context("user_lim", rec["id"])
        engine = engine_factory()
        try:
            for bad_limit in (0, -1, -100):
                with self.subTest(max_rows=bad_limit):
                    with self.assertRaisesRegex(ValueError, "positive"):
                        ds_svc.execute_readonly_sqlite_query(
                            engine,
                            "SELECT id, val FROM rows",
                            allowed_tables=frozenset(allowed_tables),
                            max_rows=bad_limit,
                        )
        finally:
            engine.dispose()

    def test_med19_delete_user_dataset_handles_unlink_oserror_without_orphaning_metadata(self):
        csv_bytes = b"id,val\n1,a\n"
        rec = ds_svc.upload_user_dataset("user_del", "locked.csv", csv_bytes)
        db_path = ds_svc._safe_user_dir("user_del") / f"{rec['id']}.db"
        self.assertTrue(db_path.exists())

        with patch.object(Path, "unlink", side_effect=PermissionError("locked by process")):
            with self.assertRaisesRegex(ds_svc.DatasetServiceError, "in use or inaccessible") as ctx:
                ds_svc.delete_user_dataset("user_del", rec["id"])
        self.assertNotIn("locked by process", str(ctx.exception))

        # Metadata must still contain the dataset so nothing is orphaned.
        remaining = ds_svc.list_user_datasets("user_del")
        self.assertEqual([r["id"] for r in remaining], [rec["id"]])
        self.assertTrue(db_path.exists())

    def test_low_create_readonly_sqlite_engine_percent_encodes_path(self):
        import sqlite3

        special_dir = self.tmp_dir / "dir with space#hash"
        special_dir.mkdir(parents=True, exist_ok=True)
        db_path = special_dir / "data file#1.db"
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute("CREATE TABLE items (id INTEGER, name TEXT)")
            conn.execute("INSERT INTO items (id, name) VALUES (1, 'alpha')")
            conn.commit()
        finally:
            conn.close()

        engine = ds_svc.create_readonly_sqlite_engine(db_path)
        try:
            df = ds_svc.execute_readonly_sqlite_query(
                engine,
                "SELECT id, name FROM items",
                allowed_tables=frozenset({"items"}),
            )
            self.assertEqual(len(df), 1)
            self.assertEqual(df.iloc[0]["name"], "alpha")
        finally:
            engine.dispose()


if __name__ == "__main__":
    unittest.main()
