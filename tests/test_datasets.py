import io
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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


if __name__ == "__main__":
    unittest.main()
