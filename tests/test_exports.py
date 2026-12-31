import io
import unittest

from openpyxl import load_workbook

from services.export_service import (
    dataframe_to_csv_bytes,
    dataframe_to_excel_bytes,
    dataframe_to_pdf_bytes,
    recommend_chart_spec,
    sanitize_export_cell,
    sanitize_filename,
)


class ExportAndChartTests(unittest.TestCase):
    def test_sanitize_export_cell_neutralizes_formula_injection(self):
        self.assertEqual(sanitize_export_cell("=CMD|'/C calc'!A0"), "'=CMD|'/C calc'!A0")
        self.assertEqual(sanitize_export_cell("+1+1"), "'+1+1")
        self.assertEqual(sanitize_export_cell("-10"), "'-10")
        self.assertEqual(sanitize_export_cell("@SUM(A1:A2)"), "'@SUM(A1:A2)")
        self.assertEqual(sanitize_export_cell("\t=1"), "'\t=1")
        self.assertEqual(sanitize_export_cell(12345), 12345)
        self.assertEqual(sanitize_export_cell("Engineering"), "Engineering")

    def test_dataframe_to_csv_bytes_escapes_formulas(self):
        raw = dataframe_to_csv_bytes(
            ["name", "note"],
            [{"name": "Alice", "note": "=HYPERLINK(\"http://evil\")"}],
        ).decode("utf-8-sig")
        self.assertIn("name,note", raw)
        self.assertIn("'=HYPERLINK", raw)

    def test_dataframe_to_excel_bytes_creates_valid_workbook_with_query_sheet(self):
        xlsx = dataframe_to_excel_bytes(
            ["department", "avg_salary"],
            [
                {"department": "Engineering", "avg_salary": 120000},
                {"department": "=BAD()", "avg_salary": 95000},
            ],
            sql_text="SELECT department, AVG(salary) FROM employees GROUP BY department;",
        )
        wb = load_workbook(io.BytesIO(xlsx))
        self.assertIn("Results", wb.sheetnames)
        self.assertIn("Query", wb.sheetnames)
        self.assertEqual(wb["Results"]["A1"].value, "department")
        self.assertEqual(wb["Results"]["A2"].value, "Engineering")
        self.assertEqual(wb["Results"]["B2"].value, 120000)
        self.assertEqual(wb["Results"]["A3"].value, "'=BAD()")
        self.assertIn("SELECT department", wb["Query"]["B2"].value)

    def test_recommend_chart_spec_detects_bar_line_and_skips_unsuitable(self):
        bar = recommend_chart_spec(
            ["department", "headcount"],
            [{"department": "Sales", "headcount": 12}, {"department": "HR", "headcount": 5}],
        )
        self.assertEqual(bar, {"chart_type": "bar", "label_col": "department", "value_col": "headcount"})

        line = recommend_chart_spec(
            ["month", "revenue"],
            [{"month": "2026-01", "revenue": 1000}, {"month": "2026-02", "revenue": 1500}],
        )
        self.assertEqual(line, {"chart_type": "line", "label_col": "month", "value_col": "revenue"})

        self.assertIsNone(recommend_chart_spec(["id", "employee_id"], [{"id": 1, "employee_id": 2}, {"id": 2, "employee_id": 3}]))
        self.assertIsNone(recommend_chart_spec(["department", "headcount"], [{"department": "Sales", "headcount": 12}]))

    def test_sanitize_filename(self):
        self.assertEqual(sanitize_filename("../../weird name!!.xlsx"), "weird_name_xlsx")
        self.assertEqual(sanitize_filename(""), "nl2sql_result")

    def test_dataframe_to_excel_bytes_strips_illegal_xml_control_chars(self):
        xlsx = dataframe_to_excel_bytes(
            ["col\x0bname", "note"],
            [{"col\x0bname": "a\x00b\x0cc\x1fd", "note": "\x0b=1+1"}],
            sheet_name="Res\x0bults",
            sql_text="SELECT 1\x00; -- \x0bnote",
        )
        wb = load_workbook(io.BytesIO(xlsx))
        self.assertIn("Results", wb.sheetnames)
        self.assertEqual(wb["Results"]["A1"].value, "colname")
        self.assertEqual(wb["Results"]["A2"].value, "abcd")
        self.assertEqual(wb["Results"]["B2"].value, "'=1+1")
        self.assertEqual(wb["Query"]["B2"].value, "SELECT 1; -- note")

    def test_dataframe_to_pdf_bytes_rejects_corrupt_png_with_value_error(self):
        with self.assertRaises(ValueError) as ctx:
            dataframe_to_pdf_bytes(
                ["a"],
                [{"a": "1"}],
                chart_png_bytes=b"\x89PNG\r\n\x1a\ncorruptdata",
            )
        self.assertIn("corrupt", str(ctx.exception).lower())

    def test_sanitize_export_cell_handles_newlines_and_leading_whitespace(self):
        self.assertEqual(sanitize_export_cell("\n=1+1"), "'\n=1+1")
        self.assertEqual(sanitize_export_cell("\r=1+1"), "'\r=1+1")
        self.assertEqual(sanitize_export_cell(" =1+1"), "' =1+1")
        self.assertEqual(sanitize_export_cell("   +SUM(A1)"), "'   +SUM(A1)")
        self.assertEqual(sanitize_export_cell("  -10"), "'  -10")
        self.assertEqual(sanitize_export_cell("  @cmd"), "'  @cmd")
        self.assertEqual(sanitize_export_cell("   "), "   ")

    def test_dataframe_to_excel_bytes_sanitizes_sheet_name(self):
        xlsx = dataframe_to_excel_bytes(
            ["a"],
            [{"a": 1}],
            sheet_name="Q1/Sales: [West]*?\\ExtraLongSheetName12345",
        )
        wb = load_workbook(io.BytesIO(xlsx))
        title = wb.sheetnames[0]
        self.assertLessEqual(len(title), 31)
        for ch in r'\/*?:[]':
            self.assertNotIn(ch, title)

        # Truncation at 31 chars must not leave leading/trailing apostrophes or spaces
        tricky = "a" * 30 + "'extra"
        xlsx2 = dataframe_to_excel_bytes(["a"], [{"a": 1}], sheet_name=tricky)
        wb2 = load_workbook(io.BytesIO(xlsx2))
        title2 = wb2.sheetnames[0]
        self.assertFalse(title2.startswith("'"))
        self.assertFalse(title2.endswith("'"))
        self.assertEqual(title2, "a" * 30)

        xlsx3 = dataframe_to_excel_bytes(["a"], [{"a": 1}], sheet_name=" ' ' " + "b" * 29 + " ' ' ")
        wb3 = load_workbook(io.BytesIO(xlsx3))
        title3 = wb3.sheetnames[0]
        self.assertEqual(title3, "b" * 29)

    def test_pdf_safe_maps_common_currency_and_punctuation_unicode(self):
        from services.export_service import _pdf_safe

        out = _pdf_safe("₹100 €20 £30 ¥40 — 2020–2025 … • ‘hi’ “bye”")
        self.assertIn("Rs.100", out)
        self.assertIn("EUR20", out)
        self.assertIn("GBP30", out)
        self.assertIn("JPY40", out)
        self.assertIn("--", out)
        self.assertIn("2020-2025", out)
        self.assertIn("...", out)
        self.assertIn("- 'hi'", out)
        self.assertIn('"bye"', out)
        self.assertNotIn("?100", out)
        self.assertNotIn("?", out)

    def test_l5_sanitize_export_cell_strips_bom_and_zero_width_chars(self):
        self.assertEqual(sanitize_export_cell("\ufeff=1+1"), "'\ufeff=1+1")
        self.assertEqual(sanitize_export_cell("\u200b=1+1"), "'\u200b=1+1")
        self.assertEqual(sanitize_export_cell("\ufeff\u200b +SUM(A1)"), "'\ufeff\u200b +SUM(A1)")
        self.assertEqual(sanitize_export_cell(" \ufeff@cmd"), "' \ufeff@cmd")
        self.assertEqual(sanitize_export_cell("\u200b-10"), "'\u200b-10")
        self.assertEqual(sanitize_export_cell("\ufeffsafe"), "\ufeffsafe")

    def test_high10_sanitize_export_cell_strips_control_and_unicode_invisible_chars(self):
        prefixes = [
            "\x00",
            "\x08",
            "\x0b",
            "\x0c",
            "\x1f",
            "\x7f",
            "\x85",
            "\x9f",
            "\u00a0",
            "\u00ad",
            "\u2002",
            "\u200e",
            "\u200f",
            "\u2028",
            "\u202e",
            "\u202f",
            "\u205f",
            "\u2060",
            "\u206f",
            "\u3000",
            "\ufeff",
        ]
        for ch in prefixes:
            for trigger in ("=1+1", "+1", "-1", "@SUM(A1)"):
                payload = f"{ch}{trigger}"
                with self.subTest(prefix=repr(ch), trigger=trigger):
                    self.assertEqual(sanitize_export_cell(payload), "'" + payload)
        self.assertEqual(sanitize_export_cell("\x00\u00a0\u202e\u3000=CMD()"), "'\x00\u00a0\u202e\u3000=CMD()")
        self.assertEqual(sanitize_export_cell("\u00a0safe text"), "\u00a0safe text")
        self.assertEqual(sanitize_export_cell("\u3000123"), "\u3000123")

    def test_l5_dataframe_to_pdf_bytes_handles_50_wide_long_columns(self):
        cols = [f"very_long_column_name_{i}_with_extra_text" for i in range(50)]
        rows = [{c: "x" * 200 for c in cols}]
        pdf_bytes = dataframe_to_pdf_bytes(cols, rows, sql_text="SELECT * FROM wide_table")
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_bytes), 500)

    def test_med21_pdf_cell_text_caps_newlines_and_prevents_table_crash(self):
        from services.export_service import _PDF_MAX_CELL_LINES, _pdf_cell_text

        for payload in ("\n" * 60, "\r\n" * 60, "\r" * 60, "\n".join(f"L{i}" for i in range(80))):
            out = _pdf_cell_text(payload, max_len=200)
            self.assertLessEqual(out.count("\n") + 1, _PDF_MAX_CELL_LINES)
            self.assertTrue(out.endswith("..."))
            self.assertLessEqual(len(out), 200)

        pdf_bytes = dataframe_to_pdf_bytes(
            ["notes", "alt"],
            [{"notes": "\n" * 100, "alt": "line\n" * 60}],
            sql_text="SELECT notes, alt FROM logs",
        )
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_bytes), 500)

    def test_low_dataframe_to_excel_bytes_avoids_query_sheet_collision(self):
        for title in ("Query", "query"):
            with self.subTest(sheet_name=title):
                xlsx = dataframe_to_excel_bytes(
                    ["id", "name"],
                    [{"id": 1, "name": "Alice"}],
                    sheet_name=title,
                    sql_text="SELECT id, name FROM users;",
                )
                wb = load_workbook(io.BytesIO(xlsx))
                self.assertEqual(len(wb.sheetnames), 2)
                self.assertEqual(wb.sheetnames[0], title)
                self.assertEqual(wb[title]["A1"].value, "id")
                self.assertEqual(wb[title]["B2"].value, "Alice")
                meta_sheet = wb.sheetnames[1]
                self.assertNotEqual(meta_sheet.lower(), title.lower())
                self.assertEqual(wb[meta_sheet]["A2"].value, "Generated SQL")
                self.assertEqual(wb[meta_sheet]["B2"].value, "SELECT id, name FROM users;")


if __name__ == "__main__":
    unittest.main()
