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


if __name__ == "__main__":
    unittest.main()
