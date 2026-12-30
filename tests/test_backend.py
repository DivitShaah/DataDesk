import os
import sys
import types
import unittest
from unittest.mock import Mock, patch

import backend
from services.sql_validation import ALLOWED_TABLES


class BackendTests(unittest.TestCase):
    def test_parse_reply_accepts_plain_and_fenced_json(self):
        plain = '{"answerable": true, "sql": "SELECT id FROM employees;", "explanation": "Lists employee IDs."}'
        self.assertEqual(
            backend.parse_reply(plain),
            {"sql": "SELECT id FROM employees;", "explanation": "Lists employee IDs."},
        )

        fenced = (
            "Here is the query:\n```json\n"
            '{"answerable": true, "sql": "  SELECT count(*) FROM departments  ", "explanation": "Counts departments."}'
            "\n```"
        )
        self.assertEqual(
            backend.parse_reply(fenced),
            {"sql": "SELECT count(*) FROM departments", "explanation": "Counts departments."},
        )

    def test_parse_reply_rejects_unanswerable_or_invalid_payloads(self):
        with self.assertRaisesRegex(ValueError, "cannot be answered"):
            backend.parse_reply(
                '{"answerable": false, "sql": "", "explanation": "Not in schema."}'
            )
        with self.assertRaisesRegex(ValueError, "did not contain JSON"):
            backend.parse_reply("I cannot answer that.")
        with self.assertRaisesRegex(ValueError, "returned no SQL"):
            backend.parse_reply('{"answerable": true, "sql": "   ", "explanation": "Empty."}')
        self.assertEqual(
            backend.parse_reply('{"answerable": true, "sql": "SELECT 1"}'),
            {"sql": "SELECT 1", "explanation": ""},
        )
        self.assertEqual(
            backend.parse_reply('{"answerable": true, "sql": "SELECT 1", "explanation": null}'),
            {"sql": "SELECT 1", "explanation": ""},
        )

    def test_generate_sql_calls_groq_with_temperature_zero(self):
        fake_message = Mock(
            content='{"answerable": true, "sql": "SELECT id FROM departments", "explanation": "Reads departments."}'
        )
        fake_response = Mock(
            choices=[Mock(message=fake_message)],
            usage=Mock(prompt_tokens=10, completion_tokens=5, total_tokens=15),
        )
        fake_client = Mock()
        fake_client.chat.completions.create.return_value = fake_response
        fake_groq_cls = Mock(return_value=fake_client)
        fake_groq_module = types.SimpleNamespace(Groq=fake_groq_cls)

        with (
            patch.dict(os.environ, {"GROQ_API_KEY": "groq-test-key"}, clear=False),
            patch.dict(sys.modules, {"groq": fake_groq_module}),
        ):
            result = backend.generate_sql("List departments")

        self.assertEqual(
            result,
            {"sql": "SELECT id FROM departments", "explanation": "Reads departments."},
        )
        fake_client.chat.completions.create.assert_called_once()
        kwargs = fake_client.chat.completions.create.call_args.kwargs
        self.assertEqual(kwargs["model"], backend.MODEL)
        self.assertEqual(kwargs["temperature"], 0)
        self.assertEqual(kwargs["messages"][0]["role"], "system")
        self.assertEqual(kwargs["messages"][1], {"role": "user", "content": "List departments"})

    def test_schema_text_covers_all_allowed_tables_and_updated_salary_history(self):
        for table in ALLOWED_TABLES:
            with self.subTest(table=table):
                self.assertIn(f"{table}(", backend.SCHEMA_TEXT)
        self.assertNotIn("one or two records per employee", backend.SCHEMA_TEXT)


if __name__ == "__main__":
    unittest.main()
