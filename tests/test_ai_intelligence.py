import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pandas as pd

from backend import parse_intelligent_reply
from services.ai_intelligence import (
    compute_aggregate_summary_stats,
    detect_language,
    is_retryable_sql_error,
    summarize_aggregates,
)
from services.demo_db import (
    DEMO_ALLOWED_FUNCTIONS,
    DEMO_ALLOWED_TABLES,
    DEMO_SCHEMA_TEXT,
    create_public_demo_engine,
    ensure_public_demo_db,
)
from services.query_service import process_demo_question, process_intelligent_question
from services.sql_validation import SQLValidationError


class AIIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "block2_demo.db"
        ensure_public_demo_db(self.db_path)
        self.engine = create_public_demo_engine(self.db_path)

    def tearDown(self):
        self.engine.dispose()
        self._tmpdir.cleanup()

    def test_detect_language_for_en_hi_mr_and_hinglish(self):
        self.assertEqual(detect_language("Show top 5 employees by salary"), "en")
        self.assertEqual(detect_language("सबसे ज्यादा सैलरी वाले 5 लोग दिखाओ"), "hi")
        # Shared Hindi/Marathi nouns without Marathi markers must stay Hindi
        self.assertEqual(detect_language("सभी कर्मचारी दिखाओ"), "hi")
        self.assertEqual(detect_language("सभी विभाग दिखाओ"), "hi")
        self.assertEqual(
            detect_language("प्रत्येक विभागातील सरासरी पगार किती आहे ते दाखवा"),
            "mr",
        )
        self.assertEqual(
            detect_language("Sabse zyada salary wale top 5 employees dikhao"),
            "hinglish",
        )
        for token in ("kitni", "kaun", "kya", "dikha", "bata"):
            self.assertEqual(detect_language(f"employees {token}"), "hinglish")

    def test_aggregate_summary_never_sends_raw_pii_to_groq(self):
        df = pd.DataFrame(
            {
                "name": ["Alice Secret", "Bob Private"],
                "email": ["alice@corp.internal", "bob@corp.internal"],
                "salary": [100000, 150000],
            }
        )
        stats = compute_aggregate_summary_stats(df)
        stats_text = str(stats)
        self.assertEqual(stats["row_count"], 2)
        self.assertEqual(stats["numeric_aggregates"]["salary"]["avg"], 125000.0)
        self.assertNotIn("Alice Secret", stats_text)
        self.assertNotIn("alice@corp.internal", stats_text)

        captured_prompts = []

        def fake_create(**kwargs):
            captured_prompts.append(kwargs["messages"][1]["content"])
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(
                            content="Returned 2 records. Salaries average 125,000."
                        )
                    )
                ]
            )

        fake_client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create))
        )
        summary = summarize_aggregates(
            "Show salaries",
            df,
            language="en",
            groq_client_factory=lambda: fake_client,
        )
        self.assertIn("125,000", summary)
        self.assertEqual(len(captured_prompts), 1)
        self.assertNotIn("Alice Secret", captured_prompts[0])
        self.assertNotIn("alice@corp.internal", captured_prompts[0])

        # Offline fallback across all 4 languages
        with patch.dict(os.environ, {"GROQ_API_KEY": ""}, clear=False):
            for lang in ("en", "hi", "mr", "hinglish"):
                offline_sum = summarize_aggregates("Show salaries", df, language=lang)
                self.assertTrue(len(offline_sum) > 10)
                self.assertNotIn("Alice Secret", offline_sum)

    def test_clarification_flow_returns_options_without_db_call(self):
        engine_factory = Mock()
        with patch.dict(os.environ, {"GROQ_API_KEY": ""}, clear=False):
            res = process_demo_question("show top performers", engine_factory)
        self.assertEqual(res["status"], "clarify")
        self.assertGreaterEqual(len(res["options"]), 2)
        engine_factory.assert_not_called()

        parsed = parse_intelligent_reply(
            '{"needs_clarification": true, "language": "hinglish", '
            '"clarifying_question": "Kis metric par?", "options": ["Salary", "Sales"]}',
            original_question="top log",
        )
        self.assertEqual(parsed["mode"], "clarify")
        self.assertEqual(parsed["language"], "hinglish")

    def test_multi_question_prompt_executes_each_subquery_cleanly(self):
        with patch.dict(os.environ, {"GROQ_API_KEY": ""}, clear=False):
            res = process_demo_question(
                "Show the top 5 employees with the highest salary and average salary in each department",
                lambda: self.engine,
            )
        self.assertEqual(res["status"], "ok")
        self.assertEqual(len(res["results"]), 2)
        for item in res["results"]:
            self.assertEqual(item["status"], "ok")
            self.assertTrue(item["summary"])
            self.assertGreaterEqual(len(item["df"]), 1)

    def test_retry_revalidates_and_blocks_unsafe_retry_and_skips_non_retryable(self):
        self.assertFalse(is_retryable_sql_error(SQLValidationError("blocked")))
        self.assertFalse(is_retryable_sql_error(RuntimeError("permission denied for table employees")))
        self.assertFalse(is_retryable_sql_error(RuntimeError("canceling statement due to statement timeout")))
        self.assertTrue(is_retryable_sql_error(RuntimeError("no such column: bogus")))

        bad_plan = {
            "mode": "queries",
            "language": "en",
            "items": [
                {
                    "sub_question": "show employee bonus",
                    "sql": "SELECT name, bonus FROM employees",
                    "explanation": "Bad col",
                }
            ],
        }

        # Successful bounded retry on SQLite demo DB (requires active LLM plan)
        with (
            patch("services.config.has_llm_api_key", return_value=True),
            patch("backend.analyze_and_generate_queries", return_value=bad_plan),
            patch(
                "services.query_service.retry_sql_for_error",
                return_value={
                    "sql": "SELECT name, salary FROM employees ORDER BY salary DESC LIMIT 2",
                    "explanation": "Fixed column name.",
                },
            ) as retry_mock,
        ):
            repaired = process_intelligent_question(
                "show employee bonus",
                lambda: self.engine,
                schema_text=DEMO_SCHEMA_TEXT,
                allowed_tables=DEMO_ALLOWED_TABLES,
                allowed_functions=DEMO_ALLOWED_FUNCTIONS,
                dialect="SQLite",
            )
        self.assertEqual(repaired["status"], "ok")
        self.assertEqual(repaired["retries_used"], 1)
        self.assertEqual(len(repaired["df"]), 2)
        retry_mock.assert_called_once()

        # Unsafe retry returning DELETE must be blocked by mandatory revalidation
        with (
            patch("services.config.has_llm_api_key", return_value=True),
            patch("backend.analyze_and_generate_queries", return_value=bad_plan),
            patch(
                "services.query_service.retry_sql_for_error",
                return_value={
                    "sql": "DELETE FROM employees WHERE id = 1",
                    "explanation": "Unsafe retry",
                },
            ),
        ):
            blocked = process_intelligent_question(
                "show employee bonus",
                lambda: self.engine,
                schema_text=DEMO_SCHEMA_TEXT,
                allowed_tables=DEMO_ALLOWED_TABLES,
                allowed_functions=DEMO_ALLOWED_FUNCTIONS,
                dialect="SQLite",
            )
        self.assertEqual(blocked["status"], "blocked")

    def test_destructive_write_intent_is_blocked_before_ai(self):
        with patch("services.query_service.generate_ai_plan") as gen_mock:
            res = process_intelligent_question(
                "delete an employee",
                lambda: self.engine,
                schema_text=DEMO_SCHEMA_TEXT,
                allowed_tables=DEMO_ALLOWED_TABLES,
                allowed_functions=DEMO_ALLOWED_FUNCTIONS,
                dialect="SQLite",
            )
            self.assertEqual(res["status"], "blocked")
            gen_mock.assert_not_called()

    def test_m9_generate_ai_plan_logs_errors_and_propagates_semantic_value_error(self):
        from services.sql_generation import generate_ai_plan

        fallback = Mock(return_value={"sql": "SELECT 1", "explanation": "fallback"})
        with patch("services.config.has_llm_api_key", return_value=True), patch(
            "backend.analyze_and_generate_queries",
            side_effect=ValueError("The question cannot be answered from the available tables."),
        ):
            with self.assertRaisesRegex(ValueError, "cannot be answered"):
                generate_ai_plan(
                    "weather in mars",
                    schema_text=DEMO_SCHEMA_TEXT,
                    dialect="SQLite",
                    fallback_generator=fallback,
                )
        fallback.assert_not_called()

        with patch("services.config.has_llm_api_key", return_value=True), patch(
            "backend.analyze_and_generate_queries",
            side_effect=RuntimeError("transient failure"),
        ), patch("services.sql_generation.logging.exception") as log_mock:
            res = generate_ai_plan(
                "show employees",
                schema_text=DEMO_SCHEMA_TEXT,
                dialect="SQLite",
                fallback_generator=fallback,
            )
        self.assertEqual(res["mode"], "queries")
        log_mock.assert_called_once()
        fallback.assert_called_once()

    def test_m13_timeout_patterns_decimal_aggregates_and_duplicate_columns(self):
        from decimal import Decimal

        for msg in (
            "connection timeout while executing",
            "request timed out",
            "canceling statement due to lock timeout",
            "query timeout exceeded",
        ):
            with self.subTest(msg=msg):
                self.assertFalse(is_retryable_sql_error(RuntimeError(msg)))

        df = pd.DataFrame(
            [
                [Decimal("10.50"), Decimal("100.00"), "a"],
                [Decimal("20.50"), Decimal("200.00"), "b"],
            ],
            columns=["amount", "amount", "label"],
        )
        stats = compute_aggregate_summary_stats(df)
        self.assertEqual(stats["row_count"], 2)
        self.assertEqual(stats["numeric_aggregates"]["amount"]["avg"], 15.5)
        self.assertEqual(stats["numeric_aggregates"]["amount_2"]["avg"], 150.0)
        self.assertEqual(stats["categorical_distinct_counts"]["label"], 2)

    def test_retry_skipped_when_no_llm_key_or_fallback_used(self):
        from services.billing_service import BillingBlockedError

        with (
            patch("services.config.has_llm_api_key", return_value=False),
            patch("services.sql_generation._has_active_byok", return_value=False),
            patch(
                "services.query_service.retry_sql_for_error",
                side_effect=BillingBlockedError("billing_blocked", "should not be called"),
            ) as retry_mock,
        ):
            res = process_intelligent_question(
                "show employee bonus",
                lambda: self.engine,
                schema_text=DEMO_SCHEMA_TEXT,
                allowed_tables=DEMO_ALLOWED_TABLES,
                allowed_functions=DEMO_ALLOWED_FUNCTIONS,
                dialect="SQLite",
                fallback_generator=lambda _q: {
                    "sql": "SELECT name, bonus FROM employees",
                    "explanation": "Bad col",
                },
            )
        self.assertEqual(res["status"], "sql_error")
        retry_mock.assert_not_called()

        # Even if an LLM key exists, if plan generation fell back to fallback_generator, skip retry.
        with (
            patch("services.config.has_llm_api_key", return_value=True),
            patch(
                "backend.analyze_and_generate_queries",
                side_effect=RuntimeError("llm down"),
            ),
            patch(
                "services.query_service.retry_sql_for_error",
                side_effect=BillingBlockedError("billing_blocked", "should not be called"),
            ) as retry_mock,
        ):
            res = process_intelligent_question(
                "show employee bonus",
                lambda: self.engine,
                schema_text=DEMO_SCHEMA_TEXT,
                allowed_tables=DEMO_ALLOWED_TABLES,
                allowed_functions=DEMO_ALLOWED_FUNCTIONS,
                dialect="SQLite",
                fallback_generator=lambda _q: {
                    "sql": "SELECT name, bonus FROM employees",
                    "explanation": "Bad col",
                },
            )
        self.assertEqual(res["status"], "sql_error")
        retry_mock.assert_not_called()

    def test_aggregate_summary_handles_unhashable_dict_and_list_columns(self):
        df = pd.DataFrame(
            {
                "meta": [{"a": 1, "b": 2}, {"b": 2, "a": 1}, {"a": 3}, None],
                "tags": [["x", "y"], ["x", "y"], ["z"], None],
                "mixed_keys": [{1: "a", "b": 2}, {"b": 2, 1: "a"}, {3: "c"}, None],
                "amount": [10, 20, 30, 40],
            }
        )
        stats = compute_aggregate_summary_stats(df)
        self.assertEqual(stats["row_count"], 4)
        self.assertEqual(stats["numeric_aggregates"]["amount"]["avg"], 25.0)
        self.assertEqual(stats["categorical_distinct_counts"]["meta"], 2)
        self.assertEqual(stats["categorical_distinct_counts"]["tags"], 2)
        self.assertEqual(stats["categorical_distinct_counts"]["mixed_keys"], 2)


if __name__ == "__main__":
    unittest.main()
