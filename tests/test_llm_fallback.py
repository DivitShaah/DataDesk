"""Unit tests for Groq primary + gated Gemini fallback LLM routing."""

from __future__ import annotations

import os
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from backend import complete_chat_with_fallback
from services.ai_providers import ProviderResponse


class LLMFallbackTests(unittest.TestCase):
    def test_groq_primary_used_by_default_even_when_gemini_key_present(self) -> None:
        fake_groq_client = MagicMock()
        fake_groq_client.chat.completions.create.return_value = SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content='{"sql":"SELECT 1;","explanation":"ok"}'))],
            usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15),
        )
        with (
            patch.dict(
                os.environ,
                {"GROQ_API_KEY": "groq-test-key", "GEMINI_API_KEY": "gem-test-key", "ENABLE_GEMINI_FALLBACK": "0"},
                clear=False,
            ),
            patch("groq.Groq", return_value=fake_groq_client) as mock_groq,
            patch("services.ai_providers.GeminiAdapter.chat_completion") as mock_gem,
        ):
            out = complete_chat_with_fallback("sys", "user")

        self.assertIn("SELECT 1;", out)
        self.assertTrue(mock_groq.called)
        self.assertFalse(mock_gem.called)

    def test_gemini_fallback_triggered_when_enabled_and_groq_fails(self) -> None:
        fake_groq_client = MagicMock()
        fake_groq_client.chat.completions.create.side_effect = RuntimeError("Groq 429")
        with (
            patch.dict(
                os.environ,
                {"GROQ_API_KEY": "groq-test-key", "GEMINI_API_KEY": "gem-test-key", "ENABLE_GEMINI_FALLBACK": "1"},
                clear=False,
            ),
            patch("groq.Groq", return_value=fake_groq_client) as mock_groq,
            patch(
                "services.ai_providers.GeminiAdapter.chat_completion",
                return_value=ProviderResponse(
                    text='{"sql":"SELECT 2;","explanation":"gemini-fallback"}',
                    input_tokens=12,
                    output_tokens=6,
                    model="gemini-2.5-flash",
                    provider="gemini",
                ),
            ) as mock_gem,
        ):
            out = complete_chat_with_fallback("sys", "user")

        self.assertIn("SELECT 2;", out)
        self.assertTrue(mock_groq.called)
        self.assertTrue(mock_gem.called)


if __name__ == "__main__":
    unittest.main()
