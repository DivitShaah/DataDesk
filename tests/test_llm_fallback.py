"""Unit tests for Gemini primary + Groq automatic fallback LLM routing."""

from __future__ import annotations

import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from backend import complete_chat_with_fallback


class _FakeHTTPResponse:
    def __init__(self, payload: dict) -> None:
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class LLMFallbackTests(unittest.TestCase):
    def test_gemini_primary_used_when_configured_and_healthy(self) -> None:
        fake_resp = _FakeHTTPResponse(
            {"candidates": [{"content": {"parts": [{"text": '{"sql":"SELECT 1;","explanation":"ok"}'}]}}]}
        )
        with (
            patch.dict(os.environ, {"GEMINI_API_KEY": "gem-test-key", "GROQ_API_KEY": "groq-test-key"}, clear=False),
            patch("urllib.request.urlopen", return_value=fake_resp) as mock_url,
            patch("groq.Groq") as mock_groq,
        ):
            out = complete_chat_with_fallback("sys", "user")

        self.assertIn("SELECT 1;", out)
        self.assertTrue(mock_url.called)
        req = mock_url.call_args[0][0]
        self.assertIn("generativelanguage.googleapis.com", req.full_url)
        self.assertEqual(req.headers.get("X-goog-api-key"), "gem-test-key")
        self.assertFalse(mock_groq.called)

    def test_groq_fallback_triggered_when_gemini_fails(self) -> None:
        fake_groq_client = MagicMock()
        fake_groq_client.chat.completions.create.return_value = SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content='{"sql":"SELECT 2;","explanation":"fallback"}'))]
        )
        with (
            patch.dict(os.environ, {"GEMINI_API_KEY": "gem-test-key", "GROQ_API_KEY": "groq-test-key"}, clear=False),
            patch("urllib.request.urlopen", side_effect=RuntimeError("Gemini 429")),
            patch("groq.Groq", return_value=fake_groq_client) as mock_groq,
        ):
            out = complete_chat_with_fallback("sys", "user")

        self.assertIn("SELECT 2;", out)
        self.assertTrue(mock_groq.called)


if __name__ == "__main__":
    unittest.main()
