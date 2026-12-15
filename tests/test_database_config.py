import os
import unittest
from unittest.mock import patch

import sqlalchemy

from db import DEFAULT_CONNECT_TIMEOUT_SECONDS, create_database_engine


class DatabaseConfigTests(unittest.TestCase):
    def test_application_engine_never_falls_back_to_admin_login(self):
        with patch.dict(os.environ, {"APP_DB_USER": "postgres"}):
            with self.assertRaisesRegex(RuntimeError, "restricted nl2sql_app"):
                create_database_engine()

    def test_application_engine_allows_pooler_user_without_maintenance_user(self):
        env = {
            "APP_DB_USER": "nl2sql_app.demo_ref",
            "APP_DB_PASSWORD": "placeholder-password",
            "host": "db.example.invalid",
            "port": "5432",
            "dbname": "postgres",
        }
        with (
            patch("db.load_dotenv"),
            patch("db.create_engine", wraps=sqlalchemy.create_engine) as create_engine_spy,
            patch.dict(os.environ, env, clear=True),
        ):
            engine = create_database_engine()
        try:
            self.assertEqual(engine.url.username, "nl2sql_app.demo_ref")
            self.assertEqual(engine.url.query.get("sslmode"), "require")
            self.assertEqual(
                create_engine_spy.call_args.kwargs.get("connect_args"),
                {"connect_timeout": DEFAULT_CONNECT_TIMEOUT_SECONDS},
            )
        finally:
            engine.dispose()

    def test_application_engine_allows_direct_nl2sql_app_user(self):
        env = {
            "APP_DB_USER": "nl2sql_app",
            "APP_DB_PASSWORD": "placeholder-password",
            "host": "db.example.invalid",
            "port": "5432",
            "dbname": "postgres",
        }
        with patch("db.load_dotenv"), patch.dict(os.environ, env, clear=True):
            engine = create_database_engine()
        try:
            self.assertEqual(engine.url.username, "nl2sql_app")
        finally:
            engine.dispose()

    def test_application_engine_rejects_invalid_and_mismatched_users(self):
        invalid_cases = (
            {"APP_DB_USER": "nl2sql_app."},
            {"APP_DB_USER": "nl2sql_app_admin"},
            {"APP_DB_USER": "postgres.demo_ref"},
            {"APP_DB_USER": "nl2sql_app.proj_a", "user": "postgres.proj_b"},
        )
        for overrides in invalid_cases:
            env = {
                "APP_DB_PASSWORD": "placeholder-password",
                "host": "db.example.invalid",
                "port": "5432",
                "dbname": "postgres",
                **overrides,
            }
            with self.subTest(overrides=overrides):
                with patch("db.load_dotenv"), patch.dict(os.environ, env, clear=True):
                    with self.assertRaises(RuntimeError):
                        create_database_engine()


if __name__ == "__main__":
    unittest.main()
