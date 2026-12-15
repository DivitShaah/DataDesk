from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import URL, create_engine

from services.config import get_setting


DEFAULT_CONNECT_TIMEOUT_SECONDS = 10


def _create_engine(
    user_key,
    password_key,
    *,
    connect_timeout=DEFAULT_CONNECT_TIMEOUT_SECONDS,
):
    load_dotenv(Path(__file__).with_name(".env"))

    required_keys = (user_key, password_key, "host", "port", "dbname")
    values = {key: get_setting(key) for key in required_keys}
    missing_keys = [key for key, value in values.items() if not value]
    if missing_keys:
        raise RuntimeError(
            f"Missing database settings in .env or secrets: {', '.join(missing_keys)}"
        )

    database_url = URL.create(
        drivername="postgresql+psycopg2",
        username=values[user_key],
        password=values[password_key],
        host=values["host"],
        port=int(values["port"]),
        database=values["dbname"],
        query={"sslmode": "require"},
    )
    return create_engine(
        database_url,
        pool_pre_ping=True,
        connect_args={"connect_timeout": connect_timeout},
    )


def create_database_engine():
    """Create the least-privilege application connection; never fall back to admin."""
    load_dotenv(Path(__file__).with_name(".env"))
    app_user = get_setting("APP_DB_USER", "") or ""
    is_valid_app_user = app_user == "nl2sql_app" or (
        app_user.startswith("nl2sql_app.") and len(app_user) > len("nl2sql_app.")
    )
    if not is_valid_app_user:
        raise RuntimeError(
            "APP_DB_USER must identify the restricted nl2sql_app role "
            "(either 'nl2sql_app' or 'nl2sql_app.<project-ref>')."
        )
    maintenance_user = get_setting("user", "") or ""
    maintenance_suffix = maintenance_user.partition(".")[2]
    app_suffix = app_user.partition(".")[2]
    if maintenance_suffix and app_suffix and app_suffix != maintenance_suffix:
        raise RuntimeError(
            "APP_DB_USER tenant suffix must match the configured Supabase project."
        )
    return _create_engine("APP_DB_USER", "APP_DB_PASSWORD")


def create_admin_database_engine():
    """Create a privileged engine only for explicit schema/data maintenance scripts."""
    return _create_engine("user", "password")
