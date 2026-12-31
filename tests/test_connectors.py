"""Unit tests for the 19-connector catalog, secret packing, JSON/URL imports, and MongoDB safety."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from starlette.requests import Request

import web_app

from services.connection_service import ConnectionServiceError, validate_connection_inputs
from services.connectors import (
    CONNECTOR_CATALOG,
    execute_mongodb_readonly,
    pack_connector_secret,
    unpack_connector_secret,
)
from services.dataset_service import DatasetServiceError, import_url_dataset, upload_user_dataset
from web_app import app


class ConnectorsTests(unittest.TestCase):
    def test_catalog_has_all_19_connectors_and_api_returns_them(self) -> None:
        self.assertEqual(len(CONNECTOR_CATALOG), 19)
        ids = {c["id"] for c in CONNECTOR_CATALOG}
        self.assertEqual(len(ids), 19)

        req = Request({"type": "http", "method": "GET", "path": "/api/connectors", "headers": [], "query_string": b""})
        coro = web_app.api_connectors_catalog(req)
        try:
            while True:
                coro.send(None)
        except StopIteration as exc:
            resp = exc.value
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(len(json.loads(resp.body)["connectors"]), 19)

    def test_pack_and_unpack_connector_secret(self) -> None:
        self.assertEqual(unpack_connector_secret("legacy-pw"), ("legacy-pw", {}))
        packed = pack_connector_secret("tok-123", {"warehouse": "COMPUTE_WH", "schema_name": "PUBLIC"})
        secret, extra = unpack_connector_secret(packed)
        self.assertEqual(secret, "tok-123")
        self.assertEqual(extra["warehouse"], "COMPUTE_WH")
        self.assertEqual(extra["schema_name"], "PUBLIC")

    def test_validate_inputs_for_diverse_providers_and_ssrf(self) -> None:
        ok = validate_connection_inputs(
            name="MySQL Prod",
            provider="mysql",
            host="1.1.1.1",
            port=3306,
            dbname="app",
            db_user="reader",
        )
        self.assertEqual(ok["provider"], "mysql")
        self.assertEqual(ok["port"], 3306)

        with self.assertRaises(ConnectionServiceError):
            validate_connection_inputs(
                name="Bad Local",
                provider="mysql",
                host="127.0.0.1",
                port=3306,
                dbname="app",
                db_user="reader",
            )

    def test_json_upload_and_url_ssrf_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("services.dataset_service.USER_DATASETS_DIR", Path(tmpdir)):
                raw = json.dumps([{"city": "Mumbai", "sales": 1200}, {"city": "Pune", "sales": 950}]).encode("utf-8")
                rec = upload_user_dataset("user-1", "cities.json", raw, dataset_name="Cities JSON")
                self.assertEqual(rec["source_type"], "json")
                self.assertEqual(rec["tables"], ["cities"])

                with self.assertRaises(DatasetServiceError):
                    import_url_dataset("user-1", "https://127.0.0.1/secret.csv")

    def test_mongodb_blocks_write_stages_and_disallowed_collections(self) -> None:
        with self.assertRaises(ValueError):
            execute_mongodb_readonly(
                host="1.1.1.1",
                port=27017,
                dbname="db",
                db_user="u",
                password="p",
                query_json='{"collection": "secret_coll", "filter": {}}',
                allowed_collections=frozenset({"orders"}),
            )

    def test_mongodb_blocks_cross_collection_stages_js_ops_and_clamps_limit(self) -> None:
        from unittest.mock import MagicMock

        blocked_queries = [
            {"collection": "orders", "pipeline": [{"$lookup": {"from": "secrets", "localField": "id", "foreignField": "oid", "as": "s"}}]},
            {"collection": "orders", "pipeline": [{"$unionWith": "secrets"}]},
            {"collection": "orders", "pipeline": [{"$graphLookup": {"from": "secrets", "startWith": "$x", "connectFromField": "x", "connectToField": "y", "as": "g"}}]},
            {"collection": "orders", "pipeline": [{"$facet": {"a": [{"$lookup": {"from": "secrets", "as": "s"}}]}}]},
            {"collection": "orders", "pipeline": [{"$match": {"$expr": {"$function": {"body": "function(){return true;}", "args": [], "lang": "js"}}}}]},
            {"collection": "orders", "pipeline": [{"$group": {"_id": None, "c": {"$accumulator": {"init": "function(){}", "accumulate": "function(){}", "merge": "function(){}", "lang": "js"}}}}]},
            {"collection": "orders", "filter": {"$where": "this.a == 1"}},
        ]
        with patch("services.connectors._mongo_client") as mock_client:
            for spec in blocked_queries:
                with self.subTest(spec=spec):
                    with self.assertRaises(ValueError):
                        execute_mongodb_readonly(
                            host="1.1.1.1",
                            port=27017,
                            dbname="db",
                            db_user="u",
                            password="p",
                            query_json=json.dumps(spec),
                            allowed_collections=frozenset({"orders"}),
                        )
            mock_client.assert_not_called()

        fake_coll = MagicMock()
        fake_coll.aggregate.return_value = [{"_id": 1, "total": 10}]
        fake_cursor = MagicMock()
        fake_cursor.limit.return_value = [{"_id": 2, "total": 20}]
        fake_coll.find.return_value = fake_cursor
        fake_client = MagicMock()
        fake_client.__getitem__.return_value.__getitem__.return_value = fake_coll

        with patch("services.connectors._mongo_client", return_value=fake_client):
            execute_mongodb_readonly(
                host="1.1.1.1",
                port=27017,
                dbname="db",
                db_user="u",
                password="p",
                query_json=json.dumps({"collection": "orders", "pipeline": [{"$match": {}}], "limit": -5}),
                allowed_collections=frozenset({"orders"}),
                max_rows=50,
            )
            self.assertEqual(fake_coll.aggregate.call_args[0][0][-1], {"$limit": 1})

            execute_mongodb_readonly(
                host="1.1.1.1",
                port=27017,
                dbname="db",
                db_user="u",
                password="p",
                query_json=json.dumps({"collection": "orders", "filter": {}, "limit": 0}),
                allowed_collections=frozenset({"orders"}),
                max_rows=50,
            )
            self.assertEqual(fake_cursor.limit.call_args[0][0], 1)

            execute_mongodb_readonly(
                host="1.1.1.1",
                port=27017,
                dbname="db",
                db_user="u",
                password="p",
                query_json=json.dumps({"collection": "orders", "filter": {}, "limit": 999}),
                allowed_collections=frozenset({"orders"}),
                max_rows=50,
            )
            self.assertEqual(fake_cursor.limit.call_args[0][0], 50)

    def test_mysql_and_mssql_connect_enforce_tls_and_preserve_sni_hostname(self) -> None:
        import ssl
        import sys
        from unittest.mock import MagicMock
        from services.connectors import _mssql_connect, _mysql_connect

        fake_pymysql = MagicMock()
        fake_pymysql.cursors.Cursor = object
        with patch.dict(sys.modules, {"pymysql": fake_pymysql}), \
             patch("services.connectors._ssrf_check_host", return_value=["93.184.216.34"]):
            _mysql_connect("mysql.example.com", 3306, "app", "ro", "pw", "verify-full")
            kw = fake_pymysql.connect.call_args.kwargs
            self.assertEqual(kw["host"], "mysql.example.com")
            self.assertIsInstance(kw["ssl"], ssl.SSLContext)
            self.assertEqual(kw["ssl"].verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(kw["ssl"].check_hostname)

            _mysql_connect("mysql.example.com", 3306, "app", "ro", "pw", "verify-ca")
            kw_ca = fake_pymysql.connect.call_args.kwargs
            self.assertIsInstance(kw_ca["ssl"], ssl.SSLContext)
            self.assertEqual(kw_ca["ssl"].verify_mode, ssl.CERT_REQUIRED)
            self.assertFalse(kw_ca["ssl"].check_hostname)

            _mysql_connect("mysql.example.com", 3306, "app", "ro", "pw", "preferred")
            self.assertIsNone(fake_pymysql.connect.call_args.kwargs["ssl"])

        fake_pytds = MagicMock()
        with patch.dict(sys.modules, {"pytds": fake_pytds}), \
             patch("services.connectors._ssrf_check_host", return_value=["93.184.216.34"]), \
             patch("services.connectors._default_cafile", return_value="/etc/ssl/certs/ca.pem"):
            _mssql_connect("sql.example.com", 1433, "dw", "ro", "pw", "require")
            mkw = fake_pytds.connect.call_args.kwargs
            self.assertEqual(mkw["server"], "sql.example.com")
            self.assertEqual(mkw["cafile"], "/etc/ssl/certs/ca.pem")
            self.assertTrue(mkw["validate_host"])

            _mssql_connect("sql.example.com", 1433, "dw", "ro", "pw", "verify-ca")
            mkw_ca = fake_pytds.connect.call_args.kwargs
            self.assertEqual(mkw_ca["cafile"], "/etc/ssl/certs/ca.pem")
            self.assertFalse(mkw_ca["validate_host"])

    def test_all_19_connectors_dialects_and_execution(self) -> None:
        from unittest.mock import MagicMock
        from services.connectors import execute_connector_readonly_query, test_connector_connection

        # 1. Verify Parquet + NDJSON real imports via DuckDB & pandas
        import duckdb
        with tempfile.TemporaryDirectory() as tmpdir:
            pq_path = Path(tmpdir) / "sample.parquet"
            dcon = duckdb.connect(":memory:")
            dcon.execute(f"COPY (SELECT 'North' AS region, 500 AS rev) TO '{pq_path.as_posix()}' (FORMAT PARQUET)")
            dcon.close()
            with patch("services.dataset_service.USER_DATASETS_DIR", Path(tmpdir)):
                pq_rec = upload_user_dataset("u1", "sample.parquet", pq_path.read_bytes())
                self.assertEqual(pq_rec["source_type"], "parquet")
                nd_rec = upload_user_dataset("u1", "events.ndjson", b'{"ev":"click","n":1}\n{"ev":"view","n":2}\n')
                self.assertEqual(nd_rec["source_type"], "ndjson")

        # 2. Verify SQLGlot dialect-specific row limits & execution across HTTP connectors
        class _FakeHTTP:
            def __init__(self, payload: dict) -> None:
                self._b = json.dumps(payload).encode("utf-8")
            def read(self) -> bytes:
                return self._b
            def __enter__(self):
                return self
            def __exit__(self, *_a):
                return False

        # ClickHouse
        with patch("services.connectors._pinned_http_post_json", return_value={"meta": [{"name": "c"}], "data": [{"c": 1}]}):
            df_ch = execute_connector_readonly_query(
                provider="clickhouse", host="ch.example.com", port=8443, dbname="default",
                db_user="default", password="p", sslmode="require", extra={},
                sql="SELECT c FROM events ORDER BY c DESC", allowed_tables=frozenset({"events"}), max_rows=10,
            )
            self.assertEqual(list(df_ch.columns), ["c"])

        # Turso
        with patch("services.connectors._pinned_http_post_json", return_value={"results": [{"response": {"result": {"cols": [{"name": "id"}], "rows": [[{"value": 7}]]}}}]}):
            df_tu = execute_connector_readonly_query(
                provider="turso", host="libsql://db.turso.io", port=443, dbname="db",
                db_user="-", password="tok", sslmode="require", extra={},
                sql="SELECT id FROM items", allowed_tables=frozenset({"items"}), max_rows=5,
            )
            self.assertEqual(df_tu.iloc[0]["id"], 7)

        # Cloudflare D1
        with patch("services.connectors._pinned_http_post_json", return_value={"result": [{"results": [{"id": 9}]}]}):
            df_d1 = execute_connector_readonly_query(
                provider="cloudflare_d1", host="api.cloudflare.com", port=443, dbname="db-uuid",
                db_user="-", password="tok", sslmode="require", extra={"account_id": "acct123"},
                sql="SELECT id FROM users", allowed_tables=frozenset({"users"}), max_rows=5,
            )
            self.assertEqual(df_d1.iloc[0]["id"], 9)

        # Databricks
        with patch("services.connectors._pinned_http_post_json", return_value={"manifest": {"schema": {"columns": [{"name": "x"}]}}, "result": {"data_array": [[42]]}}):
            df_dbx = execute_connector_readonly_query(
                provider="databricks", host="adb.azuredatabricks.net", port=443, dbname="main",
                db_user="-", password="dapi", sslmode="require", extra={"http_path": "/sql/1.0/warehouses/wh1", "schema_name": "default"},
                sql="SELECT x FROM tbl", allowed_tables=frozenset({"tbl"}), max_rows=5,
            )
            self.assertEqual(df_dbx.iloc[0]["x"], 42)

        # BigQuery (2-part dataset.table)
        with patch("services.connectors._bigquery_access_token", return_value="ya29.tok"), \
             patch("services.connectors._pinned_http_post_json", return_value={"schema": {"fields": [{"name": "cnt"}]}, "rows": [{"f": [{"v": "10"}]}]}):
            df_bq = execute_connector_readonly_query(
                provider="bigquery", host="bigquery.googleapis.com", port=443, dbname="my-proj",
                db_user="-", password="{}", sslmode="require", extra={"schema_name": "analytics"},
                sql="SELECT cnt FROM analytics.orders", allowed_tables=frozenset({"analytics.orders"}), max_rows=5,
            )
            self.assertEqual(df_bq.iloc[0]["cnt"], "10")

        # MSSQL (tsql TOP) + Oracle (FETCH FIRST)
        fake_cur = MagicMock()
        fake_cur.description = [("id",)]
        fake_cur.fetchall.return_value = [(1,)]
        fake_conn = MagicMock()
        fake_conn.cursor.return_value = fake_cur
        with patch("services.connectors._mssql_connect", return_value=fake_conn):
            execute_connector_readonly_query(
                provider="mssql", host="sql.example.com", port=1433, dbname="dw",
                db_user="u", password="p", sslmode="require", extra={},
                sql="SELECT id FROM orders ORDER BY id DESC", allowed_tables=frozenset({"orders"}), max_rows=5,
            )
            self.assertIn("TOP 5", fake_cur.execute.call_args[0][0])

        with patch("services.connectors._oracle_connect", return_value=fake_conn):
            execute_connector_readonly_query(
                provider="oracle", host="ora.example.com", port=1521, dbname="ORCL",
                db_user="u", password="p", sslmode="require", extra={},
                sql="SELECT id FROM orders ORDER BY id DESC", allowed_tables=frozenset({"orders"}), max_rows=5,
            )
            self.assertIn("FETCH FIRST 5 ROWS ONLY", fake_cur.execute.call_args[0][0])

        # Google Sheets URL conversion via DNS-pinned HTTPS import
        with patch("services.security.validate_remote_host_ssrf", return_value=["142.250.1.1"]), \
             patch("services.ai_providers.pinned_https_get_bytes", return_value=b"col1,col2\na,1\n") as mock_gs, \
             tempfile.TemporaryDirectory() as tmpdir, \
             patch("services.dataset_service.USER_DATASETS_DIR", Path(tmpdir)):
            gs_rec = import_url_dataset("u1", "https://docs.google.com/spreadsheets/d/abc123XYZ/edit#gid=0", dataset_name="MySheet")
            self.assertEqual(gs_rec["source_type"], "csv")
            self.assertIn("export?format=csv", mock_gs.call_args[0][0])

    def test_migration_012_allows_neon_and_all_remote_connector_providers(self) -> None:
        from services.connectors import CONNECTOR_CATALOG
        from services.connection_service import ALLOWED_SSLMODES

        sql_text = Path("migrations/012_expand_user_connections_providers.sql").read_text(encoding="utf-8")
        sql_018 = Path("migrations/018_allow_prefer_sslmode.sql").read_text(encoding="utf-8")
        for item in CONNECTOR_CATALOG:
            if item.get("kind") == "remote":
                self.assertIn(f"'{item['id']}'", sql_text)
        self.assertIn("'neon'", sql_text)
        for mode in ALLOWED_SSLMODES:
            self.assertIn(f"'{mode}'", sql_018)

    def test_save_user_connection_validates_payload_for_all_remote_connectors(self) -> None:
        from services.connectors import CONNECTOR_CATALOG
        from services.connection_service import ALLOWED_SSLMODES, save_user_connection
        from cryptography.fernet import Fernet

        fernet_key = Fernet.generate_key().decode("ascii")
        sql_text = Path("migrations/012_expand_user_connections_providers.sql").read_text(encoding="utf-8")

        class _FakeTable:
            def __init__(self) -> None:
                self.inserted: dict | None = None

            def insert(self, payload: dict):
                self.inserted = payload
                return self

            def execute(self):
                row = dict(self.inserted or {})
                row["id"] = "conn-1"
                return type("Resp", (), {"data": [row]})()

        class _FakeSvc:
            def __init__(self) -> None:
                self.tbl = _FakeTable()

            def table(self, name: str):
                assert name == "user_connections"
                return self.tbl

        with patch("services.connection_service.validate_remote_host_ssrf", return_value=["1.1.1.1"]), \
             patch("services.connection_service.write_audit_log"):
            for item in CONNECTOR_CATALOG:
                if item.get("kind") != "remote":
                    continue
                pid = item["id"]
                fake_svc = _FakeSvc()
                summary = save_user_connection(
                    user_id="user-1",
                    user_email="u@example.com",
                    name=f"Test {pid}",
                    provider=pid,
                    host="db.example.com",
                    port=item.get("default_port") or 5432,
                    dbname="appdb",
                    db_user="" if pid in ("bigquery", "databricks", "duckdb", "turso", "cloudflare_d1") else "readonly",
                    password="secret-token-or-pw",
                    sslmode="require",
                    extra={"account_id": "acc1"} if pid == "cloudflare_d1" else {},
                    discover_schema=False,
                    encryption_key=fernet_key,
                    service_client_factory=lambda s=fake_svc: s,
                )
                self.assertEqual(summary.provider, pid)
                payload = fake_svc.tbl.inserted
                self.assertIsNotNone(payload)
                self.assertIn(f"'{payload['provider']}'", sql_text)
                self.assertIn(payload["sslmode"], ALLOWED_SSLMODES)
                self.assertTrue(1 <= int(payload["port"]) <= 65535)
                self.assertTrue(payload["host"] and payload["dbname"] and payload["db_user"] and payload["encrypted_password"])

    def test_save_user_connection_updates_existing_name_in_same_workspace(self) -> None:
        from cryptography.fernet import Fernet
        from services.connection_service import save_user_connection

        fernet_key = Fernet.generate_key().decode("ascii")
        stored_row = {
            "id": "conn-dbx-1",
            "user_id": "user-1",
            "tenant_id": None,
            "name": "DBX Test",
            "provider": "databricks",
            "host": "dbc-test.cloud.databricks.com",
            "port": 443,
            "dbname": "dev",
            "db_user": "-",
            "sslmode": "require",
            "selected_tables": [],
            "cached_schema": {},
            "last_status": "ok",
        }

        class _UpdatableTable:
            def __init__(self) -> None:
                self.op = ""
                self.updated_payload: dict | None = None

            def select(self, *_a):
                self.op = "select"
                return self

            def update(self, payload: dict):
                self.op = "update"
                self.updated_payload = payload
                return self

            def eq(self, *_a):
                return self

            def is_(self, *_a):
                return self

            def limit(self, *_a):
                return self

            def execute(self):
                if self.op == "select":
                    return type("Resp", (), {"data": [{"id": stored_row["id"], "tenant_id": None}]})()
                row = dict(stored_row)
                row.update(self.updated_payload or {})
                return type("Resp", (), {"data": [row]})()

        fake_tbl = _UpdatableTable()
        fake_svc = type("Svc", (), {"table": lambda _s, n: fake_tbl})()

        with patch("services.connection_service.validate_remote_host_ssrf", return_value=["1.1.1.1"]), \
             patch("services.connection_service.write_audit_log") as mock_audit:
            summary = save_user_connection(
                user_id="user-1",
                user_email="u@example.com",
                name="DBX Test",
                provider="databricks",
                host="dbc-test.cloud.databricks.com",
                port=443,
                dbname="dev",
                db_user="",
                password="dapi-token",
                sslmode="require",
                extra={"http_path": "/sql/1.0/warehouses/wh1", "schema_name": "stepright"},
                discover_schema=False,
                encryption_key=fernet_key,
                service_client_factory=lambda: fake_svc,
            )
        self.assertEqual(summary.id, "conn-dbx-1")
        self.assertIsNotNone(fake_tbl.updated_payload)
        self.assertEqual(mock_audit.call_args.kwargs["event_type"], "connection_updated")

    def test_databricks_failed_state_and_save_db_error_translation(self) -> None:
        from cryptography.fernet import Fernet
        from services.connection_service import ConnectionServiceError, save_user_connection
        from services.connectors import _databricks_query

        with patch("services.connectors._pinned_http_post_json", return_value={"status": {"state": "FAILED", "error": {"message": "SCHEMA_NOT_FOUND"}}}):
            with self.assertRaises(ValueError) as ctx:
                _databricks_query("dbc.cloud.databricks.com", "/sql/1.0/warehouses/wh1", "tok", "dev", "bad", "SELECT 1")
            self.assertIn("SCHEMA_NOT_FOUND", str(ctx.exception))

        class _FakeAPIError(Exception):
            def __init__(self, code: str, message: str) -> None:
                super().__init__(message)
                self.code = code
                self.message = message

        class _ErrTbl:
            def insert(self, _p):
                return self
            def execute(self):
                raise _FakeAPIError("23514", "violates check constraint")

        fake_svc = type("Svc", (), {"table": lambda _s, _n: _ErrTbl()})()
        with patch("services.connection_service.validate_remote_host_ssrf", return_value=["1.1.1.1"]):
            with self.assertRaises(ConnectionServiceError) as cerr:
                save_user_connection(
                    user_id="user-1",
                    user_email="u@example.com",
                    name="Bad DB",
                    provider="neon",
                    host="db.example.com",
                    port=5432,
                    dbname="neondb",
                    db_user="readonly",
                    password="pw",
                    discover_schema=False,
                    encryption_key=Fernet.generate_key().decode("ascii"),
                    service_client_factory=lambda: fake_svc,
                )
            self.assertIn("not permitted", str(cerr.exception))

    def test_pinned_http_post_pins_ip_and_blocks_redirects(self) -> None:
        from unittest.mock import MagicMock
        from services.connectors import ConnectorError, _pinned_http_post_json

        fake_resp = MagicMock()
        fake_resp.status = 302
        fake_conn = MagicMock()
        fake_conn.getresponse.return_value = fake_resp

        with patch("services.connectors._ssrf_check_host", return_value=["93.184.216.34"]) as mock_ssrf, \
             patch("services.ai_providers._PinnedHTTPSConnection", return_value=fake_conn) as mock_https:
            with self.assertRaisesRegex(ConnectorError, "redirects"):
                _pinned_http_post_json(
                    "https://db.example.com/v2/pipeline",
                    body=b"{}",
                    headers={"Content-Type": "application/json"},
                )
        mock_ssrf.assert_called_once_with("db.example.com")
        self.assertEqual(mock_https.call_args.kwargs["pinned_ip"], "93.184.216.34")
        fake_conn.close.assert_called_once()

    def test_apply_max_rows_limit_preserves_smaller_limit(self) -> None:
        from services.connectors import execute_connector_readonly_query

        captured_sql: list[str] = []

        def _capture_ch(*_a, **_kw):
            captured_sql.append(_a[5])
            return ["id"], [{"id": 1}]

        with patch("services.connectors._clickhouse_query", side_effect=_capture_ch):
            execute_connector_readonly_query(
                provider="clickhouse", host="ch.example.com", port=8443, dbname="default",
                db_user="default", password="p", sslmode="require", extra={},
                sql="SELECT id FROM orders LIMIT 5", allowed_tables=frozenset({"orders"}), max_rows=1000,
            )
            execute_connector_readonly_query(
                provider="clickhouse", host="ch.example.com", port=8443, dbname="default",
                db_user="default", password="p", sslmode="require", extra={},
                sql="SELECT id FROM orders LIMIT 2500", allowed_tables=frozenset({"orders"}), max_rows=1000,
            )
            execute_connector_readonly_query(
                provider="clickhouse", host="ch.example.com", port=8443, dbname="default",
                db_user="default", password="p", sslmode="require", extra={},
                sql="SELECT id FROM orders", allowed_tables=frozenset({"orders"}), max_rows=50,
            )
        self.assertIn("LIMIT 5", captured_sql[0])
        self.assertIn("LIMIT 1000", captured_sql[1])
        self.assertIn("LIMIT 50", captured_sql[2])

        # Also verify Oracle FETCH FIRST smaller limit is preserved.
        from unittest.mock import MagicMock
        fake_cur = MagicMock()
        fake_cur.description = [("id",)]
        fake_cur.fetchall.return_value = [(1,)]
        fake_conn = MagicMock()
        fake_conn.cursor.return_value = fake_cur
        with patch("services.connectors._oracle_connect", return_value=fake_conn):
            execute_connector_readonly_query(
                provider="oracle", host="ora.example.com", port=1521, dbname="ORCL",
                db_user="u", password="p", sslmode="require", extra={},
                sql="SELECT id FROM orders FETCH FIRST 3 ROWS ONLY", allowed_tables=frozenset({"orders"}), max_rows=1000,
            )
        self.assertIn("FETCH FIRST 3 ROWS ONLY", fake_cur.execute.call_args[0][0])

    def test_connector_query_errors_raise_connector_error(self) -> None:
        from services.connectors import (
            ConnectorError,
            _bigquery_query,
            _cloudflare_d1_query,
            _databricks_query,
            _turso_query,
        )

        class _FakeHTTP:
            def __init__(self, payload: dict) -> None:
                self._b = json.dumps(payload).encode("utf-8")
            def read(self) -> bytes:
                return self._b
            def __enter__(self):
                return self
            def __exit__(self, *_a):
                return False

        # Turso results[0].type == "error"
        with patch("services.connectors._pinned_http_post_json", return_value={"results": [{"type": "error", "error": {"message": "no such table"}}]}):
            with self.assertRaisesRegex(ConnectorError, "no such table"):
                _turso_query("libsql://db.turso.io", "tok", "SELECT * FROM missing")

        # Cloudflare D1 success: false / errors
        with patch("services.connectors._pinned_http_post_json", return_value={"success": False, "errors": [{"message": "D1 auth failed"}]}):
            with self.assertRaisesRegex(ConnectorError, "D1 auth failed"):
                _cloudflare_d1_query("acct", "db", "tok", "SELECT 1")

        # Databricks PENDING/RUNNING timeout
        for pending_state in ("PENDING", "RUNNING"):
            with patch("services.connectors._pinned_http_post_json", return_value={"status": {"state": pending_state}}):
                with self.assertRaisesRegex(ConnectorError, pending_state):
                    _databricks_query("dbc.cloud.databricks.com", "/sql/1.0/warehouses/wh1", "tok", "dev", "default", "SELECT 1")

        # BigQuery errors and jobComplete: false
        with patch("services.connectors._bigquery_access_token", return_value="ya29.tok"), \
             patch("services.connectors._pinned_http_post_json", return_value={"errors": [{"message": "Table not found"}]}):
            with self.assertRaisesRegex(ConnectorError, "Table not found"):
                _bigquery_query("proj", "{}", "SELECT 1")

        with patch("services.connectors._bigquery_access_token", return_value="ya29.tok"), \
             patch("services.connectors._pinned_http_post_json", return_value={"jobComplete": False}):
            with self.assertRaisesRegex(ConnectorError, "did not complete"):
                _bigquery_query("proj", "{}", "SELECT 1")

    def test_discover_schema_escapes_backslashes_and_quotes(self) -> None:
        from services.connectors import discover_connector_schema

        ch_sqls: list[str] = []
        with patch("services.connectors._clickhouse_query", side_effect=lambda *a, **_kw: (ch_sqls.append(a[5]), ([], []))[1]):
            discover_connector_schema(
                provider="clickhouse",
                host="ch.example.com",
                port=8443,
                dbname="db\\evil'name",
                db_user="ro",
                password="pw",
            )
        self.assertEqual(len(ch_sqls), 1)
        self.assertIn("WHERE database = 'db\\\\evil\\'name'", ch_sqls[0])

        dbx_sqls: list[str] = []
        with patch("services.connectors._databricks_query", side_effect=lambda *a: (dbx_sqls.append(a[-1]), ([], []))[1]):
            discover_connector_schema(
                provider="databricks",
                host="dbc.cloud.databricks.com",
                port=443,
                dbname="main",
                db_user="-",
                password="tok",
                extra={"http_path": "/sql/1.0/warehouses/wh1", "schema_name": "sch\\evil'name"},
            )
        self.assertEqual(len(dbx_sqls), 1)
        self.assertIn("LOWER('sch\\\\evil\\'name')", dbx_sqls[0])

    def test_duckdb_motherduck_uri_encodes_dbname(self) -> None:
        from unittest.mock import MagicMock
        from services.connectors import (
            discover_connector_schema,
            execute_connector_readonly_query,
            test_connector_connection,
        )

        fake_conn = MagicMock()
        fake_conn.execute.return_value.fetchall.return_value = []
        fake_conn.execute.return_value.description = [("id",)]
        with patch("duckdb.connect", return_value=fake_conn) as mock_connect:
            test_connector_connection(provider="duckdb", dbname="my db?x=1&y=2", password="tok/1")
            discover_connector_schema(provider="duckdb", dbname="my db?x=1&y=2", password="tok/1")
            execute_connector_readonly_query(
                provider="duckdb",
                host="",
                port=0,
                dbname="my db?x=1&y=2",
                db_user="",
                password="tok/1",
                sslmode="require",
                extra={},
                sql="SELECT id FROM orders",
                allowed_tables=frozenset({"orders"}),
            )

        self.assertEqual(mock_connect.call_count, 3)
        expected_uri = "md:my+db%3Fx%3D1%26y%3D2?motherduck_token=tok%2F1"
        for call in mock_connect.call_args_list:
            self.assertEqual(call.args[0], expected_uri)
        self.assertTrue(mock_connect.call_args_list[2].kwargs.get("read_only"))

    def test_apply_max_rows_limit_enforces_cap_on_percent_with_ties_and_limit_by(self) -> None:
        import sqlglot
        from services.connectors import _apply_max_rows_limit

        cases = [
            ("tsql", "SELECT TOP 5 PERCENT id FROM orders", "SELECT TOP 100 id FROM orders"),
            ("tsql", "SELECT TOP 5 WITH TIES id FROM orders ORDER BY id", "SELECT TOP 100 id FROM orders ORDER BY id"),
            ("oracle", "SELECT id FROM orders ORDER BY id FETCH FIRST 5 PERCENT ROWS ONLY", "SELECT id FROM orders ORDER BY id FETCH FIRST 100 ROWS ONLY"),
            ("oracle", "SELECT id FROM orders ORDER BY id FETCH FIRST 5 ROWS WITH TIES", "SELECT id FROM orders ORDER BY id FETCH FIRST 100 ROWS ONLY"),
            ("clickhouse", "SELECT id, cat FROM orders LIMIT 5 BY cat", "SELECT id, cat FROM orders LIMIT 100"),
            ("clickhouse", "SELECT id, cat FROM orders LIMIT 5, 5000 BY cat", "SELECT id, cat FROM orders LIMIT 100 OFFSET 5"),
            ("clickhouse", "SELECT id, cat FROM orders LIMIT 5, 10 BY cat", "SELECT id, cat FROM orders LIMIT 100 OFFSET 5"),
            ("clickhouse", "SELECT id, cat FROM orders LIMIT 5000 OFFSET 5 BY cat", "SELECT id, cat FROM orders LIMIT 100 OFFSET 5"),
        ]
        for dialect, sql, expected in cases:
            with self.subTest(dialect=dialect, sql=sql):
                ast = sqlglot.parse_one(sql, read=dialect)
                limited = _apply_max_rows_limit(ast, 100)
                self.assertEqual(limited.sql(dialect=dialect), expected)

    def test_cloudflare_d1_and_bigquery_use_pinned_http_post_json(self) -> None:
        from services.connectors import ConnectorError, _bigquery_query, _cloudflare_d1_query

        with patch("services.connectors._pinned_http_post_json", side_effect=ConnectorError("redirects blocked")) as mock_post, \
             patch("urllib.request.urlopen") as mock_urlopen:
            with self.assertRaisesRegex(ConnectorError, "redirects blocked"):
                _cloudflare_d1_query("acct", "db", "tok", "SELECT 1")
            mock_post.assert_called_once()
            mock_urlopen.assert_not_called()

        with patch("services.connectors._bigquery_access_token", return_value="ya29.tok"), \
             patch("services.connectors._pinned_http_post_json", side_effect=ConnectorError("redirects blocked")) as mock_post, \
             patch("urllib.request.urlopen") as mock_urlopen:
            with self.assertRaisesRegex(ConnectorError, "redirects blocked"):
                _bigquery_query("proj", "{}", "SELECT 1")
            mock_post.assert_called_once()
            mock_urlopen.assert_not_called()

    def test_bigquery_discover_schema_rejects_path_traversal_and_quotes_safely(self) -> None:
        from services.connectors import ConnectorError, discover_connector_schema

        with patch("services.connectors._bigquery_access_token", return_value="ya29.tok"), \
             patch("services.connectors._bigquery_rest_get") as mock_get:
            for bad_proj in ("../evil", "proj/other", "proj\\other"):
                with self.subTest(bad_proj=bad_proj):
                    with self.assertRaisesRegex(ConnectorError, "Invalid BigQuery project ID"):
                        discover_connector_schema(provider="bigquery", dbname=bad_proj, password="{}")
            for bad_ds in ("../secret", "ds/sub", "ds\\sub"):
                with self.subTest(bad_ds=bad_ds):
                    with self.assertRaisesRegex(ConnectorError, "Invalid BigQuery dataset ID"):
                        discover_connector_schema(
                            provider="bigquery",
                            dbname="my-proj",
                            password="{}",
                            extra={"schema_name": bad_ds},
                        )
            mock_get.assert_not_called()

        # Unsafe dataset/table IDs returned by the API are also rejected.
        with patch("services.connectors._bigquery_access_token", return_value="ya29.tok"), \
             patch("services.connectors._bigquery_rest_get", return_value={"datasets": [{"datasetReference": {"datasetId": "../bad"}}]}):
            with self.assertRaisesRegex(ConnectorError, "Invalid BigQuery dataset ID"):
                discover_connector_schema(provider="bigquery", dbname="my-proj", password="{}")

        called_urls: list[str] = []

        def _fake_get(_tok: str, url: str) -> dict:
            called_urls.append(url)
            if "/datasets/" not in url:
                return {"datasets": [{"datasetReference": {"datasetId": "my ds"}}]}
            if url.endswith("/tables?maxResults=50"):
                return {"tables": [{"tableReference": {"tableId": "t 1"}}]}
            return {"schema": {"fields": [{"name": "id", "type": "INTEGER"}]}}

        with patch("services.connectors._bigquery_access_token", return_value="ya29.tok"), \
             patch("services.connectors._bigquery_rest_get", side_effect=_fake_get):
            schema = discover_connector_schema(provider="bigquery", dbname="my-proj", password="{}")
        self.assertIn("my ds.t 1", schema)
        self.assertTrue(any("/datasets/my%20ds/tables/t%201" in u for u in called_urls))

    def test_pinned_http_post_json_wraps_json_decode_and_http_exception(self) -> None:
        import http.client
        from unittest.mock import MagicMock
        from services.connectors import ConnectorError, _pinned_http_post_json

        fake_conn = MagicMock()
        fake_resp = MagicMock()
        fake_resp.status = 200
        fake_resp.read.return_value = b"not-json"
        fake_conn.getresponse.return_value = fake_resp

        with patch("services.connectors._ssrf_check_host", return_value=["93.184.216.34"]), \
             patch("services.ai_providers._PinnedHTTPSConnection", return_value=fake_conn):
            with self.assertRaisesRegex(ConnectorError, "invalid JSON"):
                _pinned_http_post_json("https://example.com/q", body=b"{}", headers={})

        bad_conn = MagicMock()
        bad_conn.getresponse.side_effect = http.client.BadStatusLine("bad")
        with patch("services.connectors._ssrf_check_host", return_value=["93.184.216.34"]), \
             patch("services.ai_providers._PinnedHTTPSConnection", return_value=bad_conn):
            with self.assertRaisesRegex(ConnectorError, "Could not reach connector endpoint"):
                _pinned_http_post_json("https://example.com/q", body=b"{}", headers={})

    def test_cloudflare_d1_handles_null_result_entry(self) -> None:
        from services.connectors import _cloudflare_d1_query

        with patch("services.connectors._pinned_http_post_json", return_value={"success": True, "result": [None]}):
            cols, rows = _cloudflare_d1_query("acct_1", "db_1", "tok", "SELECT 1")
        self.assertEqual((cols, rows), ([], []))

    def test_clickhouse_query_preserves_ipv6_brackets(self) -> None:
        from services.connectors import _clickhouse_query

        with patch("services.connectors._pinned_http_post_json", return_value={"meta": [], "data": []}) as mock_post:
            _clickhouse_query("2001:db8::1", 8443, "default", "ro", "pw", "SELECT 1")
            self.assertTrue(mock_post.call_args[0][0].startswith("https://[2001:db8::1]:8443/"))

            _clickhouse_query("[2001:db8::1]", 8123, "default", "ro", "pw", "SELECT 1", sslmode="disable")
            self.assertTrue(mock_post.call_args[0][0].startswith("http://[2001:db8::1]:8123/"))

            _clickhouse_query("[2001:db8::1]", 8123, "default", "ro", "pw", "SELECT 1", sslmode="require")
            self.assertTrue(mock_post.call_args[0][0].startswith("https://[2001:db8::1]:8123/"))

    def test_high4_clickhouse_sslmode_forwarded_and_enforced(self) -> None:
        from services.connectors import (
            _clickhouse_query,
            discover_connector_schema,
            execute_connector_readonly_query,
            test_connector_connection,
        )

        # Scheme selection: https unless sslmode is disable/allow on port 80/8123.
        with patch("services.connectors._pinned_http_post_json", return_value={"meta": [], "data": []}) as mock_post:
            for mode in ("require", "prefer", "verify-ca", "verify-full", ""):
                with self.subTest(mode=mode):
                    _clickhouse_query("ch.example.com", 8123, "default", "ro", "pw", "SELECT 1", sslmode=mode)
                    self.assertTrue(mock_post.call_args[0][0].startswith("https://ch.example.com:8123/"))
            for mode in ("disable", "allow"):
                with self.subTest(mode=mode):
                    _clickhouse_query("ch.example.com", 8123, "default", "ro", "pw", "SELECT 1", sslmode=mode)
                    self.assertTrue(mock_post.call_args[0][0].startswith("http://ch.example.com:8123/"))
                    _clickhouse_query("ch.example.com", 8443, "default", "ro", "pw", "SELECT 1", sslmode=mode)
                    self.assertTrue(mock_post.call_args[0][0].startswith("https://ch.example.com:8443/"))

        # All 3 callers forward sslmode to _clickhouse_query.
        with patch("services.connectors._clickhouse_query", return_value=(["c"], [])) as mock_ch:
            test_connector_connection(
                provider="clickhouse", host="ch.example.com", port=8123, dbname="default",
                db_user="ro", password="pw", sslmode="verify-full",
            )
            self.assertEqual(mock_ch.call_args.kwargs.get("sslmode"), "verify-full")

            discover_connector_schema(
                provider="clickhouse", host="ch.example.com", port=8123, dbname="default",
                db_user="ro", password="pw", sslmode="verify-ca",
            )
            self.assertEqual(mock_ch.call_args.kwargs.get("sslmode"), "verify-ca")

            execute_connector_readonly_query(
                provider="clickhouse", host="ch.example.com", port=8123, dbname="default",
                db_user="ro", password="pw", sslmode="disable", extra={},
                sql="SELECT c FROM events", allowed_tables=frozenset({"events"}),
            )
            self.assertEqual(mock_ch.call_args.kwargs.get("sslmode"), "disable")

    def test_high3_execute_connector_passes_configured_schemas_and_catalogs(self) -> None:
        from services.connectors import execute_connector_readonly_query
        from services.sql_validation import SQLValidationError

        with patch("services.connectors._databricks_query", return_value=(["x"], [{"x": 1}])):
            df = execute_connector_readonly_query(
                provider="databricks", host="dbc.cloud.databricks.com", port=443, dbname="prod",
                db_user="-", password="tok", sslmode="require",
                extra={"http_path": "/sql/1.0/warehouses/wh1", "schema_name": "analytics"},
                sql="SELECT x FROM prod.analytics.orders", allowed_tables=frozenset({"orders"}),
            )
            self.assertEqual(df.iloc[0]["x"], 1)
            with self.assertRaises(SQLValidationError):
                execute_connector_readonly_query(
                    provider="databricks", host="dbc.cloud.databricks.com", port=443, dbname="prod",
                    db_user="-", password="tok", sslmode="require",
                    extra={"http_path": "/sql/1.0/warehouses/wh1", "schema_name": "analytics"},
                    sql="SELECT x FROM other_cat.analytics.orders", allowed_tables=frozenset({"orders"}),
                )
            with self.assertRaises(SQLValidationError):
                execute_connector_readonly_query(
                    provider="databricks", host="dbc.cloud.databricks.com", port=443, dbname="prod",
                    db_user="-", password="tok", sslmode="require",
                    extra={"http_path": "/sql/1.0/warehouses/wh1", "schema_name": "analytics"},
                    sql="SELECT x FROM prod.other_schema.orders", allowed_tables=frozenset({"orders"}),
                )

    def test_mongo_client_checks_ssrf_for_mongodb_net_hosts(self) -> None:
        import sys
        from unittest.mock import MagicMock
        from services.connectors import _mongo_client
        from services.security import SSRFValidationError

        fake_pymongo = MagicMock()
        with patch.dict(sys.modules, {"pymongo": fake_pymongo}), \
             patch("services.connectors._ssrf_check_host", side_effect=SSRFValidationError("blocked")) as mock_ssrf:
            with self.assertRaises(SSRFValidationError):
                _mongo_client("cluster0.abcde.mongodb.net", 27017, "u", "p")
            mock_ssrf.assert_called_once_with("cluster0.abcde.mongodb.net")
            fake_pymongo.MongoClient.assert_not_called()

    def test_mongodb_rejects_invalid_spec_limit_and_pipeline_stage_types(self) -> None:
        from services.connectors import ConnectorError

        bad_inputs = [
            "{not-json",
            "[]",
            "null",
            "123",
            json.dumps({"collection": "orders", "filter": {}, "limit": "10"}),
            json.dumps({"collection": "orders", "filter": {}, "limit": True}),
            json.dumps({"collection": "orders", "filter": {}, "limit": 1.5}),
            json.dumps({"collection": "orders", "pipeline": ["$match"]}),
            json.dumps({"collection": "orders", "pipeline": [None]}),
            json.dumps({"collection": "orders", "pipeline": [{"$match": {}}, 42]}),
            json.dumps({"collection": "orders", "pipeline": {"$match": {}}}),
            json.dumps({"collection": "orders", "pipeline": "match"}),
            json.dumps({"collection": "orders", "pipeline": 123}),
        ]
        with patch("services.connectors._mongo_client") as mock_client:
            for raw_q in bad_inputs:
                with self.subTest(raw_q=raw_q):
                    with self.assertRaises(ConnectorError):
                        execute_mongodb_readonly(
                            host="1.1.1.1",
                            port=27017,
                            dbname="db",
                            db_user="u",
                            password="p",
                            query_json=raw_q,
                            allowed_collections=frozenset({"orders"}),
                        )
            mock_client.assert_not_called()

    def test_turso_databricks_and_mongo_ipv6_brackets_and_case_insensitive_srv(self) -> None:
        import sys
        from unittest.mock import MagicMock
        from services.connectors import _databricks_query, _mongo_client, _turso_query

        with patch("services.connectors._pinned_http_post_json", return_value={"results": []}) as mock_post:
            _turso_query("libsql://[2001:db8::1]/", "tok", "SELECT 1")
            self.assertEqual(mock_post.call_args[0][0], "https://[2001:db8::1]/v2/pipeline")

        with patch("services.connectors._pinned_http_post_json", return_value={"manifest": {}, "result": {}}) as mock_post:
            _databricks_query("2001:db8::2", "/sql/1.0/warehouses/wh1", "tok", "dev", "default", "SELECT 1")
            self.assertEqual(mock_post.call_args[0][0], "https://[2001:db8::2]/api/2.0/sql/statements")

            _databricks_query("[2001:db8::2]", "/sql/1.0/warehouses/wh1", "tok", "dev", "default", "SELECT 1")
            self.assertEqual(mock_post.call_args[0][0], "https://[2001:db8::2]/api/2.0/sql/statements")

        fake_pymongo = MagicMock()
        with patch.dict(sys.modules, {"pymongo": fake_pymongo}), \
             patch("services.connectors._ssrf_check_host", return_value=["2001:db8::3"]):
            _mongo_client("mongo.example.com", 27017, "u", "p")
            self.assertTrue(fake_pymongo.MongoClient.call_args[0][0].startswith("mongodb://u:p@[2001:db8::3]:27017/"))

            _mongo_client("Cluster0.ABCDE.MongoDB.NET", 27017, "u", "p")
            self.assertTrue(
                fake_pymongo.MongoClient.call_args[0][0].startswith(
                    "mongodb+srv://u:p@Cluster0.ABCDE.MongoDB.NET/"
                )
            )

    def test_mysql_and_mssql_reject_unrecognized_sslmode(self) -> None:
        import sys
        from unittest.mock import MagicMock
        from services.connectors import ConnectorError, _mssql_connect, _mysql_connect

        fake_pymysql = MagicMock()
        fake_pymysql.cursors.Cursor = object
        with patch.dict(sys.modules, {"pymysql": fake_pymysql}), \
             patch("services.connectors._ssrf_check_host", return_value=["93.184.216.34"]):
            for bad_mode in ("disable", "allow", "bogus"):
                with self.subTest(driver="mysql", sslmode=bad_mode):
                    with self.assertRaises(ConnectorError):
                        _mysql_connect("mysql.example.com", 3306, "app", "ro", "pw", bad_mode)
            fake_pymysql.connect.assert_not_called()

        fake_pytds = MagicMock()
        with patch.dict(sys.modules, {"pytds": fake_pytds}), \
             patch("services.connectors._ssrf_check_host", return_value=["93.184.216.34"]):
            for bad_mode in ("disable", "allow", "bogus"):
                with self.subTest(driver="mssql", sslmode=bad_mode):
                    with self.assertRaises(ConnectorError):
                        _mssql_connect("sql.example.com", 1433, "dw", "ro", "pw", bad_mode)
            fake_pytds.connect.assert_not_called()

    def test_pinned_http_post_json_rejects_non_object_json_root(self) -> None:
        from unittest.mock import MagicMock
        from services.connectors import ConnectorError, _pinned_http_post_json

        for body in (b"[]", b'"hello"', b"null", b"42"):
            fake_conn = MagicMock()
            fake_resp = MagicMock()
            fake_resp.status = 200
            fake_resp.read.return_value = body
            fake_conn.getresponse.return_value = fake_resp
            with self.subTest(body=body), \
                 patch("services.connectors._ssrf_check_host", return_value=["93.184.216.34"]), \
                 patch("services.ai_providers._PinnedHTTPSConnection", return_value=fake_conn):
                with self.assertRaisesRegex(ConnectorError, "non-object JSON"):
                    _pinned_http_post_json("https://example.com/q", body=b"{}", headers={})

    def test_turso_error_handles_non_dict_and_missing_error_field(self) -> None:
        from services.connectors import ConnectorError, _turso_query

        with patch("services.connectors._pinned_http_post_json", return_value={"results": [{"type": "error", "error": "boom"}]}):
            with self.assertRaisesRegex(ConnectorError, "boom"):
                _turso_query("libsql://db.turso.io", "tok", "SELECT 1")

        with patch("services.connectors._pinned_http_post_json", return_value={"results": [{"type": "error", "error": None}]}):
            with self.assertRaisesRegex(ConnectorError, "Turso query failed"):
                _turso_query("libsql://db.turso.io", "tok", "SELECT 1")

    def test_cloudflare_d1_handles_non_dict_first_row(self) -> None:
        from services.connectors import _cloudflare_d1_query

        for bad_row in (None, "oops", [1, 2]):
            with self.subTest(bad_row=bad_row), \
                 patch("services.connectors._pinned_http_post_json", return_value={"success": True, "result": [{"results": [bad_row]}]}):
                cols, rows = _cloudflare_d1_query("acct_1", "db_1", "tok", "SELECT 1")
                self.assertEqual(cols, [])
                self.assertEqual(rows, [bad_row])

    def test_clickhouse_does_not_bracket_host_with_port(self) -> None:
        from services.connectors import _clickhouse_query

        with patch("services.connectors._pinned_http_post_json", return_value={"meta": [], "data": []}) as mock_post:
            _clickhouse_query("ch.example.com:8443", 8443, "default", "ro", "pw", "SELECT 1")
            called_url = mock_post.call_args[0][0]
            self.assertNotIn("[ch.example.com:8443]", called_url)
            self.assertTrue(called_url.startswith("https://ch.example.com:8443:"))

    def test_validate_connection_inputs_normalizes_host_and_mongo_atlas_case_insensitive(self) -> None:
        with patch("services.connection_service.validate_remote_host_ssrf", return_value=["93.184.216.34"]) as mock_ssrf:
            res = validate_connection_inputs(
                name="URL Wrapped",
                provider="postgresql",
                host="https://db.example.com/ignored?x=1",
                port=5432,
                dbname="app",
                db_user="ro",
            )
            self.assertEqual(res["host"], "db.example.com")
            mock_ssrf.assert_called_once_with("db.example.com")

            # Empty hostname after URL parsing is rejected.
            with self.assertRaises(ConnectionServiceError):
                validate_connection_inputs(
                    name="Empty URL",
                    provider="mysql",
                    host="https://",
                    port=3306,
                    dbname="app",
                    db_user="ro",
                )

            # Case-insensitive valid .mongodb.net SRV host skips A/AAAA SSRF lookup.
            mock_ssrf.reset_mock()
            mongo_ok = validate_connection_inputs(
                name="Atlas",
                provider="mongodb",
                host="Cluster0.ABCDE.MongoDB.NET",
                port=27017,
                dbname="app",
                db_user="ro",
            )
            self.assertEqual(mongo_ok["host"], "Cluster0.ABCDE.MongoDB.NET")
            mock_ssrf.assert_not_called()

            # URL-wrapped uppercase Atlas host returns normalized hostname.
            mongo_url = validate_connection_inputs(
                name="Atlas URL",
                provider="mongodb",
                host="mongodb+srv://Cluster0.ABCDE.MongoDB.NET/mydb",
                port=27017,
                dbname="app",
                db_user="ro",
            )
            self.assertEqual(mongo_url["host"], "cluster0.abcde.mongodb.net")
            mock_ssrf.assert_not_called()

            # Malformed .mongodb.net hosts are rejected before skipping SSRF.
            for bad_mongo in (".mongodb.net", "bad host.mongodb.net", "evil@cluster0.mongodb.net", "a..b.mongodb.net", "evil.com/x.mongodb.net"):
                with self.subTest(bad_mongo=bad_mongo):
                    with self.assertRaises(ConnectionServiceError):
                        validate_connection_inputs(
                            name="Bad Atlas",
                            provider="mongodb",
                            host=bad_mongo,
                            port=27017,
                            dbname="app",
                            db_user="ro",
                        )
            mock_ssrf.assert_not_called()

    def test_turso_accepts_normalized_bare_hostname(self) -> None:
        from services.connectors import _turso_query

        with patch("services.connectors._pinned_http_post_json", return_value={"results": []}) as mock_post:
            _turso_query("mydb.turso.io", "tok", "SELECT 1")
            self.assertEqual(mock_post.call_args[0][0], "https://mydb.turso.io/v2/pipeline")

    def test_databricks_show_tables_fallback_handles_string_is_temporary_and_preserves_auth_ssrf_errors(self) -> None:
        from services.connectors import ConnectorError, discover_connector_schema
        from services.security import SSRFValidationError

        def _fake_dbx_fallback(_host, _path, _tok, _cat, _sch, sql: str):
            if "information_schema.columns" in sql:
                raise ConnectorError("TABLE_OR_VIEW_NOT_FOUND")
            if sql.startswith("SHOW TABLES"):
                return [], [
                    {"tableName": "orders", "isTemporary": "false"},
                    {"tableName": "tmp_stage", "isTemporary": "true"},
                    {"tableName": "tmp_upper", "isTemporary": "TRUE"},
                    {"tableName": "tmp_bool", "isTemporary": True},
                    {"tableName": "customers", "isTemporary": False},
                ]
            if sql.startswith("DESCRIBE TABLE"):
                return [], [{"col_name": "id", "data_type": "INT"}]
            return [], []

        with patch("services.connectors._databricks_query", side_effect=_fake_dbx_fallback):
            schema = discover_connector_schema(
                provider="databricks",
                host="dbc.cloud.databricks.com",
                dbname="hive_metastore",
                password="tok",
                extra={"http_path": "/sql/1.0/warehouses/wh1", "schema_name": "default"},
            )
        self.assertEqual(sorted(schema.keys()), ["customers", "orders"])

        # SSRFValidationError and auth/SSRF ConnectorError must not be swallowed.
        for err in (
            SSRFValidationError("blocked private ip"),
            ConnectorError("Connector endpoint returned HTTP 401."),
            ConnectorError("Connector endpoint returned HTTP 403."),
            ConnectorError("HTTP redirects are not permitted on connector endpoints."),
            ConnectorError("Connector hostname resolved to no permitted addresses."),
        ):
            with self.subTest(err=err), \
                 patch("services.connectors._databricks_query", side_effect=err) as mock_dbx:
                with self.assertRaises(type(err)):
                    discover_connector_schema(
                        provider="databricks",
                        host="dbc.cloud.databricks.com",
                        dbname="hive_metastore",
                        password="tok",
                        extra={"http_path": "/sql/1.0/warehouses/wh1", "schema_name": "default"},
                    )
                self.assertEqual(mock_dbx.call_count, 1)

    def test_mssql_discover_schema_qualifies_schema_and_excludes_system_schemas(self) -> None:
        from unittest.mock import MagicMock
        from services.connectors import discover_connector_schema

        fake_cur = MagicMock()
        fake_cur.fetchall.return_value = [
            ("dbo", "orders", "id", "int"),
            ("sales", "invoices", "total", "decimal"),
        ]
        fake_conn = MagicMock()
        fake_conn.cursor.return_value = fake_cur
        with patch("services.connectors._mssql_connect", return_value=fake_conn):
            schema = discover_connector_schema(
                provider="mssql",
                host="sql.example.com",
                port=1433,
                dbname="dw",
                db_user="ro",
                password="pw",
            )
        executed_sql = fake_cur.execute.call_args[0][0]
        self.assertIn("SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, DATA_TYPE", executed_sql)
        self.assertIn("TABLE_SCHEMA NOT IN ('sys', 'INFORMATION_SCHEMA')", executed_sql)
        self.assertEqual(
            schema,
            {
                "dbo.orders": [{"column": "id", "type": "int"}],
                "sales.invoices": [{"column": "total", "type": "decimal"}],
            },
        )

    def test_bigquery_query_and_discover_reject_invalid_and_empty_project_ids(self) -> None:
        from services.connectors import ConnectorError, _bigquery_query, discover_connector_schema

        bad_projects = ("../evil", "proj/other", "proj\\other", "", "   ", "@@@")
        with patch("services.connectors._bigquery_access_token") as mock_tok, \
             patch("services.connectors._pinned_http_post_json") as mock_post, \
             patch("services.connectors._bigquery_rest_get") as mock_get:
            for bad_proj in bad_projects:
                with self.subTest(fn="_bigquery_query", bad_proj=bad_proj):
                    with self.assertRaisesRegex(ConnectorError, "Invalid BigQuery project ID"):
                        _bigquery_query(bad_proj, "{}", "SELECT 1")
                with self.subTest(fn="discover_connector_schema", bad_proj=bad_proj):
                    with self.assertRaisesRegex(ConnectorError, "Invalid BigQuery project ID"):
                        discover_connector_schema(provider="bigquery", dbname=bad_proj, password="{}")
            mock_tok.assert_not_called()
            mock_post.assert_not_called()
            mock_get.assert_not_called()

    def test_m14_dedupe_names_avoids_collisions(self) -> None:
        from services.dataset_service import _dedupe_names

        self.assertEqual(_dedupe_names(["a", "a_2", "A"]), ["a", "a_2", "a_3"])
        self.assertEqual(_dedupe_names(["a_2", "a", "A", "a"]), ["a_2", "a", "a_3", "a_4"])
        self.assertEqual(_dedupe_names(["x", "x", "x_2", "X"]), ["x", "x_2", "x_2_2", "x_3"])

    def test_m15_sslmode_prefer_ssrf_unicode_error_and_engine_lock_release(self) -> None:
        from cryptography.fernet import Fernet
        from unittest.mock import MagicMock
        from services.connection_service import (
            ALLOWED_SSLMODES,
            _ENGINE_CACHE,
            _ENGINE_LOCK,
            ConnectionServiceError,
            get_tenant_engine,
            validate_connection_inputs,
        )
        from services.security import SSRFValidationError, encrypt_secret, validate_remote_host_ssrf

        self.assertIn("prefer", ALLOWED_SSLMODES)
        self.assertNotIn("preferred", ALLOWED_SSLMODES)

        with patch("services.connection_service.validate_remote_host_ssrf", return_value=["1.1.1.1"]):
            ok = validate_connection_inputs(
                name="MySQL Prefer",
                provider="mysql",
                host="db.example.com",
                port=3306,
                dbname="app",
                db_user="ro",
                sslmode="prefer",
            )
            self.assertEqual(ok["sslmode"], "prefer")
            with self.assertRaises(ConnectionServiceError):
                validate_connection_inputs(
                    name="PG Prefer",
                    provider="postgresql",
                    host="db.example.com",
                    port=5432,
                    dbname="app",
                    db_user="ro",
                    sslmode="prefer",
                )
            with self.assertRaises(ConnectionServiceError):
                validate_connection_inputs(
                    name="PG Preferred",
                    provider="postgresql",
                    host="db.example.com",
                    port=5432,
                    dbname="app",
                    db_user="ro",
                    sslmode="preferred",
                )

        def _bad_resolver(*_a, **_kw):
            raise UnicodeError("invalid idna label")

        with self.assertRaises(SSRFValidationError):
            validate_remote_host_ssrf("bad.example.com", resolver=_bad_resolver)

        # Ensure _ENGINE_LOCK is NOT held while building the engine.
        fernet_key = Fernet.generate_key().decode("ascii")
        enc_pw = encrypt_secret("pw", encryption_key=fernet_key)
        lock_acquired_inside: list[bool] = []
        fake_engine = MagicMock()

        def _fake_build(**_kw):
            acquired = _ENGINE_LOCK.acquire(blocking=False)
            lock_acquired_inside.append(acquired)
            if acquired:
                _ENGINE_LOCK.release()
            return fake_engine

        with patch("services.connection_service.build_customer_postgres_engine", side_effect=_fake_build):
            try:
                eng = get_tenant_engine(
                    user_id="m15-u1",
                    connection_id="m15-c1",
                    host="db.example.com",
                    port=5432,
                    dbname="app",
                    db_user="ro",
                    encrypted_password=enc_pw,
                    sslmode="require",
                    encryption_key=fernet_key,
                )
                self.assertIs(eng, fake_engine)
                self.assertEqual(lock_acquired_inside, [True])
            finally:
                with _ENGINE_LOCK:
                    for k in [k for k in _ENGINE_CACHE if k[0] == "m15-u1" and k[1] == "m15-c1"]:
                        _ENGINE_CACHE.pop(k, None)

    def test_m15_refresh_audit_failure_empty_selected_tables_and_tenant_scoping(self) -> None:
        from unittest.mock import MagicMock
        from services.connection_service import (
            format_schema_for_prompt,
            get_owned_connection_engine,
            refresh_connection_schema,
        )

        # format_schema_for_prompt must not auto-select tables when selected_tables=[].
        schema = {"orders": [{"column": "id", "type": "int"}], "secrets": [{"column": "k", "type": "text"}]}
        prompt_empty = format_schema_for_prompt(schema, selected_tables=[])
        self.assertNotIn("orders", prompt_empty)
        self.assertNotIn("secrets", prompt_empty)

        # refresh_connection_schema preserves selected_tables=[] and doesn't overwrite last_status='ok' on audit failure.
        row = {
            "id": "conn-m15",
            "user_id": "u-1",
            "tenant_id": "t-1",
            "name": "Conn M15",
            "provider": "postgresql",
            "host": "db.example.com",
            "port": 5432,
            "dbname": "app",
            "db_user": "ro",
            "sslmode": "require",
            "encrypted_password": "enc",
            "selected_tables": [],
            "cached_schema": {},
            "last_status": "untested",
            "last_tested_at": None,
        }
        updates: list[dict] = []

        class _FakeConnTbl:
            def __init__(self) -> None:
                self.op = ""
                self.eq_calls: list[tuple[str, str]] = []

            def select(self, *_a):
                self.op = "select"
                return self

            def update(self, payload: dict):
                self.op = "update"
                updates.append(dict(payload))
                return self

            def eq(self, col: str, val: str):
                self.eq_calls.append((col, val))
                return self

            def limit(self, *_a):
                return self

            def execute(self):
                if self.op == "select":
                    return type("Resp", (), {"data": [dict(row)]})()
                merged = dict(row)
                merged.update(updates[-1])
                return type("Resp", (), {"data": [merged]})()

        fake_tbl = _FakeConnTbl()
        fake_svc = type("Svc", (), {"table": lambda _s, _n: fake_tbl})()

        with patch("services.connection_service.get_tenant_engine", return_value=MagicMock()), \
             patch("services.connection_service.discover_public_schema", return_value=schema), \
             patch("services.connection_service.write_audit_log", side_effect=RuntimeError("audit down")):
            summary = refresh_connection_schema(
                user_id="u-1",
                user_email="u@example.com",
                connection_id="conn-m15",
                tenant_id="t-1",
                service_client_factory=lambda: fake_svc,
            )
        self.assertEqual(summary.last_status, "ok")
        self.assertEqual(summary.selected_tables, [])
        self.assertEqual(len(updates), 1)
        self.assertEqual(updates[0]["last_status"], "ok")
        self.assertEqual(updates[0]["selected_tables"], [])

        # get_owned_connection_engine scopes by tenant_id when passed.
        eng_tbl = _FakeConnTbl()
        eng_svc = type("Svc", (), {"table": lambda _s, _n: eng_tbl})()
        with patch("services.connection_service.get_tenant_engine", return_value=MagicMock()) as mock_gte:
            get_owned_connection_engine(
                user_id="u-1",
                connection_id="conn-m15",
                tenant_id="t-1",
                service_client_factory=lambda: eng_svc,
            )
        self.assertIn(("tenant_id", "t-1"), eng_tbl.eq_calls)
        self.assertEqual(mock_gte.call_args.kwargs["user_id"], "t-1")

    def test_m16_malformed_json_shapes_and_turso_d1_pragma_escaping(self) -> None:
        from services.connectors import (
            ConnectorError,
            _bigquery_query,
            _cloudflare_d1_query,
            _databricks_query,
            _turso_query,
            discover_connector_schema,
        )

        bad_dbx = [
            {"status": "not-a-dict"},
            {"manifest": "not-a-dict"},
            {"manifest": {"schema": "not-a-dict"}},
            {"manifest": {"schema": {"columns": "not-a-list"}}},
            {"result": "not-a-dict"},
            {"result": {"data_array": "not-a-list"}},
            {"result": {"data_array": ["not-a-row-list"]}},
        ]
        for payload in bad_dbx:
            with self.subTest(provider="databricks", payload=payload), \
                 patch("services.connectors._pinned_http_post_json", return_value=payload):
                with self.assertRaises(ConnectorError):
                    _databricks_query("dbc.cloud.databricks.com", "/sql/1.0/warehouses/wh1", "tok", "dev", "def", "SELECT 1")

        bad_turso = [
            {"results": "not-a-list"},
            {"results": ["not-a-dict"]},
            {"results": [{"response": "not-a-dict"}]},
            {"results": [{"response": {"result": "not-a-dict"}}]},
            {"results": [{"response": {"result": {"cols": "not-a-list"}}}]},
            {"results": [{"response": {"result": {"rows": "not-a-list"}}}]},
            {"results": [{"response": {"result": {"rows": ["not-a-row"]}}}]},
        ]
        for payload in bad_turso:
            with self.subTest(provider="turso", payload=payload), \
                 patch("services.connectors._pinned_http_post_json", return_value=payload):
                with self.assertRaises(ConnectorError):
                    _turso_query("libsql://db.turso.io", "tok", "SELECT 1")

        bad_d1 = [
            {"errors": "boom"},
            {"success": True, "result": "not-a-list"},
            {"success": True, "result": [{"results": "not-a-list"}]},
        ]
        for payload in bad_d1:
            with self.subTest(provider="cloudflare_d1", payload=payload), \
                 patch("services.connectors._pinned_http_post_json", return_value=payload):
                with self.assertRaises(ConnectorError):
                    _cloudflare_d1_query("acct", "db", "tok", "SELECT 1")

        bad_bq = [
            {"errors": "boom"},
            {"schema": "not-a-dict"},
            {"schema": {"fields": "not-a-list"}},
            {"rows": "not-a-list"},
            {"rows": ["not-a-dict"]},
            {"rows": [{"f": "not-a-list"}]},
        ]
        with patch("services.connectors._bigquery_access_token", return_value="ya29.tok"):
            for payload in bad_bq:
                with self.subTest(provider="bigquery", payload=payload), \
                     patch("services.connectors._pinned_http_post_json", return_value=payload):
                    with self.assertRaises(ConnectorError):
                        _bigquery_query("proj", "{}", "SELECT 1")

        # Turso & D1 escape '"' as '""' in PRAGMA table_info.
        turso_sqls: list[str] = []

        def _fake_turso(_h, _t, sql: str):
            turso_sqls.append(sql)
            if "sqlite_master" in sql:
                return [], [{"name": 'a"b'}]
            return [], [{"name": "id", "type": "INTEGER"}]

        with patch("services.connectors._turso_query", side_effect=_fake_turso):
            sch = discover_connector_schema(provider="turso", host="libsql://db.turso.io", password="tok")
        self.assertIn('a"b', sch)
        self.assertIn('PRAGMA table_info("a""b")', turso_sqls[1])

        d1_sqls: list[str] = []

        def _fake_d1(_a, _d, _t, sql: str):
            d1_sqls.append(sql)
            if "sqlite_master" in sql:
                return [], [{"name": 'x"y'}]
            return [], [{"name": "id", "type": "INTEGER"}]

        with patch("services.connectors._cloudflare_d1_query", side_effect=_fake_d1):
            sch_d1 = discover_connector_schema(
                provider="cloudflare_d1",
                dbname="db-id",
                password="tok",
                extra={"account_id": "acct-id"},
            )
        self.assertIn('x"y', sch_d1)
        self.assertIn('PRAGMA table_info("x""y")', d1_sqls[1])

    def test_m17_join_23505_uses_existing_role_and_onboarding_checks_is_active(self) -> None:
        from services.tenant_service import complete_pending_tenant_onboarding, join_tenant_with_invite

        tenant = {"id": "t-1", "name": "Acme", "slug": "acme", "is_active": True}
        inv = {"id": "inv-1", "tenant_id": "t-1", "role_id": "r-invite", "invite_code": "CODE1", "used_by": None, "used_at": None}
        invite_role = {"id": "r-invite", "name": "Viewer", "is_admin": False, "can_manage_sources": False, "can_query": True, "can_export": False}
        actual_role = {"id": "r-actual", "name": "Company Admin", "is_admin": True, "can_manage_sources": True, "can_query": True, "can_export": True}

        class _FakeJoinTable:
            def __init__(self, name: str) -> None:
                self.name = name
                self.op = ""
                self.eq_map: dict[str, object] = {}
                self.mem_selects = 0

            def select(self, *_a):
                self.op = "select"
                self.eq_map = {}
                return self

            def insert(self, _p):
                self.op = "insert"
                return self

            def update(self, _p):
                self.op = "update"
                return self

            def eq(self, col: str, val: object):
                self.eq_map[col] = val
                return self

            def is_(self, *_a):
                return self

            def limit(self, *_a):
                return self

            def execute(self):
                if self.name == "tenant_memberships":
                    if self.op == "insert":
                        raise RuntimeError("23505 duplicate key")
                    self.mem_selects += 1
                    if self.mem_selects == 1:
                        return type("Resp", (), {"data": []})()
                    return type("Resp", (), {"data": [{"id": "m-1", "role_id": "r-actual", "is_active": True}]})()
                if self.name == "tenant_roles":
                    rid = self.eq_map.get("id")
                    return type("Resp", (), {"data": [actual_role] if rid == "r-actual" else [invite_role]})()
                if self.name == "tenant_invites":
                    return type("Resp", (), {"data": [inv]})()
                return type("Resp", (), {"data": []})()

        tables = {n: _FakeJoinTable(n) for n in ("tenant_memberships", "tenant_roles", "tenant_invites")}
        fake_client = type("Client", (), {"table": lambda _s, n: tables[n]})()

        with patch("services.tenant_service.create_service_client", return_value=fake_client), \
             patch("services.tenant_service._validate_invite_for_join", return_value=(tenant, inv, invite_role)):
            ctx = join_tenant_with_invite(
                user_id="u-1",
                email="u@example.com",
                company_slug="acme",
                invite_code="CODE1",
            )
        self.assertEqual(ctx.role_id, "r-actual")
        self.assertEqual(ctx.role_name, "Company Admin")
        self.assertTrue(ctx.is_admin)

        # complete_pending_tenant_onboarding returns recovery_required for disabled existing membership.
        pending_row = {
            "user_id": "u-1",
            "mode": "join_company",
            "company_slug": "acme",
            "invite_code": "CODE1",
            "claim_token": None,
            "claim_expires_at": None,
            "expires_at": None,
        }
        deleted_pending: list[bool] = []

        class _FakeOnboardTable:
            def __init__(self, name: str) -> None:
                self.name = name
                self.op = ""

            def select(self, *_a):
                self.op = "select"
                return self

            def update(self, _p):
                self.op = "update"
                return self

            def delete(self):
                self.op = "delete"
                return self

            def eq(self, *_a):
                return self

            def is_(self, *_a):
                return self

            def limit(self, *_a):
                return self

            def execute(self):
                if self.name == "pending_tenant_onboarding":
                    if self.op == "delete":
                        deleted_pending.append(True)
                    return type("Resp", (), {"data": [dict(pending_row)]})()
                if self.name == "tenant_memberships":
                    return type("Resp", (), {"data": [{"id": "m-1", "is_active": False}]})()
                return type("Resp", (), {"data": []})()

        onb_tables = {n: _FakeOnboardTable(n) for n in ("pending_tenant_onboarding", "tenant_memberships")}
        onb_client = type("Client", (), {"table": lambda _s, n: onb_tables[n]})()

        with patch("services.tenant_service.create_service_client", return_value=onb_client), \
             patch("services.tenant_service.get_tenant_by_slug", return_value=tenant):
            res = complete_pending_tenant_onboarding(
                user_id="u-1",
                email="u@example.com",
                email_verified=True,
            )
        self.assertEqual(res["status"], "recovery_required")
        self.assertIn("disabled", res["reason"].lower())
        self.assertTrue(deleted_pending)

    def test_med15_rejects_prefer_sslmode_for_unsupported_providers(self) -> None:
        import sys
        from unittest.mock import MagicMock
        from services.connection_service import build_customer_postgres_engine
        from services.connectors import ConnectorError, _mssql_connect

        # MySQL and MariaDB allow sslmode='prefer'.
        for prov in ("mysql", "mariadb"):
            ok = validate_connection_inputs(
                name=f"OK {prov}",
                provider=prov,
                host="1.1.1.1",
                port=3306,
                dbname="app",
                db_user="reader",
                sslmode="prefer",
            )
            self.assertEqual(ok["sslmode"], "prefer")

        # Providers without 'prefer' in CONNECTOR_CATALOG must reject it.
        for prov in ("postgresql", "supabase", "neon", "mssql", "redshift"):
            with self.subTest(provider=prov):
                with self.assertRaisesRegex(ConnectionServiceError, "prefer"):
                    validate_connection_inputs(
                        name=f"Bad {prov}",
                        provider=prov,
                        host="1.1.1.1",
                        port=5432,
                        dbname="app",
                        db_user="reader",
                        sslmode="prefer",
                    )

        with patch("services.connection_service.validate_remote_host_ssrf", return_value=["1.1.1.1"]):
            with self.assertRaisesRegex(ConnectionServiceError, "Invalid SSL mode"):
                build_customer_postgres_engine(
                    host="db.example.com",
                    port=5432,
                    dbname="app",
                    db_user="ro",
                    password="pw",
                    sslmode="prefer",
                )

        fake_pytds = MagicMock()
        with patch.dict(sys.modules, {"pytds": fake_pytds}), \
             patch("services.connectors._ssrf_check_host", return_value=["93.184.216.34"]):
            for bad_mode in ("prefer", "preferred"):
                with self.assertRaisesRegex(ConnectorError, "Unsupported SSL mode"):
                    _mssql_connect("sql.example.com", 1433, "dw", "ro", "pw", bad_mode)


if __name__ == "__main__":
    unittest.main()
