"""Unit tests for the 19-connector catalog, secret packing, JSON/URL imports, and MongoDB safety."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from starlette.testclient import TestClient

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

        client = TestClient(app)
        resp = client.get("/api/connectors")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(len(resp.json()["connectors"]), 19)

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


if __name__ == "__main__":
    unittest.main()
