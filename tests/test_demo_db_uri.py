import tempfile
import unittest
from pathlib import Path

from sqlalchemy.exc import OperationalError

from services.demo_db import create_public_demo_engine, execute_public_demo_query


class DemoDbUriEncodingTests(unittest.TestCase):
    def test_create_public_demo_engine_handles_hash_percent_and_spaces_read_only(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            special_dir = Path(tmpdir) / "dir #1 %20 demo"
            db_path = special_dir / "public #demo %1.db"
            engine = create_public_demo_engine(db_path)
            try:
                df = execute_public_demo_query(
                    engine,
                    "SELECT name FROM departments ORDER BY id LIMIT 2",
                )
                self.assertEqual(df["name"].tolist(), ["Engineering", "Sales"])

                # Confirm mode=ro + query_only is still enforced despite special URI chars.
                with engine.connect() as conn:
                    with self.assertRaises(OperationalError):
                        conn.exec_driver_sql("DELETE FROM departments WHERE id = 1")
            finally:
                engine.dispose()


if __name__ == "__main__":
    unittest.main()
