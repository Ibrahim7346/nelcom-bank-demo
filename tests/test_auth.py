import importlib
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path


class NelcomAuthTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_nelcom.db"

        os.environ["NELCOM_DB_PATH"] = str(self.db_path)
        import app as nelcom_app
        self.module = nelcom_app
        self.module = importlib.reload(self.module)
        self.module.app.config.update(
            TESTING=True,
            SECRET_KEY="test-only-secret",
        )
        self.client = self.module.app.test_client()

        # The existing app expects a transactions table during init_db().
        with sqlite3.connect(self.db_path) as con:
            con.execute("""
                CREATE TABLE transactions (
                    id TEXT PRIMARY KEY,
                    amount TEXT,
                    description TEXT,
                    created_at TEXT
                )
            """)

        self.module.init_db()

        # Clear the in-memory login limiter between tests.
        with self.module.LOGIN_FAILURE_LOCK:
            self.module.LOGIN_FAILURES.clear()

    def tearDown(self):
        os.environ.pop("NELCOM_DB_PATH", None)
        self.temp_dir.cleanup()

    def test_dashboard_redirects_when_logged_out(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/auth")

    def test_protected_api_rejects_logged_out_user(self):
        response = self.client.get("/api/me")
        self.assertEqual(response.status_code, 401)

    def test_registration_and_login(self):
        response = self.client.post("/api/register", json={
            "email": "tester@example.com",
            "password": "test-password-123",
            "display_name": "Test User",
        })
        self.assertEqual(response.status_code, 201)

        response = self.client.get("/api/me")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["email"], "tester@example.com")
        self.assertEqual(response.json["balance"], "5000.00")

        self.client.post("/api/logout")

        response = self.client.post("/api/login", json={
            "email": "tester@example.com",
            "password": "wrong-password",
        })
        self.assertEqual(response.status_code, 401)

        response = self.client.post("/api/login", json={
            "email": "tester@example.com",
            "password": "test-password-123",
        })
        self.assertEqual(response.status_code, 200)

    def test_duplicate_registration_is_rejected(self):
        data = {
            "email": "duplicate@example.com",
            "password": "test-password-123",
        }
        first = self.client.post("/api/register", json=data)
        self.assertEqual(first.status_code, 201)

        self.client.post("/api/logout")
        second = self.client.post("/api/register", json=data)
        self.assertEqual(second.status_code, 409)

    def test_short_password_is_rejected(self):
        response = self.client.post("/api/register", json={
            "email": "short@example.com",
            "password": "short",
        })
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main(verbosity=2)
