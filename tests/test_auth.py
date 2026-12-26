import hashlib
import importlib
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from unittest.mock import patch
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
            CSRF_TRUSTED_ORIGINS=("http://localhost",),
        )
        self.client = self.module.app.test_client()
        self.client.environ_base["HTTP_ORIGIN"] = "http://localhost"

        # Verify initialization works with a completely empty database.
        self.module.init_db()

        # Clear the in-memory login limiter between tests.
        with self.module.LOGIN_FAILURE_LOCK:
            self.module.LOGIN_FAILURES.clear()

        with self.module.PASSWORD_RESET_REQUEST_LOCK:
            self.module.PASSWORD_RESET_REQUESTS.clear()

    def tearDown(self):
        os.environ.pop("NELCOM_DB_PATH", None)
        self.temp_dir.cleanup()

    def test_csrf_rejects_cross_origin_request(self):
        response = self.client.post(
            "/api/password-reset/request",
            json={"email": "unknown@example.com"},
            headers={"Origin": "https://attacker.example"},
        )

        self.assertEqual(response.status_code, 403)
        self.assertIn("origin", response.json["error"].lower())

    def test_csrf_rejects_request_without_origin_or_referer(self):
        response = self.client.post(
            "/api/password-reset/request",
            json={"email": "unknown@example.com"},
            environ_overrides={
                "HTTP_ORIGIN": "",
                "HTTP_REFERER": "",
            },
        )

        self.assertEqual(response.status_code, 403)

    def test_csrf_accepts_same_origin_referer_fallback(self):
        response = self.client.post(
            "/api/password-reset/request",
            json={"email": "unknown@example.com"},
            environ_overrides={
                "HTTP_ORIGIN": "",
                "HTTP_REFERER": "http://localhost/auth",
            },
        )

        self.assertEqual(response.status_code, 200)

    def test_csrf_accepts_referer_with_password_reset_query(self):
        response = self.client.post(
            "/api/password-reset/confirm",
            json={"token": "invalid-test-token", "password": "long-test-password"},
            environ_overrides={
                "HTTP_ORIGIN": "",
                "HTTP_REFERER": (
                    "http://localhost/reset-password?token=example-token"
                ),
            },
        )

        # Origin validation passes; the deliberately invalid token is rejected.
        self.assertEqual(response.status_code, 400)
        self.assertIn("invalid", response.json["error"].lower())

    def test_csrf_rejects_null_origin(self):
        response = self.client.post(
            "/api/password-reset/request",
            json={"email": "unknown@example.com"},
            headers={"Origin": "null"},
        )
        self.assertEqual(response.status_code, 403)

    def test_csrf_rejects_malformed_origin(self):
        response = self.client.post(
            "/api/password-reset/request",
            json={"email": "unknown@example.com"},
            headers={"Origin": "http://localhost/attacker-path"},
        )
        self.assertEqual(response.status_code, 403)

    def test_csrf_rejects_referer_with_fragment(self):
        response = self.client.post(
            "/api/password-reset/request",
            json={"email": "unknown@example.com"},
            environ_overrides={
                "HTTP_ORIGIN": "",
                "HTTP_REFERER": "http://localhost/auth#attacker",
            },
        )
        self.assertEqual(response.status_code, 403)

    def test_csrf_uses_explicit_trusted_origin_allowlist(self):
        with patch.dict(
            self.module.app.config,
            {"CSRF_TRUSTED_ORIGINS": ("https://bank.example",)},
        ):
            accepted = self.client.post(
                "/api/password-reset/request",
                json={"email": "unknown@example.com"},
                headers={"Origin": "https://bank.example"},
            )
            rejected = self.client.post(
                "/api/password-reset/request",
                json={"email": "unknown@example.com"},
                headers={"Origin": "http://localhost"},
            )

        self.assertEqual(accepted.status_code, 200)
        self.assertEqual(rejected.status_code, 403)

    def test_csrf_origin_takes_precedence_over_referer(self):
        response = self.client.post(
            "/api/password-reset/request",
            json={"email": "unknown@example.com"},
            headers={
                "Origin": "https://attacker.example",
                "Referer": "http://localhost/auth",
            },
        )

        self.assertEqual(response.status_code, 403)

    def test_csrf_rejects_scheme_and_port_mismatches(self):
        with patch.dict(
            self.module.app.config,
            {"CSRF_TRUSTED_ORIGINS": ("https://bank.example:8443",)},
        ):
            wrong_scheme = self.client.post(
                "/api/password-reset/request",
                json={"email": "unknown@example.com"},
                headers={"Origin": "http://bank.example:8443"},
            )
            wrong_port = self.client.post(
                "/api/password-reset/request",
                json={"email": "unknown@example.com"},
                headers={"Origin": "https://bank.example:9443"},
            )

        self.assertEqual(wrong_scheme.status_code, 403)
        self.assertEqual(wrong_port.status_code, 403)

    def test_csrf_invalid_trusted_origin_configuration_fails_closed(self):
        with patch.dict(
            self.module.app.config,
            {"CSRF_TRUSTED_ORIGINS": ("not-a-valid-origin",)},
        ):
            response = self.client.post(
                "/api/password-reset/request",
                json={"email": "unknown@example.com"},
                headers={"Origin": "http://localhost"},
            )

        self.assertEqual(response.status_code, 403)

    def test_csrf_does_not_block_safe_get_requests(self):
        response = self.client.get(
            "/api/status",
            headers={"Origin": "https://attacker.example"},
        )

        self.assertEqual(response.status_code, 200)

    def test_csrf_does_not_block_options_requests(self):
        response = self.client.options(
            "/api/login",
            headers={"Origin": "https://attacker.example"},
        )

        self.assertIn(response.status_code, (200, 204))

    def test_fresh_database_creates_required_tables_and_columns(self):
        with sqlite3.connect(self.db_path) as con:
            tables = {
                row[0]
                for row in con.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }

            self.assertTrue({
                "users", "transactions", "beneficiaries", "password_resets"
            }.issubset(tables))

            columns = {
                row[1]
                for row in con.execute("PRAGMA table_info(transactions)")
            }

            self.assertTrue({
                "id", "amount", "bank", "account_last4",
                "status", "created_at", "user_id"
            }.issubset(columns))

            user_columns = {
                row[1]
                for row in con.execute("PRAGMA table_info(users)")
            }
            self.assertIn("session_version", user_columns)

    def test_legacy_transactions_are_preserved_during_migration(self):
        legacy_db = Path(self.temp_dir.name) / "legacy_nelcom.db"

        with sqlite3.connect(legacy_db) as con:
            con.execute("""
                CREATE TABLE transactions (
                    id TEXT PRIMARY KEY,
                    amount TEXT,
                    description TEXT,
                    created_at TEXT
                )
            """)
            con.execute("""
                INSERT INTO transactions (id, amount, description, created_at)
                VALUES (?, ?, ?, ?)
            """, (
                "legacy-transaction-001",
                "250.00",
                "Old demo transaction",
                "2026-01-01T12:00:00+00:00"
            ))

        original_db = self.module.DB
        try:
            self.module.DB = legacy_db
            self.module.init_db()

            with sqlite3.connect(legacy_db) as con:
                row = con.execute("""
                    SELECT id, amount, description, created_at,
                           bank, account_last4, status, user_id
                    FROM transactions
                    WHERE id = ?
                """, ("legacy-transaction-001",)).fetchone()

            self.assertEqual(row[0], "legacy-transaction-001")
            self.assertEqual(row[1], "250.00")
            self.assertEqual(row[2], "Old demo transaction")
            self.assertEqual(row[3], "2026-01-01T12:00:00+00:00")
            self.assertIsNone(row[4])
            self.assertIsNone(row[5])
            self.assertIsNone(row[6])
            self.assertIsNone(row[7])
        finally:
            self.module.DB = original_db

    def test_legacy_users_receive_session_version_during_migration(self):
        legacy_db = Path(self.temp_dir.name) / "legacy_users.db"

        with sqlite3.connect(legacy_db) as con:
            con.execute("""
                CREATE TABLE users (
                    id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    balance TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            con.execute("""
                INSERT INTO users
                    (id, email, password_hash, balance, created_at)
                VALUES (?, ?, ?, ?, ?)
            """, (
                "legacy-user-001",
                "legacy@example.com",
                "legacy-hash",
                "5000.00",
                "2026-01-01T12:00:00+00:00",
            ))

        original_db = self.module.DB
        try:
            self.module.DB = legacy_db
            self.module.init_db()

            with sqlite3.connect(legacy_db) as con:
                row = con.execute("""
                    SELECT id, email, balance, session_version
                    FROM users WHERE id = ?
                """, ("legacy-user-001",)).fetchone()

            self.assertEqual(row, (
                "legacy-user-001",
                "legacy@example.com",
                "5000.00",
                1,
            ))
        finally:
            self.module.DB = original_db

    def test_password_reset_revokes_all_existing_sessions(self):
        password = "original-password-123"
        new_password = "replacement-password-456"

        registered = self.client.post("/api/register", json={
            "email": "sessions@example.com",
            "password": password,
            "display_name": "Session Test",
        })
        self.assertEqual(registered.status_code, 201)

        second_client = self.module.app.test_client()
        second_client.environ_base["HTTP_ORIGIN"] = "http://localhost"
        login = second_client.post("/api/login", json={
            "email": "sessions@example.com",
            "password": password,
        })
        self.assertEqual(login.status_code, 200)

        # Both browser clients should initially have valid sessions.
        self.assertEqual(self.client.get("/api/me").status_code, 200)
        self.assertEqual(second_client.get("/api/me").status_code, 200)

        raw_token = "test-password-reset-token"
        token_hash = hashlib.sha256(
            raw_token.encode("utf-8")
        ).hexdigest()
        now = datetime.now(timezone.utc)

        with sqlite3.connect(self.db_path) as con:
            user_id = con.execute(
                "SELECT id FROM users WHERE email = ?",
                ("sessions@example.com",),
            ).fetchone()[0]

            con.execute("""
                INSERT INTO password_resets
                    (token_hash, user_id, expires_at, used, created_at)
                VALUES (?, ?, ?, 0, ?)
            """, (
                token_hash,
                user_id,
                (now + timedelta(minutes=20)).isoformat(),
                now.isoformat(),
            ))

        reset = self.client.post("/api/password-reset/confirm", json={
            "token": raw_token,
            "password": new_password,
        })
        self.assertEqual(reset.status_code, 200)

        # Both old sessions must now be rejected.
        self.assertEqual(self.client.get("/api/me").status_code, 401)
        self.assertEqual(second_client.get("/api/me").status_code, 401)

        # The new password must allow a fresh login.
        relogin = second_client.post("/api/login", json={
            "email": "sessions@example.com",
            "password": new_password,
        })
        self.assertEqual(relogin.status_code, 200)
        self.assertEqual(second_client.get("/api/me").status_code, 200)

    def test_google_login_rejects_incomplete_configuration(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GOOGLE_REDIRECT_URI", None)

            with patch.object(self.module, "google_client_id", "test-client-id"):
                with patch.object(
                    self.module, "google_client_secret", "test-client-secret"
                ):
                    response = self.client.get("/auth/google")

        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            response.headers["Location"],
            "/auth?error=google_not_configured",
        )

    def test_google_login_rejects_missing_credentials(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ["GOOGLE_REDIRECT_URI"] = (
                "http://localhost/auth/google/callback"
            )

            with patch.object(self.module, "google_client_id", None):
                response = self.client.get("/auth/google")

        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            response.headers["Location"],
            "/auth?error=google_not_configured",
        )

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

    def test_password_reset_requests_are_rate_limited_per_ip(self):
        for _ in range(5):
            response = self.client.post(
                "/api/password-reset/request",
                json={"email": "unknown@example.com"},
            )
            self.assertEqual(response.status_code, 200)

        response = self.client.post(
            "/api/password-reset/request",
            json={"email": "unknown@example.com"},
        )

        self.assertEqual(response.status_code, 429)
        self.assertIn("Too many recovery requests", response.json["error"])

    def test_password_reset_rate_limit_is_isolated_by_ip(self):
        for _ in range(5):
            response = self.client.post(
                "/api/password-reset/request",
                json={"email": "unknown@example.com"},
                environ_base={"REMOTE_ADDR": "192.0.2.10"},
            )
            self.assertEqual(response.status_code, 200)

        blocked = self.client.post(
            "/api/password-reset/request",
            json={"email": "unknown@example.com"},
            environ_base={"REMOTE_ADDR": "192.0.2.10"},
        )
        self.assertEqual(blocked.status_code, 429)

        other_ip = self.client.post(
            "/api/password-reset/request",
            json={"email": "unknown@example.com"},
            environ_base={"REMOTE_ADDR": "192.0.2.11"},
        )
        self.assertEqual(other_ip.status_code, 200)

    def test_password_reset_rate_limit_expires_after_window(self):
        with patch.object(self.module, "PASSWORD_RESET_WINDOW_SECONDS", 0):
            for _ in range(6):
                response = self.client.post(
                    "/api/password-reset/request",
                    json={"email": "unknown@example.com"},
                )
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
