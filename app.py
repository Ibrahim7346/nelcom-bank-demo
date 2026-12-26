from flask import Flask, request, jsonify, session, send_from_directory, redirect
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timezone, timedelta
from decimal import Decimal, InvalidOperation
from functools import wraps
from pathlib import Path
from urllib.parse import urlsplit
from dotenv import load_dotenv
from authlib.integrations.flask_client import OAuth
import os
import hashlib
import secrets
import re
import sqlite3
import uuid
from collections import defaultdict, deque
from threading import Lock
from time import monotonic
from io import BytesIO
from PIL import Image, UnidentifiedImageError

load_dotenv(Path(__file__).resolve().parent / ".env")

app = Flask(__name__)
app.config["PASSWORD_RESET_DEV_LINKS"] = (os.environ.get("NELCOM_DEV_PASSWORD_RESET") == "1")
DB = Path(os.environ.get("NELCOM_DB_PATH", Path(__file__).resolve().parent / "nelcom_demo.db"))

# Set a stable secret in the environment before deploying anywhere.
app.secret_key = os.environ.get("NELCOM_SECRET_KEY") or os.urandom(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("NELCOM_HTTPS") == "1",
    PERMANENT_SESSION_LIFETIME=3600,
    CSRF_TRUSTED_ORIGINS=tuple(
        origin.strip()
        for origin in os.environ.get("NELCOM_TRUSTED_ORIGINS", "").split(",")
        if origin.strip()
    ),
)


def _parse_request_origin(value, allow_path=False):
    """Return a normalized HTTP(S) origin, or None for invalid input."""
    try:
        parsed = urlsplit(value)

        if parsed.scheme.lower() not in {"http", "https"}:
            return None

        if not parsed.hostname or parsed.username or parsed.password:
            return None

        if parsed.fragment:
            return None

        if not allow_path and (
            parsed.path not in {"", "/"} or parsed.query
        ):
            return None

        scheme = parsed.scheme.lower()
        hostname = parsed.hostname.rstrip(".").lower()
        port = parsed.port

        if port is None:
            port = 443 if scheme == "https" else 80

        return scheme, hostname, port

    except (TypeError, ValueError):
        return None


@app.before_request
def validate_request_origin():
    # Safe methods, including OAuth callbacks and automatic OPTIONS, are exempt.
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return None

    origin = request.headers.get("Origin")
    referer = request.headers.get("Referer")

    if origin:
        candidate = _parse_request_origin(origin)
    elif referer:
        candidate = _parse_request_origin(referer, allow_path=True)
    else:
        candidate = None

    if candidate is None:
        return jsonify({
            "error": "Request origin could not be verified."
        }), 403

    configured_origins = app.config.get("CSRF_TRUSTED_ORIGINS", ())

    if configured_origins:
        trusted_origins = {
            parsed
            for value in configured_origins
            if (parsed := _parse_request_origin(value)) is not None
        }
    else:
        # Local-development fallback. Set NELCOM_TRUSTED_ORIGINS in deployments.
        trusted_origins = {
            _parse_request_origin(request.host_url, allow_path=True)
        }

    if candidate not in trusted_origins:
        return jsonify({
            "error": "Request origin could not be verified."
        }), 403

    return None


oauth = OAuth(app)

google_client_id = os.environ.get("GOOGLE_CLIENT_ID")
google_client_secret = os.environ.get("GOOGLE_CLIENT_SECRET")

if google_client_id and google_client_secret:
    oauth.register(
        name="google",
        client_id=google_client_id,
        client_secret=google_client_secret,
        server_metadata_url=(
            "https://accounts.google.com/.well-known/openid-configuration"
        ),
        client_kwargs={"scope": "openid email profile"},
    )


STARTING_BALANCE = Decimal("5000.00")

AVATAR_DIR = Path(__file__).resolve().parent / "uploads" / "avatars"
MAX_AVATAR_SIZE = 3 * 1024 * 1024
ALLOWED_AVATAR_FORMATS = {"JPEG": "jpg", "PNG": "png", "WEBP": "webp"}


def connect_db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    with connect_db() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                balance TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        # Add profile fields safely to existing or fresh databases.
        user_columns = {
            row["name"] for row in con.execute("PRAGMA table_info(users)")
        }
        if "display_name" not in user_columns:
            con.execute("ALTER TABLE users ADD COLUMN display_name TEXT")
        if "avatar_filename" not in user_columns:
            con.execute("ALTER TABLE users ADD COLUMN avatar_filename TEXT")
        if "session_version" not in user_columns:
            con.execute(
                "ALTER TABLE users ADD COLUMN session_version "
                "INTEGER NOT NULL DEFAULT 1"
            )

        # Create the transactions table for fresh installations.
        con.execute("""
            CREATE TABLE IF NOT EXISTS transactions (
                id TEXT PRIMARY KEY,
                amount TEXT NOT NULL,
                bank TEXT,
                account_last4 TEXT,
                status TEXT,
                created_at TEXT NOT NULL,
                user_id TEXT,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)

        # Safely add fields missing from older transaction databases.
        transaction_columns = {
            row["name"]
            for row in con.execute("PRAGMA table_info(transactions)")
        }

        transaction_migrations = {
            "amount": "TEXT",
            "bank": "TEXT",
            "account_last4": "TEXT",
            "status": "TEXT",
            "created_at": "TEXT",
            "user_id": "TEXT",
        }

        for column, column_type in transaction_migrations.items():
            if column not in transaction_columns:
                con.execute(
                    f"ALTER TABLE transactions ADD COLUMN {column} {column_type}"
                )

        # Store fictional beneficiaries separately for each demo user.
        con.execute("""
            CREATE TABLE IF NOT EXISTS beneficiaries (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                name TEXT NOT NULL,
                bank TEXT NOT NULL,
                account_number TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)

        # Password recovery tokens are stored as hashes.
        con.execute("""
            CREATE TABLE IF NOT EXISTS password_resets (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)


def current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None

    with connect_db() as con:
        user = con.execute(
            "SELECT id, email, balance, display_name, avatar_filename, "
            "session_version FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()

    if (
        user is None
        or session.get("session_version") != user["session_version"]
    ):
        session.clear()
        return None

    return user


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if current_user() is None:
            return jsonify({"error": "Please log in first."}), 401
        return fn(*args, **kwargs)
    return wrapper


@app.get("/auth")
def auth_page():
    return send_from_directory(".", "auth.html")


PASSWORD_RESET_MAX_REQUESTS = 5
PASSWORD_RESET_WINDOW_SECONDS = 900
PASSWORD_RESET_REQUESTS = defaultdict(deque)
PASSWORD_RESET_REQUEST_LOCK = Lock()


@app.post("/api/password-reset/request")
def request_password_reset():
    client_ip = request.remote_addr or "unknown"
    now = monotonic()

    with PASSWORD_RESET_REQUEST_LOCK:
        attempts = PASSWORD_RESET_REQUESTS[client_ip]

        while attempts and now - attempts[0] >= PASSWORD_RESET_WINDOW_SECONDS:
            attempts.popleft()

        if len(attempts) >= PASSWORD_RESET_MAX_REQUESTS:
            return jsonify({
                "error": "Too many recovery requests. Try again later."
            }), 429

        attempts.append(now)

    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    generic_message = (
        "If a password-based account matches that email, "
        "a recovery link will be available in the local server terminal."
    )

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(email) > 254:
        return jsonify({"message": generic_message})

    with connect_db() as con:
        user = con.execute(
            "SELECT id, password_hash FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        # Google-only accounts should use Google's recovery process.
        if user is None or not user["password_hash"]:
            return jsonify({"message": generic_message})

        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(
            raw_token.encode("utf-8")
        ).hexdigest()
        now = datetime.now(timezone.utc)
        expires_at = (now + timedelta(minutes=20)).isoformat()

        con.execute("""
            UPDATE password_resets
            SET used = 1
            WHERE user_id = ? AND used = 0
        """, (user["id"],))

        con.execute("""
            INSERT INTO password_resets
                (token_hash, user_id, expires_at, used, created_at)
            VALUES (?, ?, ?, 0, ?)
        """, (
            token_hash, user["id"], expires_at, now.isoformat()
        ))

    if app.config.get("PASSWORD_RESET_DEV_LINKS"):
        app.logger.warning(
            "LOCAL DEVELOPMENT PASSWORD RESET LINK: "
            "http://127.0.0.1:5000/reset-password?token=%s",
            raw_token
        )

    return jsonify({"message": generic_message})


@app.get("/reset-password")
def reset_password_page():
    return send_from_directory(".", "reset_password.html")


@app.post("/api/password-reset/confirm")
def confirm_password_reset():
    data = request.get_json(silent=True) or {}
    token = data.get("token", "")
    password = data.get("password", "")

    if not isinstance(token, str) or not token:
        return jsonify({"error": "The reset link is invalid or has expired."}), 400

    if not isinstance(password, str) or not 12 <= len(password) <= 128:
        return jsonify({
            "error": "Use a password between 12 and 128 characters."
        }), 400

    token_hash = hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()
    now = datetime.now(timezone.utc)

    with connect_db() as con:
        # BEGIN IMMEDIATE prevents two simultaneous requests consuming
        # the same single-use token.
        con.execute("BEGIN IMMEDIATE")
        reset = con.execute("""
            SELECT token_hash, user_id, expires_at, used
            FROM password_resets
            WHERE token_hash = ?
        """, (token_hash,)).fetchone()

        if reset is None or reset["used"]:
            return jsonify({
                "error": "This reset link is invalid or has expired. Request a new one."
            }), 400

        try:
            expires_at = datetime.fromisoformat(reset["expires_at"])
        except ValueError:
            return jsonify({"error": "This reset link is invalid. Request a new one."}), 400

        if expires_at <= now:
            con.execute(
                "UPDATE password_resets SET used = 1 WHERE token_hash = ?",
                (token_hash,)
            )
            return jsonify({
                "error": "This reset link has expired. Request a new one."
            }), 400

        new_hash = generate_password_hash(password)
        con.execute(
            "UPDATE users SET password_hash = ?, "
            "session_version = session_version + 1 WHERE id = ?",
            (new_hash, reset["user_id"])
        )
        con.execute(
            "UPDATE password_resets SET used = 1 WHERE token_hash = ?",
            (token_hash,)
        )

    return jsonify({
        "message": "Password updated. Return to NELCOM and sign in with your new password."
    })




@app.get("/auth/google")
def google_login():
    redirect_uri = os.environ.get("GOOGLE_REDIRECT_URI")

    if not google_client_id or not google_client_secret or not redirect_uri:
        return redirect("/auth?error=google_not_configured")

    return oauth.google.authorize_redirect(
        redirect_uri,
        prompt="select_account",
    )


@app.get("/auth/google/callback")
def google_callback():
    try:
        token = oauth.google.authorize_access_token()
        userinfo = token.get("userinfo") or {}
    except Exception:
        app.logger.exception("Google OAuth callback failed")
        return redirect("/auth?error=google_signin_failed")

    email = str(userinfo.get("email") or "").strip().lower()
    verified_claim = userinfo.get("email_verified")
    email_verified = verified_claim is True
    display_name = str(userinfo.get("name") or "").strip()[:60]

    app.logger.info(
        "Google userinfo diagnostic: email_present=%s, "
        "email_verified_type=%s, email_verified_value=%r, "
        "userinfo_keys=%s",
        bool(email),
        type(verified_claim).__name__,
        verified_claim,
        sorted(userinfo.keys()),
    )

    if (
        not email_verified
        or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)
        or len(email) > 254
    ):
        return redirect("/auth?error=google_email_unverified")

    with connect_db() as con:
        user = con.execute(
            "SELECT id FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        if user is not None:
            # Never link a Google identity to an existing password account
            # based only on a matching email address.
            return redirect("/auth?error=account_exists")

        user_id = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc).isoformat()
        random_password_hash = generate_password_hash(
            secrets.token_urlsafe(48)
        )

        try:
            con.execute(
                """
                INSERT INTO users
                    (id, email, password_hash, balance, created_at, display_name)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    email,
                    random_password_hash,
                    str(STARTING_BALANCE),
                    created_at,
                    display_name or email.split("@")[0][:60] or "Demo User",
                ),
            )
        except sqlite3.IntegrityError:
            # Handles a simultaneous registration using the same email.
            return redirect("/auth?error=account_exists")

    session.clear()
    session["user_id"] = user_id
    session["session_version"] = 1
    session.permanent = True
    return redirect("/")


@app.get("/")
def home():
    if current_user() is None:
        return redirect("/auth")
    return send_from_directory(".", "index.html")


@app.get("/api/status")
def status():
    return jsonify({
        "application": "NELCOM Bank",
        "mode": "DEMO",
        "real_transfers_enabled": False
    })


@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")
    display_name = str(data.get("display_name", "")).strip()
    if not display_name:
        display_name = email.split("@")[0][:60] or "Demo User"
    if len(display_name) > 60:
        return jsonify({"error": "Display name must be 60 characters or fewer."}), 400

    if not isinstance(password, str):
        return jsonify({"error": "Password must be text."}), 400

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(email) > 254:
        return jsonify({"error": "Enter a valid email address."}), 400

    if len(password) < 12 or len(password) > 128:
        return jsonify({
            "error": "Use a password between 12 and 128 characters."
        }), 400

    user_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    password_hash = generate_password_hash(password)

    try:
        with connect_db() as con:
            con.execute("""
                INSERT INTO users
                    (id, email, password_hash, balance, created_at, display_name)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                user_id, email, password_hash,
                str(STARTING_BALANCE), created_at, display_name
            ))
    except sqlite3.IntegrityError:
        return jsonify({"error": "An account with that email already exists."}), 409

    session.clear()
    session["user_id"] = user_id
    session["session_version"] = 1
    session.permanent = True

    return jsonify({
        "message": "Demo account created. Your starting demo balance is ₦5,000.",
        "user": {"id": user_id, "email": email, "display_name": display_name, "balance": str(STARTING_BALANCE)}
    }), 201

@app.get("/api/beneficiaries/<beneficiary_id>/details")
@login_required
def get_beneficiary_details(beneficiary_id):
    user = current_user()

    with connect_db() as con:
        row = con.execute("""
            SELECT id, name, bank, account_number
            FROM beneficiaries
            WHERE id = ? AND user_id = ?
        """, (beneficiary_id, user["id"])).fetchone()

    if row is None:
        return jsonify({"error": "Beneficiary not found."}), 404

    return jsonify({
        "id": row["id"],
        "name": row["name"],
        "bank": row["bank"],
        "account": row["account_number"]
    })



LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 600
LOGIN_FAILURES = defaultdict(deque)
LOGIN_FAILURE_LOCK = Lock()


@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")

    if not isinstance(password, str):
        return jsonify({"error": "Invalid email or password."}), 401

    client_ip = request.remote_addr or "unknown"
    now = monotonic()

    with LOGIN_FAILURE_LOCK:
        attempts = LOGIN_FAILURES[client_ip]
        while attempts and now - attempts[0] >= LOGIN_WINDOW_SECONDS:
            attempts.popleft()

        if len(attempts) >= LOGIN_MAX_FAILURES:
            return jsonify({
                "error": "Too many failed login attempts. Try again later."
            }), 429

    with connect_db() as con:
        user = con.execute(
            "SELECT id, email, password_hash, session_version "
            "FROM users WHERE email = ?",
            (email,)
        ).fetchone()

    if user is None or not check_password_hash(user["password_hash"], password):
        with LOGIN_FAILURE_LOCK:
            attempts = LOGIN_FAILURES[client_ip]
            now = monotonic()

            while attempts and now - attempts[0] >= LOGIN_WINDOW_SECONDS:
                attempts.popleft()

            attempts.append(now)

        return jsonify({"error": "Invalid email or password."}), 401

    with LOGIN_FAILURE_LOCK:
        LOGIN_FAILURES.pop(client_ip, None)

    session.clear()
    session["user_id"] = user["id"]
    session["session_version"] = user["session_version"]
    session.permanent = True

    return jsonify({"message": "Logged in successfully."})


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify({"message": "Logged out."})


@app.get("/api/me")
@login_required
def me():
    user = current_user()
    display_name = user["display_name"] or user["email"].split("@")[0]
    return jsonify({
        "id": user["id"],
        "email": user["email"],
        "display_name": display_name,
        "avatar_filename": user["avatar_filename"],
        "balance": user["balance"],
        "mode": "DEMO"
    })


@app.patch("/api/profile")
@login_required
def update_profile():
    data = request.get_json(silent=True) or {}
    display_name = data.get("display_name", "")

    if not isinstance(display_name, str):
        return jsonify({"error": "Display name must be text."}), 400

    display_name = display_name.strip()
    if not display_name or len(display_name) > 60:
        return jsonify({
            "error": "Display name must contain between 1 and 60 characters."
        }), 400

    user_id = session.get("user_id")
    with connect_db() as con:
        con.execute(
            "UPDATE users SET display_name = ? WHERE id = ?",
            (display_name, user_id)
        )

    return jsonify({
        "message": "Profile updated successfully.",
        "display_name": display_name
    })



@app.post("/api/profile/avatar")
@login_required
def upload_profile_avatar():
    upload = request.files.get("avatar")
    if upload is None or not upload.filename:
        return jsonify({"error": "Choose an image to upload."}), 400

    raw = upload.stream.read(MAX_AVATAR_SIZE + 1)
    if not raw:
        return jsonify({"error": "The uploaded file is empty."}), 400
    if len(raw) > MAX_AVATAR_SIZE:
        return jsonify({"error": "Image must be 3 MB or smaller."}), 413

    try:
        with Image.open(BytesIO(raw)) as image:
            image_format = image.format
            if image_format not in ALLOWED_AVATAR_FORMATS:
                return jsonify({"error": "Use a JPEG, PNG, or WebP image."}), 400
            image.verify()

        with Image.open(BytesIO(raw)) as image:
            image.load()
            if image.width > 3000 or image.height > 3000:
                return jsonify({"error": "Image dimensions must not exceed 3000 × 3000."}), 400

            extension = ALLOWED_AVATAR_FORMATS[image_format]
            output = BytesIO()

            if image_format == "JPEG":
                image.convert("RGB").save(output, format="JPEG", quality=88, optimize=True)
            elif image_format == "PNG":
                if image.mode not in ("RGB", "RGBA"):
                    image = image.convert("RGBA" if "A" in image.getbands() else "RGB")
                image.save(output, format="PNG", optimize=True)
            else:
                if image.mode not in ("RGB", "RGBA"):
                    image = image.convert("RGBA" if "A" in image.getbands() else "RGB")
                image.save(output, format="WEBP", quality=88, method=4)

            processed = output.getvalue()

    except (UnidentifiedImageError, OSError, ValueError):
        return jsonify({"error": "That file is not a valid supported image."}), 400

    AVATAR_DIR.mkdir(parents=True, exist_ok=True)
    user_id = session["user_id"]
    filename = f"{uuid.uuid4().hex}.{extension}"
    destination = AVATAR_DIR / filename

    with connect_db() as con:
        row = con.execute(
            "SELECT avatar_filename FROM users WHERE id = ?", (user_id,)
        ).fetchone()

        if row is None:
            return jsonify({"error": "Account not found."}), 404

        old_filename = row["avatar_filename"]
        destination.write_bytes(processed)
        con.execute(
            "UPDATE users SET avatar_filename = ? WHERE id = ?",
            (filename, user_id)
        )

    if old_filename and old_filename != filename:
        old_path = AVATAR_DIR / Path(old_filename).name
        try:
            old_path.unlink(missing_ok=True)
        except OSError:
            app.logger.warning("Could not remove previous avatar file.")

    return jsonify({
        "message": "Profile picture updated successfully.",
        "avatar_filename": filename,
        "avatar_url": f"/api/profile/avatar/{filename}"
    })


@app.delete("/api/profile/avatar")
@login_required
def remove_profile_avatar():
    user_id = session["user_id"]

    with connect_db() as con:
        row = con.execute(
            "SELECT avatar_filename FROM users WHERE id = ?", (user_id,)
        ).fetchone()

        if row is None:
            return jsonify({"error": "Account not found."}), 404

        old_filename = row["avatar_filename"]
        con.execute(
            "UPDATE users SET avatar_filename = NULL WHERE id = ?",
            (user_id,)
        )

    if old_filename:
        old_path = AVATAR_DIR / Path(old_filename).name
        try:
            old_path.unlink(missing_ok=True)
        except OSError:
            app.logger.warning("Could not remove previous avatar file.")

    return jsonify({"message": "Profile picture removed."})


@app.get("/api/profile/avatar/<filename>")
@login_required
def get_profile_avatar(filename):
    user = current_user()

    if not user or not user["avatar_filename"]:
        return jsonify({"error": "No profile picture found."}), 404

    if filename != user["avatar_filename"] or Path(filename).name != filename:
        return jsonify({"error": "Profile picture not found."}), 404

    response = send_from_directory(
        str(AVATAR_DIR), filename, conditional=True, max_age=0
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "private, no-store"
    return response


@app.get("/api/transactions")
@login_required
def transactions():
    user = current_user()

    with connect_db() as con:
        rows = con.execute("""
            SELECT id, amount, bank, account_last4, status, created_at
            FROM transactions
            WHERE user_id = ?
            ORDER BY created_at DESC
            LIMIT 100
        """, (user["id"],)).fetchall()

    return jsonify([dict(row) for row in rows])


@app.get("/api/beneficiaries")
@login_required
def list_beneficiaries():
    user = current_user()

    with connect_db() as con:
        rows = con.execute("""
            SELECT id, name, bank, account_number, created_at
            FROM beneficiaries
            WHERE user_id = ?
            ORDER BY created_at DESC
        """, (user["id"],)).fetchall()

    return jsonify([
        {
            "id": row["id"],
            "name": row["name"],
            "bank": row["bank"],
            "account_last4": row["account_number"][-4:],
            "created_at": row["created_at"]
        }
        for row in rows
    ])


@app.post("/api/beneficiaries")
@login_required
def add_beneficiary():
    data = request.get_json(silent=True) or {}

    name = str(data.get("name", "")).strip()
    bank = str(data.get("bank", "")).strip()
    account = str(data.get("account", "")).strip()

    if not name or len(name) > 100:
        return jsonify({"error": "Enter a name of 1–100 characters."}), 400

    if not bank or len(bank) > 60:
        return jsonify({"error": "Choose a valid bank."}), 400

    if not account.isdigit() or len(account) != 10:
        return jsonify({"error": "Use a 10-digit fictional demo account number."}), 400

    user = current_user()
    beneficiary = {
        "id": str(uuid.uuid4()),
        "name": name,
        "bank": bank,
        "account_last4": account[-4:],
        "created_at": datetime.now(timezone.utc).isoformat()
    }

    with connect_db() as con:
        con.execute("""
            INSERT INTO beneficiaries
            (id, user_id, name, bank, account_number, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            beneficiary["id"], user["id"], name, bank, account,
            beneficiary["created_at"]
        ))

    return jsonify({
        "message": "Demo beneficiary saved. No real account was checked.",
        "beneficiary": beneficiary
    }), 201


@app.delete("/api/beneficiaries/<beneficiary_id>")
@login_required
def delete_beneficiary(beneficiary_id):
    user = current_user()

    with connect_db() as con:
        cursor = con.execute("""
            DELETE FROM beneficiaries
            WHERE id = ? AND user_id = ?
        """, (beneficiary_id, user["id"]))

    if cursor.rowcount == 0:
        return jsonify({"error": "Beneficiary not found."}), 404

    return jsonify({"message": "Demo beneficiary removed."})


@app.post("/api/simulate-transfer")
@login_required
def simulate_transfer():
    data = request.get_json(silent=True) or {}

    try:
        amount = Decimal(str(data.get("amount", "")))
    except (InvalidOperation, ValueError):
        return jsonify({"error": "Enter a valid amount."}), 400

    if not amount.is_finite() or amount <= 0:
        return jsonify({"error": "Amount must be positive."}), 400

    if amount > Decimal("5000.00"):
        return jsonify({"error": "Amount exceeds the demo limit."}), 400

    if amount != amount.quantize(Decimal("0.01")):
        return jsonify({"error": "Use no more than two decimal places."}), 400

    amount = amount.quantize(Decimal("0.01"))

    bank = str(data.get("bank", "")).strip()
    account = str(data.get("account", "")).strip()

    if not bank or len(bank) > 60:
        return jsonify({"error": "Choose a valid bank."}), 400

    if not account.isdigit() or len(account) != 10:
        return jsonify({"error": "Use a 10-digit demo account number."}), 400

    user = current_user()
    transaction = {
        "id": str(uuid.uuid4()),
        "amount": format(amount, ".2f"),
        "bank": bank,
        "account_last4": account[-4:],
        "status": "SIMULATED_NOT_SENT",
        "created_at": datetime.now(timezone.utc).isoformat()
    }

    with connect_db() as con:
        # Lock the SQLite write transaction before checking the balance.
        con.execute("BEGIN IMMEDIATE")

        account_row = con.execute(
            "SELECT balance FROM users WHERE id = ?",
            (user["id"],)
        ).fetchone()

        if account_row is None:
            return jsonify({"error": "Demo account not found."}), 404

        try:
            current_balance = Decimal(account_row["balance"])
        except (InvalidOperation, ValueError):
            return jsonify({"error": "Could not read the demo balance."}), 500

        if amount > current_balance:
            return jsonify({
                "error": "Insufficient demo balance. Your balance has not changed."
            }), 400

        new_balance = current_balance - amount

        con.execute(
            "UPDATE users SET balance = ? WHERE id = ?",
            (format(new_balance, ".2f"), user["id"])
        )

        con.execute("""
            INSERT INTO transactions
            (id, amount, bank, account_last4, status, created_at, user_id)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            transaction["id"], transaction["amount"], transaction["bank"],
            transaction["account_last4"], transaction["status"],
            transaction["created_at"], user["id"]
        ))

    return jsonify({
        "message": "Demo transfer recorded and demo balance updated. No real money was sent.",
        "transaction": transaction,
        "demo_balance": format(new_balance, ".2f")
    }), 201


@app.post("/api/replenish-demo-balance")
@login_required
def replenish_demo_balance():
    user = current_user()

    with connect_db() as con:
        result = con.execute(
            "UPDATE users SET balance = ? WHERE id = ?",
            (str(STARTING_BALANCE), user["id"])
        )
        if result.rowcount != 1:
            return jsonify({"error": "Demo account not found."}), 404

    return jsonify({
        "message": "Test balance restored to ₦5,000.00. Transaction history was preserved; no real money was added.",
        "balance": str(STARTING_BALANCE)
    })


@app.post("/api/reset-demo")
@login_required
def reset_demo():
    user = current_user()

    with connect_db() as con:
        con.execute(
            "DELETE FROM transactions WHERE user_id = ?",
            (user["id"],)
        )

    return jsonify({
        "message": "Your demo transaction history was cleared. No money was moved."
    })


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
