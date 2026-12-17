from functools import wraps
import hmac
import secrets

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app, jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from config import get_or_create_fernet_key

ENC_PREFIX = "enc::"


def _get_fernet():
    return Fernet(get_or_create_fernet_key())


def hash_password(password):
    """Hash a user password using Werkzeug's default secure algorithm."""
    return generate_password_hash(password)


def verify_password(stored_hash, password):
    """Verify a user password against a Werkzeug hash or legacy plaintext."""
    if not stored_hash or password is None:
        return False
    if isinstance(stored_hash, str) and stored_hash.startswith(("scrypt:", "pbkdf2:")):
        return check_password_hash(stored_hash, password)
    return hmac.compare_digest(stored_hash, password)


def encrypt_secret(plaintext):
    """Encrypt a device credential with Fernet; empty strings stay empty."""
    if plaintext is None or plaintext == "":
        return ""
    if isinstance(plaintext, str) and plaintext.startswith(ENC_PREFIX):
        return plaintext
    token = _get_fernet().encrypt(str(plaintext).encode("utf-8")).decode("utf-8")
    return f"{ENC_PREFIX}{token}"


def decrypt_secret(ciphertext):
    """Decrypt a Fernet-encrypted credential, passing through unprefixed legacy values."""
    if not ciphertext:
        return ""
    if not isinstance(ciphertext, str) or not ciphertext.startswith(ENC_PREFIX):
        return str(ciphertext)
    token = ciphertext[len(ENC_PREFIX) :].encode("utf-8")
    try:
        return _get_fernet().decrypt(token).decode("utf-8")
    except InvalidToken:
        return ""


def generate_csrf_token():
    """Return the per-session CSRF token, creating one if absent."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["_csrf_token"] = token
    return token


def _is_json_or_ajax_request():
    if request.is_json:
        return True
    if request.headers.get("X-CSRF-Token"):
        return True
    accept = request.headers.get("Accept", "")
    return "application/json" in accept and "text/html" not in accept


def validate_csrf_request():
    """Validate CSRF token on state-changing HTTP methods."""
    if not current_app.config.get("CSRF_ENABLED", True):
        return None
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return None

    session_token = session.get("_csrf_token")
    submitted_token = (
        request.form.get("csrf_token")
        or request.headers.get("X-CSRF-Token")
        or (request.get_json(silent=True) or {}).get("csrf_token")
    )

    if not session_token or not submitted_token or not hmac.compare_digest(
        str(session_token), str(submitted_token)
    ):
        if _is_json_or_ajax_request():
            return jsonify({"status": "error", "message": "Invalid or missing CSRF token"}), 403
        return "Forbidden: Invalid or missing CSRF token", 403
    return None


def login_required(view_func):
    """Redirect unauthenticated browser requests to the login page."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("auth.login"))
        return view_func(*args, **kwargs)

    return wrapped


def api_login_required(view_func):
    """Return HTTP 401 JSON for unauthenticated API/AJAX requests."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not session.get("logged_in"):
            return jsonify({"status": "error", "message": "Authentication required"}), 401
        return view_func(*args, **kwargs)

    return wrapped
