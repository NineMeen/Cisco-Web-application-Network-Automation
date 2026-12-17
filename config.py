import os
from pathlib import Path
from cryptography.fernet import Fernet

BASE_DIR = Path(__file__).resolve().parent
APP_DB_PATH = os.environ.get("APP_DB_PATH", "network_automation.db")
SECRET_KEY_FILE = BASE_DIR / ".instance_secret"
DEVICE_KEY_FILE = BASE_DIR / ".device_key"

SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"


def _load_or_create_key(file_path, generator):
    if file_path.exists():
        content = file_path.read_text(encoding="utf-8").strip()
        if content:
            return content
    new_key = generator()
    file_path.write_text(new_key, encoding="utf-8")
    return new_key


def get_or_create_secret_key():
    """Return FLASK_SECRET_KEY from env or persist a generated key locally."""
    env_key = os.environ.get("FLASK_SECRET_KEY", "").strip()
    if env_key:
        return env_key
    return _load_or_create_key(SECRET_KEY_FILE, lambda: os.urandom(32).hex())


def get_or_create_fernet_key():
    """Return DEVICE_ENCRYPTION_KEY from env or persist a generated Fernet key locally."""
    env_key = os.environ.get("DEVICE_ENCRYPTION_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")
    key_str = _load_or_create_key(DEVICE_KEY_FILE, lambda: Fernet.generate_key().decode("utf-8"))
    return key_str.encode("utf-8")
