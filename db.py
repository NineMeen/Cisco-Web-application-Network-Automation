from contextlib import contextmanager
import datetime
import sqlite3

from config import APP_DB_PATH
from security import decrypt_secret, encrypt_secret, hash_password, verify_password

DB_PATH = APP_DB_PATH

VALID_DEVICE_CATEGORIES = frozenset({"router_device", "sl2_device", "sl3_device"})


def get_device_category(category):
    """Return validated device category string, or None if invalid."""
    if category in VALID_DEVICE_CATEGORIES:
        return category
    return None


@contextmanager
def get_db():
    """Yield a SQLite connection configured with sqlite3.Row and ensure it closes."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def _utc_or_local_iso_now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def init_db():
    """Create unified users, logs, and devices tables and seed default admin user."""
    now = _utc_or_local_iso_now()
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event TEXT NOT NULL,
                username TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_logs_created_at ON logs (created_at DESC, id DESC)"
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT NOT NULL CHECK(category IN ('router_device', 'sl2_device', 'sl3_device')),
                device_type TEXT NOT NULL DEFAULT 'cisco_ios',
                hostname TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                username TEXT NOT NULL,
                password TEXT NOT NULL,
                secret_password TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                UNIQUE(category, hostname, ip_address, username)
            )
            """
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_devices_category ON devices (category, id)"
        )
        cursor.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
            ("admin", hash_password("admin"), now),
        )
        conn.commit()


def init_all_dbs():
    """Compatibility wrapper that initializes the unified database."""
    init_db()


def authenticate_user(username, password):
    """Verify username/password and upgrade legacy plaintext passwords to secure hashes."""
    if not username or password is None:
        return False

    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT password_hash FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        if not row:
            return False

        stored_hash = row["password_hash"]
        if not verify_password(stored_hash, password):
            return False

        if not stored_hash.startswith(("scrypt:", "pbkdf2:")):
            cursor.execute(
                "UPDATE users SET password_hash = ? WHERE username = ?",
                (hash_password(password), username),
            )
            conn.commit()
        return True


def log_event(event, username):
    """Insert an audit log entry with an ISO-8601 timestamp."""
    actor = username or "system"
    created_at = _utc_or_local_iso_now()
    with get_db() as conn:
        conn.execute(
            "INSERT INTO logs (event, username, created_at) VALUES (?, ?, ?)",
            (event, actor, created_at),
        )
        conn.commit()


def list_logs_paginated(page, per_page=20):
    """Return (logs_list, total_pages) sorted newest-first."""
    page = max(1, int(page))
    offset = (page - 1) * per_page

    with get_db() as conn:
        total_logs = conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
        rows = conn.execute(
            """
            SELECT event, username, created_at
            FROM logs
            ORDER BY created_at DESC, id DESC
            LIMIT ? OFFSET ?
            """,
            (per_page, offset),
        ).fetchall()

    logs = [
        {
            "row_num": index,
            "event": row["event"],
            "username": row["username"],
            "created_at": row["created_at"],
        }
        for index, row in enumerate(rows, start=offset + 1)
    ]
    total_pages = (total_logs + per_page - 1) // per_page
    return logs, total_pages


def count_devices_by_category():
    """Return device counts keyed by category for the dashboard."""
    counts = {category: 0 for category in VALID_DEVICE_CATEGORIES}
    with get_db() as conn:
        rows = conn.execute(
            "SELECT category, COUNT(*) AS total FROM devices GROUP BY category"
        ).fetchall()
    for row in rows:
        if row["category"] in counts:
            counts[row["category"]] = row["total"]
    return counts


def list_devices_paginated(category, page, per_page=10):
    """Return (device_dicts, total_pages) without exposing passwords."""
    valid_cat = get_device_category(category)
    if not valid_cat:
        return [], 0

    page = max(1, int(page))
    offset = (page - 1) * per_page

    with get_db() as conn:
        total = conn.execute(
            "SELECT COUNT(*) FROM devices WHERE category = ?",
            (valid_cat,),
        ).fetchone()[0]
        rows = conn.execute(
            """
            SELECT id, category, device_type, hostname, ip_address, username, created_at
            FROM devices
            WHERE category = ?
            ORDER BY id ASC
            LIMIT ? OFFSET ?
            """,
            (valid_cat, per_page, offset),
        ).fetchall()

    devices = [dict(row) for row in rows]
    total_pages = (total + per_page - 1) // per_page
    return devices, total_pages


def list_devices_summary(category):
    """Return list of {id, hostname, ip_address} dicts for dropdown selectors."""
    valid_cat = get_device_category(category)
    if not valid_cat:
        return []

    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT id, hostname, ip_address
            FROM devices
            WHERE category = ?
            ORDER BY id ASC
            """,
            (valid_cat,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_device_by_id(category, device_id):
    """Return a single device dict with decrypted credentials for editing, or None."""
    valid_cat = get_device_category(category)
    if not valid_cat or not device_id:
        return None

    with get_db() as conn:
        row = conn.execute(
            """
            SELECT id, category, device_type, hostname, ip_address, username, password, secret_password, created_at
            FROM devices
            WHERE id = ? AND category = ?
            """,
            (device_id, valid_cat),
        ).fetchone()

    if not row:
        return None

    device = dict(row)
    device["password"] = decrypt_secret(device["password"])
    device["secret_password"] = decrypt_secret(device["secret_password"])
    return device


def get_device_info(device_id, category):
    """Return Netmiko connection parameters with decrypted credentials, or None."""
    device = get_device_by_id(category, device_id)
    if not device:
        return None

    return {
        "device_type": device["device_type"] or "cisco_ios",
        "ip": device["ip_address"],
        "username": device["username"],
        "password": device["password"],
        "secret": device["secret_password"],
        "hostname": device["hostname"],
    }


def device_exists(category, hostname, ip_address, username, exclude_id=None):
    """Return True if a device with the same identity exists in this category."""
    valid_cat = get_device_category(category)
    if not valid_cat:
        return False

    query = (
        "SELECT 1 FROM devices WHERE category = ? AND hostname = ? AND ip_address = ? AND username = ?"
    )
    params = [valid_cat, hostname, ip_address, username]
    if exclude_id is not None:
        query += " AND id != ?"
        params.append(exclude_id)

    with get_db() as conn:
        return conn.execute(query, params).fetchone() is not None


def create_device(category, ip_address, username, password, secret_password, hostname):
    """Insert a new Cisco IOS device with encrypted credentials."""
    valid_cat = get_device_category(category)
    if not valid_cat:
        raise ValueError(f"Invalid device category: {category}")

    created_at = _utc_or_local_iso_now()
    enc_password = encrypt_secret(password)
    enc_secret = encrypt_secret(secret_password or "")

    with get_db() as conn:
        cursor = conn.execute(
            """
            INSERT INTO devices
                (category, device_type, hostname, ip_address, username, password, secret_password, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                valid_cat,
                "cisco_ios",
                hostname,
                ip_address,
                username,
                enc_password,
                enc_secret,
                created_at,
            ),
        )
        conn.commit()
        return cursor.lastrowid


def update_device(category, device_id, ip_address, username, password, secret_password, hostname):
    """Update a device with encrypted credentials while preserving device_type='cisco_ios'."""
    valid_cat = get_device_category(category)
    if not valid_cat:
        return False

    enc_password = encrypt_secret(password)
    enc_secret = encrypt_secret(secret_password or "")

    with get_db() as conn:
        cursor = conn.execute(
            """
            UPDATE devices
            SET device_type = ?, hostname = ?, ip_address = ?, username = ?, password = ?, secret_password = ?
            WHERE id = ? AND category = ?
            """,
            (
                "cisco_ios",
                hostname,
                ip_address,
                username,
                enc_password,
                enc_secret,
                device_id,
                valid_cat,
            ),
        )
        conn.commit()
        return cursor.rowcount > 0


def delete_device_record(category, device_id):
    """Delete a device and return {hostname, ip_address} if found, else None."""
    valid_cat = get_device_category(category)
    if not valid_cat:
        return None

    with get_db() as conn:
        row = conn.execute(
            "SELECT hostname, ip_address FROM devices WHERE id = ? AND category = ?",
            (device_id, valid_cat),
        ).fetchone()
        if not row:
            return None

        conn.execute(
            "DELETE FROM devices WHERE id = ? AND category = ?",
            (device_id, valid_cat),
        )
        conn.commit()
        return {"hostname": row["hostname"], "ip_address": row["ip_address"]}
