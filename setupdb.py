from db import init_db


def setup_device_db():
    """Initialize unified database (devices table)."""
    init_db()
    print("Device table setup complete.")


def setup_user_db():
    """Initialize unified database (users and logs tables)."""
    init_db()
    print("User and log tables setup complete.")


if __name__ == "__main__":
    init_db()
    print("Database setup complete.")
