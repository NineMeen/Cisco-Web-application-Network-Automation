import logging
import os

from flask import Flask, jsonify, request

from cisco import subnet_to_wildcard
from config import (
    SESSION_COOKIE_HTTPONLY,
    SESSION_COOKIE_SAMESITE,
    SESSION_COOKIE_SECURE,
    get_or_create_secret_key,
)
from db import get_device_info, init_db
from routes.acl import acl_bp
from routes.auth import auth_bp
from routes.backup import backup_bp
from routes.devices import devices_bp
from routes.dhcp import dhcp_bp
from routes.nat import nat_bp
from routes.routing import routing_bp
from routes.switch import switch_bp
from security import generate_csrf_token, validate_csrf_request

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


def create_app(test_config=None):
    """Create and configure the Flask application instance."""
    application = Flask(__name__)
    application.secret_key = get_or_create_secret_key()
    application.config.update(
        SESSION_COOKIE_HTTPONLY=SESSION_COOKIE_HTTPONLY,
        SESSION_COOKIE_SAMESITE=SESSION_COOKIE_SAMESITE,
        SESSION_COOKIE_SECURE=SESSION_COOKIE_SECURE,
        CSRF_ENABLED=True,
    )
    if test_config:
        application.config.update(test_config)

    application.jinja_env.globals["csrf_token"] = generate_csrf_token
    application.before_request(validate_csrf_request)

    for blueprint in (
        auth_bp,
        devices_bp,
        backup_bp,
        acl_bp,
        routing_bp,
        nat_bp,
        dhcp_bp,
        switch_bp,
    ):
        application.register_blueprint(blueprint)

    @application.errorhandler(404)
    def handle_404(_err):
        if request.path.startswith("/get_") or request.is_json:
            return jsonify({"status": "error", "message": "Resource not found"}), 404
        return "404 Not Found", 404

    @application.errorhandler(500)
    def handle_500(_err):
        if request.path.startswith("/get_") or request.is_json:
            return jsonify({"status": "error", "message": "Internal server error"}), 500
        return "500 Internal Server Error", 500

    init_db()
    return application


app = create_app()

__all__ = ["app", "create_app", "get_device_info", "subnet_to_wildcard"]

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 8080)),
        debug=os.environ.get("FLASK_DEBUG", "false").lower() == "true",
    )
