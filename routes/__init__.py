import logging

from flask import jsonify, session

from cisco import CiscoAuthError, CiscoCommandError, CiscoConnectionError
from db import log_event

logger = logging.getLogger(__name__)


def json_error(message, status_code=400):
    """Return a standardized JSON error payload."""
    return jsonify({"status": "error", "message": message}), status_code


def handle_cisco_exception(exc, action_desc):
    """Log technical details, record audit log, and return clean JSON error response."""
    username = session.get("username")
    if isinstance(exc, CiscoAuthError):
        logger.warning("Cisco auth failure during %s: %s", action_desc, exc)
        log_event(f"{action_desc} failed (authentication error)", username)
        return json_error(str(exc), 401)
    if isinstance(exc, CiscoConnectionError):
        logger.warning("Cisco connection failure during %s: %s", action_desc, exc)
        log_event(f"{action_desc} failed (connection error)", username)
        return json_error(str(exc), 502)
    if isinstance(exc, CiscoCommandError):
        logger.warning("Cisco command rejected during %s: %s", action_desc, exc)
        log_event(f"{action_desc} failed (device rejected command)", username)
        return json_error(str(exc), 400)

    logger.exception("Unexpected error during %s", action_desc)
    log_event(f"{action_desc} failed (unexpected error)", username)
    return json_error(f"An unexpected error occurred while {action_desc}.", 500)
