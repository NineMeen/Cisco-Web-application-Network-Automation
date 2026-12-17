import logging

from flask import Blueprint, flash, jsonify, redirect, render_template, request, session, url_for

from cisco import CiscoError, connect_cisco_device, is_valid_ipv4
from db import (
    create_device,
    delete_device_record,
    device_exists,
    get_device_by_id,
    get_device_category,
    list_devices_paginated,
    list_devices_summary,
    log_event,
    update_device,
)
from security import api_login_required, login_required

logger = logging.getLogger(__name__)
devices_bp = Blueprint("devices", __name__)

DEVICE_META = {
    "router_device": {
        "category": "router_device",
        "label": "Router",
        "plural_label": "Router Devices",
        "badge": "Router",
        "list_endpoint": "devices.router_device",
        "add_endpoint": "devices.add_device_router",
        "edit_endpoint": "devices.edit_device_router",
        "verify_ssh": True,
    },
    "sl2_device": {
        "category": "sl2_device",
        "label": "Switch L2",
        "plural_label": "Switch Layer 2 Devices",
        "badge": "Switch L2",
        "list_endpoint": "devices.sl2_device",
        "add_endpoint": "devices.add_device_sl2devices",
        "edit_endpoint": "devices.edit_device_sl2",
        "verify_ssh": False,
    },
    "sl3_device": {
        "category": "sl3_device",
        "label": "Switch L3",
        "plural_label": "Switch Layer 3 Devices",
        "badge": "Switch L3",
        "list_endpoint": "devices.sl3_device",
        "add_endpoint": "devices.add_device_sl3devices",
        "edit_endpoint": "devices.edit_device_sl3",
        "verify_ssh": False,
    },
}


def _render_device_list(category, page):
    meta = DEVICE_META[category]
    page = max(1, page)
    per_page = 10
    devices, total_pages = list_devices_paginated(category, page, per_page=per_page)
    return render_template(
        "devices/list.html",
        devices=devices,
        meta=meta,
        page=page,
        per_page=per_page,
        total_pages=total_pages,
    )


def _handle_add_device(category):
    meta = DEVICE_META[category]
    if request.method == "POST":
        ip_address = request.form.get("ip_address", "").strip()
        username = request.form.get("user", "").strip()
        password = request.form.get("password", "")
        secret_password = request.form.get("secret_password", "")
        hostname = request.form.get("hostname", "").strip()
        form_data = {
            "hostname": hostname,
            "ip_address": ip_address,
            "username": username,
        }

        if not all([ip_address, username, password, hostname]):
            flash("All required fields must be filled.", "danger")
            return render_template("devices/form.html", mode="add", meta=meta, device=form_data)

        if not is_valid_ipv4(ip_address):
            flash("Invalid IPv4 address format.", "danger")
            return render_template("devices/form.html", mode="add", meta=meta, device=form_data)

        if device_exists(category, hostname, ip_address, username):
            flash("Device data already exists in the database.", "danger")
            log_event("Device creation failed (duplicate)", session.get("username"))
            return render_template("devices/form.html", mode="add", meta=meta, device=form_data)

        if meta["verify_ssh"]:
            probe_info = {
                "device_type": "cisco_ios",
                "ip": ip_address,
                "username": username,
                "password": password,
                "secret": secret_password,
            }
            try:
                with connect_cisco_device(probe_info):
                    pass
            except CiscoError as exc:
                logger.warning("Router SSH verification failed for %s: %s", ip_address, exc)
                flash(str(exc), "danger")
                log_event(f"Device creation failed ({exc})", session.get("username"))
                return render_template("devices/form.html", mode="add", meta=meta, device=form_data)

        create_device(category, ip_address, username, password, secret_password, hostname)
        log_event(f"{meta['label']} Device created: {hostname} ({ip_address})", session.get("username"))
        flash("Device added successfully.", "success")
        return redirect(url_for(meta["list_endpoint"]))

    return render_template("devices/form.html", mode="add", meta=meta, device=None)


def _handle_edit_device(category, device_id):
    meta = DEVICE_META[category]
    device = get_device_by_id(category, device_id)
    if not device:
        flash("Device not found.", "warning")
        return redirect(url_for(meta["list_endpoint"]))

    if request.method == "POST":
        ip_address = request.form.get("ip_address", "").strip()
        username = request.form.get("user", "").strip()
        password = request.form.get("password", "")
        secret_password = request.form.get("secret_password", "")
        hostname = request.form.get("hostname", "").strip()

        if not all([ip_address, username, password, hostname]):
            flash("All required fields must be filled.", "danger")
            return render_template("devices/form.html", mode="edit", meta=meta, device=device)

        if not is_valid_ipv4(ip_address):
            flash("Invalid IPv4 address format.", "danger")
            return render_template("devices/form.html", mode="edit", meta=meta, device=device)

        if device_exists(category, hostname, ip_address, username, exclude_id=device_id):
            flash("Another device with the same hostname, IP, and username already exists.", "danger")
            return render_template("devices/form.html", mode="edit", meta=meta, device=device)

        update_device(category, device_id, ip_address, username, password, secret_password, hostname)
        log_event(f"{meta['label']} Device updated: {hostname} ({ip_address})", session.get("username"))
        flash("Device updated successfully", "success")
        return redirect(url_for(meta["list_endpoint"]))

    return render_template("devices/form.html", mode="edit", meta=meta, device=device)


@devices_bp.route("/router/device", defaults={"page": 1})
@devices_bp.route("/router/device/<int:page>")
@login_required
def router_device(page):
    return _render_device_list("router_device", page)


@devices_bp.route("/switchlayer2/device", defaults={"page": 1})
@devices_bp.route("/switchlayer2/device/<int:page>")
@login_required
def sl2_device(page):
    return _render_device_list("sl2_device", page)


@devices_bp.route("/switchlayer3/device", defaults={"page": 1})
@devices_bp.route("/switchlayer3/device/<int:page>")
@login_required
def sl3_device(page):
    return _render_device_list("sl3_device", page)


@devices_bp.route("/add/device/router", methods=["GET", "POST"])
@login_required
def add_device_router():
    return _handle_add_device("router_device")


@devices_bp.route("/add/device/switchlayer2", methods=["GET", "POST"])
@login_required
def add_device_sl2devices():
    return _handle_add_device("sl2_device")


@devices_bp.route("/add/device/switchlayer3", methods=["GET", "POST"])
@login_required
def add_device_sl3devices():
    return _handle_add_device("sl3_device")


@devices_bp.route("/edit/device/router/<int:id>", methods=["GET", "POST"])
@login_required
def edit_device_router(id):
    return _handle_edit_device("router_device", id)


@devices_bp.route("/edit/device/switchlayer2/<int:id>", methods=["GET", "POST"])
@login_required
def edit_device_sl2(id):
    return _handle_edit_device("sl2_device", id)


@devices_bp.route("/edit/device/switchlayer3/<int:id>", methods=["GET", "POST"])
@login_required
def edit_device_sl3(id):
    return _handle_edit_device("sl3_device", id)


@devices_bp.route("/devices/delete/<int:id>", methods=["POST"])
@api_login_required
def delete_device(id):
    device_p = request.args.get("device_p") or request.form.get("device_p")
    if not get_device_category(device_p):
        return jsonify({"success": False, "message": "Invalid device type"}), 400

    try:
        deleted = delete_device_record(device_p, id)
        if not deleted:
            return jsonify({"success": False, "message": "Device not found"}), 404

        hostname = deleted["hostname"]
        ip_address = deleted["ip_address"]
        log_event(f"Device deleted: {hostname} ({ip_address})", session.get("username"))
        return jsonify({"success": True, "message": f"Device {hostname} deleted successfully"})
    except Exception:
        logger.exception("Error deleting device %s (%s)", id, device_p)
        return jsonify({"success": False, "message": "An unexpected database error occurred."}), 500


@devices_bp.route("/get_devices")
@api_login_required
def get_devices():
    return jsonify({"devices": list_devices_summary("router_device")})


@devices_bp.route("/get_devices_sl3")
@api_login_required
def get_devices_sl3():
    return jsonify({"devices": list_devices_summary("sl3_device")})
