import datetime
from io import BytesIO

from flask import Blueprint, jsonify, render_template, request, send_file, session

from cisco import (
    CiscoCommandError,
    clean_backup_commands,
    connect_cisco_device,
    has_ios_error,
)
from db import get_device_category, get_device_info, list_devices_summary, log_event
from routes import handle_cisco_exception, json_error
from security import api_login_required, login_required

backup_bp = Blueprint("backup", __name__)
ALLOWED_EXTENSIONS = {"txt", "conf"}


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


@backup_bp.route("/backup_config/<int:id>", methods=["GET"])
@login_required
def backup_config(id):
    device_p = request.args.get("device_p")
    if not get_device_category(device_p):
        return json_error("Invalid device type.", 400)

    device_info = get_device_info(id, device_p)
    if not device_info:
        return json_error("Device not found.", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_command("show running-config")
        filename = (
            f"backup_{device_info['hostname']}_{device_info['ip']}_"
            f"{datetime.datetime.now().strftime('%Y-%m-%d_%H-%M-%S')}.txt"
        )
        file_obj = BytesIO(output.encode("utf-8"))
        file_obj.seek(0)
        log_event(f"Backup exported for device: {device_info['ip']}", session.get("username"))
        return send_file(
            file_obj,
            as_attachment=True,
            download_name=filename,
            mimetype="text/plain",
        )
    except Exception as exc:
        return handle_cisco_exception(exc, f"exporting backup for {device_info['ip']}")


@backup_bp.route("/import_backup_page/router")
@login_required
def import_backup_page():
    devices = list_devices_summary("router_device")
    return render_template(
        "features/import_backup.html",
        devices=devices,
        device_p="router_device",
        page_title="Router Backup Import",
    )


@backup_bp.route("/import_backup_page/switchlayer2")
@login_required
def import_backup_page_sl2():
    devices = list_devices_summary("sl2_device")
    return render_template(
        "features/import_backup.html",
        devices=devices,
        device_p="sl2_device",
        page_title="Switch Layer 2 Backup Import",
    )


@backup_bp.route("/import_backup_page/switchlayer3")
@login_required
def import_backup_page_sl3():
    devices = list_devices_summary("sl3_device")
    return render_template(
        "features/import_backup.html",
        devices=devices,
        device_p="sl3_device",
        page_title="Switch Layer 3 Backup Import",
    )


@backup_bp.route("/import_backup", methods=["POST"])
@api_login_required
def import_backup():
    if "backupFile" not in request.files:
        return json_error("No file part")

    file = request.files["backupFile"]
    if not file.filename:
        return json_error("No selected file")

    if not allowed_file(file.filename):
        return json_error("Invalid file type (allowed: .txt, .conf)")

    try:
        file_content = file.read().decode("utf-8")
    except UnicodeDecodeError:
        return json_error("Backup file must be UTF-8 encoded text")

    commands = clean_backup_commands(file_content)
    if not commands:
        return json_error("Backup file contains no configuration commands")

    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p")
    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_config_set(commands)
            if has_ios_error(output):
                raise CiscoCommandError(f"Device rejected configuration: {output}")
            net_connect.save_config()

        log_event(f"Backup imported for device: {device_info['ip']}", session.get("username"))
        return jsonify({"status": "success", "message": "Backup imported successfully"})
    except Exception as exc:
        return handle_cisco_exception(exc, f"importing backup for {device_info['ip']}")
