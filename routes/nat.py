from flask import Blueprint, jsonify, render_template, request, session

from cisco import (
    CiscoCommandError,
    connect_cisco_device,
    has_ios_error,
    is_safe_cli_value,
    parse_nat_rules,
    send_structured_command,
)
from db import get_device_info, list_devices_summary, log_event
from routes import handle_cisco_exception, json_error
from security import api_login_required, login_required

nat_bp = Blueprint("nat", __name__)


@nat_bp.route("/router/nat_config")
@login_required
def router_nat_config():
    devices = list_devices_summary("router_device")
    return render_template(
        "features/nat.html",
        devices=devices,
        device_p="router_device",
        page_title="Router NAT Configuration",
    )


@nat_bp.route("/switchlayer3/nat_config", methods=["GET"])
@login_required
def nat_config_sl3():
    devices = list_devices_summary("sl3_device")
    return render_template(
        "features/nat.html",
        devices=devices,
        device_p="sl3_device",
        page_title="Switch Layer 3 NAT Configuration",
    )


@nat_bp.route("/configure_nat", methods=["POST"])
@api_login_required
def router_configure_nat():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p")
    interface_name = request.form.get("interfaceName", "").strip()
    nat_type = request.form.get("natType", "").strip().lower()

    if not is_safe_cli_value(interface_name) or nat_type not in ("inside", "outside"):
        return json_error("Invalid interface name or NAT type")

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_config_set([f"interface {interface_name}", f"ip nat {nat_type}"])
            if has_ios_error(output):
                raise CiscoCommandError(f"Error configuring NAT: {output}")
            net_connect.save_config()

        log_event(
            f"NAT {nat_type} configured on {interface_name} ({device_info['ip']})",
            session.get("username"),
        )
        return jsonify(
            {
                "status": "success",
                "message": f"NAT {nat_type} configured on {interface_name}",
                "output": output,
            }
        )
    except Exception as exc:
        return handle_cisco_exception(exc, f"configuring NAT on {device_info['ip']}")


@nat_bp.route("/create_nat_rule", methods=["POST"])
@api_login_required
def create_nat_rule():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p")
    acl_name = request.form.get("aclName", "").strip()
    outside_interface = request.form.get("outsideInterface", "").strip()

    if not is_safe_cli_value(acl_name) or not is_safe_cli_value(outside_interface):
        return json_error("ACL name and outside interface are required")

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_config_set(
                [f"ip nat inside source list {acl_name} interface {outside_interface} overload"]
            )
            if has_ios_error(output):
                raise CiscoCommandError(f"Error creating NAT rule: {output}")
            net_connect.save_config()

        log_event(
            f"NAT overload rule created (ACL {acl_name} -> {outside_interface}) on {device_info['ip']}",
            session.get("username"),
        )
        return jsonify(
            {
                "status": "success",
                "message": "NAT rule created successfully",
                "output": output,
            }
        )
    except Exception as exc:
        return handle_cisco_exception(exc, f"creating NAT rule on {device_info['ip']}")


@nat_bp.route("/get_nat_rules", methods=["GET"])
@api_login_required
def get_nat_rules():
    device_id = request.args.get("device_id")
    device_p = request.args.get("device_p")
    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            nat_output = send_structured_command(net_connect, "show ip nat translations")
            nat_rules = parse_nat_rules(nat_output)
        return jsonify({"status": "success", "nat_rules": nat_rules})
    except Exception as exc:
        return handle_cisco_exception(exc, f"loading NAT translations from {device_info['ip']}")
