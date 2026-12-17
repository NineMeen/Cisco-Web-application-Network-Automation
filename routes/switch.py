from flask import Blueprint, jsonify, render_template, request, session

from cisco import (
    CiscoCommandError,
    RESERVED_VLANS,
    build_switchport_commands,
    connect_cisco_device,
    has_ios_error,
    is_safe_cli_value,
    is_valid_vlan_id,
    parse_sl2_interfaces,
    parse_vlans,
    send_structured_command,
)
from db import get_device_info, list_devices_summary, log_event
from routes import handle_cisco_exception, json_error
from security import api_login_required, login_required

switch_bp = Blueprint("switch", __name__)


@switch_bp.route("/switchlayer2/interface_config", methods=["GET"])
@login_required
def interface_config():
    devices = list_devices_summary("sl2_device")
    return render_template(
        "features/l2_interface.html",
        devices=devices,
        device_p="sl2_device",
        page_title="Switch Layer 2 Interface Configuration",
    )


@switch_bp.route("/switchlayer3/interface_config", methods=["GET"])
@login_required
def interface_config_sl3():
    devices = list_devices_summary("sl3_device")
    return render_template(
        "features/l2_interface.html",
        devices=devices,
        device_p="sl3_device",
        page_title="Switch Layer 3 (L2 Port) Interface Configuration",
    )


@switch_bp.route("/configure_interface", methods=["POST"])
@api_login_required
def configure_interface():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p")

    try:
        commands = build_switchport_commands(
            device_p=device_p,
            interface=request.form.get("interface", ""),
            port_mode=request.form.get("port_mode", ""),
            vlan=request.form.get("vlan", ""),
            port_security=request.form.get("port_security", "off"),
            max_mac_addresses=request.form.get("max_mac_addresses", "1"),
            violation_action=request.form.get("violation_action", "shutdown"),
        )
    except ValueError as exc:
        return json_error(str(exc))

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    interface_name = request.form.get("interface", "").strip()
    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_config_set(commands)
            if has_ios_error(output):
                raise CiscoCommandError(f"Error configuring interface: {output}")
            net_connect.save_config()

        log_event(
            f"Interface {interface_name} configured on device: {device_info['ip']}",
            session.get("username"),
        )
        return jsonify(
            {
                "status": "success",
                "message": f"Interface {interface_name} configured successfully",
                "output": output,
            }
        )
    except Exception as exc:
        return handle_cisco_exception(exc, f"configuring switchport on {device_info['ip']}")


@switch_bp.route("/delete_vlan_from_interface", methods=["POST"])
@api_login_required
def delete_vlan_from_interface():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p")
    interface = request.form.get("interface", "").strip()
    vlan = request.form.get("vlan", "").strip()

    if not is_safe_cli_value(interface):
        return json_error("Invalid interface name")

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        commands = [f"interface {interface}"]
        if device_p == "sl3_device":
            commands.append("switchport")
        commands.extend(
            [
                "no switchport access vlan",
                "switchport mode access",
                "switchport access vlan 1",
            ]
        )
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_config_set(commands)
            if has_ios_error(output):
                raise CiscoCommandError(f"Error removing VLAN from interface: {output}")
            net_connect.save_config()

        log_event(
            f"VLAN {vlan} removed from interface {interface} on {device_info['ip']}",
            session.get("username"),
        )
        return jsonify(
            {
                "status": "success",
                "message": f"VLAN {vlan} removed from interface {interface}",
            }
        )
    except Exception as exc:
        return handle_cisco_exception(exc, f"removing VLAN from interface on {device_info['ip']}")


@switch_bp.route("/get_interfaces_sw3", methods=["GET"])
@api_login_required
def get_interfaces_sw3():
    device_id = request.args.get("device_id")
    device_p = request.args.get("device_p")
    if device_p != "sl3_device":
        return json_error("Invalid device type")

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            interface_output = send_structured_command(net_connect, "show interfaces status")
            vlan_output = send_structured_command(net_connect, "show vlan brief")
        return jsonify(
            {
                "status": "success",
                "interfaces": parse_sl2_interfaces(interface_output),
                "vlans": parse_vlans(vlan_output),
            }
        )
    except Exception as exc:
        return handle_cisco_exception(exc, f"loading Switch L3 ports from {device_info['ip']}")


@switch_bp.route("/switchlayer2/vlan_management", methods=["GET"])
@login_required
def vlan_management():
    devices = list_devices_summary("sl2_device")
    return render_template(
        "features/vlan.html",
        devices=devices,
        device_p="sl2_device",
        page_title="Switch Layer 2 VLAN Management",
    )


@switch_bp.route("/switchlayer3/vlan_management", methods=["GET"])
@login_required
def vlan_management_sl3():
    devices = list_devices_summary("sl3_device")
    return render_template(
        "features/vlan.html",
        devices=devices,
        device_p="sl3_device",
        page_title="Switch Layer 3 VLAN Management",
    )


@switch_bp.route("/get_vlans", methods=["GET"])
@api_login_required
def get_vlans():
    device_id = request.args.get("device_id")
    device_p = request.args.get("device_p")
    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = send_structured_command(net_connect, "show vlan brief")
            vlans = parse_vlans(output)
        return jsonify({"status": "success", "vlans": vlans})
    except Exception as exc:
        return handle_cisco_exception(exc, f"loading VLANs from {device_info['ip']}")


@switch_bp.route("/create_vlan", methods=["POST"])
@api_login_required
def create_vlan():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p", "sl2_device")
    vlan_id = request.form.get("vlan_id", "").strip()
    vlan_name = request.form.get("vlan_name", "").strip()

    if not is_valid_vlan_id(vlan_id):
        return json_error("Invalid VLAN ID (must be 1-4094)")
    if not is_safe_cli_value(vlan_name):
        return json_error("VLAN name is required")

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_config_set([f"vlan {int(vlan_id)}", f"name {vlan_name}"])
            if has_ios_error(output):
                raise CiscoCommandError(f"Error creating VLAN: {output}")
            net_connect.save_config()

        log_event(
            f"VLAN {vlan_id} ({vlan_name}) created on {device_info['ip']}",
            session.get("username"),
        )
        return jsonify({"status": "success", "message": f"VLAN {vlan_id} created successfully"})
    except Exception as exc:
        return handle_cisco_exception(exc, f"creating VLAN {vlan_id} on {device_info['ip']}")


@switch_bp.route("/edit_vlan", methods=["POST"])
@api_login_required
def edit_vlan():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p", "sl2_device")
    vlan_id = request.form.get("vlan_id", "").strip()
    new_name = request.form.get("new_name", "").strip()

    if not is_valid_vlan_id(vlan_id):
        return json_error("Invalid VLAN ID (must be 1-4094)")
    if not is_safe_cli_value(new_name):
        return json_error("VLAN name is required")

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_config_set([f"vlan {int(vlan_id)}", f"name {new_name}"])
            if has_ios_error(output):
                raise CiscoCommandError(f"Error updating VLAN: {output}")
            net_connect.save_config()

        log_event(
            f"VLAN {vlan_id} renamed to {new_name} on {device_info['ip']}",
            session.get("username"),
        )
        return jsonify({"status": "success", "message": f"VLAN {vlan_id} updated successfully"})
    except Exception as exc:
        return handle_cisco_exception(exc, f"updating VLAN {vlan_id} on {device_info['ip']}")


@switch_bp.route("/delete_vlan", methods=["POST"])
@api_login_required
def delete_vlan():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p", "sl2_device")
    vlan_id = request.form.get("vlan_id", "").strip()

    if not is_valid_vlan_id(vlan_id):
        return json_error("Invalid VLAN ID (must be 1-4094)")
    if int(vlan_id) in RESERVED_VLANS:
        return json_error(f"Cannot delete reserved VLAN {vlan_id}")

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_config_set([f"no vlan {int(vlan_id)}"])
            if has_ios_error(output):
                raise CiscoCommandError(f"Error deleting VLAN: {output}")
            net_connect.save_config()

        log_event(f"VLAN {vlan_id} deleted on {device_info['ip']}", session.get("username"))
        return jsonify({"status": "success", "message": f"VLAN {vlan_id} deleted successfully"})
    except Exception as exc:
        return handle_cisco_exception(exc, f"deleting VLAN {vlan_id} on {device_info['ip']}")
