from flask import Blueprint, jsonify, render_template, request, session

from cisco import (
    CiscoCommandError,
    build_interface_config_commands,
    connect_cisco_device,
    has_ios_error,
    is_safe_cli_value,
    is_valid_ipv4,
    is_valid_subnet_mask,
    parse_acl_applications,
    parse_acl_rules,
    parse_interfaces,
    parse_sl2_interfaces,
    parse_vlans,
    send_structured_command,
)
from db import get_device_info, list_devices_summary, log_event
from form_helpers import SUBNET_MASK_OPTIONS
from routes import handle_cisco_exception, json_error
from security import api_login_required, login_required

routing_bp = Blueprint("routing", __name__)


@routing_bp.route("/router/static_route")
@login_required
def router_static_route():
    devices = list_devices_summary("router_device")
    return render_template(
        "features/static_route.html",
        devices=devices,
        device_p="router_device",
        page_title="Router Static Routes",
        subnet_masks=SUBNET_MASK_OPTIONS,
    )


@routing_bp.route("/switchlayer3/static_route", methods=["GET"])
@login_required
def static_route_sl3():
    devices = list_devices_summary("sl3_device")
    return render_template(
        "features/static_route.html",
        devices=devices,
        device_p="sl3_device",
        page_title="Switch Layer 3 Static Routes",
        subnet_masks=SUBNET_MASK_OPTIONS,
    )


@routing_bp.route("/configure_static_route", methods=["POST"])
@api_login_required
def configure_static_route():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p")
    destination = request.form.get("destination", "").strip()
    mask = request.form.get("subnetMask", "").strip()
    next_hop = request.form.get("next_hop", "").strip()

    if not is_valid_ipv4(destination):
        return json_error("Invalid destination network IP")
    if not is_valid_subnet_mask(mask):
        return json_error("Invalid subnet mask")
    if not is_safe_cli_value(next_hop):
        return json_error("Next hop IP or interface is required")

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            commands = []
            if device_p == "sl3_device":
                commands.append("ip routing")
            commands.append(f"ip route {destination} {mask} {next_hop}")

            output = net_connect.send_config_set(commands)
            if has_ios_error(output):
                raise CiscoCommandError(f"Error configuring static route: {output}")
            net_connect.save_config()
            show_ip_route = net_connect.send_command("show ip route")

        log_event(
            f"Static route added: {destination}/{mask} via {next_hop}",
            session.get("username"),
        )
        return jsonify(
            {
                "status": "success",
                "message": "Static route configured successfully",
                "output": output,
                "routing_table": show_ip_route,
            }
        )
    except Exception as exc:
        return handle_cisco_exception(exc, f"configuring static route on {device_info['ip']}")


@routing_bp.route("/get_routing_table", methods=["GET"])
@api_login_required
def get_routing_table():
    device_id = request.args.get("device_id")
    device_p = request.args.get("device_p", "router_device")
    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_command("show ip route")
        return jsonify({"status": "success", "routing_table": output})
    except Exception as exc:
        return handle_cisco_exception(exc, f"reading routing table from {device_info['ip']}")


@routing_bp.route("/router/interface_config")
@login_required
def router_interface_config():
    devices = list_devices_summary("router_device")
    return render_template(
        "features/l3_interface.html",
        devices=devices,
        device_p="router_device",
        page_title="Router Interface Configuration",
        subnet_masks=SUBNET_MASK_OPTIONS,
    )


@routing_bp.route("/switchlayer3/layer3_interface_config", methods=["GET"])
@login_required
def layer3_interface_config_sl3():
    devices = list_devices_summary("sl3_device")
    return render_template(
        "features/l3_interface.html",
        devices=devices,
        device_p="sl3_device",
        page_title="Switch Layer 3 Interface Configuration",
        subnet_masks=SUBNET_MASK_OPTIONS,
    )


@routing_bp.route("/router/configure_interface", methods=["POST"])
@api_login_required
def router_configure_interface():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p")
    interface_type = request.form.get("interfaceType", "interface")
    interface_name = request.form.get("interfaceName", "")
    ip_address = request.form.get("ipAddress", "")
    subnet_mask = request.form.get("subnetMask", "")
    vlan_id = request.form.get("vlanId")

    try:
        commands = build_interface_config_commands(
            device_p,
            interface_name,
            interface_type,
            ip_address,
            subnet_mask,
            vlan_id=vlan_id,
        )
    except ValueError as exc:
        return json_error(str(exc))

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_config_set(commands)
            if has_ios_error(output):
                raise CiscoCommandError(f"Error configuring interface: {output}")
            net_connect.save_config()

        log_event(
            f"Layer 3 interface {interface_name.strip()} configured on {device_info['ip']}",
            session.get("username"),
        )
        return jsonify(
            {
                "status": "success",
                "message": "Interface configured successfully",
                "output": output,
            }
        )
    except Exception as exc:
        return handle_cisco_exception(exc, f"configuring L3 interface on {device_info['ip']}")


@routing_bp.route("/get_interfaces", methods=["GET"])
@api_login_required
def get_interfaces():
    device_id = request.args.get("device_id")
    device_p = request.args.get("device_p")
    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            if device_p in ("router_device", "sl3_device"):
                output = send_structured_command(net_connect, "show ip interface brief")
                config = net_connect.send_command("show running-config")
                acl_output = net_connect.send_command("show ip access-lists")
                return jsonify(
                    {
                        "status": "success",
                        "interfaces": parse_interfaces(output),
                        "acl_applications": parse_acl_applications(config),
                        "acl_rules": parse_acl_rules(acl_output),
                    }
                )

            if device_p == "sl2_device":
                interface_output = send_structured_command(net_connect, "show interfaces status")
                vlan_output = send_structured_command(net_connect, "show vlan brief")
                return jsonify(
                    {
                        "status": "success",
                        "interfaces": parse_sl2_interfaces(interface_output),
                        "vlans": parse_vlans(vlan_output),
                    }
                )

            return json_error("Invalid device type")
    except Exception as exc:
        return handle_cisco_exception(exc, f"loading interfaces from {device_info['ip']}")
