from flask import Blueprint, jsonify, render_template, request, session

from cisco import (
    CiscoCommandError,
    build_dhcp_edit_commands,
    build_dhcp_pool_commands,
    connect_cisco_device,
    has_ios_error,
    is_safe_cli_value,
    is_valid_ipv4,
    parse_dhcp_pools,
    parse_excluded_addresses,
)
from db import get_device_info, list_devices_summary, log_event
from form_helpers import SUBNET_MASK_OPTIONS
from routes import handle_cisco_exception, json_error
from security import api_login_required, login_required

dhcp_bp = Blueprint("dhcp", __name__)


@dhcp_bp.route("/dhcp/create", methods=["GET"])
@login_required
def dhcp_pool():
    devices = list_devices_summary("router_device")
    return render_template(
        "features/dhcp.html",
        devices=devices,
        device_p="router_device",
        page_title="Router DHCP Configuration",
        subnet_masks=SUBNET_MASK_OPTIONS,
    )


@dhcp_bp.route("/switchlayer3/dhcp_config", methods=["GET"])
@login_required
def dhcp_config_sl3():
    devices = list_devices_summary("sl3_device")
    return render_template(
        "features/dhcp.html",
        devices=devices,
        device_p="sl3_device",
        page_title="Switch Layer 3 DHCP Configuration",
        subnet_masks=SUBNET_MASK_OPTIONS,
    )


@dhcp_bp.route("/create_dhcp_pool", methods=["POST"])
@api_login_required
def create_dhcp_pool():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p")

    try:
        commands = build_dhcp_pool_commands(
            pool_name=request.form.get("poolName", ""),
            network_address=request.form.get("networkAddress", ""),
            subnet_mask=request.form.get("subnetMask", ""),
            default_router=request.form.get("defaultRouter", ""),
            dns_server=request.form.get("dnsServer", ""),
            domain_name=request.form.get("domainName", ""),
            lease_time=request.form.get("leaseTime", ""),
            excluded_addresses=request.form.getlist("excludedAddresses[]"),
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
                raise CiscoCommandError(f"Error creating DHCP pool: {output}")
            net_connect.save_config()

        log_event(f"DHCP pool created for device: {device_info['ip']}", session.get("username"))
        return jsonify({"status": "success", "message": "DHCP pool created successfully"})
    except Exception as exc:
        return handle_cisco_exception(exc, f"creating DHCP pool on {device_info['ip']}")


@dhcp_bp.route("/get_dhcp_pools", methods=["GET"])
@api_login_required
def get_dhcp_pools():
    device_id = request.args.get("device_id")
    device_p = request.args.get("device_p")
    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_command("show running-config | section ip dhcp pool")
            excluded_output = net_connect.send_command(
                "show running-config | include ip dhcp excluded-address"
            )

        pools = parse_dhcp_pools(output)
        excluded = parse_excluded_addresses(excluded_output)
        formatted_excluded = [
            f"{item['start']} - {item['end']}" if "start" in item else item["address"]
            for item in excluded
        ]
        for pool in pools:
            pool["excluded_addresses"] = formatted_excluded

        return jsonify({"status": "success", "pools": pools, "excluded": excluded})
    except Exception as exc:
        return handle_cisco_exception(exc, f"loading DHCP pools from {device_info['ip']}")


@dhcp_bp.route("/delete_dhcp_pool", methods=["POST"])
@api_login_required
def delete_dhcp_pool():
    data = request.get_json(silent=True) or {}
    device_id = data.get("device_id")
    pool_name = (data.get("pool_name") or "").strip()
    device_p = data.get("device_p")

    if not is_safe_cli_value(pool_name):
        return json_error("DHCP pool name is required")

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_config_set([f"no ip dhcp pool {pool_name}"])
            if has_ios_error(output):
                raise CiscoCommandError(f"Error deleting DHCP pool: {output}")
            net_connect.save_config()

        log_event(f"DHCP pool deleted for device: {device_info['ip']}", session.get("username"))
        return jsonify({"status": "success", "message": "DHCP pool deleted successfully"})
    except Exception as exc:
        return handle_cisco_exception(exc, f"deleting DHCP pool on {device_info['ip']}")


@dhcp_bp.route("/edit_dhcp_pool", methods=["POST"])
@api_login_required
def edit_dhcp_pool():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p", "router_device")
    pool_name = request.form.get("poolName", "").strip()
    old_pool_name = (request.form.get("old_pool_name") or pool_name).strip()
    excluded_addresses = request.form.getlist("excludedAddresses[]")

    try:
        commands = build_dhcp_edit_commands(
            old_pool_name=old_pool_name,
            pool_name=pool_name,
            network_address=request.form.get("networkAddress", ""),
            subnet_mask=request.form.get("subnetMask", ""),
            default_router=request.form.get("defaultRouter", ""),
            dns_server=request.form.get("dnsServer", ""),
            domain_name=request.form.get("domainName", ""),
            lease_time=request.form.get("leaseTime", ""),
            excluded_addresses=excluded_addresses or None,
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
                raise CiscoCommandError(f"Error updating DHCP pool: {output}")

            if old_pool_name != pool_name:
                del_output = net_connect.send_config_set([f"no ip dhcp pool {old_pool_name}"])
                if has_ios_error(del_output):
                    raise CiscoCommandError(f"Error removing old DHCP pool: {del_output}")

            net_connect.save_config()

            new_config = net_connect.send_command("show running-config | section ip dhcp pool")
            new_excluded = net_connect.send_command(
                "show running-config | include ip dhcp excluded-address"
            )
            updated_pool = parse_dhcp_pools(new_config)
            updated_excluded = parse_excluded_addresses(new_excluded)

        log_event(f"DHCP pool updated for device: {device_info['ip']}", session.get("username"))
        return jsonify(
            {
                "status": "success",
                "message": "DHCP pool updated successfully",
                "updated_pool": updated_pool,
                "updated_excluded": updated_excluded,
            }
        )
    except Exception as exc:
        return handle_cisco_exception(exc, f"updating DHCP pool on {device_info['ip']}")


@dhcp_bp.route("/delete_excluded_address", methods=["POST"])
@api_login_required
def delete_excluded_address():
    data = request.get_json(silent=True) or {}
    device_id = data.get("device_id")
    excluded_address = (data.get("excluded_address") or "").strip()
    device_p = data.get("device_p", "router_device")

    if not is_safe_cli_value(excluded_address):
        return json_error("Excluded address is required")

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    if " - " in excluded_address:
        start, end = [part.strip() for part in excluded_address.split(" - ", 1)]
        if not (is_valid_ipv4(start) and is_valid_ipv4(end)):
            return json_error("Invalid excluded IP range")
        command = f"no ip dhcp excluded-address {start} {end}"
    else:
        if not is_valid_ipv4(excluded_address):
            return json_error("Invalid excluded IP address")
        command = f"no ip dhcp excluded-address {excluded_address}"

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_config_set([command])
            if has_ios_error(output):
                raise CiscoCommandError(f"Error deleting excluded address: {output}")
            net_connect.save_config()

        log_event(
            f"Excluded address deleted for device: {device_info['ip']}",
            session.get("username"),
        )
        return jsonify({"status": "success", "message": "Excluded address deleted successfully"})
    except Exception as exc:
        return handle_cisco_exception(exc, f"deleting excluded address on {device_info['ip']}")
