from collections import defaultdict

from flask import Blueprint, jsonify, render_template, request, session

from cisco import (
    CiscoCommandError,
    build_acl_rule,
    build_move_rule_commands,
    build_move_rule_rollback_commands,
    connect_cisco_device,
    has_ios_error,
    is_safe_cli_value,
    parse_acl_applications,
    parse_acl_rules,
)
from db import get_device_info, list_devices_summary, log_event
from form_helpers import PROTOCOL_OPTIONS, WILDCARD_MASK_OPTIONS
from routes import handle_cisco_exception, json_error
from security import api_login_required, login_required

acl_bp = Blueprint("acl", __name__)


def _render_acl_page(device_p, title):
    devices = list_devices_summary(device_p)
    return render_template(
        "features/acl.html",
        devices=devices,
        device_p=device_p,
        page_title=title,
        protocols=PROTOCOL_OPTIONS,
        wildcard_masks=WILDCARD_MASK_OPTIONS,
    )


@acl_bp.route("/router/acl_config", methods=["GET"])
@login_required
def router_acl_config():
    return _render_acl_page("router_device", "Router Access Control Lists (ACL)")


@acl_bp.route("/switchlayer3/acl_config", methods=["GET"])
@login_required
def acl_config_sl3():
    return _render_acl_page("sl3_device", "Switch Layer 3 Access Control Lists (ACL)")


@acl_bp.route("/acl_config", methods=["POST"])
@api_login_required
def acl_config():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p")
    acl_name = request.form.get("acl_name", "").strip()

    if not is_safe_cli_value(acl_name):
        return json_error("ACL name is required")

    try:
        acl_rule = build_acl_rule(
            request.form.get("action", ""),
            request.form.get("protocol", ""),
            request.form.get("source_type", ""),
            request.form.get("source_ip", ""),
            request.form.get("source_wildcard", ""),
            request.form.get("destination_type", ""),
            request.form.get("destination_ip", ""),
            request.form.get("destination_wildcard", ""),
        )
    except ValueError as exc:
        return json_error(str(exc))

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_config_set([f"ip access-list extended {acl_name}", acl_rule])
            if has_ios_error(output):
                raise CiscoCommandError(f"Error configuring ACL: {output}")
            net_connect.save_config()
            interfaces = net_connect.send_command("show ip interface brief")

        log_event(
            f"ACL rule added to {acl_name} on device: {device_info['ip']}",
            session.get("username"),
        )
        return jsonify(
            {
                "status": "success",
                "message": "ACL rule added successfully",
                "interfaces": interfaces,
            }
        )
    except Exception as exc:
        return handle_cisco_exception(exc, f"configuring ACL {acl_name} on {device_info['ip']}")


@acl_bp.route("/get_acl_rules", methods=["GET"])
@api_login_required
def get_acl_rules():
    device_id = request.args.get("device_id")
    device_p = request.args.get("device_p")
    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_command("show ip access-lists")

        rules = parse_acl_rules(output)
        acl_groups = defaultdict(list)
        for rule in rules:
            acl_groups[rule["acl_name"]].append(rule)

        return jsonify({"status": "success", "acl_groups": dict(acl_groups)})
    except Exception as exc:
        return handle_cisco_exception(exc, f"loading ACL rules from {device_info['ip']}")


@acl_bp.route("/move_rule", methods=["POST"])
@api_login_required
def move_rule():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p")
    acl_name = request.form.get("acl_name", "").strip()
    sequence = request.form.get("sequence", "").strip()
    direction = request.form.get("direction", "").strip()

    if not is_safe_cli_value(acl_name) or not sequence.isdigit() or direction not in ("up", "down"):
        return json_error("Invalid move rule parameters")

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_command(f"show ip access-lists {acl_name}")
            rules = parse_acl_rules(output)

            current_index = next(
                (i for i, rule in enumerate(rules) if rule["sequence"] == sequence),
                None,
            )
            if current_index is None:
                return json_error("Rule not found", 404)

            if direction == "up" and current_index > 0:
                swap_index = current_index - 1
            elif direction == "down" and current_index < len(rules) - 1:
                swap_index = current_index + 1
            else:
                return jsonify({"status": "success", "message": "No change needed"})

            current_rule = rules[current_index]
            swap_rule = rules[swap_index]
            commands = build_move_rule_commands(acl_name, current_rule, swap_rule)
            config_output = net_connect.send_config_set(commands)
            if has_ios_error(config_output):
                rollback_cmds = build_move_rule_rollback_commands(acl_name, current_rule, swap_rule)
                net_connect.send_config_set(rollback_cmds)
                raise CiscoCommandError(f"Failed to move rule (rolled back): {config_output}")

            net_connect.save_config()
            refreshed_output = net_connect.send_command(f"show ip access-lists {acl_name}")
            updated_rules = parse_acl_rules(refreshed_output)

        log_event(
            f"Moved ACL rule {sequence} in {acl_name} on {device_info['ip']}",
            session.get("username"),
        )
        return jsonify(
            {
                "status": "success",
                "message": "Rule moved successfully",
                "updated_rules": updated_rules,
            }
        )
    except Exception as exc:
        return handle_cisco_exception(exc, f"moving ACL rule in {acl_name} on {device_info['ip']}")


@acl_bp.route("/edit_acl_rule", methods=["POST"])
@api_login_required
def edit_acl_rule():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p")
    acl_name = request.form.get("acl_name", "").strip()
    sequence = request.form.get("sequence", "").strip()

    if not is_safe_cli_value(acl_name) or not sequence.isdigit():
        return json_error("Invalid ACL name or sequence number")

    try:
        rule_body = build_acl_rule(
            request.form.get("action", ""),
            request.form.get("protocol", ""),
            request.form.get("source_type", ""),
            request.form.get("source_ip", ""),
            request.form.get("source_wildcard", ""),
            request.form.get("destination_type", ""),
            request.form.get("destination_ip", ""),
            request.form.get("destination_wildcard", ""),
        )
    except ValueError as exc:
        return json_error(str(exc))

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            new_rule = f"{sequence} {rule_body}"
            commands = [
                f"ip access-list extended {acl_name}",
                f"no {sequence}",
                new_rule,
            ]
            output = net_connect.send_config_set(commands)
            if has_ios_error(output):
                raise CiscoCommandError(f"Failed to edit ACL rule: {output}")

            show_acl_after = net_connect.send_command(f"show ip access-lists {acl_name}")
            updated_rules = parse_acl_rules(show_acl_after)
            if not any(rule["sequence"] == sequence for rule in updated_rules):
                raise CiscoCommandError(
                    "Failed to verify edited rule on device. Please check device configuration."
                )

            net_connect.save_config()

        log_event(f"ACL rule edited for device: {device_info['ip']}", session.get("username"))
        return jsonify(
            {
                "status": "success",
                "message": "Rule edited successfully",
                "updated_rules": updated_rules,
            }
        )
    except Exception as exc:
        return handle_cisco_exception(exc, f"editing ACL rule on {device_info['ip']}")


@acl_bp.route("/delete_acl_rule", methods=["POST"])
@api_login_required
def delete_acl_rule():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p")
    acl_name = request.form.get("acl_name", "").strip()
    sequence = request.form.get("sequence", "").strip()

    if not is_safe_cli_value(acl_name) or not sequence.isdigit():
        return json_error("Invalid ACL name or sequence number")

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_config_set(
                [f"ip access-list extended {acl_name}", f"no {sequence}"]
            )
            if has_ios_error(output):
                raise CiscoCommandError(f"Failed to delete rule: {output}")
            net_connect.save_config()

            refreshed = net_connect.send_command(f"show ip access-lists {acl_name}")
            updated_rules = parse_acl_rules(refreshed)

        log_event(f"ACL rule deleted for device: {device_info['ip']}", session.get("username"))
        return jsonify(
            {
                "status": "success",
                "message": "Rule deleted successfully",
                "updated_rules": updated_rules,
            }
        )
    except Exception as exc:
        return handle_cisco_exception(exc, f"deleting ACL rule on {device_info['ip']}")


@acl_bp.route("/apply_acl", methods=["POST"])
@api_login_required
def apply_acl():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p")
    interface = request.form.get("interface", "").strip()
    acl_name = request.form.get("acl_name", "").strip()
    direction = request.form.get("direction", "").strip()

    if not is_safe_cli_value(interface) or not is_safe_cli_value(acl_name) or direction not in ("in", "out"):
        return json_error("Invalid interface, ACL name, or direction")

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_config_set(
                [f"interface {interface}", f"ip access-group {acl_name} {direction}"]
            )
            if has_ios_error(output):
                raise CiscoCommandError(f"Error applying ACL: {output}")
            net_connect.save_config()
            running_config = net_connect.send_command("show running-config")
            acl_applications = parse_acl_applications(running_config)

        log_event(
            f"ACL {acl_name} applied to {interface} in {direction} direction",
            session.get("username"),
        )
        return jsonify(
            {
                "status": "success",
                "message": f"ACL {acl_name} applied to {interface} in {direction} direction",
                "acl_applications": acl_applications,
            }
        )
    except Exception as exc:
        return handle_cisco_exception(exc, f"applying ACL {acl_name} on {device_info['ip']}")


@acl_bp.route("/delete_applied_acl", methods=["POST"])
@api_login_required
def delete_applied_acl():
    device_id = request.form.get("device_id")
    device_p = request.form.get("device_p")
    interface = request.form.get("interface", "").strip()
    acl_name = request.form.get("acl_name", "").strip()
    direction = request.form.get("direction", "").strip()

    if not is_safe_cli_value(interface) or not is_safe_cli_value(acl_name) or direction not in ("in", "out"):
        return json_error("Invalid interface, ACL name, or direction")

    device_info = get_device_info(device_id, device_p)
    if not device_info:
        return json_error("Device not found", 404)

    try:
        with connect_cisco_device(device_info) as net_connect:
            output = net_connect.send_config_set(
                [f"interface {interface}", f"no ip access-group {acl_name} {direction}"]
            )
            if has_ios_error(output):
                raise CiscoCommandError(f"Error removing ACL: {output}")
            net_connect.save_config()

        log_event(
            f"ACL {acl_name} removed from {interface} ({direction})",
            session.get("username"),
        )
        return jsonify(
            {
                "status": "success",
                "message": f"ACL {acl_name} removed from {interface} ({direction})",
            }
        )
    except Exception as exc:
        return handle_cisco_exception(exc, f"removing ACL {acl_name} on {device_info['ip']}")
