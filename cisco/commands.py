from cisco.validators import (
    is_safe_cli_value,
    is_valid_ipv4,
    is_valid_subnet_mask,
    is_valid_vlan_id,
    is_valid_wildcard_mask,
)


def build_interface_config_commands(
    device_p,
    interface_name,
    interface_type,
    ip_address,
    subnet_mask,
    vlan_id=None,
):
    """Build Cisco IOS commands to configure a Layer 3 interface or subinterface."""
    if not is_safe_cli_value(interface_name):
        raise ValueError("Invalid interface name")
    if not is_valid_ipv4(ip_address):
        raise ValueError("Invalid IP address")
    if not is_valid_subnet_mask(subnet_mask):
        raise ValueError("Invalid subnet mask")

    intf = interface_name.strip()
    ip_addr = ip_address.strip()
    mask = subnet_mask.strip()
    is_sl3 = device_p == "sl3_device"

    if interface_type == "subinterface":
        if not is_valid_vlan_id(vlan_id):
            raise ValueError("Invalid VLAN ID for subinterface")
        vlan = int(str(vlan_id).strip())
        commands = [f"interface {intf}"]
        if is_sl3:
            commands.append("no switchport")
        commands.extend(
            [
                "no shutdown",
                f"interface {intf}.{vlan}",
                f"encapsulation dot1q {vlan}",
                f"ip address {ip_addr} {mask}",
                "no shutdown",
            ]
        )
        return commands

    commands = [f"interface {intf}"]
    if is_sl3 and not intf.lower().startswith(("vlan", "loopback", "port-channel")):
        commands.append("no switchport")
    commands.extend(
        [
            f"ip address {ip_addr} {mask}",
            "no shutdown",
        ]
    )
    return commands


def build_switchport_commands(
    device_p,
    interface,
    port_mode,
    vlan="",
    port_security="off",
    max_mac_addresses="1",
    violation_action="shutdown",
):
    """Build Cisco IOS switchport configuration commands for L2/L3 switches."""
    if not is_safe_cli_value(interface):
        raise ValueError("Invalid interface name")
    if port_mode not in ("access", "trunk"):
        raise ValueError("Port mode must be 'access' or 'trunk'")

    intf = interface.strip()
    commands = [f"interface {intf}", "no shutdown"]
    if device_p == "sl3_device":
        commands.append("switchport")

    vlan_str = str(vlan).strip() if vlan is not None else ""
    if vlan_str and not is_valid_vlan_id(vlan_str):
        raise ValueError("Invalid VLAN ID")

    if port_mode == "trunk":
        commands.extend(
            [
                "switchport trunk encapsulation dot1q",
                "switchport mode trunk",
            ]
        )
        if vlan_str:
            commands.append(f"switchport trunk native vlan {int(vlan_str)}")
    else:
        commands.append("switchport mode access")
        if vlan_str:
            commands.append(f"switchport access vlan {int(vlan_str)}")

    if port_security == "on":
        try:
            max_mac = int(str(max_mac_addresses).strip())
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid max MAC addresses value") from exc
        if max_mac < 1:
            raise ValueError("Max MAC addresses must be at least 1")
        if violation_action not in ("shutdown", "restrict", "protect"):
            raise ValueError("Invalid port-security violation action")
        commands.extend(
            [
                "switchport port-security",
                f"switchport port-security maximum {max_mac}",
                f"switchport port-security violation {violation_action}",
            ]
        )

    return commands


def _format_acl_endpoint(endpoint_type, ip_value, wildcard_value=""):
    """Format source or destination operand for a Cisco extended ACL rule."""
    if endpoint_type == "any":
        return "any"

    cleaned_ip = (ip_value or "").strip()
    if cleaned_ip.lower().startswith("host "):
        cleaned_ip = cleaned_ip.split(None, 1)[1].strip()

    if not is_valid_ipv4(cleaned_ip):
        raise ValueError(f"Invalid IP address: {ip_value}")

    if endpoint_type == "host":
        return f"host {cleaned_ip}"

    if endpoint_type == "network":
        cleaned_wildcard = (wildcard_value or "").strip()
        if not is_valid_wildcard_mask(cleaned_wildcard):
            raise ValueError(f"Invalid wildcard mask: {wildcard_value}")
        return f"{cleaned_ip} {cleaned_wildcard}"

    raise ValueError(f"Invalid endpoint type: {endpoint_type}")


def build_acl_rule(
    action,
    protocol,
    source_type,
    source_ip,
    source_wildcard,
    destination_type,
    destination_ip,
    destination_wildcard,
):
    """Validate inputs and construct a Cisco extended ACL rule string."""
    norm_action = (action or "").strip().lower()
    if norm_action not in ("permit", "deny"):
        raise ValueError("ACL action must be 'permit' or 'deny'")

    norm_protocol = (protocol or "").strip().lower()
    if not is_safe_cli_value(norm_protocol):
        raise ValueError("Protocol is required")

    source = _format_acl_endpoint(source_type, source_ip, source_wildcard)
    destination = _format_acl_endpoint(destination_type, destination_ip, destination_wildcard)
    return f"{norm_action} {norm_protocol} {source} {destination}"


def build_move_rule_commands(acl_name, current_rule, swap_rule):
    """Build commands to swap two ACL sequence entries."""
    return [
        f"ip access-list extended {acl_name}",
        f"no {current_rule['sequence']}",
        f"no {swap_rule['sequence']}",
        f"{swap_rule['sequence']} {current_rule['rule']}",
        f"{current_rule['sequence']} {swap_rule['rule']}",
    ]


def build_move_rule_rollback_commands(acl_name, current_rule, swap_rule):
    """Build rollback commands to restore original ACL rule sequences if swap fails."""
    return [
        f"ip access-list extended {acl_name}",
        f"no {current_rule['sequence']}",
        f"no {swap_rule['sequence']}",
        f"{current_rule['sequence']} {current_rule['rule']}",
        f"{swap_rule['sequence']} {swap_rule['rule']}",
    ]


def _parse_excluded_address_entry(entry):
    """Convert an excluded-address user entry into a Cisco IOS command."""
    cleaned = entry.strip()
    if not cleaned:
        return None

    if "-" in cleaned:
        start, end = [part.strip() for part in cleaned.split("-", 1)]
        if not (is_valid_ipv4(start) and is_valid_ipv4(end)):
            raise ValueError(f"Invalid excluded IP range: {cleaned}")
        return f"ip dhcp excluded-address {start} {end}"

    parts = cleaned.split()
    if len(parts) == 2:
        start, end = parts
        if not (is_valid_ipv4(start) and is_valid_ipv4(end)):
            raise ValueError(f"Invalid excluded IP range: {cleaned}")
        return f"ip dhcp excluded-address {start} {end}"

    if len(parts) == 1 and is_valid_ipv4(parts[0]):
        return f"ip dhcp excluded-address {parts[0]}"

    raise ValueError(f"Invalid excluded IP entry: {cleaned}")


def build_dhcp_pool_commands(
    pool_name,
    network_address,
    subnet_mask,
    default_router="",
    dns_server="",
    domain_name="",
    lease_time="",
    excluded_addresses=None,
):
    """Build Cisco IOS commands for creating a DHCP pool."""
    if not is_safe_cli_value(pool_name):
        raise ValueError("DHCP pool name is required")
    if not is_valid_ipv4(network_address):
        raise ValueError("Invalid network address")
    if not is_valid_subnet_mask(subnet_mask):
        raise ValueError("Invalid subnet mask")

    commands = [
        f"ip dhcp pool {pool_name.strip()}",
        f"network {network_address.strip()} {subnet_mask.strip()}",
    ]

    if default_router and default_router.strip():
        if not is_valid_ipv4(default_router):
            raise ValueError("Invalid default router IP")
        commands.append(f"default-router {default_router.strip()}")

    if dns_server and dns_server.strip():
        if not is_valid_ipv4(dns_server):
            raise ValueError("Invalid DNS server IP")
        commands.append(f"dns-server {dns_server.strip()}")

    if domain_name and domain_name.strip():
        if not is_safe_cli_value(domain_name):
            raise ValueError("Invalid domain name")
        commands.append(f"domain-name {domain_name.strip()}")

    if lease_time is not None and str(lease_time).strip():
        lease_str = str(lease_time).strip()
        if not lease_str.isdigit() or int(lease_str) < 0:
            raise ValueError("Invalid lease time")
        commands.append(f"lease {lease_str}")

    if excluded_addresses:
        commands.append("exit")
        for entry in excluded_addresses:
            cmd = _parse_excluded_address_entry(entry)
            if cmd:
                commands.append(cmd)

    return commands


def build_dhcp_edit_commands(
    old_pool_name,
    pool_name,
    network_address,
    subnet_mask,
    default_router="",
    dns_server="",
    domain_name="",
    lease_time="",
    excluded_addresses=None,
):
    """Build safe DHCP edit commands: update in-place when name is unchanged, or create-first on rename."""
    if not is_safe_cli_value(old_pool_name):
        raise ValueError("Original DHCP pool name is required")
    if not is_safe_cli_value(pool_name):
        raise ValueError("DHCP pool name is required")
    if not is_valid_ipv4(network_address):
        raise ValueError("Invalid network address")
    if not is_valid_subnet_mask(subnet_mask):
        raise ValueError("Invalid subnet mask")

    old_name = old_pool_name.strip()
    new_name = pool_name.strip()

    if old_name != new_name:
        # Caller creates the new pool first and only deletes old_pool_name after success.
        return build_dhcp_pool_commands(
            pool_name=new_name,
            network_address=network_address,
            subnet_mask=subnet_mask,
            default_router=default_router,
            dns_server=dns_server,
            domain_name=domain_name,
            lease_time=lease_time,
            excluded_addresses=excluded_addresses,
        )

    commands = [
        f"ip dhcp pool {new_name}",
        f"network {network_address.strip()} {subnet_mask.strip()}",
    ]

    if default_router and default_router.strip():
        if not is_valid_ipv4(default_router):
            raise ValueError("Invalid default router IP")
        commands.append(f"default-router {default_router.strip()}")
    else:
        commands.append("no default-router")

    if dns_server and dns_server.strip():
        if not is_valid_ipv4(dns_server):
            raise ValueError("Invalid DNS server IP")
        commands.append(f"dns-server {dns_server.strip()}")
    else:
        commands.append("no dns-server")

    if domain_name and domain_name.strip():
        if not is_safe_cli_value(domain_name):
            raise ValueError("Invalid domain name")
        commands.append(f"domain-name {domain_name.strip()}")
    else:
        commands.append("no domain-name")

    if lease_time is not None and str(lease_time).strip():
        lease_str = str(lease_time).strip()
        if not lease_str.isdigit() or int(lease_str) < 0:
            raise ValueError("Invalid lease time")
        commands.append(f"lease {lease_str}")
    else:
        commands.append("no lease")

    if excluded_addresses:
        commands.append("exit")
        for entry in excluded_addresses:
            cmd = _parse_excluded_address_entry(entry)
            if cmd:
                commands.append(cmd)

    return commands


def clean_backup_commands(file_content):
    """Filter out blank lines, comments, and running-config header/footer lines."""
    ignored_prefixes = ("!", "Building configuration...", "Current configuration :")
    commands = []
    for raw_line in file_content.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line == "end" or line.startswith(ignored_prefixes):
            continue
        commands.append(line)
    return commands
