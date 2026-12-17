import re

from cisco.validators import is_valid_ipv4, is_valid_wildcard_mask

IOS_ERROR_MARKERS = (
    "% invalid input detected",
    "% incomplete command",
    "% ambiguous command",
    "% inconsistent address and mask",
    "% overlaps",
    "% bad ip address",
    "% access list",
)

SL2_PORT_STATUSES = frozenset({
    "connected",
    "notconnect",
    "disabled",
    "err-disabled",
    "sfpabsent",
    "inactive",
    "monitoring",
    "faulty",
    "suspended",
})

EXTENDED_ACL_PROTOCOLS = frozenset({
    "ahp",
    "eigrp",
    "esp",
    "gre",
    "icmp",
    "igmp",
    "ip",
    "ipinip",
    "nos",
    "ospf",
    "pim",
    "tcp",
    "udp",
})

MATCH_COUNT_SUFFIX_RE = re.compile(r"\s*\(\d+\s+match(?:es)?\)\s*$")
NON_VLAN_LINE_RE = re.compile(r"^-+$")


def has_ios_error(output):
    """Return True if Cisco IOS CLI output contains an error indicator."""
    if not output:
        return False
    lowered = str(output).lower()
    return any(marker in lowered for marker in IOS_ERROR_MARKERS)


def _parse_acl_operand(parts, idx):
    if idx >= len(parts):
        return "any", idx

    token = parts[idx].rstrip(",")
    if token == "any":
        return "any", idx + 1

    if token == "host" and idx + 1 < len(parts):
        return f"host {parts[idx + 1].rstrip(',')}", idx + 2

    if idx + 1 < len(parts):
        next_token = parts[idx + 1].rstrip(",")
        if is_valid_ipv4(token) and is_valid_wildcard_mask(next_token):
            return f"{token} {next_token}", idx + 2

    if is_valid_ipv4(token):
        return f"host {token}", idx + 1

    return token, idx + 1


def _skip_port_qualifier(parts, idx):
    if idx >= len(parts):
        return idx
    op = parts[idx].lower()
    if op in ("eq", "neq", "gt", "lt") and idx + 1 < len(parts):
        return idx + 2
    if op == "range" and idx + 2 < len(parts):
        return idx + 3
    return idx


def parse_acl_rules(output):
    """Parse 'show ip access-lists' output into structured rule dictionaries."""
    rules = []
    current_acl = None

    for raw_line in (output or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "IP access list" in line:
            current_acl = line.split("IP access list", 1)[1].strip()
            continue
        if not current_acl or not line[0].isdigit():
            continue

        cleaned_line = MATCH_COUNT_SUFFIX_RE.sub("", line).strip()
        parts = cleaned_line.split()
        if len(parts) < 3:
            continue

        sequence = parts[0]
        action = parts[1].lower()
        if action not in ("permit", "deny"):
            continue

        third = parts[2].lower()
        if third in EXTENDED_ACL_PROTOCOLS:
            protocol = third
            source_ip, next_idx = _parse_acl_operand(parts, 3)
            next_idx = _skip_port_qualifier(parts, next_idx)
            destination_ip, _ = _parse_acl_operand(parts, next_idx)
        else:
            protocol = "ip"
            cleaned_parts = [p.rstrip(",") for p in parts[2:] if p.lower() not in ("wildcard", "bits")]
            source_ip, _ = _parse_acl_operand(cleaned_parts, 0)
            destination_ip = "any"

        rules.append(
            {
                "acl_name": current_acl,
                "sequence": sequence,
                "action": action,
                "protocol": protocol,
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "rule": " ".join(parts[1:]),
            }
        )

    return rules


def parse_acl_applications(config):
    """Parse interface access-group bindings from Cisco running-config."""
    acl_applications = []
    current_interface = None

    for raw_line in (config or "").splitlines():
        line = raw_line.strip()
        if line.startswith("interface "):
            parts = line.split(None, 1)
            if len(parts) == 2:
                current_interface = parts[1]
        elif current_interface and "access-group" in line:
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "ip":
                parts = parts[1:]
            if len(parts) >= 3 and parts[0] == "access-group":
                acl_applications.append(
                    {
                        "interface": current_interface,
                        "acl_name": parts[1],
                        "direction": parts[2],
                    }
                )
        elif line == "!":
            current_interface = None

    return acl_applications


def parse_interfaces(output):
    """Parse 'show ip interface brief' from TextFSM list or raw CLI string."""
    if isinstance(output, list):
        interfaces = []
        for row in output:
            if not isinstance(row, dict):
                continue
            name = row.get("interface") or row.get("intf") or ""
            ip_val = row.get("ip_address") or row.get("ipaddr") or ""
            proto = row.get("proto") or row.get("status") or "unknown"
            if name:
                interfaces.append(
                    {
                        "name": name,
                        "ip_address": "" if str(ip_val).lower() == "unassigned" else str(ip_val),
                        "status": str(proto),
                    }
                )
        return interfaces

    interfaces = []
    lines = [line.strip() for line in (output or "").splitlines() if line.strip()]
    header_index = next((i for i, line in enumerate(lines) if "Interface" in line), -1)

    for line in lines[header_index + 1 :]:
        parts = line.split()
        if len(parts) < 2:
            continue
        interfaces.append(
            {
                "name": parts[0],
                "ip_address": "" if parts[1].lower() == "unassigned" else parts[1],
                "status": parts[-1] if len(parts) >= 5 else "unknown",
            }
        )

    return interfaces


def parse_sl2_interfaces(output):
    """Parse 'show interfaces status' from TextFSM list or raw CLI string."""
    if isinstance(output, list):
        interfaces = []
        for row in output:
            if not isinstance(row, dict):
                continue
            name = row.get("port") or row.get("interface") or ""
            if name:
                interfaces.append(
                    {
                        "name": name,
                        "status": row.get("status", "unknown"),
                        "vlan": row.get("vlan_id") or row.get("vlan", ""),
                        "duplex": row.get("duplex", "auto"),
                        "speed": row.get("speed", "auto"),
                    }
                )
        return interfaces

    interfaces = []
    lines = [line.strip() for line in (output or "").splitlines() if line.strip()]
    header_index = next(
        (i for i, line in enumerate(lines) if "Port" in line and "Status" in line),
        -1,
    )

    for line in lines[header_index + 1 :]:
        parts = line.split()
        if len(parts) < 4:
            continue

        status_idx = next(
            (i for i in range(1, len(parts)) if parts[i].lower() in SL2_PORT_STATUSES),
            None,
        )
        if status_idx is not None and status_idx + 2 < len(parts):
            status = parts[status_idx]
            vlan = parts[status_idx + 1]
            duplex = parts[status_idx + 2]
            speed = parts[status_idx + 3] if status_idx + 3 < len(parts) else "unknown"
        else:
            status = parts[1]
            vlan = parts[2]
            duplex = parts[3]
            speed = parts[4] if len(parts) > 4 else "unknown"

        interfaces.append(
            {
                "name": parts[0],
                "status": status,
                "vlan": vlan,
                "duplex": duplex,
                "speed": speed,
            }
        )

    return interfaces


def parse_vlans(output):
    """Parse 'show vlan brief' from TextFSM list or raw CLI string."""
    if isinstance(output, list):
        vlans = []
        for row in output:
            if not isinstance(row, dict):
                continue
            vlan_id = str(row.get("vlan_id") or row.get("id") or "")
            name = str(row.get("name") or row.get("vlan_name") or "")
            raw_ports = row.get("interfaces") or row.get("ports") or []
            if isinstance(raw_ports, list):
                ports = ", ".join(str(p) for p in raw_ports if p)
            else:
                ports = str(raw_ports)
            if vlan_id:
                vlans.append({"id": vlan_id, "name": name, "ports": ports})
        return vlans

    vlans = []
    lines = [line.strip() for line in (output or "").splitlines() if line.strip()]
    header_index = next(
        (i for i, line in enumerate(lines) if "VLAN" in line and "Name" in line),
        -1,
    )

    for line in lines[header_index + 1 :]:
        if NON_VLAN_LINE_RE.match(line.replace(" ", "")):
            continue
        parts = line.split()
        if not parts:
            continue

        if parts[0].isdigit():
            if len(parts) < 2:
                continue
            ports = " ".join(parts[3:]) if len(parts) > 3 else ""
            vlans.append({"id": parts[0], "name": parts[1], "ports": ports})
        elif vlans:
            vlans[-1]["ports"] = (
                f"{vlans[-1]['ports']} {line}".strip() if vlans[-1]["ports"] else line
            )

    return vlans


def parse_nat_rules(output):
    """Parse 'show ip nat translations' from TextFSM list or raw CLI string."""
    if isinstance(output, list):
        rules = []
        for row in output:
            if not isinstance(row, dict):
                continue
            rules.append(
                {
                    "inside_global": row.get("inside_global", "--"),
                    "inside_local": row.get("inside_local", "--"),
                    "outside_local": row.get("outside_local", "--"),
                    "outside_global": row.get("outside_global", "--"),
                }
            )
        return rules

    nat_rules = []
    for raw_line in (output or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        lowered = line.lower()
        if lowered.startswith("pro ") or lowered.startswith("total number of translations"):
            continue

        parts = line.split()
        if len(parts) >= 5:
            nat_rules.append(
                {
                    "inside_global": parts[1],
                    "inside_local": parts[2],
                    "outside_local": parts[3],
                    "outside_global": parts[4],
                }
            )

    return nat_rules


def parse_dhcp_pools(config_output):
    """Parse 'show running-config | section ip dhcp pool' output safely."""
    pools = []
    current_pool = None

    for raw_line in (config_output or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("ip dhcp pool "):
            if current_pool:
                pools.append(current_pool)
            parts = line.split(None, 3)
            pool_name = parts[3] if len(parts) >= 4 else parts[-1]
            current_pool = {
                "name": pool_name,
                "network": "",
                "subnet": "",
                "default_router": "",
                "dns_server": "",
                "domain_name": "",
                "lease_time": "",
            }
        elif current_pool:
            if line == "!":
                pools.append(current_pool)
                current_pool = None
            elif line.startswith("network "):
                parts = line.split()
                if len(parts) >= 3:
                    current_pool["network"] = parts[1]
                    current_pool["subnet"] = parts[2]
            elif line.startswith("default-router "):
                parts = line.split()
                if len(parts) >= 2:
                    current_pool["default_router"] = " ".join(parts[1:])
            elif line.startswith("dns-server "):
                parts = line.split()
                if len(parts) >= 2:
                    current_pool["dns_server"] = " ".join(parts[1:])
            elif line.startswith("domain-name "):
                parts = line.split()
                if len(parts) >= 2:
                    current_pool["domain_name"] = parts[1]
            elif line.startswith("lease "):
                parts = line.split()
                if len(parts) >= 2:
                    current_pool["lease_time"] = " ".join(parts[1:])

    if current_pool:
        pools.append(current_pool)

    return pools


def parse_excluded_addresses(excluded_output):
    """Parse 'ip dhcp excluded-address' lines into single or range entries."""
    excluded = []
    for raw_line in (excluded_output or "").splitlines():
        line = raw_line.strip()
        if line.startswith("ip dhcp excluded-address "):
            parts = line.split()[3:]
            if len(parts) == 2:
                excluded.append({"start": parts[0], "end": parts[1]})
            elif len(parts) == 1:
                excluded.append({"address": parts[0]})
    return excluded
