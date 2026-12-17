import ipaddress

RESERVED_VLANS = frozenset({1, 1002, 1003, 1004, 1005})


def is_valid_ipv4(value):
    """Return True if value is a valid IPv4 address string."""
    if not isinstance(value, str):
        return False
    try:
        ipaddress.IPv4Address(value.strip())
        return True
    except ValueError:
        return False


def is_valid_subnet_mask(value):
    """Return True if value is a valid contiguous IPv4 subnet mask (or 0.0.0.0)."""
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if cleaned == "0.0.0.0":
        return True
    if not is_valid_ipv4(cleaned):
        return False
    try:
        ipaddress.IPv4Network(f"0.0.0.0/{cleaned}")
        return True
    except ValueError:
        return False


def is_valid_wildcard_mask(value):
    """Return True if value is a dotted-quad wildcard mask (4 octets in 0..255)."""
    if not isinstance(value, str):
        return False
    parts = value.strip().split(".")
    if len(parts) != 4:
        return False
    try:
        return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False


def is_valid_vlan_id(value):
    """Return True if value is an integer VLAN ID between 1 and 4094."""
    if isinstance(value, bool):
        return False
    try:
        vlan_num = int(str(value).strip())
    except (TypeError, ValueError):
        return False
    return 1 <= vlan_num <= 4094


def is_safe_cli_value(value):
    """Return True if value is a non-empty string with no CR/LF characters."""
    return (
        isinstance(value, str)
        and bool(value.strip())
        and "\r" not in value
        and "\n" not in value
    )


def subnet_to_wildcard(subnet):
    """Convert an IPv4 subnet mask string to its Cisco wildcard mask."""
    if not isinstance(subnet, str):
        raise ValueError("Subnet mask must be a string")
    subnet_octets = subnet.strip().split(".")
    if len(subnet_octets) != 4:
        raise ValueError(f"Invalid subnet mask: {subnet}")

    wildcard_octets = []
    for octet in subnet_octets:
        val = int(octet)
        if not 0 <= val <= 255:
            raise ValueError(f"Octet out of range: {octet}")
        wildcard_octets.append(str(255 - val))
    return ".".join(wildcard_octets)
