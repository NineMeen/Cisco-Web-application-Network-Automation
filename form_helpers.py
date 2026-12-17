PROTOCOL_OPTIONS = [
    ("ahp", "AHP"),
    ("eigrp", "EIGRP"),
    ("esp", "ESP"),
    ("gre", "GRE"),
    ("icmp", "ICMP"),
    ("igmp", "IGMP"),
    ("ip", "IP"),
    ("ipinip", "IPINIP"),
    ("nos", "NOS"),
    ("ospf", "OSPF"),
    ("pim", "PIM"),
    ("tcp", "TCP"),
    ("udp", "UDP"),
]

WILDCARD_MASK_OPTIONS = [
    ("0.255.255.255", "/8"),
    ("0.127.255.255", "/9"),
    ("0.63.255.255", "/10"),
    ("0.31.255.255", "/11"),
    ("0.15.255.255", "/12"),
    ("0.7.255.255", "/13"),
    ("0.3.255.255", "/14"),
    ("0.1.255.255", "/15"),
    ("0.0.255.255", "/16"),
    ("0.0.127.255", "/17"),
    ("0.0.63.255", "/18"),
    ("0.0.31.255", "/19"),
    ("0.0.15.255", "/20"),
    ("0.0.7.255", "/21"),
    ("0.0.3.255", "/22"),
    ("0.0.1.255", "/23"),
    ("0.0.0.255", "/24"),
    ("0.0.0.127", "/25"),
    ("0.0.0.63", "/26"),
    ("0.0.0.31", "/27"),
    ("0.0.0.15", "/28"),
    ("0.0.0.7", "/29"),
    ("0.0.0.3", "/30"),
    ("0.0.0.1", "/31"),
    ("0.0.0.0", "/32"),
]

SUBNET_MASK_OPTIONS = [
    ("0.0.0.0", "/0"),
    ("255.0.0.0", "/8"),
    ("255.128.0.0", "/9"),
    ("255.192.0.0", "/10"),
    ("255.224.0.0", "/11"),
    ("255.240.0.0", "/12"),
    ("255.248.0.0", "/13"),
    ("255.252.0.0", "/14"),
    ("255.254.0.0", "/15"),
    ("255.255.0.0", "/16"),
    ("255.255.128.0", "/17"),
    ("255.255.192.0", "/18"),
    ("255.255.224.0", "/19"),
    ("255.255.240.0", "/20"),
    ("255.255.248.0", "/21"),
    ("255.255.252.0", "/22"),
    ("255.255.254.0", "/23"),
    ("255.255.255.0", "/24"),
    ("255.255.255.128", "/25"),
    ("255.255.255.192", "/26"),
    ("255.255.255.224", "/27"),
    ("255.255.255.240", "/28"),
    ("255.255.255.248", "/29"),
    ("255.255.255.252", "/30"),
    ("255.255.255.254", "/31"),
    ("255.255.255.255", "/32"),
]


def _render_select(name, element_id, options, selected_value=None, placeholder=None, show_value=True):
    html_parts = [f'<select name="{name}" id="{element_id}" class="form-select" required>']
    if placeholder:
        html_parts.append(f'<option value="">{placeholder}</option>')
    normalized_selected = selected_value.lower() if isinstance(selected_value, str) else selected_value
    for value, label in options:
        selected = " selected" if normalized_selected and normalized_selected == value.lower() else ""
        display = f"{value} {label}" if show_value else label
        html_parts.append(f'<option value="{value}"{selected}>{display}</option>')
    html_parts.append("</select>")
    return "".join(html_parts)


def generate_protocol_dropdown(element_id="protocol", protocol=None):
    """Build an HTML <select> element for Cisco ACL protocols."""
    return _render_select(
        name="protocol",
        element_id=element_id,
        options=PROTOCOL_OPTIONS,
        selected_value=protocol,
        placeholder="Select a protocol",
        show_value=False,
    )


def selprotocal(protocol=None):
    return generate_protocol_dropdown("protocol", protocol)


def selprotocal_edit(protocol=None):
    return generate_protocol_dropdown("editProtocol", protocol)


def generate_wildcard_mask_dropdown(name, element_id, mask=None):
    """Build an HTML <select> element for Cisco wildcard masks."""
    return _render_select(name, element_id, WILDCARD_MASK_OPTIONS, selected_value=mask)


def source_wildcard_mask(mask=None):
    return generate_wildcard_mask_dropdown("source_wildcard", "source_wildcard", mask)


def destination_wildcard_mask(mask=None):
    return generate_wildcard_mask_dropdown("destination_wildcard", "destination_wildcard", mask)


def source_wildcard_mask_edit(mask=None):
    return generate_wildcard_mask_dropdown("source_wildcard", "editSourceWildcard", mask)


def destination_wildcard_mask_edit(mask=None):
    return generate_wildcard_mask_dropdown("destination_wildcard", "editDestinationWildcard", mask)


def subnetmask_dropdown(name, element_id, mask=None):
    """Build an HTML <select> element for IPv4 subnet masks."""
    return _render_select(name, element_id, SUBNET_MASK_OPTIONS, selected_value=mask)


def subnetmask(mask=None):
    return subnetmask_dropdown("subnetMask", "subnetMask", mask)
