from cisco import (
    build_acl_rule,
    build_dhcp_edit_commands,
    build_dhcp_pool_commands,
    build_interface_config_commands,
    build_move_rule_commands,
    build_move_rule_rollback_commands,
    build_switchport_commands,
    clean_backup_commands,
    has_ios_error,
    is_valid_ipv4,
    is_valid_subnet_mask,
    is_valid_vlan_id,
    parse_acl_applications,
    parse_acl_rules,
    parse_dhcp_pools,
    parse_excluded_addresses,
    parse_interfaces,
    parse_nat_rules,
    parse_sl2_interfaces,
    parse_vlans,
)


def test_validators():
    assert is_valid_ipv4("192.168.1.1") is True
    assert is_valid_ipv4("999.1.1.1") is False
    assert is_valid_subnet_mask("255.255.255.0") is True
    assert is_valid_subnet_mask("0.0.0.0") is True
    assert is_valid_subnet_mask("255.0.255.0") is False
    assert is_valid_vlan_id("10") is True
    assert is_valid_vlan_id("0") is False
    assert is_valid_vlan_id("4095") is False
    assert is_valid_vlan_id(True) is False


def test_parse_acl_rules_extended_standard_and_matches():
    output = """
Extended IP access list OFFICE_ACL
    10 permit ip host 10.0.0.5 any (12 matches)
    20 deny tcp 192.168.1.0 0.0.0.255 eq www host 172.16.0.10 (1 match)
    remark Allow web traffic
Standard IP access list NAT_ACL
    10 permit 192.168.10.0, wildcard bits 0.0.0.255
    20 deny any
"""
    rules = parse_acl_rules(output)
    assert len(rules) == 4
    assert rules[0]["source_ip"] == "host 10.0.0.5"
    assert rules[0]["rule"] == "permit ip host 10.0.0.5 any"
    assert rules[1]["protocol"] == "tcp"
    assert rules[1]["destination_ip"] == "host 172.16.0.10"
    assert "(1 match)" not in rules[1]["rule"]
    assert rules[2]["source_ip"] == "192.168.10.0 0.0.0.255"
    assert rules[3]["action"] == "deny"


def test_parse_acl_applications():
    config = """
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 ip access-group OFFICE_ACL in
!
"""
    assert parse_acl_applications(config) == [
        {"interface": "GigabitEthernet0/0", "acl_name": "OFFICE_ACL", "direction": "in"}
    ]


def test_parse_interfaces_raw_and_textfsm():
    raw = """
Interface                  IP-Address      OK? Method Status                Protocol
GigabitEthernet0/0         192.168.1.1     YES manual up                    up
GigabitEthernet0/1         unassigned      YES unset  administratively down down
"""
    expected = [
        {"name": "GigabitEthernet0/0", "ip_address": "192.168.1.1", "status": "up"},
        {"name": "GigabitEthernet0/1", "ip_address": "", "status": "down"},
    ]
    assert parse_interfaces(raw) == expected

    textfsm = [
        {"interface": "GigabitEthernet0/0", "ip_address": "192.168.1.1", "proto": "up"},
        {"interface": "GigabitEthernet0/1", "ip_address": "unassigned", "proto": "down"},
    ]
    assert parse_interfaces(textfsm) == expected


def test_parse_sl2_interfaces_raw_and_textfsm():
    raw = """
Port      Name               Status       Vlan       Duplex  Speed Type
Gi0/1     Uplink to Core SW  connected    trunk      a-full  a-1000 10/100/1000BaseTX
Gi0/2                        notconnect   10         auto    auto 10/100/1000BaseTX
"""
    expected = [
        {"name": "Gi0/1", "status": "connected", "vlan": "trunk", "duplex": "a-full", "speed": "a-1000"},
        {"name": "Gi0/2", "status": "notconnect", "vlan": "10", "duplex": "auto", "speed": "auto"},
    ]
    assert parse_sl2_interfaces(raw) == expected

    textfsm = [
        {"port": "Gi0/1", "status": "connected", "vlan_id": "trunk", "duplex": "a-full", "speed": "a-1000"},
        {"port": "Gi0/2", "status": "notconnect", "vlan_id": "10", "duplex": "auto", "speed": "auto"},
    ]
    assert parse_sl2_interfaces(textfsm) == expected


def test_parse_vlans_raw_and_textfsm():
    raw = """
VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
1    default                          active    Gi0/1, Gi0/2
                                                Gi0/3
10   USERS                            active    Gi0/7
"""
    vlans = parse_vlans(raw)
    assert vlans == [
        {"id": "1", "name": "default", "ports": "Gi0/1, Gi0/2 Gi0/3"},
        {"id": "10", "name": "USERS", "ports": "Gi0/7"},
    ]

    textfsm = [
        {"vlan_id": "1", "name": "default", "interfaces": ["Gi0/1", "Gi0/2"]},
        {"vlan_id": "10", "name": "USERS", "interfaces": ["Gi0/7"]},
    ]
    assert parse_vlans(textfsm) == [
        {"id": "1", "name": "default", "ports": "Gi0/1, Gi0/2"},
        {"id": "10", "name": "USERS", "ports": "Gi0/7"},
    ]


def test_parse_nat_rules_raw_and_textfsm():
    raw = """
Pro Inside global      Inside local       Outside local      Outside global
icmp 203.0.113.1:1     192.168.1.10:1     8.8.8.8:1          8.8.8.8:1
Total number of translations: 1
"""
    expected = [
        {
            "inside_global": "203.0.113.1:1",
            "inside_local": "192.168.1.10:1",
            "outside_local": "8.8.8.8:1",
            "outside_global": "8.8.8.8:1",
        }
    ]
    assert parse_nat_rules(raw) == expected
    assert parse_nat_rules(expected) == expected
    assert parse_nat_rules("") == []


def test_parse_dhcp_pools_and_excluded_addresses():
    pool_output = """
ip dhcp pool LAN_POOL
 network 192.168.10.0 255.255.255.0
 default-router 192.168.10.1
 dns-server 8.8.8.8
 domain-name lab.local
 lease 7
!
"""
    excl_output = """
ip dhcp excluded-address 192.168.10.1
ip dhcp excluded-address 192.168.10.10 192.168.10.20
"""
    assert parse_dhcp_pools(pool_output) == [
        {
            "name": "LAN_POOL",
            "network": "192.168.10.0",
            "subnet": "255.255.255.0",
            "default_router": "192.168.10.1",
            "dns_server": "8.8.8.8",
            "domain_name": "lab.local",
            "lease_time": "7",
        }
    ]
    assert parse_excluded_addresses(excl_output) == [
        {"address": "192.168.10.1"},
        {"start": "192.168.10.10", "end": "192.168.10.20"},
    ]


def test_build_interface_config_commands_no_duplicate_ip():
    sl3_sub_cmds = build_interface_config_commands(
        "sl3_device", "GigabitEthernet0/2", "subinterface", "10.0.20.1", "255.255.255.0", vlan_id="20"
    )
    assert sl3_sub_cmds == [
        "interface GigabitEthernet0/2",
        "no switchport",
        "no shutdown",
        "interface GigabitEthernet0/2.20",
        "encapsulation dot1q 20",
        "ip address 10.0.20.1 255.255.255.0",
        "no shutdown",
    ]
    assert sum(1 for cmd in sl3_sub_cmds if cmd.startswith("ip address ")) == 1

    sl3_svi_cmds = build_interface_config_commands(
        "sl3_device", "Vlan10", "interface", "10.0.10.1", "255.255.255.0"
    )
    assert "no switchport" not in sl3_svi_cmds


def test_build_dhcp_commands_and_safe_edit():
    create_cmds = build_dhcp_pool_commands(
        pool_name="GUEST",
        network_address="192.168.50.0",
        subnet_mask="255.255.255.0",
        excluded_addresses=["192.168.50.1 - 192.168.50.10"],
    )
    assert create_cmds == [
        "ip dhcp pool GUEST",
        "network 192.168.50.0 255.255.255.0",
        "exit",
        "ip dhcp excluded-address 192.168.50.1 192.168.50.10",
    ]

    in_place_cmds = build_dhcp_edit_commands(
        old_pool_name="GUEST",
        pool_name="GUEST",
        network_address="192.168.50.0",
        subnet_mask="255.255.255.0",
        default_router="192.168.50.1",
    )
    assert not any(c.startswith("no ip dhcp pool") for c in in_place_cmds)
    assert "default-router 192.168.50.1" in in_place_cmds
    assert "no dns-server" in in_place_cmds


def test_acl_move_commands_and_rollback_and_helpers():
    rule1 = {"sequence": "10", "rule": "permit ip any any"}
    rule2 = {"sequence": "20", "rule": "deny tcp any any"}
    assert build_move_rule_commands("ACL1", rule1, rule2) == [
        "ip access-list extended ACL1",
        "no 10",
        "no 20",
        "20 permit ip any any",
        "10 deny tcp any any",
    ]
    assert build_move_rule_rollback_commands("ACL1", rule1, rule2) == [
        "ip access-list extended ACL1",
        "no 10",
        "no 20",
        "10 permit ip any any",
        "20 deny tcp any any",
    ]
    assert build_acl_rule("permit", "TCP", "host", "host 10.0.0.1", "", "network", "192.168.1.0", "0.0.0.255") == (
        "permit tcp host 10.0.0.1 192.168.1.0 0.0.0.255"
    )
    assert clean_backup_commands("Building configuration...\n!\nhostname R1\nend\n") == ["hostname R1"]
    assert has_ios_error("% Invalid input detected") is True
    assert build_switchport_commands("sl3_device", "Gi0/1", "access", vlan="10")[2] == "switchport"
