from contextlib import contextmanager
import logging

from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException
from paramiko.ssh_exception import AuthenticationException, SSHException

logger = logging.getLogger(__name__)


class CiscoError(Exception):
    """Base error for Cisco device automation failures."""


class CiscoAuthError(CiscoError):
    """Raised when SSH/enable authentication fails."""


class CiscoConnectionError(CiscoError):
    """Raised when connecting to or communicating with a Cisco device fails."""


class CiscoCommandError(CiscoError):
    """Raised when Cisco IOS rejects a configuration command."""


def build_netmiko_device(device_info):
    """Construct a Netmiko ConnectHandler parameter dictionary with explicit timeouts."""
    device = {
        "device_type": device_info.get("device_type") or "cisco_ios",
        "ip": device_info["ip"],
        "username": device_info["username"],
        "password": device_info["password"],
        "port": 22,
        "conn_timeout": 10,
        "auth_timeout": 10,
        "banner_timeout": 15,
    }
    if device_info.get("secret"):
        device["secret"] = device_info["secret"]
    return device


@contextmanager
def connect_cisco_device(device_info):
    """Connect to a Cisco IOS device via Netmiko and translate low-level exceptions."""
    device = build_netmiko_device(device_info)
    ip_addr = device_info.get("ip", "unknown")
    try:
        with ConnectHandler(**device) as net_connect:
            if device.get("secret") or not net_connect.check_enable_mode():
                net_connect.enable()
            yield net_connect
    except (NetmikoAuthenticationException, AuthenticationException) as exc:
        logger.warning("Authentication failed for Cisco device %s: %s", ip_addr, exc)
        raise CiscoAuthError(f"Authentication failed for device {ip_addr}") from exc
    except (NetmikoTimeoutException, SSHException, OSError) as exc:
        logger.warning("Connection failed for Cisco device %s: %s", ip_addr, exc)
        raise CiscoConnectionError(f"Unable to connect to device {ip_addr}") from exc


def send_structured_command(net_connect, command):
    """Attempt TextFSM structured parsing via Netmiko, falling back to raw output cleanly."""
    try:
        return net_connect.send_command(command, use_textfsm=True)
    except TypeError:
        return net_connect.send_command(command)
    except Exception as exc:
        logger.debug("TextFSM parsing failed for '%s', falling back to raw output: %s", command, exc)
        return net_connect.send_command(command)
