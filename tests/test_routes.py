from io import BytesIO
from pathlib import Path
import re
from unittest.mock import MagicMock

import pytest

import app as app_module
import db


@pytest.fixture
def isolated_app(tmp_path, monkeypatch):
    db_file = str(tmp_path / "network_automation.db")
    monkeypatch.setattr(db, "DB_PATH", db_file)
    db.init_db()
    app_module.app.config["TESTING"] = True
    app_module.app.config["CSRF_ENABLED"] = True
    return app_module.app


@pytest.fixture
def client(isolated_app):
    return isolated_app.test_client()


def _get_csrf(client, path="/login"):
    client.get(path)
    with client.session_transaction() as sess:
        return sess.get("_csrf_token")


@pytest.fixture
def auth_client(isolated_app):
    authed = isolated_app.test_client()
    csrf = _get_csrf(authed, "/login")
    resp = authed.post(
        "/login",
        data={"username": "admin", "password": "admin", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert resp.location.endswith("/main")
    return authed


def _session_csrf(client):
    with client.session_transaction() as sess:
        return sess["_csrf_token"]


def _mock_netmiko(monkeypatch):
    mock_conn = MagicMock()
    mock_conn.__enter__.return_value = mock_conn
    mock_conn.__exit__.return_value = False
    mock_conn.check_enable_mode.return_value = False
    mock_conn.send_config_set.return_value = "Router(config)#"
    mock_conn.send_command.return_value = ""
    mock_handler = MagicMock(return_value=mock_conn)
    monkeypatch.setattr("cisco.client.ConnectHandler", mock_handler)
    return mock_handler, mock_conn


def test_csrf_blocks_missing_or_invalid_tokens(client):
    client.get("/login")
    missing = client.post("/login", data={"username": "admin", "password": "admin"})
    assert missing.status_code == 403

    bad = client.post("/login", data={"username": "admin", "password": "admin", "csrf_token": "wrong"})
    assert bad.status_code == 403


def test_login_rejects_legacy_backdoor_and_accepts_admin(client):
    csrf = _get_csrf(client, "/login")
    bad = client.post("/login", data={"username": "1", "password": "1", "csrf_token": csrf})
    assert bad.status_code == 200
    assert b"Invalid username or password" in bad.data

    good = client.post("/login", data={"username": "admin", "password": "admin", "csrf_token": csrf})
    assert good.status_code == 302
    assert good.location.endswith("/main")


@pytest.mark.parametrize(
    "route",
    [
        "/main",
        "/logs",
        "/router/device",
        "/switchlayer2/device",
        "/switchlayer3/device",
        "/router/interface_config",
        "/router/acl_config",
        "/router/nat_config",
        "/router/static_route",
        "/dhcp/create",
        "/import_backup_page/router",
        "/switchlayer2/interface_config",
        "/switchlayer2/vlan_management",
        "/switchlayer3/acl_config",
        "/switchlayer3/dhcp_config",
        "/switchlayer3/interface_config",
        "/switchlayer3/layer3_interface_config",
        "/switchlayer3/nat_config",
        "/switchlayer3/static_route",
        "/switchlayer3/vlan_management",
    ],
)
def test_page_routes_auth_and_200(client, auth_client, route):
    unauth = client.get(route, follow_redirects=False)
    assert unauth.status_code == 302
    assert unauth.location.endswith("/login")

    ok = auth_client.get(route)
    assert ok.status_code == 200


@pytest.mark.parametrize(
    "method,route",
    [
        ("GET", "/get_devices"),
        ("GET", "/get_devices_sl3"),
        ("GET", "/get_interfaces?device_id=1&device_p=router_device"),
        ("GET", "/get_vlans?device_id=1&device_p=sl2_device"),
        ("POST", "/devices/delete/1?device_p=sl2_device"),
        ("POST", "/create_vlan"),
    ],
)
def test_unauthenticated_api_routes_return_401(client, method, route):
    headers = {"X-CSRF-Token": _get_csrf(client, "/login")} if method == "POST" else {}
    resp = client.open(route, method=method, headers=headers)
    assert resp.status_code == 401
    assert resp.get_json()["status"] == "error"


def test_device_credentials_are_encrypted_at_rest_and_crud_works(auth_client):
    csrf = _session_csrf(auth_client)

    bad_add = auth_client.post(
        "/add/device/switchlayer2",
        data={
            "csrf_token": csrf,
            "hostname": "BAD-SW",
            "ip_address": "999.999.1.1",
            "user": "cisco",
            "password": "pw",
            "secret_password": "sec",
        },
    )
    assert bad_add.status_code == 200
    assert b"Invalid IPv4 address format" in bad_add.data

    for idx in range(1, 12):
        resp = auth_client.post(
            "/add/device/switchlayer2",
            data={
                "csrf_token": csrf,
                "hostname": f"SW-L2-{idx}",
                "ip_address": f"10.0.0.{idx}",
                "user": "cisco",
                "password": "super-secret-password",
                "secret_password": "enable-secret-value",
            },
            follow_redirects=False,
        )
        assert resp.status_code == 302

    # Verify raw DB stores Fernet ciphertext (enc::...) and never plaintext
    with db.get_db() as conn:
        raw_row = conn.execute("SELECT password, secret_password FROM devices WHERE id = 1").fetchone()
        assert raw_row["password"].startswith("enc::")
        assert raw_row["secret_password"].startswith("enc::")
        assert "super-secret-password" not in raw_row["password"]

    # Paginated list must never contain password fields
    rows, total_pages = db.list_devices_paginated("sl2_device", 1)
    assert total_pages == 2
    assert "password" not in rows[0]

    page0 = auth_client.get("/switchlayer2/device/0")
    assert page0.status_code == 200
    assert b"SW-L2-1" in page0.data

    page2 = auth_client.get("/switchlayer2/device/2")
    assert page2.status_code == 200
    assert b"SW-L2-11" in page2.data

    edit_resp = auth_client.post(
        "/edit/device/switchlayer2/1",
        data={
            "csrf_token": csrf,
            "hostname": "SW-L2-1-UPDATED",
            "ip_address": "10.0.0.101",
            "user": "cisco",
            "password": "pw2",
            "secret_password": "sec2",
        },
        follow_redirects=False,
    )
    assert edit_resp.status_code == 302
    info = db.get_device_info(1, "sl2_device")
    assert info["device_type"] == "cisco_ios"
    assert info["hostname"] == "SW-L2-1-UPDATED"
    assert info["ip"] == "10.0.0.101"
    assert info["password"] == "pw2"
    assert info["secret"] == "sec2"

    del_resp = auth_client.post(
        "/devices/delete/1?device_p=sl2_device",
        headers={"X-CSRF-Token": csrf},
    )
    assert del_resp.status_code == 200
    assert del_resp.get_json()["success"] is True
    assert db.get_device_info(1, "sl2_device") is None


def test_sl3_vlan_routes_use_sl3_device_table(auth_client, monkeypatch):
    csrf = _session_csrf(auth_client)
    dev_id = db.create_device("sl3_device", "10.1.1.1", "admin", "pw", "sec", "SW-L3")
    mock_handler, mock_conn = _mock_netmiko(monkeypatch)

    create_resp = auth_client.post(
        "/create_vlan",
        data={
            "csrf_token": csrf,
            "device_id": str(dev_id),
            "device_p": "sl3_device",
            "vlan_id": "20",
            "vlan_name": "SERVERS",
        },
    )
    assert create_resp.status_code == 200
    assert create_resp.get_json()["status"] == "success"
    assert mock_handler.call_args.kwargs["ip"] == "10.1.1.1"
    mock_conn.send_config_set.assert_called_with(["vlan 20", "name SERVERS"])

    reserved_del = auth_client.post(
        "/delete_vlan",
        data={"csrf_token": csrf, "device_id": str(dev_id), "device_p": "sl3_device", "vlan_id": "1"},
    )
    assert reserved_del.status_code == 400


def test_acl_move_rule_rolls_back_on_ios_error(auth_client, monkeypatch):
    csrf = _session_csrf(auth_client)
    dev_id = db.create_device("router_device", "10.4.4.4", "admin", "pw", "sec", "R-ACL")
    _, mock_conn = _mock_netmiko(monkeypatch)
    mock_conn.send_command.return_value = (
        "Extended IP access list LAB_ACL\n"
        "    10 permit ip any any\n"
        "    20 deny tcp any any\n"
    )
    mock_conn.send_config_set.side_effect = ["% Invalid input detected", "Router(config)#"]

    resp = auth_client.post(
        "/move_rule",
        data={
            "csrf_token": csrf,
            "device_id": str(dev_id),
            "device_p": "router_device",
            "acl_name": "LAB_ACL",
            "sequence": "10",
            "direction": "down",
        },
    )
    assert resp.status_code == 400
    assert mock_conn.send_config_set.call_count == 2
    assert "rolled back" in resp.get_json()["message"].lower()


def test_backup_and_import_and_acl_logging(auth_client, monkeypatch):
    csrf = _session_csrf(auth_client)
    dev_id = db.create_device("router_device", "10.2.2.2", "admin", "pw", "mysecret", "R1")
    mock_handler, mock_conn = _mock_netmiko(monkeypatch)
    mock_conn.send_command.return_value = "hostname R1\n"

    backup_resp = auth_client.get(f"/backup_config/{dev_id}?device_p=router_device")
    assert backup_resp.status_code == 200
    assert mock_handler.call_args.kwargs["secret"] == "mysecret"
    assert b"hostname R1" in backup_resp.data

    mock_conn.send_config_set.side_effect = RuntimeError("SSH broken")
    import_resp = auth_client.post(
        "/import_backup",
        headers={"X-CSRF-Token": csrf},
        data={
            "device_id": str(dev_id),
            "device_p": "router_device",
            "backupFile": (BytesIO(b"hostname R1\n"), "backup.txt"),
        },
        content_type="multipart/form-data",
    )
    assert import_resp.status_code == 500
    assert "An unexpected error occurred" in import_resp.get_json()["message"]

    mock_conn.send_config_set.side_effect = None
    mock_conn.send_config_set.return_value = "Router(config)#"
    mock_conn.send_command.return_value = "Interface IP-Address OK? Method Status Protocol\nGi0/0 10.2.2.2 YES manual up up"
    acl_resp = auth_client.post(
        "/acl_config",
        data={
            "csrf_token": csrf,
            "device_id": str(dev_id),
            "device_p": "router_device",
            "acl_name": "TEST_ACL",
            "action": "permit",
            "protocol": "ip",
            "source_type": "any",
            "source_ip": "",
            "source_wildcard": "",
            "destination_type": "any",
            "destination_ip": "",
            "destination_wildcard": "",
        },
    )
    assert acl_resp.status_code == 200
    logs, _ = db.list_logs_paginated(1)
    assert any("ACL rule added to TEST_ACL" in row["event"] for row in logs)
    assert re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$", logs[0]["created_at"])


def test_no_unsafe_innerhtml_in_static_js():
    js_files = list(Path("static/js").glob("*.js"))
    assert js_files
    for js_file in js_files:
        content = js_file.read_text(encoding="utf-8")
        assert "innerHTML" not in content, f"Unexpected innerHTML in {js_file}"
