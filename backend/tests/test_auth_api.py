"""Tests for JWT authentication, RBAC, health, interfaces, and system settings."""
from fastapi.testclient import TestClient


def test_health_and_unauthenticated_protection(client: TestClient):
    h = client.get("/api/health")
    assert h.status_code == 200
    body = h.json()
    assert body["database_connected"] is True
    assert "packet_capture" in body["modules"]
    assert "firewall_defense" in body["modules"]

    # Protected routes must reject unauthenticated requests
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/monitoring/interfaces").status_code == 401


def test_auth_me_and_rbac(client: TestClient, admin_headers: dict, analyst_headers: dict):
    me_admin = client.get("/api/auth/me", headers=admin_headers)
    assert me_admin.status_code == 200
    assert me_admin.json()["role"]["name"] == "admin"

    me_analyst = client.get("/api/auth/me", headers=analyst_headers)
    assert me_analyst.status_code == 200
    assert me_analyst.json()["role"]["name"] == "analyst"

    # Analyst cannot list all users or change system settings
    assert client.get("/api/auth/users", headers=analyst_headers).status_code == 403
    assert client.patch(
        "/api/settings",
        json={"key": "firewall_dry_run", "value": True},
        headers=analyst_headers,
    ).status_code == 403

    # Admin can access settings & users
    assert client.get("/api/auth/users", headers=admin_headers).status_code == 200
    assert client.get("/api/settings", headers=admin_headers).status_code == 200


def test_interface_discovery_returns_real_os_interfaces(client: TestClient, admin_headers: dict):
    res = client.get("/api/monitoring/interfaces", headers=admin_headers)
    assert res.status_code == 200
    ifaces = res.json()
    assert isinstance(ifaces, list)
    assert len(ifaces) >= 1
    assert any("name" in i and "is_up" in i for i in ifaces)
