"""Tests for live Scapy capture start/stop, WebSocket JWT auth, overview, threat intel, and audit logs."""
import socket
import time
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
import pytest


def test_websocket_auth_and_ping_pong(client: TestClient, admin_headers: dict):
    # Unauthenticated WS must be rejected
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/live?token=invalid_token"):
            pass

    token = admin_headers["Authorization"].split(" ", 1)[1]
    with client.websocket_connect(f"/ws/live?token={token}") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "connected"
        ws.send_text("ping")
        pong = ws.receive_json()
        assert pong["type"] == "pong"


def test_live_capture_start_stop_and_overview_endpoints(client: TestClient, admin_headers: dict):
    ifaces_res = client.get("/api/monitoring/interfaces", headers=admin_headers)
    assert ifaces_res.status_code == 200
    ifaces = ifaces_res.json()
    scapy_ifaces = [i for i in ifaces if (i.get("metadata_json") or {}).get("scapy_available")]
    assert len(scapy_ifaces) >= 1

    # Prefer loopback or first active Scapy interface for safe live capture verification
    target_iface = next((i["name"] for i in scapy_ifaces if i.get("is_loopback")), scapy_ifaces[0]["name"])

    start_res = client.post(
        "/api/monitoring/start",
        json={"interface_name": target_iface, "session_name": "QA Live Capture Check"},
        headers=admin_headers,
    )
    assert start_res.status_code == 200, start_res.text
    assert start_res.json()["data_source"] == "LIVE_CAPTURE"

    # Generate benign local UDP packet so sniffer has real local traffic
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(b"sentinelx-live-probe", ("127.0.0.1", 59999))
        sock.close()
    except OSError:
        pass

    time.sleep(1.4)
    st = client.get("/api/monitoring/status", headers=admin_headers)
    assert st.status_code == 200
    assert st.json()["is_running"] is True

    stop_res = client.post("/api/monitoring/stop", headers=admin_headers)
    assert stop_res.status_code == 200
    assert stop_res.json()["status"] == "STOPPED"

    # Verify overview, traffic, flows, detections, threat intel, and audit logs
    ov = client.get("/api/monitoring/overview", headers=admin_headers)
    assert ov.status_code == 200
    assert "kpis" in ov.json() and "charts" in ov.json()

    tr = client.get("/api/monitoring/traffic", headers=admin_headers)
    assert tr.status_code == 200

    fl = client.get("/api/monitoring/flows", headers=admin_headers)
    assert fl.status_code == 200

    ti = client.post(
        "/api/threat-intel",
        json={"indicator": "198.51.100.42", "threat_category": "BOTNET", "severity": "HIGH", "is_verified": True},
        headers=admin_headers,
    )
    assert ti.status_code == 200
    assert client.get("/api/threat-intel", headers=admin_headers).status_code == 200
    assert client.get("/api/audit-logs", headers=admin_headers).status_code == 200
