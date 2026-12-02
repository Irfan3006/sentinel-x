"""Tests for LangGraph Multi-Agent Swarm, Defense dry-run/approval/rollback, and PDF reporting."""
from fastapi.testclient import TestClient


def test_agent_swarm_defense_lifecycle_and_pdf_report(
    client: TestClient,
    admin_headers: dict,
    analyst_headers: dict,
):
    # 1. Verify all 6 agents exist and execute LangGraph swarm
    agents_res = client.get("/api/agents", headers=admin_headers)
    assert agents_res.status_code == 200
    agents = agents_res.json()
    assert len(agents) == 6

    swarm_res = client.post("/api/agents/swarm/run", json={"generate_report": False}, headers=analyst_headers)
    assert swarm_res.status_code == 200, swarm_res.text

    logs_res = client.get("/api/agents/logs", headers=admin_headers)
    assert logs_res.status_code == 200
    assert len(logs_res.json()) > 0

    # 2. Controlled Defense: invalid IP rejected
    bad_prop = client.post(
        "/api/defense/proposals",
        json={"target_ip": "10.0.0.1; rm -rf /", "reason": "Injection test"},
        headers=analyst_headers,
    )
    assert bad_prop.status_code == 400

    # Valid proposal enters PENDING_APPROVAL
    prop = client.post(
        "/api/defense/proposals",
        json={"target_ip": "10.99.0.123", "reason": "Lab port scan test", "severity": "HIGH", "action_type": "BLOCK_IP"},
        headers=analyst_headers,
    )
    assert prop.status_code == 200, prop.text
    rule_id = prop.json()["id"]
    assert prop.json()["status"] == "PENDING_APPROVAL"

    # Analyst cannot approve firewall rule
    forbidden = client.post("/api/defense/approve", json={"rule_id": rule_id}, headers=analyst_headers)
    assert forbidden.status_code == 403

    # Admin approves -> runs in safe DRY-RUN / SIMULATION mode
    approved = client.post("/api/defense/approve", json={"rule_id": rule_id}, headers=admin_headers)
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "DRY_RUN"
    assert approved.json()["is_dry_run"] is True

    # Admin unblocks / rolls back
    unblocked = client.post("/api/defense/unblock", json={"rule_id": rule_id}, headers=admin_headers)
    assert unblocked.status_code == 200
    assert unblocked.json()["status"] == "ROLLED_BACK"

    # 3. PDF Report Generation & Download
    rep = client.post(
        "/api/reports/generate",
        json={"title": "QA Automated Security Report"},
        headers=analyst_headers,
    )
    assert rep.status_code == 200, rep.text
    report_id = rep.json()["id"]

    dl = client.get(f"/api/reports/{report_id}/download", headers=analyst_headers)
    assert dl.status_code == 200
    assert dl.headers["content-type"] == "application/pdf"
    assert dl.content[:4] == b"%PDF"
