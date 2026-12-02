"""Pytest fixtures configuring an isolated database for SENTINEL-X test suite."""
import os
from pathlib import Path
import tempfile
import pytest
from fastapi.testclient import TestClient

_TEST_DIR = Path(tempfile.mkdtemp(prefix="sentinelx_test_"))
os.environ["DATABASE_URL"] = f"sqlite:///{(_TEST_DIR / 'test.db').as_posix()}"
os.environ["DATA_DIR"] = str(_TEST_DIR / "data")
os.environ["MODELS_DIR"] = str(_TEST_DIR / "models")
os.environ["CAPTURES_DIR"] = str(_TEST_DIR / "captures")
os.environ["REPORTS_DIR"] = str(_TEST_DIR / "reports")
os.environ["LOGS_DIR"] = str(_TEST_DIR / "logs")
os.environ["FIREWALL_BACKEND"] = "simulation"
os.environ["FIREWALL_DRY_RUN"] = "true"
os.environ["SECRET_KEY"] = "test-secret-key-sentinel-x-2026-at-least-64-chars-for-hmac-sha256"

from app.core.config import get_settings  # noqa: E402
get_settings.cache_clear()

from app.database.init_db import init_db  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(scope="session")
def client():
    init_db()
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="session")
def admin_headers(client: TestClient) -> dict[str, str]:
    settings = get_settings()
    res = client.post(
        "/api/auth/login",
        json={"username": settings.SEED_ADMIN_USERNAME, "password": settings.SEED_ADMIN_PASSWORD},
    )
    assert res.status_code == 200, res.text
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="session")
def analyst_headers(client: TestClient) -> dict[str, str]:
    reg = client.post(
        "/api/auth/register",
        json={
            "username": "analyst_qa",
            "email": "analyst_qa@sentinelx.edu",
            "password": "AnalystPassword!2026",
            "full_name": "QA Analyst",
        },
    )
    assert reg.status_code in (200, 201), reg.text
    login = client.post(
        "/api/auth/login",
        json={"username": "analyst_qa", "password": "AnalystPassword!2026"},
    )
    assert login.status_code == 200, login.text
    return {"Authorization": f"Bearer {login.json()['access_token']}"}
