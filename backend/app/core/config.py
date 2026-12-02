from functools import lru_cache
from pathlib import Path
from typing import List
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "SENTINEL-X"
    APP_ENV: str = "development"
    DEBUG: bool = False
    SECRET_KEY: str = "sentinel-x-dev-secret-key-please-override-in-env-123456"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480

    DATABASE_URL: str = f"sqlite:///{(PROJECT_ROOT / 'data' / 'sentinel_x.db').as_posix()}"

    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"

    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"

    DATA_DIR: str = "./data"
    MODELS_DIR: str = "./models"
    CAPTURES_DIR: str = "./captures"
    REPORTS_DIR: str = "./reports"
    LOGS_DIR: str = "./logs"

    MAX_UPLOAD_MB: int = 100
    CAPTURE_PAYLOAD_ENABLED: bool = False
    LIVE_CAPTURE_MAX_PACKETS_PER_SESSION: int = 50000

    SURICATA_BINARY_PATH: str = ""
    SURICATA_EVE_LOG_PATH: str = ""

    FIREWALL_BACKEND: str = "simulation"
    FIREWALL_DRY_RUN: bool = True
    FIREWALL_REQUIRE_APPROVAL: bool = True
    FIREWALL_DEFAULT_TTL_MINUTES: int = 60

    MAX_SWARM_WORKERS: int = 12
    AGENT_POLL_INTERVAL_SECONDS: int = 2

    LLM_PROVIDER: str = "none"
    OPENAI_API_KEY: str = ""
    GEMINI_API_KEY: str = ""

    SEED_ADMIN_USERNAME: str = "admin"
    SEED_ADMIN_EMAIL: str = "admin@sentinelx.edu"
    SEED_ADMIN_PASSWORD: str = "admin"

    def resolve_path(self, raw_path: str) -> Path:
        p = Path(raw_path)
        if not p.is_absolute():
            p = (PROJECT_ROOT / p).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def data_path(self) -> Path:
        return self.resolve_path(self.DATA_DIR)

    @property
    def models_path(self) -> Path:
        return self.resolve_path(self.MODELS_DIR)

    @property
    def captures_path(self) -> Path:
        return self.resolve_path(self.CAPTURES_DIR)

    @property
    def reports_path(self) -> Path:
        p = self.resolve_path(self.REPORTS_DIR)
        (p / "charts").mkdir(parents=True, exist_ok=True)
        return p

    @property
    def logs_path(self) -> Path:
        return self.resolve_path(self.LOGS_DIR)

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def resolved_database_url(self) -> str:
        url = self.DATABASE_URL
        if url.startswith("sqlite:///./"):
            rel = url.replace("sqlite:///./", "", 1)
            abs_db = (PROJECT_ROOT / rel).resolve()
            abs_db.parent.mkdir(parents=True, exist_ok=True)
            return f"sqlite:///{abs_db.as_posix()}"
        return url


@lru_cache()
def get_settings() -> Settings:
    return Settings()
