from concurrent.futures import ThreadPoolExecutor
from celery import Celery

from app.core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "sentinel_x",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
)
celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
)

# Local fallback thread pool when Redis/Celery broker is not running
local_executor = ThreadPoolExecutor(max_workers=max(4, settings.MAX_SWARM_WORKERS))
