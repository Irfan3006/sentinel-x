import asyncio
from contextlib import asynccontextmanager
from fastapi import FastAPI, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address

from app.api.agents import router as agents_router
from app.api.auth import router as auth_router
from app.api.defense import router as defense_router
from app.api.detections import router as detections_router
from app.api.evaluation_ml import eval_router, ml_router
from app.api.labeling import router as labeling_router
from app.api.monitoring import router as monitoring_router
from app.api.pcap import dataset_router, pcap_router
from app.api.reports import router as reports_router
from app.api.system import router as system_router
from app.api.threat_intel import router as threat_intel_router
from app.core.config import get_settings
from app.core.security import verify_ws_token
from app.database.init_db import init_db
from app.database.session import SessionLocal
from app.monitoring.capture_service import live_capture_manager
from app.websocket.manager import ws_manager

settings = get_settings()
limiter = Limiter(key_func=get_remote_address, default_limits=["200/minute"])


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    ws_manager.set_event_loop(asyncio.get_running_loop())
    yield
    if live_capture_manager.is_running():
        live_capture_manager.stop()


app = FastAPI(
    title="SENTINEL-X API",
    description="AI Multi-Agent Network Traffic Intelligence & Defense Platform",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(monitoring_router)
app.include_router(pcap_router)
app.include_router(dataset_router)
app.include_router(detections_router)
app.include_router(threat_intel_router)
app.include_router(agents_router)
app.include_router(defense_router)
app.include_router(eval_router)
app.include_router(ml_router)
app.include_router(labeling_router)
app.include_router(reports_router)
app.include_router(system_router)


@app.get("/", tags=["Root"])
def root():
    return {
        "name": "SENTINEL-X",
        "description": "AI Multi-Agent Network Traffic Intelligence & Defense Platform",
        "docs": "/docs",
        "health": "/api/health",
    }


@app.websocket("/ws/live")
async def websocket_live_stream(
    websocket: WebSocket,
    token: str = Query(default=""),
):
    db = SessionLocal()
    try:
        user = verify_ws_token(token, db)
    finally:
        db.close()

    if not user:
        await websocket.close(code=4401, reason="Unauthorized WebSocket connection")
        return

    await ws_manager.connect(websocket)
    try:
        await websocket.send_json(
            {
                "type": "connected",
                "data": {"username": user.username, "capture": live_capture_manager.status()},
            }
        )
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_json({"type": "pong", "data": live_capture_manager.status()})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)
