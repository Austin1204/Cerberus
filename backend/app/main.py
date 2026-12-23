"""FastAPI API Gateway entrypoint for Cerberus."""

from __future__ import annotations

from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select, text

from app.api.routes import actions, admin, alerts, analytics, auth, chat, incidents, ingestion
from app.core.config import get_settings
from app.core.security import Role, hash_password
from app.db.models import User
from app.db.session import SessionLocal, init_db

logging.basicConfig(
    level=logging.INFO,
    format='{"ts":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}',
)


def _seed_default_users() -> None:
    """Seed initial RBAC users if the users table is empty."""
    defaults = [
        ("admin", "Admin@Cerberus2026!", str(Role.ADMIN)),
        ("lead", "Lead@Cerberus2026!", str(Role.APPROVER)),
        ("analyst", "Analyst@Cerberus2026!", str(Role.SOC_ANALYST)),
        ("manager", "Manager@Cerberus2026!", str(Role.MANAGEMENT)),
    ]
    with SessionLocal() as db:
        existing = db.execute(select(User).limit(1)).scalar_one_or_none()
        if existing is not None:
            return
        for username, password, role in defaults:
            db.add(User(username=username, password_hash=hash_password(password), role=role))
        db.commit()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    if settings.cerberus_env == "production" and settings.jwt_secret == "change-me-in-production":
        raise RuntimeError("Refusing to start in production with default JWT_SECRET")
    init_db()
    _seed_default_users()
    yield


app = FastAPI(
    title="Cerberus SOC API Gateway",
    version="0.1.0",
    description="Closed-loop multi-agent SOC automation platform.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router, prefix="/api/v1/auth", tags=["auth"])
app.include_router(ingestion.router, prefix="/api/v1/ingestion", tags=["ingestion"])
app.include_router(alerts.router, prefix="/api/v1/alerts", tags=["alerts"])
app.include_router(incidents.router, prefix="/api/v1/incidents", tags=["incidents"])
app.include_router(actions.router, prefix="/api/v1/actions", tags=["actions"])
app.include_router(chat.router, prefix="/api/v1/chat", tags=["chat"])
app.include_router(analytics.router, prefix="/api/v1/analytics", tags=["analytics"])
app.include_router(admin.router, prefix="/api/v1/admin", tags=["admin"])


@app.get("/health", tags=["health"])
def health_check() -> dict[str, str]:
    """Liveness check endpoint."""
    return {"status": "ok"}


@app.get("/ready", tags=["health"])
def readiness_check() -> dict[str, object]:
    """Readiness probe checking PostgreSQL connectivity."""
    db_ok = False
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
            db_ok = True
    except Exception:  # noqa: BLE001
        db_ok = False
    return {"status": "ready" if db_ok else "degraded", "postgres": db_ok}
