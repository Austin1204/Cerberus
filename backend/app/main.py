"""FastAPI API Gateway entrypoint for Cerberus."""

from fastapi import FastAPI

from app.api.routes import actions, admin, alerts, analytics, auth, chat, incidents, ingestion

app = FastAPI(
    title="Cerberus SOC API Gateway",
    version="0.1.0",
    description="Closed-loop multi-agent SOC automation platform.",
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
