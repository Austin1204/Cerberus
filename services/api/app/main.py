from fastapi import FastAPI

app = FastAPI(title="Cerberus API", version="0.1.0")


@app.get("/health")
async def health_check() -> dict[str, str]:
    """Return basic service health status."""
    return {"status": "ok", "service": "cerberus-api"}
