# OpenAPI / Swagger API Gateway Notes

Once the backend is running, interactive API documentation is served automatically by FastAPI:
- **Swagger UI:** `http://localhost:8000/docs`
- **ReDoc:** `http://localhost:8000/redoc`
- **OpenAPI JSON:** `http://localhost:8000/openapi.json`

## Planned Route Groups
- `POST /api/v1/auth/login`, `GET /api/v1/auth/me`
- `POST /api/v1/ingestion/events`
- `GET /api/v1/alerts`, `GET /api/v1/incidents`, `POST /api/v1/incidents/{id}/investigate`
- `GET /api/v1/actions`, `POST /api/v1/actions/{id}/approve`, `POST /api/v1/actions/{id}/reject`
- `POST /api/v1/chat`
- `GET /api/v1/analytics/summary`
- `GET /api/v1/admin/users`, `GET /api/v1/admin/audit`, `POST /api/v1/admin/audit/verify`
