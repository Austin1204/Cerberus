# Cerberus Deployment Instructions

## Prerequisites
- Ubuntu Linux (or Windows/macOS with Docker Desktop)
- Docker & Docker Compose v2
- Outbound HTTPS access to `LLM_BASE_URL` (OpenRouter API)

## Steps
1. Copy `.env.example` to `.env` in the repository root and configure secrets (`JWT_SECRET`, `LLM_API_KEY`, database passwords).
2. Start all services:
   ```bash
   docker compose up --build -d
   ```
3. Verify service health:
   - Backend API / Swagger: `http://localhost:8000/docs`
   - Frontend UI: `http://localhost:5173`
   - Neo4j Browser: `http://localhost:7474`
   - Qdrant Dashboard: `http://localhost:6333/dashboard`
   - n8n Editor: `http://localhost:5678`
