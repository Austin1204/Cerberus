# Cerberus

**Cerberus: A Closed-Loop Multi-Agent Framework for Autonomous Security Operations**

Closed-loop pipeline: `Detect -> Investigate -> Propose -> Assess -> Execute -> Verify`

## Monorepo Structure

- `backend/` — FastAPI API gateway, ingestion normalizer, 12-entity Data Lake ORM & hash-chained audit log, hybrid rule/IOC + ML detection, Neo4j/Qdrant knowledge stores, LangGraph 8-agent orchestration, and n8n execution/verification.
- `frontend/` — React + TypeScript SOC UI (Dashboard, Alerts & Incidents, AI SOC Chat, Analytics & Reports, Admin/Audit).
- `infra/` — PostgreSQL init SQL, Neo4j constraints, Qdrant collection config, and n8n workflow exports.
- `data/` — `raw/`, `processed/`, and `fixtures/` datasets.
- `tests/` — `pytest` suites (`unit/`, `integration/`, `security_drills/`).
- `docs/` — SRS (`srs.md`), architecture, OpenAPI notes, user guide, and deployment instructions.

## Quick Start

1. Copy `.env.example` to `.env` and set `JWT_SECRET`, `LLM_API_KEY`, and database credentials.
2. Launch the full stack:
   ```bash
   docker compose up --build
   ```
3. Run tests:
   ```bash
   pytest
   ```
