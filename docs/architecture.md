# Cerberus Architecture Notes

## Layered Architecture (SRS Section 5.1)

1. **User Interface Layer (`frontend/`)**: React + TypeScript SPA (Dashboard, Alerts & Incidents, AI SOC Chat, Analytics & Reports, Admin/Audit).
2. **API Gateway & Security Layer (`backend/app/api/`, `core/`)**: FastAPI REST gateway, JWT authentication, RBAC (`SOC Analyst`, `Approver / SOC Lead`, `Administrator`, `Management`), input validation, and LangGraph orchestration trigger.
3. **Multi-Agent Layer (`backend/app/agents/`)**:
   - `DetectionAgent`
   - `ThreatAgent`
   - `AnalysisAgent`
   - `KnowledgeAgent`
   - `InvestigationAgent`
   - `ResponseAgent` (no direct execution authority)
   - `RiskAgent` (Zero-Trust policy gate, fail-closed)
   - `VerificationAgent` (closed-loop feedback)
4. **Data Lake & Knowledge Layer (`backend/app/db/`, `knowledge/`)**:
   - **PostgreSQL**: 12 relational entities + hash-chained `AuditEntry` log.
   - **Neo4j Community Edition**: Entity/event/CVE/MITRE attack-path graph.
   - **Qdrant + BGE Embeddings**: Provenance-tagged RAG knowledge store.
5. **Deterministic Execution (`backend/app/execution/`, `infra/n8n/`)**: Predefined n8n webhook workflows.
