# Cerberus: A Closed-Loop Multi-Agent Framework for Autonomous Security Operations

**Course:** CSD 415 Project Phase 1 (October 2026)  
**Institution:** Department of Computer Engineering, Model Engineering College, Ernakulam (APJ Abdul Kalam Technological University)  
**Team:**
- `23CS17` (`MDL23CS052`) — Austin T Amel
- `23CS30` (`MDL23CS088`) — Jacob Sunny Menachery
- `23CS49` (`MDL23CS150`) — Priya M
- `23CS52` (`MDL23CS157`) — Ron Ebenezer Abraham

**Guide & Coordinator:** Sreekumar K (Associate Professor, Computer Engineering)  
**Head of Department:** Dr. Sindhu L (Professor, Computer Engineering)

---

## 1. Abstract & Objectives

Cerberus is a closed-loop multi-agent framework that automates Security Operations Center (SOC) activity using autonomous AI agents while keeping humans in control of risk.

**Closed Loop:** `Detect -> Investigate -> Propose -> Assess -> Execute -> Verify` (with verification results feeding back into detection, investigation, and risk components).

### Objectives
- Automate security operations with autonomous AI agents
- Improve threat detection accuracy
- Reduce Mean Time to Respond (MTTR)
- Automate incident investigation and response
- Provide explainable AI-driven security insights
- Enable scalable security monitoring
- Support intelligent threat investigation
- Provide automated incident remediation
- Provide controlled autonomous response
- Maintain continuous verification and feedback

---

## 2. Problem Statement & Proposed Solution

### Problem Statement
Manual, analyst-driven SOC workflows struggle with growing telemetry volumes, resulting in alert fatigue, slow investigation, and long response times. Point solutions for detection, investigation, and response are rarely integrated into a single accountable, auditable loop.

### Proposed Solution
- **Data Ingestion & Data Lake:** Collects and normalises telemetry into a central Data Lake (PostgreSQL relational store, Neo4j Community Edition knowledge graph, Qdrant vector store).
- **Detection Agent:** Hybrid detection using deterministic rules, signatures, IOCs, and ML models (scikit-learn / XGBoost) with automatic rule/IOC fallback.
- **Investigation Group (Threat, Analysis, Investigation, Knowledge Agents):** Investigates alerts using provenance-aware RAG (Qdrant + local BGE Sentence Transformers embeddings) and a Neo4j knowledge graph, reasoning via OpenRouter (`anthropic/claude-haiku-5.5` with a lower-cost open-weight fallback).
- **Response Agent:** Proposes remediation actions from a permitted action set with **no direct execution authority**.
- **Risk Agent:** Computes risk scores and validates every proposed action against Zero-Trust policy (`allow`, `require_approval`, `deny`), defaulting to `deny` or `require_approval` on any failure.
- **Deterministic Execution (n8n):** Approved actions are executed only via predefined n8n workflows—never free-form agent execution.
- **Verification Agent:** Compares expected vs. observed state, records outcomes, and feeds verification results back into detection, investigation, and risk components.
- **API Gateway & UI:** FastAPI REST Gateway with salted password hashes, JWT auth, RBAC, hash-chained tamper-evident audit log, and a React web UI.

---

## 3. User Classes & RBAC Roles

| Role | Capabilities |
| :--- | :--- |
| **SOC Analyst** | View SOC dashboard, browse alerts & incidents, query AI SOC chat, review agent explanations |
| **Approver / SOC Lead** | All analyst views + approve or reject high-risk response actions |
| **Administrator** | Manage users, roles, policies, configuration, and view/verify the hash-chained audit log |
| **Management / Report Consumer** | View analytics and reports (MTTR, alert/incident trends, response outcomes) |

---

## 4. Functional Requirements Summary (FR 1.1 – FR 1.9)

- **FR 1.1 Data Collection & Ingestion:** Collect telemetry, normalise into common event schema, flag/log malformed records (quarantine), store with timestamp and source IDs.
- **FR 1.2 Threat Detection:** Rules/signatures/IOCs + ML models, alert generation, automatic fallback to rules/IOCs if ML fails.
- **FR 1.3 Investigation & Knowledge Retrieval:** Threat, Analysis, Knowledge (provenance-aware RAG over Qdrant), Investigation (Neo4j attack-path correlation + OpenRouter LLM with fallback), evidence-backed explanations.
- **FR 1.4 Response Proposal:** Propose from permitted action set; no direct execution authority; pass all proposals to risk/policy.
- **FR 1.5 Risk Assessment & Policy Validation:** Risk score using incident + asset context; Zero-Trust policy (`allow`, `require_approval`, `deny`); explicit human approval for high-risk; record approver identity.
- **FR 1.6 Response Execution & Verification:** Execute via predefined n8n workflows; Verification Agent confirms expected vs. observed state and feeds back to detection/investigation/risk.
- **FR 1.7 API Gateway, Auth & RBAC:** Salted password hashes, signed expiring JWT, JWT required on all routes except login, log failed auth attempts, RBAC on all operations, LangGraph orchestration.
- **FR 1.8 UI & AI SOC Chat:** Dashboard, Alerts & Incidents with approvals, grounded AI SOC Chat with references, Analytics & Reports.
- **FR 1.9 Data Lake & Audit:** Hold vulnerabilities, incidents, knowledge, users, inventory; SHA-256 hash-chained audit log + verification routine.

---

## 5. Non-Functional Requirements Summary (NFR 1.1 – NFR 1.4)

- **Security:** Salted hashes, least-privilege RBAC, input validation, no unrestricted execution, prompt-injection defence (logs/RAG treated as untrusted), no secrets in code/logs, PII/secret redaction before LLM transmission, tamper-evident audit log.
- **Performance:** Reduce MTTR, <100k tokens per LLM request, smallest suitable model, prompt caching, filtered incidents only.
- **Safety:** Fail-closed Risk Agent (default `deny` or `require_approval`), LLM retry + fallback model + mark incomplete on failure, no data corruption on agent failure.
- **Quality:** Self-hostable on Linux via Docker Compose without GPU or proprietary cloud; externalised config; automated `pytest` suite.
