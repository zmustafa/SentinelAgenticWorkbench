# Sentinel Agent Workbench (`SAW`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Sentinel Agent Workbench (`SAW`)** is a self-hosted, AI-driven security operations, threat hunting, detection engineering, and SIEM FinOps workbench for **Microsoft Sentinel** that runs inside your own Azure subscription (`https://github.com/zmustafa/SentinelAgentWorkbench`).

Connect `SAW` to one or more Microsoft Sentinel / Log Analytics workspaces (including multi-tenant Azure Lighthouse estates and multi-cloud tables such as AWS VPC Flow, CloudTrail, GuardDuty, GCP, and custom `_CL` logs), bring your own LLM provider keys, and investigate threats with an autonomous **SOC War Room** of specialist AI agents—backed by guarded KQL execution, live Entra ID and Azure Resource Graph context, forensic case management, approval-gated reversible containment, and proactive Sentinel FinOps.

---

## Key Capabilities

- **Conversational Threat Hunting & Split KQL Drawer (`/chat`):** Multi-session conversational hunting across 100% of native, ASIM (`_Im_*`), multi-cloud, and custom `*_CL` workspace tables with mandatory `TimeGenerated` bounds, row/byte guardrails, scan-volume telemetry (`scanned_mb`, `duration_ms`), and interactive KQL editing.
- **Autonomous SOC War Room:** Parallel specialist investigation agents (Scout, Network/CloudTrail, Identity/UEBA, Endpoint, Threat Intel) paired with a **Devil's Advocate / Skeptic** verifier that tests benign hypotheses to eliminate false positives before synthesizing a MITRE ATT&CK kill-chain report.
- **Unified Incidents Cockpit & Attack Graph (`/incidents`, `/graph`):** Cross-workspace Microsoft Sentinel incident queue with deterministic + AI triage scoring, entity chips, and interactive Cytoscape / XYFlow blast-radius graphs with chronological replay.
- **Forensic Case Files & SHA-256 Evidence Locker (`/cases`, `/evidence`):** Durable forensic timelines, STIX 2.1 / CSV / Markdown IOC exports, executive PDF incident reports, Sentinel incident writeback, and immutable KQL query/result snapshots sealed with canonical SHA-256 chain-of-custody verification.
- **Human-Approved, Reversible SOAR (`/approvals`):** Read-only by default. Containment and writeback actions (Sentinel incident updates, Watchlists, Threat Intel indicators, Entra session revocation/account disable, NSG blocks, Logic Apps) require explicit RBAC approval, run blast-radius prechecks, snapshot pre-change state, and support **1-click rollback**.
- **Proactive SOC Engineering & Sentinel FinOps (`/proactive`):**
  - **MITRE ATT&CK Coverage Matrix (`/coverage`):** Compares populated tables against active Analytics Rules (Green / Red / Amber / Grey).
  - **AI KQL Rule Studio (`/rule-studio`):** Schema-aware KQL detection authoring with non-destructive 7/14/30-day historical backtesting and ARM/Bicep/YAML export.
  - **Sentinel Ingestion FinOps (`/finops`):** Per-table GB burn treemaps, Commitment Tier calculator, spike forensics, **Zombie Table** detection, and DCR `transformKql` cost-reduction wizard.
  - **Connector Health & Rule Tuner (`/connector-health`, `/rule-tuning`):** Silent Log Source time-series anomaly radar and noisy rule false-positive exclusion tuning.
  - **Entra ID Identity Workbench (`/entra`):** Identity posture, Conditional Access simulator, PIM/privileged roles, app credential hygiene, and principal investigation.
- **Custom Agent Studio & Automations (`/automations`):** No-code Custom SOC Sub-Agent Builder (with AI Wizard & Prompt Enhancer), cron Scheduled Hunts, parameterized KQL Workbooks, multi-step Hunting Playbooks, Shift/Morning SOC Insight Packs (`/insights`), and outbound connectors (Teams, Slack, Jira, ServiceNow, PagerDuty, Logic Apps).
- **Bring Your Own LLM (Zero SCU Tax):** Supports 15+ providers out of the box (Azure OpenAI, Microsoft Foundry, OpenAI, Claude, Gemini, GitHub Copilot/Models, Grok, Mistral, OpenRouter, Ollama, LM Studio). All providers default to disabled until explicitly configured.
- **Built-In Synthetic Breach Demo (`contoso-global-sec-ws`):** Evaluate every workflow in seconds with 1-click synthetic multi-cloud intrusion data (*Operation CloudPivot*) before connecting live credentials.

---

## Architecture Overview

`SAW` packages the **FastAPI** async backend (`Python 3.12`), the compiled **React 19 + TypeScript + Tailwind CSS 4** SPA, the in-process **Sentinel MCP** server (`azure-monitor-query` + `SecurityInsights` ARM), and the vendored **EntraID (Microsoft Graph) MCP** server into a **single hardened non-root container image** (`UID 1000`, `saw`).

- **Production:** Single Azure Container App (`port 8000`) + Azure Database for PostgreSQL Flexible Server (`Standard_B1ms` default) + Azure Files (`/app/.data` for encrypted keys and forensic evidence blobs), with optional VNet injection and Private Endpoints (`deploy/production.bicepparam`).
- **Local Development:** Zero-Docker native mode on SQLite (`backend/.data/saw.db`, backend `:35001`, Vite `:35000`) or full local stack via `docker compose up --build`.

---

## Quickstart

### Option 1 — Local Native Development (Windows / macOS / Linux)

```powershell
# 1. Copy local environment template
Copy-Item .env.example .env

# 2. Backend (Python 3.12+ on port 35001, SQLite by default)
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
python -m uvicorn app.main:app --host 127.0.0.1 --port 35001

# 3. Frontend (Node.js 22+ on port 35000, in a second terminal)
cd frontend
npm ci
npm run dev
```

Open <http://localhost:35000>. On first launch, configure an AI provider under **Settings → AI Providers** and either **Load Synthetic Breach Demo (`contoso-global-sec-ws`)** or connect a live Microsoft Sentinel workspace under **Settings → Sentinel Workspaces & TI**.

### Option 2 — Docker Compose (PostgreSQL + Redis + Backend + Frontend)

```powershell
Copy-Item .env.example .env
docker compose up --build
```

### Option 3 — Azure Container Apps Deployment (`deploy/main.bicep`)

```powershell
az group create --name rg-saw --location westus3
az deployment group create `
  --resource-group rg-saw `
  --template-file deploy/main.bicep `
  --parameters appName=sentinel-agent-workbench `
               acknowledgePublicDatabaseAccess=No `
               privateNetworking=Yes `
               adminPassword='<strong-bootstrap-admin-password>' `
               postgresAdminPassword='<strong-postgres-admin-password>'
```

For production HA + Private Endpoints, use `deploy/production.bicepparam` with `SAW_ADMIN_PASSWORD` and `SAW_POSTGRES_PASSWORD` set in your shell environment.

### Target Sentinel Workspace RBAC

Grant the Container App's System-Assigned Managed Identity (or dedicated Service Principal) least-privilege access on target workspaces:

| Capability Tier | Built-In Azure Role | Role GUID |
| :--- | :--- | :--- |
| **Read-Only Hunting, War Room, Coverage & FinOps (Default)** | `Microsoft Sentinel Reader` | `8d289c81-5878-46d4-8554-54e1e3d8b5cb` |
| **Optional Incident Triage & Watchlist/Comment Writeback** | `Microsoft Sentinel Responder` | `3e150937-b8fe-4cfb-8069-0eaf05ecd056` |
| **Optional Rule Studio Deployment & Logic App Playbooks** | `Microsoft Sentinel Contributor` | `ab8e14d6-4a74-4a29-9ba8-549422addade` |
| **Optional Cloud Asset Resolution (`Azure Resource Graph`)** | `Reader` | `acdd72a7-3385-48ef-bd42-f606fba81ae7` |

---

## Security & Verification Gates

- **Read-Only by Default:** All mutating tools sit behind `AGENT_WRITE_POLICY=gated` and explicit SOAR human approval (`soar.approve`).
- **Encrypted Secrets at Rest:** Workspace SPN credentials, OAuth tokens, Threat Intel keys, and reversible SOAR snapshots are encrypted via Fernet (`SECRETS_ENCRYPTION_KEY`).
- **Hardened Supply Chain:** Digest-pinned base images, non-root `saw` runtime (`UID 1000`), Ruff `S`/`ASYNC` static analysis, Bandit, `gitleaks`, and automated branding/identifier gates:

```powershell
python scripts/verify_clean_branding.py
python scripts/check_live_identifiers.py
cd backend; ruff check .; pytest -q
cd ../frontend; npm run build; npm run budget
```

---

## Contributing & Security

- Contribution workflow: [CONTRIBUTING.md](CONTRIBUTING.md)
- Private vulnerability disclosure: [SECURITY.md](SECURITY.md)
- Third-party OSS attributions: [NOTICE](NOTICE)

## License

Copyright (c) 2026 Zeeshan Mustafa (`@zmustafa`). Released under the [MIT License](LICENSE).
