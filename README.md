<div align="center">

# 🛡️ Sentinel Agentic Workbench (`SAW`)

**An AI-driven Microsoft Sentinel operations, threat-hunting, detection-engineering & SIEM FinOps workbench that runs in _your_ Azure subscription.** Point it at any Sentinel / Log Analytics workspace (including multi-cloud AWS/GCP tables and Azure Lighthouse estates), bring your own AI keys with **zero Security Compute Unit (SCU) tax**, and investigate active intrusions with a 6-agent **SOC War Room**.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](backend/pyproject.toml)
[![React 19](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)](frontend/package.json)
[![FastAPI](https://img.shields.io/badge/FastAPI-async-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

[Features](#-features) · [Screenshots](#-screenshots) · [Architecture](#-how-it-works) · [Quick Start](#-quick-start-local) · [Deploy to Azure](#-deploy-to-azure-container-apps) · [Security Model](#-security--access-model)

</div>

> 🆕 **Latest:** **Live Campaign & Wave Monitor** (`/live-watch` — *"is an attack in progress?"* delta polling with proof KQL), **Bulk Compromised-Cohort Matrix** (`/cohort-audit` — 10–100 accounts/IPv4/IPv6/hosts across `.xlsx`/`.csv` anchored to local `T0`), **Native Azure Portal Sentinel Workbook Studio & Filter Linter** (`/portal-workbooks`), **Widescreen Offline HTML Briefings** (pre-rendered inline SVG diagrams + `.docx` + bookmarked PDF), **VM/EC2 IAM & Credential-Exposure Tracer**, **Surgical `Basic`-Log Window Slicer**, and **Single-Token (`bearer_token`) Auth** with a live top-bar countdown & 1-click refresh pill.

![SOC Command Dashboard showing synthetic Operation CloudPivot telemetry](docs/assets/soc-dashboard.png)

*Screenshots use 100% synthetic `Operation CloudPivot` (`contoso-global-sec-ws`) example data—never a live tenant.*

---

## Why Sentinel Agentic Workbench?

Investigating real multi-cloud incidents in Microsoft Sentinel means jumping between Log Analytics KQL blades, Entra ID sign-in logs, AWS CloudTrail/VPC Flow tables, Resource Graph, Threat Intelligence portals, and Workbook editors—while watching out for multi-terabyte `Basic`-tier scan charges and Security Copilot SCU burn.

**Sentinel Agentic Workbench (`SAW`) puts your chosen LLM in the driver's seat behind deterministic KQL & SOAR safety rails:**

- 🧠 **Zero SCU or Data Lake Lock-In** — Works directly against **any** Microsoft Sentinel / Log Analytics workspace (`Analytics`, `Basic`, ASIM `_Im_*`, `AWSVPCFlow`, `AWSCloudTrail`, and custom `*_CL` tables) using 15+ BYO AI providers.
- 🕵️ **6-Specialist SOC War Room + Devil's Advocate** — Parallel specialists sweep network, cloud, identity, endpoint, and TI data while a dedicated **Skeptic** agent tests 30-day baselines to eliminate false positives.
- 🛡️ **Guarded KQL & Surgical `Basic`-Log Protection** — Blocks mutating/outbound KQL, auto-caps rows/timespans, self-repairs `SEM0100` column typos, and slices multi-TB `Basic` tables into pennies-scale surgical windows.
- 🏠 **Runs in Your Tenant, Safe by Default** — Single hardened non-root container (`UID 1000`); read-only by default; every SOAR containment or rule/workbook write is **human-approved, blast-radius checked, encrypted, and 1-click reversible**.

---

## ✨ Features

<table>
<tr>
<td width="50%" valign="top">

### 💬 Conversational Hunting & KQL Workbench
Multi-session Hunt Chat with SSE streaming, live KQL telemetry pills (`ms · MB scanned · rows`), `SEM0100` fuzzy column self-repair, and a resizable 4-tab drawer (**KQL Runner**, **Multi-Table IOC Sweeper**, **Schema Browser**, and **Host IAM & Creds**).

</td>
<td width="50%" valign="top">

### 🕵️ 6-Agent SOC War Room + Skeptic
Dispatch **Scout**, **Network & Cloud Trail**, **Identity & UEBA**, **Endpoint & Host**, and **Threat Intel** specialists in parallel—followed by a **Devil's Advocate (`skeptic`)** verifier and chronological **MITRE ATT&CK** kill-chain synthesis.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 📡 "Attack in Progress?" Live Wave Monitor
Pin suspected VMs, accounts, and attacker IPv4/IPv6 ranges for an active intrusion (`/live-watch`). Poll deltas since your last check (manual or 1m/2m/5m auto-poll) across process execution, web shells, IMDS, sign-ins, CloudTrail, and WAF—with **exact Proof KQL** on every hit.

</td>
<td width="50%" valign="top">

### 🧮 Bulk Compromised-Cohort Matrix
Paste 10–100 exposed accounts, IPs, or hosts—or upload `.xlsx`/`.csv` (`/cohort-audit`). Anchor `T0` in your local timezone (`CST`/`EST`/`UTC`) to compare **Pre-`T0` Baseline** vs. **Incident Window** vs. **Post-Containment** activity and spot **Non-Prod → Prod crossover**.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🕸️ Attack Graph & Host IAM Tracer
Interactive `@xyflow/react` topology (`/graph`) with a chronological `[▶ Play Replay]` time-scrubber, 1-hop `+ Expand Pivot`, and **VM/EC2 IAM & Credential-Exposure Tracer** (Managed Identity / AWS Instance Profile, IMDS/`GetSecretValue`/Key Vault touches, and Prod reachability).

</td>
<td width="50%" valign="top">

### 📊 Sentinel Portal Workbook Studio & Linter
Generate **5 Leadership KQL Flavors** (2h local-TZ timeline, proof table, cross-host attribution, exfil byte rollup, clean-boundary negative proof), compile `Notebook/1.0` Azure Portal Workbooks, **auto-fix broken dropdown parameter bindings**, and patch live Sentinel Workbooks via SOAR.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🗂️ Forensic Case Files, SHA-256 Evidence & Briefings
Immutable KQL snapshots sealed with canonical **SHA-256 chain-of-custody** verification (`/evidence`), STIX 2.1 bundles, **self-contained Widescreen (`1680px`) Executive HTML** (with pure-Python inline `<svg>` Mermaid/kill-chain diagrams—zero broken CDN syntax!), **Word (`.docx`)**, and **Bookmarked PDF** reports.

</td>
<td width="50%" valign="top">

### ✅ Safe SOAR (Reversible Containment)
Human-approved response center (`/approvals`) with deterministic hard blocks (RFC1918, IMDS, WireServer, Authorized Scanners, Global Admins, break-glass accounts), Fernet-encrypted before/after state, and **1-click rollback** across Incidents, Watchlists, TI, Entra ID, NSGs, Rules, and Workbooks.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 📐 MITRE Coverage, AI Rule Studio & Tuner
Telemetry-grounded ATT&CK board (`/coverage`) separating **Healthy** rules from **Blind/Broken Rules** (referencing empty tables!) and **Untapped Telemetry**; **30-day historical KQL backtester** (`/rule-studio`); and `100% TruePositive`-preserving **False-Positive Rule Tuner** (`/rule-tuning`).

</td>
<td width="50%" valign="top">

### 💰 Sentinel FinOps & Silent Source Radar
Profile 30-day billable GB (`/finops`), optimize **100–5,000 GB/day Commitment Tiers**, uncover **Zombie Tables** (high spend, 0 rules/workbooks), diagnose spikes, author validated **DCR `transformKql`** filters, slice surgical `Basic`-log windows, and catch silent forwarders (`/connector-health`).

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🤖 Custom Agent Studio & Automations
Build custom SOC sub-agents with an AI Wizard & Prompt Enhancer (`/automations`), scope exact MCP tools & workspaces, chain KQL Workbooks into Hunting Playbooks, schedule cron hunts & Morning SOC Briefing Packs (`/insights`), and route alerts to Teams, Slack, Jira, ServiceNow, PagerDuty, or Logic Apps.

</td>
<td width="50%" valign="top">

### 🔑 Flexible Auth + 15+ BYO AI Providers
Connect workspaces via **Managed Identity**, **Azure CLI**, **Service Principal**, **Azure Lighthouse**, or **Single Pasted Bearer Token** (`bearer_token` — powers both Sentinel ARM & KQL via `/api/query`, with a live top-bar countdown & 1-click refresh pill). Bring OpenAI, Azure OpenAI, Foundry, Claude, Gemini, GitHub Copilot, Grok, Mistral, Ollama, or LM Studio.

</td>
</tr>
</table>

---

## 📸 Screenshots

<table>
<tr>
<td width="50%"><img src="docs/assets/soc-dashboard.png" alt="SOC Command Dashboard"><br/><sub><b>SOC Dashboard</b> — active threats, global Geo-IP map, connector health strip &amp; ingestion burn.</sub></td>
<td width="50%"><img src="docs/assets/war-room.png" alt="SOC War Room"><br/><sub><b>6-Agent SOC War Room</b> — parallel specialist lanes, Devil's Advocate skeptic &amp; MITRE timeline.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/assets/live-watch.png" alt="Live Campaign Watch"><br/><sub><b>Live Campaign &amp; Wave Monitor</b> — delta polling across watched hosts, accounts &amp; IPs with Proof KQL.</sub></td>
<td width="50%"><img src="docs/assets/cohort-audit.png" alt="Cohort Blast-Radius Matrix"><br/><sub><b>Cohort Blast-Radius Matrix</b> — bulk Pre-T0 / Incident Window / Post-Containment exposure audit.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/assets/attack-graph.png" alt="Interactive Attack Graph"><br/><sub><b>Attack &amp; Blast-Radius Graph</b> — chronological intrusion replay, KQL edge proof &amp; 1-hop pivot.</sub></td>
<td width="50%"><img src="docs/assets/portal-workbooks.png" alt="Sentinel Portal Workbook Studio"><br/><sub><b>Sentinel Portal Workbook Studio</b> — 5 Leadership KQL variants, Notebook/1.0 compiler &amp; filter linter.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/assets/mitre-coverage.png" alt="MITRE ATT&CK Coverage"><br/><sub><b>MITRE ATT&amp;CK Coverage</b> — telemetry-grounded matrix highlighting blind rules &amp; untapped logs.</sub></td>
<td width="50%"><img src="docs/assets/sentinel-finops.png" alt="Sentinel Ingestion FinOps"><br/><sub><b>Sentinel FinOps</b> — billable GB profiling, Zombie Tables, spike forensics &amp; DCR filter wizard.</sub></td>
</tr>
</table>

---

## 🧩 How It Works

```mermaid
flowchart LR
    Analyst([SOC Analyst / Hunter]) --> SPA[React 19 SPA<br/>Hunt · War Room · Live Watch · FinOps]
    SPA -->|/api + SSE| BE[FastAPI Backend<br/>Orchestrator · KQL Guard · SOAR Gates]

    BE --> LLM{{15+ BYO LLM Providers<br/>Azure OpenAI · Claude · Gemini<br/>Copilot · OpenAI · Ollama}}
    BE --> SMCP[Bundled Sentinel MCP<br/>KQL · IOC Sweep · Portal Workbooks · DCR]
    BE --> EMCP[Bundled Entra / Graph MCP<br/>Users · Sign-ins · CA · PIM · SPNs]
    BE --> TI[BYO Threat Intel<br/>Sentinel TI · VT · AbuseIPDB · GreyNoise · Shodan · OTX]

    BE --> DB[(PostgreSQL Flexible Server<br/>or Local SQLite)]
    BE --> STATE[[Azure Files /app/.data<br/>Encrypted Keys · SHA-256 Evidence]]

    SMCP --> LAW[(Microsoft Sentinel /<br/>Log Analytics Workspaces<br/>+ AWS / GCP / ASIM / _CL)]
    EMCP --> GRAPH[(Microsoft Graph / Entra ID)]
```

---

## ⚡ Quick Start (Local)

### Option 1 — Zero-Docker Native Mode (SQLite)

```powershell
# 1. Copy local environment template
Copy-Item .env.example .env

# 2. Backend (Python 3.12+ on port 35001, auto-creates backend/.data/saw.db)
Set-Location backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
python -m uvicorn app.main:app --host 127.0.0.1 --port 35001

# 3. Frontend (Node.js 22+ on port 35000, in a second terminal)
Set-Location frontend
npm ci
npm run dev
```

Open **<http://localhost:35000>**. On first launch:
1. Click **🎬 Load Operation CloudPivot Demo** to explore every screen immediately with synthetic multi-cloud breach telemetry, **or**
2. Go to **Settings → Sentinel Workspaces & TI → + Add Workspace** and connect via **Managed Identity**, **Azure CLI (`az login`)**, **Service Principal**, or **Pasted Bearer Token** (`az account get-access-token` — a single ARM token automatically unlocks both Sentinel ARM and Log Analytics KQL via the workspace `/api/query` endpoint!).

### Option 2 — Docker Compose (PostgreSQL + Redis + Backend + Frontend)

```powershell
Copy-Item .env.example .env
docker compose up --build
```

---

## 🚀 Deploy to Azure Container Apps (`deploy/main.bicep`)

```powershell
az group create --name rg-saw --location westus3
az deployment group create `
  --resource-group rg-saw `
  --template-file deploy/main.bicep `
  --parameters appName=sentinel-agentic-workbench `
               acknowledgePublicDatabaseAccess=No `
               privateNetworking=Yes `
               adminPassword='<strong-bootstrap-admin-password>' `
               postgresAdminPassword='<strong-postgres-admin-password>'
```

For zone-redundant High Availability + Private Endpoints, use [`deploy/production.bicepparam`](deploy/production.bicepparam).

### Recommended Target Sentinel Workspace RBAC

| Capability Tier | Azure Built-In Role | Role Definition GUID |
| :--- | :--- | :--- |
| **Read-Only Hunting, War Room, Live Watch, Cohort, Coverage & FinOps (Default)** | `Microsoft Sentinel Reader` | `8d289c81-5878-46d4-8554-54e1e3d8b5cb` |
| **Optional Incident Triage & Watchlist / Comment Writeback** | `Microsoft Sentinel Responder` | `3e150937-b8fe-4cfb-8069-0eaf05ecd056` |
| **Optional Rule Studio & Portal Workbook Deployment** | `Microsoft Sentinel Contributor` | `ab8e14d6-4a74-4a29-9ba8-549422addade` |
| **Optional Cloud Asset & IAM Blast-Radius Resolution (`Azure Resource Graph`)** | `Reader` | `acdd72a7-3385-48ef-bd42-f606fba81ae7` |

---

## 🔐 Security & Access Model

- **Read-Only by Default:** Mutating operations are gated behind `AGENT_WRITE_POLICY=gated`, deterministic blast-radius checks, and human `soar.approve` authorization with **1-click state rollback**.
- **AI & Threat Intel Off Until Configured:** Every LLM provider and external Threat Intel adapter ships disabled until explicitly configured; outbound calls pass SSRF guards (`core/ssrf.py`).
- **Encrypted Secrets at Rest:** SPN secrets, pasted bearer tokens, OAuth credentials, TI keys, and rollback snapshots are encrypted via Fernet (`core/crypto.py`) and scrubbed from API/tool outputs.
- **Enterprise Auth & Network Controls:** Local Argon2 accounts + OIDC / SAML SSO, 8 granular SOC RBAC roles, forced first-login password rotation, and in-app IP allowlisting (with monitor mode).
- **Automated Verification Gates:**

```powershell
python scripts/verify_clean_branding.py
python scripts/check_live_identifiers.py
Set-Location backend; ruff check .; pytest -n 8 --dist loadfile
Set-Location ../frontend; npm run build; npm run budget
```

---

## 🤝 Contributing & Security

- Contribution & local test guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- Code of Conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Private vulnerability disclosure: [SECURITY.md](SECURITY.md)
- Third-party OSS attributions: [NOTICE](NOTICE)

## 📄 License

[MIT](LICENSE) © 2026 Zeeshan Mustafa (`@zmustafa`).
