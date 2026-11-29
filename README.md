# 🛡️ Sentinel Agentic Workbench (`SAW`)

**An AI-driven Microsoft Sentinel operations, threat-hunting, detection-engineering & SIEM FinOps workbench that runs in _your_ Azure subscription.** Point it at any Sentinel / Log Analytics workspace (including multi-cloud AWS/GCP tables and Azure Lighthouse estates), bring your own AI keys with **zero Security Compute Unit (SCU) tax**, and investigate active intrusions with a 6-agent **SOC War Room**.

[![Tests](https://github.com/zmustafa/SentinelAgenticWorkbench/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/zmustafa/SentinelAgenticWorkbench/actions/workflows/test.yml) [![Security](https://github.com/zmustafa/SentinelAgenticWorkbench/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/zmustafa/SentinelAgenticWorkbench/actions/workflows/security.yml) [![Docker Image](https://img.shields.io/docker/v/zmustafa/sentinel-agentic-workbench/v1.0.0?logo=docker&label=Docker%20Hub)](https://hub.docker.com/r/zmustafa/sentinel-agentic-workbench) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE) [![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](backend/pyproject.toml) [![React 19](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)](frontend/package.json) [![FastAPI](https://img.shields.io/badge/FastAPI-async-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fzmustafa%2FSentinelAgenticWorkbench%2Fmain%2Fdeploy%2Fmain.json)

[Live Product Tour](#-live-product-tour) · [Features](#-features) · [Screenshots](#-screenshots) · [Architecture](#-how-it-works) · [Quick Start](#-quick-start-local) · [Deploy to Azure](#-deploy-to-azure-container-apps-deploymainbicep) · [Security Model](#-security--access-model)

<details>
<summary>🆕 <strong>What's New in v1.0</strong> — 46-Table Multi-Cloud Breach Lab, UEBA Hub, Sentinel Ops &amp; Detection-as-Code, Folder Workspaces &amp; Safe SOAR</summary>

- **46-Table Multi-Cloud & Enterprise Breach Lab (`contoso-global-sec-ws`):** Synthetic telemetry across Azure, AWS, GCP, Entra ID, Defender XDR, M365, SentinelOne, SAP, and SailPoint.
- **UEBA, ML Anomalies & Threat Intel Hub (`/ueba`):** Correlate `BehaviorAnalytics`, `IdentityInfo` blast radius, `Anomalies`, and feed health in read-only mode.
- **Sentinel Ops & Governance Hub (`/sentinel-ops`):** Watchlist TTL Studio, custom KQL functions, Hunting Bookmarks, Automation Rules, and Detection-as-Code `.zip` export.
- **Folder Workspaces & Interactive `ask_user`:** Per-chat/case workspaces with native `.xlsx`/`.docx`/`.pdf` generation, live SQLite over spreadsheets, `v1 → v2` SOP diffs, and mid-turn clarifications.
- **SIEM FinOps & Sub-Minute NRT:** `SentinelHealth`/`SentinelAudit` radar, XDR de-duplication (`/finops/soc-optimization`), NRT converter, Portal Workbook Fleet Auditor, Cold-Archive `_SRCH` planner, Live Campaign Watch (`/live-watch`), and Cohort Blast-Radius (`/cohort-audit`).

</details>

![Hero Live Tour: Is 198.51.100.77 attacking right now? 46-table sweep, Mermaid kill-chain, and P0/P1 containment plan](./docs/assets/showcase/gifs/full-motion-1920w/live-02-ongoing-ioc-attack-and-containment-plan.gif)

* **Hero Live Tour — "Is `198.51.100.77` Attacking Right Now?"** · Blank chat → real-time `Working…` telemetry → 46-table multi-cloud KQL sweep → active intrusion confirmed → inline Mermaid flow & prioritized P0/P1 containment plan. ([🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-02-ongoing-ioc-attack-and-containment-plan-zoom.gif))
* *All animations and screenshots use 100% synthetic `Operation CloudPivot` (`contoso-global-sec-ws`) telemetry—never a live tenant.*

---

## Why Sentinel Agentic Workbench?

Investigating real multi-cloud incidents in Microsoft Sentinel means jumping between Log Analytics KQL blades, Entra ID sign-in logs, AWS CloudTrail/VPC Flow tables, Resource Graph, Threat Intelligence portals, and Workbook editors—while watching out for multi-terabyte `Basic`-tier scan charges and Security Copilot SCU burn.

**Sentinel Agentic Workbench (`SAW`) puts your chosen LLM in the driver's seat behind deterministic KQL & SOAR safety rails:**

- 🧠 **Zero SCU or Data Lake Lock-In** — Works directly against **any** Microsoft Sentinel / Log Analytics workspace (`Analytics`, `Basic`, ASIM `_Im_*`, `AWSVPCFlow`, `AWSCloudTrail`, and custom `*_CL` tables) using 15+ BYO AI providers.
- 🕵️ **6-Specialist SOC War Room + Devil's Advocate** — Parallel specialists sweep network, cloud, identity, endpoint, and TI data while a dedicated **Skeptic** agent tests 30-day baselines to eliminate false positives.
- 🛡️ **Guarded KQL & Surgical `Basic`-Log Protection** — Blocks mutating/outbound KQL, auto-caps rows/timespans, self-repairs `SEM0100` column typos, and slices multi-TB `Basic` tables into pennies-scale surgical windows.
- 🏠 **Runs in Your Tenant, Safe by Default** — Single hardened non-root container (`UID 1000`); read-only by default; every SOAR containment or rule/workbook write is **human-approved, blast-radius checked, encrypted, and 1-click reversible**.

---

## 🎬 Live Product Tour

Every tour below was recorded live end-to-end (`1920×1200` Daylight Light Mode) against the synthetic 46-table `contoso-global-sec-ws` estate—opening from a clean starting state, showing real KQL & agent execution, and landing on a verified outcome.

### 1 · Reconstructing Attacker `curl` Commands on Compromised Azure VM `vm00001`
Asks in plain English to reconstruct every `curl` command executed on `vm00001`—generating KQL live over `DeviceProcessEvents` and `Syslog` to surface all **7 chronological attacker `curl` commands** (IMDS token harvest → Key Vault dump → Storage Blob pull → C2 `tar.gz` POST) while filtering out benign `cron` healthchecks.

![Live Tour: Show all curl commands the attacker ran on vm00001](./docs/assets/showcase/gifs/full-motion-1920w/live-03-vm00001-attacker-curl-commands.gif)

*`1920×1200` · `30.4s` · [🔍 Watch Smart-Camera Zoom](./docs/assets/showcase/gifs/smart-zoom-1920w/live-03-vm00001-attacker-curl-commands-zoom.gif)*

### 2 · Launching the 6-Agent SOC War Room + Devil's Advocate Skeptic From Scratch
Seeds Azure VM `vm00001` and Managed Identity `mi-vm00001-prod-data` on Incident `#4825`, dispatches **Scout**, **Network & Cloud**, **Identity & UEBA**, **Endpoint**, **Threat Intel**, and the **Devil's Advocate (`skeptic`)** verifier in parallel, and converges on a **96% True Positive** verdict with confirmed IOCs and staged SOAR actions.

![Live Tour: Launching the 6-Agent SOC War Room from scratch](./docs/assets/showcase/gifs/full-motion-1920w/live-05-warroom-6-agent-launch-from-scratch.gif)

*`1920×1200` · `35.0s` · [🔍 Watch Smart-Camera Zoom](./docs/assets/showcase/gifs/smart-zoom-1920w/live-05-warroom-6-agent-launch-from-scratch-zoom.gif)*

### 3 · Attack Graph `✂ Simulate Cut` What-If Chokepoint Simulator → SOAR Gate
Opens the uncontained 36-entity cross-cloud Attack Graph, simulates compound cuts across auto-flagged `⚡ Chokepoint` bridge nodes (`10.24.8.19` and `ProdWorkerRole`) to verify a **58% downstream blast-radius reduction** (21 assets isolated), and commits `🛡️ Stage SOAR Cuts` into the human approval queue.

![Deep Dive Tour: Attack Graph Simulate Cut What-If Containment Simulator](./docs/assets/showcase/gifs/full-motion-1920w/deep-04-attack-graph-simulated-cuts-to-soar.gif)

*`1920×1200` · `34.0s` · [🔍 Watch Smart-Camera Zoom](./docs/assets/showcase/gifs/smart-zoom-1920w/deep-04-attack-graph-simulated-cuts-to-soar-zoom.gif)*

### Explore 23 More End-to-End Tours by Domain *(Click to Expand — Loaded on Demand)*

<details>
<summary>🔎 <strong>Threat Hunting, Byte-Reconciled Exfiltration Proof &amp; Collaborative AI</strong> (6 End-to-End Tours)</summary>

#### Byte-Reconciled Exfiltration Ledger (`vm00001` → `176 MB` Archive vs `184.6 MB` Firewall Egress)
Correlates `AzureDiagnostics`, `StorageBlobLogs`, `DeviceFileEvents`, `SecurityEvent`, and `AZFWNetworkRule` live to prove exactly which 3 production Key Vault secrets and 3 Storage blobs left the tenant.

![Live Tour: Compromised host vm00001 exfiltrated data and byte-level evidence](./docs/assets/showcase/gifs/full-motion-1920w/live-04-vm00001-exfiltrated-data-and-evidence.gif)

*`1920×1200` · `30.4s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-04-vm00001-exfiltrated-data-and-evidence-zoom.gif)*

#### Blank Chat to Live `Working…` Status, AI-Generated KQL & Streaming Synthesis
Starts from a blank chat, showing real-time status bars, sidebar active spinners, live Sentinel KQL execution cards, and auto-scrolling correlated Key Vault & Storage evidence.

![Live Tour: Blank chat to live KQL generation and streaming](./docs/assets/showcase/gifs/full-motion-1920w/live-01a-new-chat-live-kql-streaming.gif)

*`1920×1200` · `37.7s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-01a-new-chat-live-kql-streaming-zoom.gif)*

#### Complete 4-Tab Tour of the Split-Pane KQL & IOC Workbench
Runs `Azure Storage Blob Bulk Extraction`, seals an inline SHA-256 snapshot, sweeps `198.51.100.77` across all 46 tables, browses semantic schemas, and traces `vm00001` Managed Identity (`mi-vm00001-prod-data`) production reach.

![Live Tour: 4-tab KQL and IOC Workbench tour](./docs/assets/showcase/gifs/full-motion-1920w/live-01b-kql-and-ioc-workbench-complete-tour.gif)

*`1920×1200` · `40.6s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-01b-kql-and-ioc-workbench-complete-tour-zoom.gif)*

#### Interactive Mid-Turn AI Clarification (`ask_user`) Pause & Resume
Watches the agent pause mid-turn with an interactive `Clarification Needed` card rather than guessing scope, selects `Production Azure + AWS`, and resumes with an auditable `✓ Answered` decision receipt.

![Live Tour: Mid-turn ask_user clarification pause and resume](./docs/assets/showcase/gifs/full-motion-1920w/live-06-ask-user-mid-turn-pause-and-resume.gif)

*`1920×1200` · `33.9s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-06-ask-user-mid-turn-pause-and-resume-zoom.gif)*

#### Batching AI Follow-Up Leads (`☑ Multi-select` → `⚡ Investigate 2 Together`)
Generates grounded follow-up hypotheses from an Azure Key Vault hunt, checks 2 leads together, dispatches one combined multi-table sweep, and renders an inline Mermaid diagram while marking both leads explored (`✓`).

![Live Tour: Follow-up leads multi-select and Investigate 2 Together](./docs/assets/showcase/gifs/full-motion-1920w/live-16-followup-leads-batch-and-execute.gif)

*`1920×1200` · `36.6s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-16-followup-leads-batch-and-execute-zoom.gif)*

#### Uploading External CERT IOC CSVs & Hunting via `@file` Autocomplete
Uploads `partner_cert_advisory_iocs.csv` into the mounted Workspace, previews auto-extracted indicators, attaches `@partner_cert_advisory_iocs.csv`, and executes a live multi-table sweep.

![Deep Dive Tour: Upload external IOC CSV and hunt with @file mention](./docs/assets/showcase/gifs/full-motion-1920w/deep-02-chat-upload-iocs-and-at-mention-hunt.gif)

*`1920×1200` · `44.8s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/deep-02-chat-upload-iocs-and-at-mention-hunt-zoom.gif)*

</details>

<details>
<summary>🛡️ <strong>Live Intrusion Watch, Cohort T0 Matrix, Incident Drawer &amp; Safe SOAR</strong> (6 End-to-End Tours)</summary>

#### Live Campaign Watch: Pinning `vm00001` & Catching Active `curl` / Firewall Waves
Adds `vm00001` and `mi-vm00001-prod-data` to Watch Scope, runs `⟳ Check Now` across 5 Sentinel telemetry planes, surfaces live command-line & firewall hits, and pivots Proof KQL into the KQL Workbench.

![Deep Dive Tour: Live Campaign Watch waves and scope](./docs/assets/showcase/gifs/full-motion-1920w/deep-06-campaign-watch-live-waves-and-scope.gif)

*`1920×1200` · `34.0s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/deep-06-campaign-watch-live-waves-and-scope-zoom.gif)*

#### `T0`-Anchored Compromised-Cohort Blast-Radius Matrix (`14` Exposed Entities)
Evaluates Pre-`T0` Baseline vs. Incident Window vs. Post-Containment activity across 14 hosts, users, IPs, and Managed Identities—flagging `2` Post-Containment sessions and `5` Non-Prod → Prod crossovers.

![Live Tour: Compromised-Cohort T0 Blast-Radius Matrix](./docs/assets/showcase/gifs/full-motion-1920w/live-09-cohort-t0-blast-radius-live-sweep.gif)

*`1920×1200` · `33.8s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-09-cohort-t0-blast-radius-live-sweep-zoom.gif)*

#### Right-Hand Sentinel Incident Command Drawer (`#4825`) → Synced Comment → SOAR Staging
Filters the Incidents Queue to High severity, opens Azure Intrusion `#4825` in-place, posts a synced analyst triage note, and stages `198.51.100.77` into the SOAR Approval Queue.

![Deep Dive Tour: Incidents right-hand command drawer](./docs/assets/showcase/gifs/full-motion-1920w/deep-03-incidents-right-drawer-command.gif)

*`1920×1200` · `33.3s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/deep-03-incidents-right-drawer-command-zoom.gif)*

#### Constructing an Attack Graph Live From Sentinel Logs + `Critical Path` Isolation
Builds a fresh 39-node / 64-edge Attack Graph live from `contoso-global-sec-ws` around `vm00001` & `198.51.100.77`, then isolates the 3-hop `Critical Path` to production crown jewels.

![Live Tour: Constructing Attack Graph live from logs and Critical Path](./docs/assets/showcase/gifs/full-motion-1920w/live-08-attack-graph-live-build-and-pathfinding.gif)

*`1920×1200` · `33.5s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-08-attack-graph-live-build-and-pathfinding-zoom.gif)*

#### Chronological Attack Graph Replay, Inline Evidence KQL & Sealed SHA-256 Proof
Scrubs the chronological kill-chain replay slider, runs live Evidence KQL inline on `ProdWorkerRole`, and seals a court-grade SHA-256 snapshot into the Evidence Locker.

![Deep Dive Tour: Attack Graph replay, inline KQL, and SHA-256 proof](./docs/assets/showcase/gifs/full-motion-1920w/deep-05-attack-graph-iam-live-kql-and-replay.gif)

*`1920×1200` · `34.0s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/deep-05-attack-graph-iam-live-kql-and-replay-zoom.gif)*

#### Safe SOAR Deterministic Hard Safety Block (`169.254.169.254`) + Reversible Execution
Demonstrates the deterministic Hard Safety Block preventing self-inflicted outages on Azure IMDS `169.254.169.254`, then approves & executes NSG containment on `198.51.100.77` with encrypted rollback state sealed.

![Live Tour: Safe SOAR hard block guardrail and reversible execution](./docs/assets/showcase/gifs/full-motion-1920w/live-10-safe-soar-guardrail-and-execution.gif)

*`1920×1200` · `33.3s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-10-safe-soar-guardrail-and-execution-zoom.gif)*

</details>

<details>
<summary>📂 <strong>Folder Workspaces, Living Runbooks (v1 → v2 Diffs), SHA-256 Custody &amp; CISO Exports</strong> (4 End-to-End Tours)</summary>

#### Prompt-to-Real Excel (`.xlsx`) & Word (`.docx`) Inside Mounted Folder Workspaces
Asks the AI in Hunt Chat to compile native Office incident deliverables—executing `ws_export_incidents` and `ws_create_document` live into the chat's mounted Folder Workspace and immediately previewing multi-sheet `.xlsx` tabs and in-browser SQLite queries.

![Live Tour: Prompt to native Excel and Word files in Folder Workspace](./docs/assets/showcase/gifs/full-motion-1920w/live-07-prompt-to-native-excel-and-word-workspace.gif)

*`1920×1200` · `31.0s` · [🔍 Watch Smart-Camera Zoom](./docs/assets/showcase/gifs/smart-zoom-1920w/live-07-prompt-to-native-excel-and-word-workspace-zoom.gif)*

#### Living Runbooks: AI Updates Containment SOP (`ws_write_file`) & Analyst Audits `v1 → v2` Diff
Inspects Draft `v1` of `vm00001_azure_sop.md` in the Workspace Explorer, asks the AI in chat to append `vm00001` / `mi-vm00001-prod-data` / `stcontosoprodledger` containment steps live, and audits the green/red `v1 → v2` unified diff (`🕒`).

![Live Tour: AI runbook update and v1 to v2 unified diff](./docs/assets/showcase/gifs/full-motion-1920w/live-17-ai-runbook-update-and-v1-v2-diff.gif)

*`1920×1200` · `37.9s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-17-ai-runbook-update-and-v1-v2-diff-zoom.gif)*

#### Promoting Incident `#4825` to a Case Workspace & Verifying SHA-256 Integrity
Promotes active Azure Incident `#4825` into a collaborative Case file and recomputes canonical SHA-256 hashes live in the Evidence Locker to prove zero tampering.

![Live Tour: Promote Incident 4825 to Case and verify SHA-256 custody](./docs/assets/showcase/gifs/full-motion-1920w/live-11-case-4825-promote-and-sha256-custody.gif)

*`1920×1200` · `33.0s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-11-case-4825-promote-and-sha256-custody-zoom.gif)*

#### Cross-Cloud Comparison Table Copy (`Markdown / Table / Image`), KQL Ledger & `.docx` Export
Streams a cross-cloud exfiltration table (`AWS` + `Azure` + `GCP`), inspects read-only provenance in `All Queries`, copies structured tables for Slack/Teams/Word, and downloads a native `.docx` briefing.

![Deep Dive Tour: Hunt Chat KQL provenance, table copy, and Word export](./docs/assets/showcase/gifs/full-motion-1920w/deep-01-chat-kql-provenance-and-exports.gif)

*`1920×1200` · `38.0s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/deep-01-chat-kql-provenance-and-exports-zoom.gif)*

</details>

<details>
<summary>📐 <strong>Detection Engineering, Portal Workbooks, Entra Posture, SIEM FinOps &amp; Fresh Start</strong> (7 End-to-End Tours)</summary>

#### MITRE ATT&CK Gap → 30-Day Rule Studio Backtest → `91%` False-Positive Rule Tuning
Pivots from uncovered MITRE techniques into Rule Studio's 30-day historical backtester (ARM/Bicep-ready), then tunes a noisy `91% FP` rule for `-90.9%` alert volume while preserving `100%` of True Positives.

![Live Tour: MITRE gap to Rule Studio backtest and Rule Tuning](./docs/assets/showcase/gifs/full-motion-1920w/live-12-mitre-gap-to-rule-backtest-and-tuning.gif)

*`1920×1200` · `33.9s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-12-mitre-gap-to-rule-backtest-and-tuning-zoom.gif)*

#### Sentinel Portal Workbook Studio: 5 Leadership KQL Flavors, Live Preview & Staged Deploy
Generates 5 schema-grounded leadership KQL tiles from natural language, runs live preview rows against `contoso-global-sec-ws`, inspects lint-verified Workbook JSON/ARM, and stages deployment to the SOAR Gate.

![Live Tour: Portal Workbook Studio 5 KQL flavors, preview, and deploy](./docs/assets/showcase/gifs/full-motion-1920w/live-18-portal-workbook-flavors-preview-and-deploy.gif)

*`1920×1200` · `33.6s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-18-portal-workbook-flavors-preview-and-deploy-zoom.gif)*

#### Sentinel FinOps Cost Surgery: Zombie Tables (`LegacyProxy_CL`) & Validated DCR `transformKql` Builder
Profiles 30-day billable GB, uncovers unqueried `LegacyProxy_CL` (`42 GB/day · 0 rules`), and validates an ingestion-time `transformKql` filter with ready-to-deploy Bicep/ARM DCR templates.

![Live Tour: Sentinel FinOps Zombie Tables and DCR transformKql wizard](./docs/assets/showcase/gifs/full-motion-1920w/live-13-finops-spike-zombie-and-dcr-wizard.gif)

*`1920×1200` · `33.6s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-13-finops-spike-zombie-and-dcr-wizard-zoom.gif)*

#### Entra ID Security Posture & Live Conditional Access Policy Simulator
Audits risky service principals and standing Global Admins, then simulates sign-in scenarios live against Conditional Access policies to expose MFA and block gaps.

![Live Tour: Entra ID posture and Conditional Access Simulator](./docs/assets/showcase/gifs/full-motion-1920w/live-14-entra-posture-and-ca-simulator.gif)

*`1920×1200` · `26.6s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-14-entra-posture-and-ca-simulator-zoom.gif)*

#### Silent Log-Source Radar (`CiscoASA-Branch-EU` Silent `19.0h`) → Live Root-Cause Triage
Spots a flatlined branch firewall on Connector Health, pivots in 1 click into Hunt Chat, and streams live `Heartbeat` / `Usage` / `CommonSecurityLog` outage root-cause analysis & recovery steps.

![Live Tour: Silent firewall radar to live root-cause diagnosis](./docs/assets/showcase/gifs/full-motion-1920w/live-19-silent-firewall-radar-to-live-root-cause.gif)

*`1920×1200` · `36.0s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-19-silent-firewall-radar-to-live-root-cause-zoom.gif)*

#### Materiality-Gated SOC Insight Packs & Scheduled Autonomous Hunters
Re-runs multi-query executive SOC Insight Packs live and tours read-only scheduled autonomous KQL hunting agents & skill guardrails.

![Live Tour: SOC Insight Packs and scheduled autonomous hunters](./docs/assets/showcase/gifs/full-motion-1920w/live-15-soc-insight-packs-and-automations.gif)

*`1920×1200` · `27.1s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-15-soc-insight-packs-and-automations-zoom.gif)*

#### Vault-Protected `🧹 Fresh Start` → Clean Slate → 1-Click 46-Table Demo Lab
Authorizes a selective `RESET` while keeping Sentinel workspaces, tokens, and LLM keys 100% preserved in the Protected Vault—then reloads all 46 Azure/AWS/GCP/Entra/XDR tables and incidents in 1 click.

![Live Tour: Vault-protected Fresh Start to 1-click 46-table demo lab](./docs/assets/showcase/gifs/full-motion-1920w/live-20-fresh-start-wipe-to-one-click-demo-lab.gif)

*`1920×1200` · `30.0s` · [🔍 Watch Zoomed View](./docs/assets/showcase/gifs/smart-zoom-1920w/live-20-fresh-start-wipe-to-one-click-demo-lab-zoom.gif)*

</details>

---

## ✨ Features

| Operations & Autonomous Hunting | Detection, Governance & Platform |
| :--- | :--- |
| **💬 Hunt Chat, `ask_user` & KQL Workbench** — SSE streaming chat, mid-turn `ask_user` clarifications, Follow-Up Lead batching, `SEM0100` fuzzy self-repair, 1-click table/Mermaid copy, and a 4-tab KQL & IOC Workbench. | **🕵️ 6-Agent SOC War Room + Skeptic** — Parallel **Scout**, **Network & Cloud**, **Identity & UEBA**, **Endpoint**, and **Threat Intel** specialists paired with a **Devil's Advocate** baseline verifier and MITRE kill-chain timeline. |
| **📡 Live Wave Monitor (`/live-watch`)** — Pin suspected VMs, users, and CIDRs; poll deltas (manual or 1m/2m/5m) across process, IMDS, sign-ins, CloudTrail, and WAF with **exact Proof KQL** on every hit. | **🧮 Bulk Cohort Matrix (`/cohort-audit`)** — Paste or upload `.xlsx`/`.csv` lists of 10–100 entities and anchor `T0` to compare **Pre-`T0` Baseline** vs. **Incident Window** vs. **Post-Containment** & Prod crossover. |
| **🕸️ Attack Graph & `✂ Simulate Cut` (`/graph`)** — Interactive topology with compound **What-If Chokepoint Simulation**, `Critical Path` isolation, chronological replay, and **VM/EC2 IAM Credential Tracer**. | **🧠 UEBA, ML Anomalies & Threat Intel (`/ueba`)** — Correlate `BehaviorAnalytics` entity risk, `IdentityInfo` blast radius, `Anomalies` clusters, and live Threat Intel indicators (Sentinel TI, VT, AbuseIPDB, GreyNoise, Shodan, OTX). |
| **🗂️ Folder Workspaces & SHA-256 Evidence** — Mount split-pane workspaces to generate & preview native **`.xlsx`**, **`.docx`**, and **`.pdf`** files, query spreadsheets with **SQLite**, diff `v1 → v2` SOPs, and seal **SHA-256 snapshots** (`/evidence`). | **🏛️ Sentinel Ops & Detection-as-Code (`/sentinel-ops`)** — Audit Watchlist TTLs & rule dependencies, browse workspace KQL Functions & Hunting Bookmarks, inspect Automation pipelines, and export Detection-as-Code `.zip` bundles. |
| **📐 MITRE Matrix, Rule Studio & Tuner** — Telemetry-grounded ATT&CK board (`/coverage`), **30-day historical KQL backtester** & NRT converter (`/rule-studio`), and `100% TruePositive`-preserving **False-Positive Tuner** (`/rule-tuning`). | **📊 Portal Workbook Studio & Safe SOAR** — Compile & lint `Notebook/1.0` Sentinel Workbooks (`/portal-workbooks`), and stage human-approved containment (`/approvals`) with deterministic hard blocks and **1-click rollback**. |
| **🤖 Custom Agent Studio & Automations** — No-code SOC sub-agents (`/automations`), Hunting Playbooks, materiality-gated SOC Insight Packs (`/insights`), and Teams / Slack / Jira / ServiceNow / PagerDuty / Logic App routing. | **💰 Sentinel FinOps & Flexible Auth** — Profile 30-day billable GB, Zombie Tables, DCR `transformKql` filters & `_SRCH` jobs (`/finops`), silent source radar (`/connector-health`), MI/CLI/SPN/Bearer auth, and 15+ BYO AI providers. |

---

## 📸 Screenshots

| Workbench Surface | Workbench Surface |
| :--- | :--- |
| ![SOC Command Dashboard](./docs/assets/soc-dashboard.png) | ![Incidents Queue and Right-Hand Command Drawer](./docs/assets/showcase/stills/clean-3200w/02-incidents-queue-and-drawer.png) |
| **SOC Dashboard** — Active threats, Daylight Geo-IP threat atlas, connector health strip & ingestion burn. | **Incidents Queue & Command Drawer** — 0–100 AI triage score, Watchlist hits, synced notes & 1-click SOAR staging. |
| ![Folder Workspaces](./docs/assets/showcase/stills/clean-3200w/04-vscode-folder-workspaces.png) | ![6-Agent SOC War Room](./docs/assets/war-room.png) |
| **Folder Workspaces** — Split-pane Explorer, native multi-sheet `.xlsx`/`.docx` preview, live SQL & `v1 → v2` diffs. | **6-Agent SOC War Room** — Parallel specialist lanes, Devil's Advocate skeptic & MITRE timeline. |
| ![Live Campaign Watch](./docs/assets/live-watch.png) | ![Cohort Blast-Radius Matrix](./docs/assets/cohort-audit.png) |
| **Live Campaign & Wave Monitor** — Delta polling across watched hosts, accounts & IPs with Proof KQL. | **Cohort Blast-Radius Matrix** — Bulk Pre-`T0` / Incident Window / Post-Containment exposure audit. |
| ![Interactive Attack Graph](./docs/assets/attack-graph.png) | ![Sentinel Portal Workbook Studio](./docs/assets/portal-workbooks.png) |
| **Attack & Blast-Radius Graph** — Daylight topology, `✂ Simulate Cut` chokepoints, KQL edge proof & replay. | **Sentinel Portal Workbook Studio** — 5 Leadership KQL variants, `Notebook/1.0` compiler & filter linter. |
| ![MITRE ATT&CK Coverage](./docs/assets/mitre-coverage.png) | ![Sentinel Ingestion FinOps](./docs/assets/sentinel-finops.png) |
| **MITRE ATT&CK Coverage** — Telemetry-grounded matrix highlighting blind rules & untapped logs. | **Sentinel FinOps** — Billable GB profiling, Zombie Tables, spike forensics & DCR filter wizard. |

<div align="right"><a href="#️-sentinel-agentic-workbench-saw">↑ Back to top</a></div>

---

## 🧩 How It Works

```mermaid
flowchart TB
    Analyst([SOC Analyst / Hunter]) --> SPA[React 19 SPA<br/>Hunt · War Room · Live Watch · FinOps]
    SPA -->|/api + SSE| BE[FastAPI Orchestrator<br/>KQL Guard · RBAC · Safe SOAR Gates]

    subgraph Core["State & Encrypted Vault"]
        direction LR
        DB[(PostgreSQL Flexible Server<br/>or Local SQLite)]
        STATE[("Azure Files (/app/.data)<br/>Fernet Keys · SHA-256 Evidence")]
    end

    subgraph Integrations["BYO AI, Bundled MCP Servers & Threat Intel"]
        direction LR
        LLM{{15+ BYO LLM Providers<br/>AOAI · Claude · Gemini · Copilot · Ollama}}
        SMCP[Sentinel MCP<br/>KQL · IOC Sweep · Workbooks · DCR]
        EMCP[Entra / Graph MCP<br/>Users · Sign-ins · CA · PIM · SPNs]
        TI[Threat Intel<br/>Sentinel TI · VT · AbuseIPDB · GreyNoise]
    end

    BE --> DB & STATE
    BE --> LLM & SMCP & EMCP & TI
    SMCP --> LAW[(Microsoft Sentinel / Log Analytics<br/>Azure · AWS · GCP · ASIM · _CL)]
    EMCP --> GRAPH[(Microsoft Graph / Entra ID)]
```

---

## ⚡ Quick Start (Local)

### Option 1 — 1-Command Prebuilt Container (Fastest — 10 Seconds)

**PowerShell (Windows):**
```powershell
docker run -d --name saw -p 8000:8000 -v saw-data:/app/.data `
  -e ENVIRONMENT=local `
  -e DEV_AUTH=true `
  -e DATABASE_URL="sqlite+aiosqlite:////app/.data/saw.db" `
  docker.io/zmustafa/sentinel-agentic-workbench:latest
```

**Bash (macOS / Linux):**
```bash
docker run -d --name saw -p 8000:8000 -v saw-data:/app/.data \
  -e ENVIRONMENT=local \
  -e DEV_AUTH=true \
  -e DATABASE_URL="sqlite+aiosqlite:////app/.data/saw.db" \
  docker.io/zmustafa/sentinel-agentic-workbench:latest
```

Open **<http://localhost:8000>**. On first launch:
1. Click **🎬 Load Operation CloudPivot Demo** to explore all 46 tables immediately with synthetic breach telemetry, **or**
2. Go to **Settings → Sentinel Workspaces & TI → + Add Workspace** and connect via **Managed Identity**, **Azure CLI (`az login`)**, **Service Principal**, or **Pasted Bearer Token** (`az account get-access-token` — unlocks both Sentinel ARM and Log Analytics KQL!).

### Option 2 — Docker Compose (PostgreSQL + Redis + Backend + Frontend)

```bash
cp .env.example .env   # PowerShell: Copy-Item .env.example .env
docker compose up --build
```

### Option 3 — Zero-Docker Native Dev Mode (Python 3.12 + Node 22)

<details>
<summary>Show native Windows PowerShell &amp; macOS/Linux commands (ports <code>35000</code> + <code>35001</code>)</summary>

**PowerShell (Windows):**
```powershell
Copy-Item .env.example .env

# Terminal 1 — Backend (http://127.0.0.1:35001)
Set-Location backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
python -m uvicorn app.main:app --host 127.0.0.1 --port 35001

# Terminal 2 — Frontend (http://localhost:35000)
Set-Location frontend
npm ci
npm run dev
```

**Bash (macOS / Linux):**
```bash
cp .env.example .env

# Terminal 1 — Backend (http://127.0.0.1:35001)
cd backend && python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt && pip install -e .
python -m uvicorn app.main:app --host 127.0.0.1 --port 35001

# Terminal 2 — Frontend (http://localhost:35000)
cd frontend && npm ci && npm run dev
```

</details>

---

## 🚀 Deploy to Azure Container Apps (`deploy/main.bicep`)

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fzmustafa%2FSentinelAgenticWorkbench%2Fmain%2Fdeploy%2Fmain.json)

> **1-Click Portal Field Guide:**
> - **Passwords:** Supply a strong **Admin Password** (`≥ 12` chars; forced rotation on first sign-in) and **Postgres Admin Password** (`≥ 16` chars).
> - **Networking choice:** Set **Private Networking = `Yes`** + **Acknowledge Public Database Access = `No`** for VNet + Private Endpoints *(recommended)*, **or** keep **Private Networking = `No`** + set **Acknowledge Public Database Access = `Yes`** for the lowest-cost quick deployment.
> - **Region & SKU:** Defaults to `westus3` + `Standard_B1ms` (`Burstable`).

**Azure CLI (Bash / Azure Cloud Shell):**
```bash
az group create --name rg-saw --location westus3
az deployment group create \
  --resource-group rg-saw \
  --template-file deploy/main.bicep \
  --parameters appName=sentinel-agentic-workbench \
               privateNetworking=Yes \
               acknowledgePublicDatabaseAccess=No \
               adminPassword='<strong-bootstrap-admin-password>' \
               postgresAdminPassword='<strong-postgres-admin-password>'
```

<details>
<summary>Show PowerShell CLI syntax</summary>

```powershell
az group create --name rg-saw --location westus3
az deployment group create `
  --resource-group rg-saw `
  --template-file deploy/main.bicep `
  --parameters appName=sentinel-agentic-workbench `
               privateNetworking=Yes `
               acknowledgePublicDatabaseAccess=No `
               adminPassword='<strong-bootstrap-admin-password>' `
               postgresAdminPassword='<strong-postgres-admin-password>'
```

</details>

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
