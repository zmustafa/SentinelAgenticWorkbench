# Security Policy

**Sentinel Agentic Workbench (`SAW`)** connects to Microsoft Sentinel / Log Analytics workspaces, Entra ID, and Threat Intelligence APIs and handles encrypted credentials, tokens, and forensic evidence. We take security issues seriously and appreciate responsible disclosure.

## Supported Versions

Only the latest released version receives security updates.

| Version | Supported |
| ------- | --------- |
| latest  | ✅        |
| older   | ❌        |

## Reporting a Vulnerability

**Please do not open a public issue for security vulnerabilities.**

Report privately through GitHub's built-in private vulnerability reporting:

1. Go to the **Security** tab of `https://github.com/zmustafa/SentinelAgenticWorkbench`.
2. Click **Report a vulnerability** (GitHub Security Advisories).
3. Provide a clear description, reproduction steps, affected version/commit,
   and any relevant logs (with secrets and tenant identifiers redacted).

If you cannot use GitHub's private reporting, open a minimal issue asking a
maintainer to contact you — **without** disclosing the vulnerability details.

## Architectural Security Controls

- **Read-Only by Default:** Workspace queries pass through strict KQL guardrails (`TimeGenerated` bounds, row/byte caps, management-command denylists), and all containment or Sentinel/Entra write actions require human SOAR approval (`soar.approve`) with pre-state capture for 1-click rollback.
- **Secrets Encrypted at Rest:** Service principal credentials, OAuth tokens, Threat Intel API keys, and SOAR state snapshots are encrypted with Fernet (`SECRETS_ENCRYPTION_KEY`).
- **Outbound & Output Hardening:** Outbound HTTP requests pass SSRF validation (`core/ssrf.py`), and tool outputs pass secret sanitization (`agent/result_sanitizer.py`) before reaching LLM context or persisted logs.

## Dependency and Container Scanning

Application dependency audits and container scans cover different Python environments:
- Azure CLI installs its own private Python environment under `/opt/az`; updating `backend/requirements.txt` does not patch that environment. Both container definitions explicitly patch security-sensitive packages (`PyJWT`, `cryptography`, `urllib3`, `oauthlib`, `setuptools`, `certifi`) inside `/opt/az` and remove `pip` from runtime layers.
- The vendored EntraID MCP server runs inside an isolated `/opt/eidmcp` virtual environment whose dependencies are audited independently.
- After updating container layers, scan the rebuilt image with Trivy and verify that Azure CLI and its `resource-graph` extension load under the non-root `saw` (`UID 1000`) user.
- Local image gates and GitHub container scanning fail on fixable vulnerabilities across all severities (`UNKNOWN` through `CRITICAL`).
- The frontend uses Tailwind CSS 4 and pins patched `katex` / `lodash-es` overrides; validate Mermaid diagram and math rendering when updating those overrides.

## What to Include

- A description of the issue and its security impact.
- Steps to reproduce (a minimal proof of concept if possible).
- The affected version, image tag, or commit SHA.
- Your assessment of severity, if any.

## Our Commitment

- We will acknowledge your report promptly.
- We will investigate and keep you informed of progress.
- We will credit you in the advisory once a fix is released, unless you prefer
  to remain anonymous.

## Scope & Safe Handling

- **Never** include real secrets (API keys, client secrets, tokens, connection
  strings, or live workspace data) in a report — redact them.
- Do not run tests against systems, workspaces, or tenants you do not own or have
  explicit permission to test.

Thank you for helping keep Sentinel Agentic Workbench and its users safe.
