# Contributing to Sentinel Agentic Workbench (`SAW`)

Thanks for your interest in contributing to [Sentinel Agentic Workbench](https://github.com/zmustafa/SentinelAgenticWorkbench)! This guide covers how to set up the project locally, make changes, and submit them.

## Code of Conduct

This project follows a [Code of Conduct](CODE_OF_CONDUCT.md). By participating,
you agree to uphold it.

## Project Layout

```
backend/       Python 3.12 / FastAPI API + SOC agent orchestrator + Sentinel MCP (SQLAlchemy 2, Alembic)
frontend/      React 19 + TypeScript 7 + Vite 8 + Tailwind CSS 4 SPA
third_party/   Vendored EntraID (Microsoft Graph) MCP server
Dockerfile     Single-container 2-stage image (builds the SPA, serves it from FastAPI as UID 1000 `saw`)
deploy/        Azure Bicep templates for Azure Container Apps + PostgreSQL Flexible Server + Azure Files
scripts/       Branding, live-identifier, and pre-deploy security verification gates
```

## Prerequisites

- **Python 3.12+**
- **Node.js 22+**
- **Docker** (optional — for building/running the container stack)
- **Azure CLI** (`az`) — optional; only needed when using `AzureCliCredential` against live Microsoft Sentinel workspaces

## Local Setup

### Backend

```pwsh
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1            # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

Run the backend (uses SQLite at `backend/.data/saw.db` locally; set `DATABASE_URL` for PostgreSQL):

```pwsh
$env:DEV_AUTH = "true"   # local dev: bypass login with an admin principal
python -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 35001
```

Health check: <http://127.0.0.1:35001/healthz>

### Frontend

```pwsh
npm --prefix frontend ci
npm --prefix frontend run dev
```

App: <http://localhost:35000>

### Full stack via Docker Compose

```pwsh
Copy-Item .env.example .env   # then edit .env if configuring env-driven LLM keys
docker compose up --build
```

## Before You Submit

Please make sure these checks pass locally:

```pwsh
# Zero-leak branding & identifier checks
python scripts/verify_clean_branding.py
python scripts/check_live_identifiers.py

# Backend lint & tests (run from backend/ so pyproject.toml markers apply)
cd backend
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m pytest -q

# Frontend strict TypeScript build + bundle budget check
cd ..\frontend
node --test scripts/bundle-budget.test.mjs
npm run build
npm run budget
```

> Note: the frontend build flags unused variables/imports (`TS6133`). Remove dead
> code rather than suppressing it.

Update `@tiptap/*` packages together because their peer dependencies require matching
versions. Do not bypass dependency conflicts with `--force` or `--legacy-peer-deps`.

Styles use Tailwind CSS 4 through `@tailwindcss/postcss`. Theme colors and animations
live in `src/index.css`. Validate the built UI after changing CSS tooling or utility
names. An intentional dependency-size change may update the total bundle budget only
after measuring it; entry-size and largest-chunk gates still apply.

## Making Changes

1. **Fork** the repository (`https://github.com/zmustafa/SentinelAgenticWorkbench`) and create a feature branch:
   `git checkout -b feature/short-description`
2. Keep changes focused. Match the existing code style, KQL guardrails, and RBAC permission checks.
3. Add or update tests for behavior changes.
4. Do **not** commit secrets or live tenant/workspace GUIDs. Keep `.env`, `.data/`, keys, and local artifacts excluded.
5. Update documentation when you change user-facing behavior.

## Commit & PR Guidelines

- Write clear, imperative commit messages (e.g., `"Add DCR transformation preview to Sentinel FinOps"`).
- Open a Pull Request against `main` with:
  - A description of **what** changed and **why**.
  - Steps to verify, and confirmation that tests, lint, branding check, and type-check pass.
  - Linked issue(s), if any.
- Keep PRs reasonably small and reviewable.

## Reporting Bugs & Requesting Features

Use the **Issues** tab on GitHub. Include your deployment mode (local SQLite, Docker
Compose, or Azure Container Apps), the version/commit, reproduction steps, and
relevant logs (with secrets and tenant identifiers redacted).

## Security Issues

Do **not** file security vulnerabilities as public issues — see
[SECURITY.md](SECURITY.md) for private reporting.

## License

By contributing, you agree that your contributions will be licensed under the
[MIT License](LICENSE).
