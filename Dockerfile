# syntax=docker/dockerfile:1
# Single-container image: builds the React SPA and serves it from the FastAPI backend
# (API under /api, SPA + assets at every other path). Targets Azure Container Apps.

# ---- Stage 1: build the React SPA --------------------------------------------------
# Base images are pinned BY DIGEST so a build is reproducible and a compromised or
# silently-retagged upstream cannot slip in. Pinning alone would freeze out upstream
# SECURITY patches, so it is paired with the `docker` ecosystem in .github/dependabot.yml,
# which opens a PR when a new digest is published. Do not un-pin; bump via that PR.
FROM node:22-alpine@sha256:b6f26b36c8ff49624cfdac716b8ea1138d606df02586a77d364bb5536a634f85 AS frontend
WORKDIR /web
# Install exactly the audited lockfile. Copying both manifests into this layer also ensures
# dependency-only security updates invalidate Docker's npm cache before the SPA is bundled.
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
# Same-origin API base so the bundle calls /api/... on whatever host serves it.
ENV VITE_API_BASE=/api
# Release/image version shown in the top header. Pass --build-arg APP_VERSION=vNN at build
# time (the image tag); defaults to "dev" for an untagged build.
ARG APP_VERSION=dev
ENV VITE_APP_VERSION=$APP_VERSION
# Sequential release number (e.g. git commit count) shown as "v1 (rel 1234)". Pass
# --build-arg APP_RELEASE=$(Get-Content RELEASE); empty by default (local/dev).
ARG APP_RELEASE=
ENV VITE_APP_RELEASE=$APP_RELEASE
RUN npm run build

# ---- Stage 2: Python 3.12 runtime + Azure CLI + EntraID MCP + bundled SPA ----------
FROM python:3.12-slim@sha256:229a2c5bfa27522db7815ea81f9bed70af17ccb9de9fc7ad142b1877b5830d36

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

# Release/image version, exposed to the backend at runtime (the frontend gets it via the
# builder stage's VITE_APP_VERSION). Shown in Help → About and reported by /api/meta.
ARG APP_VERSION=dev
ENV APP_VERSION=$APP_VERSION
# Sequential release number, also exposed to the backend for /api/meta parity.
ARG APP_RELEASE=
ENV APP_RELEASE=$APP_RELEASE

# Azure CLI (DefaultAzureCredential + Azure Resource Graph) and networking CLIs.
# `apt-get upgrade` pulls in the latest Debian security patches for the base image so a
# rebuild closes known OS-package CVEs instead of inheriting whatever was current when
# the base tag was published.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
        curl ca-certificates gnupg \
        libicu76 \
        iputils-ping traceroute dnsutils netcat-openbsd iproute2 \
    && curl -sL https://aka.ms/InstallAzureCLIDeb | bash \
    # Azure CLI ships its own private Python under /opt/az and lags upstream security fixes in
    # it. Patch PyJWT, cryptography, urllib3, oauthlib, setuptools, and certifi inside /opt/az.
    && /opt/az/bin/python3 -m pip install --no-cache-dir \
        "cryptography>=50.0.0" "setuptools>=83.0.0" "PyJWT>=2.15.0" \
        "urllib3>=2.8.0,<3" "oauthlib>=4.0.0,<5" "certifi>=2026.10.19" \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Cloud asset resolution uses `az graph query`, which needs the resource-graph CLI extension.
# Bake it into a FIXED extension dir resolved via AZURE_EXTENSION_DIR, then remove pip from /opt/az.
ENV AZURE_EXTENSION_DIR=/opt/az-extensions
RUN az extension add --name resource-graph --only-show-errors \
    && rm -rf /opt/az/lib/python*/site-packages/pip \
        /opt/az/lib/python*/site-packages/pip-*.dist-info \
        /opt/az/bin/pip /opt/az/bin/pip3

WORKDIR /app

# Backend source (app package, alembic, alembic.ini, pyproject) must be present before
# the install — setuptools packages=["app"] validates the package dir during build.
COPY backend/ ./
RUN pip install --upgrade pip \
    && pip install -r requirements.txt \
    && pip install --no-deps . \
    # Runtime application processes never install packages. Removing pip removes its
    # vendored tree and reduces post-exploit tooling.
    && rm -rf /usr/local/lib/python*/site-packages/pip \
        /usr/local/lib/python*/site-packages/pip-*.dist-info \
        /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.*

# Bundled SPA goes into the package's static dir, which main.py serves.
COPY --from=frontend /web/dist ./app/static

# EntraID (Microsoft Graph) MCP server: vendored under third_party, run from a dedicated
# venv so its msgraph-sdk dependency tree stays isolated from the backend's.
COPY third_party/ /app/third_party/
RUN python -m venv /opt/eidmcp \
    && /opt/eidmcp/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/eidmcp/bin/pip install --no-cache-dir \
        "cryptography>=50.0.0" "aiohttp>=3.14.4" "yarl>=1.25.1" "certifi>=2026.10.19" \
        "opentelemetry-api>=1.45.2" "opentelemetry-sdk>=1.45.2" \
        "Authlib>=1.9.1" "dnspython>=2.9.2" "joserfc>=1.7.6" \
        azure-core azure-identity "mcp[cli]>=1.30.0,<2" "fastmcp>=3.4.11,<4" msgraph-core msgraph-sdk python-dotenv \
    && rm -rf /opt/eidmcp/lib/python*/site-packages/pip \
        /opt/eidmcp/lib/python*/site-packages/pip-*.dist-info \
        /opt/eidmcp/bin/pip /opt/eidmcp/bin/pip3 /opt/eidmcp/bin/pip3.*

EXPOSE 8000

# ---- Drop root -------------------------------------------------------------------
# Everything at runtime runs under non-root UID/GID 1000 (`saw`).
# ACA mounts Azure Files at /app/.data (0777), and HOME (/home/saw) holds throwaway
# AZURE_CONFIG_DIR credentials when running Azure CLI / MCP subprocesses.
RUN groupadd --system --gid 1000 saw \
    && useradd --system --uid 1000 --gid 1000 --home-dir /home/saw --shell /usr/sbin/nologin saw \
    && mkdir -p /home/saw /app/.data \
    && chown -R saw:saw /app /home/saw \
    && chmod 0755 /home/saw
ENV HOME=/home/saw
USER saw

# Run DB migrations (serialized by a PostgreSQL advisory lock) then start exactly ONE uvicorn
# worker. Background work is process-owned and coordinated across replicas by database leases.
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
