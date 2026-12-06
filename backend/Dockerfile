# Digest-pinned; bumped by the `docker` ecosystem in .github/dependabot.yml.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

# Node.js (for `npx @azure/mcp`) and the Azure CLI (for local DefaultAzureCredential
# via mounted ~/.azure). Kept in one layer to slim the image.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates gnupg libicu76 \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && curl -sL https://aka.ms/InstallAzureCLIDeb | bash \
    && /opt/az/bin/python3 -m pip install --no-cache-dir \
        "cryptography>=50.0.0" "setuptools>=83.0.0" "PyJWT>=2.15.0" \
        "urllib3>=2.8.0,<3" "oauthlib>=4.0.0,<5" "certifi>=2026.10.19" \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy the project metadata and package source needed to build/install the
# wheel (pyproject declares packages = ["app"]), then install. Done before the
# full COPY so the dependency layer is cached unless these inputs change.
COPY pyproject.toml ./
COPY app ./app
RUN pip install --upgrade pip && pip install .

COPY . .

EXPOSE 8000

# Drop root. Everything above needs it (apt, pip); nothing at runtime does.
# HOME must be writable: the Azure CLI and npx write caches there, and docker-compose
# mounts the developer's ~/.azure to /home/saw/.azure (NOT /root/.azure - that path
# moved with this change; keep compose in sync).
RUN groupadd --system --gid 1000 saw \
    && useradd --system --uid 1000 --gid 1000 --home-dir /home/saw --shell /usr/sbin/nologin saw \
    && mkdir -p /home/saw \
    && chown -R saw:saw /app /home/saw
ENV HOME=/home/saw \
    NPM_CONFIG_CACHE=/home/saw/.npm
USER saw

# Alembic serializes PostgreSQL migrations across replicas. Keep one uvicorn worker because
# background work is process-owned; horizontal capacity comes from Container Apps replicas.
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
