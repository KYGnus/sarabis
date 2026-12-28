#!/usr/bin/env bash
# Run once in the folder that holds main.py, with your venv active.
set -euo pipefail
[ -f main.py ] && [ -f settings.py ] || { echo "Run this next to main.py and settings.py"; exit 1; }

# exact library versions that already work on your machine
pip freeze > requirements.txt

# where settings.py keeps reports, translated to the path inside the container
DATA_DIR=$(python -c "
import os, settings
p = os.path.abspath(settings.LOG_DIR); here = os.getcwd()
print('/app' + p[len(here):] if p.startswith(here) else p)" | tail -n 1)

cat > Dockerfile <<'DOCKER'
FROM python:3.13-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 SARABI_BIND=0.0.0.0
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN chmod 777 /app
EXPOSE 5005
CMD ["python", "main.py"]
DOCKER

# keep secrets, old copies and local data out of the image
cat > .dockerignore <<'IGNORE'
venv
.venv
.git
__pycache__
*.pyc
.env
settings.py*
data
*.bak
*.before-*
templates.bak
*.pem
*.key
id_rsa*
IGNORE

if [ ! -f .env ]; then
  umask 077
  cat > .env <<ENV
SARABI_SECRET_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
SARABI_ADMIN_PASSWORD=$(python -c "import secrets; print(secrets.token_urlsafe(12))")
HOST_UID=$(id -u)
HOST_GID=$(id -g)
DATA_DIR=$DATA_DIR
ENV
  umask 022
fi

cat > docker-compose.yml <<'COMPOSE'
services:
  sarabis:
    build: .
    image: sarabis:latest
    user: "${HOST_UID}:${HOST_GID}"
    env_file: .env
    ports:
      - "127.0.0.1:5005:5005"   # reachable from this computer only
    volumes:
      - ./settings.py:/app/settings.py:ro
      - ./data:${DATA_DIR}
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    restart: unless-stopped
COMPOSE

mkdir -p data
touch .gitignore
for f in .env data/ settings.py; do grep -qxF "$f" .gitignore || echo "$f" >> .gitignore; done
echo "Ready. Now run: docker compose up -d --build"
