# Built from the repo root, like the other images. The dashboard only reads: it sees the attack log through
# a read-only mount and has no route to the real app.

# Stage 1: build the web UI. Node and npm exist only here; they are not in the final image.
FROM node:24-slim AS ui
WORKDIR /ui
COPY dashboard/frontend/package.json dashboard/frontend/package-lock.json ./
RUN npm ci --ignore-scripts
COPY dashboard/frontend/ ./
# vite.config.js writes to ../static, which is /static here
RUN npm test && npm run build

# Stage 2: the service.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY dashboard/requirements.txt dashboard/requirements.txt
RUN pip install --no-cache-dir -r dashboard/requirements.txt

COPY dashboard/ dashboard/
# The decoy's own validator and Exit Guard: a definition is checked with the same code the decoy and the Gate run.
COPY decoy/ decoy/
COPY exit_guard/ exit_guard/
COPY --from=ui /static dashboard/static
# the UI's source was only needed to build it
RUN rm -rf dashboard/frontend

RUN useradd --no-create-home --uid 10003 dashboard
USER dashboard

EXPOSE 8090
CMD ["uvicorn", "dashboard.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8090", "--no-proxy-headers"]
