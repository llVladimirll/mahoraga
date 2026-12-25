# Built from the repo root, like the other images. The dashboard only reads: it has no route to the
# real app, and it sees the attack log through a read-only mount.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY dashboard/requirements.txt dashboard/requirements.txt
RUN pip install --no-cache-dir -r dashboard/requirements.txt

COPY dashboard/ dashboard/

RUN useradd --no-create-home --uid 10003 dashboard
USER dashboard

EXPOSE 8090
CMD ["uvicorn", "dashboard.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8090", "--no-proxy-headers"]
