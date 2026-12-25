# Built from the repo root so later phases can add brain/, exit_guard/, ...
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY gate/requirements.txt gate/requirements.txt
RUN pip install --no-cache-dir -r gate/requirements.txt

COPY gate/ gate/
COPY brain/ brain/
COPY memory/ memory/
COPY exit_guard/ exit_guard/
# Only the decoy parts the Gate needs (the backend interface, trap paths, honeytokens): no fake-data generator.
COPY decoy/__init__.py decoy/backend.py decoy/install.py decoy/honeytoken.py decoy/traps.py decoy/runtime.py decoy/watch.py decoy/

RUN useradd --no-create-home --uid 10001 gate && mkdir -p /app/data && chown gate /app/data
USER gate

EXPOSE 8080
CMD ["uvicorn", "gate.main:app", "--host", "0.0.0.0", "--port", "8080", "--no-proxy-headers"]
