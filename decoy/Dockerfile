# Built from the repo root, like the Gate. Needs no access to any other component.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY decoy/requirements.txt decoy/requirements.txt
RUN pip install --no-cache-dir -r decoy/requirements.txt

COPY decoy/ decoy/

RUN useradd --no-create-home --uid 10002 decoy
USER decoy

EXPOSE 8081
CMD ["uvicorn", "decoy.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8081", "--no-proxy-headers"]
