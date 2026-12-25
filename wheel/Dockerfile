# Built from the repo root, like the Gate. Reads the attack log and writes its own results
# into data/; it has no published port and is never in the request path.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY wheel/requirements.txt wheel/requirements.txt
RUN pip install --no-cache-dir -r wheel/requirements.txt

COPY brain/ brain/
# The promotion exam replays the hand-written attack corpora (only this file, not the Gate-bound scripts).
COPY scripts/__init__.py scripts/eval_corpus.py scripts/
COPY wheel/ wheel/

# Same uid as the Gate, so it can read and write the shared data folder.
RUN useradd --no-create-home --uid 10001 wheel
USER wheel

# One turn every WHEEL_INTERVAL_MINUTES. For a single turn: docker compose run --rm wheel python -m wheel.run
CMD ["sh", "-c", "exec python -m wheel.run --every ${WHEEL_INTERVAL_MINUTES:-30}"]
