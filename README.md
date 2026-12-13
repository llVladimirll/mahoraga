# Mahoraga

An adaptive web firewall (a learning WAF). It blocks attacks by pattern, safely
contains attacks it does not recognise, and learns from them so the same attack
is blocked next time.

**Survive first, then learn to resist.**

> Status: work in progress. Phase 1 (Gate: reverse proxy + logging) in development.

## Run the lab (Phase 1)

```
cp .env.example .env
docker compose up --build
```

Then open http://127.0.0.1:8080 — traffic flows Gate → Juice Shop.

## Tests

```
pip install -r gate/requirements.txt
pytest
```

## Future work

Host protection (file integrity, process monitoring, SSH guard) and a CVE
watcher are out of scope for now.
