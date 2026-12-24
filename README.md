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

## Exit Guard

Every response is scanned before it leaves the Gate. A response is replaced by a
plain `502` and logged (rule + path only, never the data) when it contains:

| Rule | Triggers on |
|---|---|
| `exit-guard:bulk-rows` | more than `EXIT_GUARD_BULK_ROWS` JSON objects in one list |
| `exit-guard:emails` | more than `EXIT_GUARD_MAX_EMAILS` distinct email addresses |
| `exit-guard:password-hash` | a bcrypt hash, or a long hex string in a password/hash field |
| `exit-guard:card-number` | a card number with a known prefix that passes the Luhn check |
| `exit-guard:oversize` | a JSON/HTML/XML/text response above `EXIT_GUARD_MAX_BYTES` |

Static files (js, css, images, fonts) are skipped. Blocked responses are logged
only; they do not count as strikes toward an IP ban. Set `EXIT_GUARD_ENABLED=false`
to turn it off.

## Known limitations

- **WebSockets are not proxied.** The Gate handles plain HTTP only. A WebSocket
  upgrade is refused (400) and clients such as socket.io fall back to HTTP
  long-polling, which the Gate fully inspects. Passing WebSocket frames through
  blindly would bypass the rules, so it is left out until frames can be inspected.

## Future work

Host protection (file integrity, process monitoring, SSH guard) and a CVE
watcher are out of scope for now.

## License

MIT. See [LICENSE](LICENSE).
