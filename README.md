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
pip install -r gate/requirements.txt -r brain/requirements-train.txt
pytest
```

## Training the Brain (offline)

The repository ships no data and no trained models; you build your own. Training
needs a few extra packages and is never run inside the Gate container.

```
pip install -r brain/requirements-train.txt
python -m brain.datagen        # synthetic normal + attack requests -> data/train/dataset.csv
python -m brain.train          # trains both models -> data/models/ (report: comparison.md)
```

Two pattern models are compared (TF-IDF character n-grams + Logistic Regression
vs. Random Forest on numeric features) and an Isolation Forest learns what normal
traffic looks like. The data is synthetic and generated from templates with
evasion mutations; one slice of attack templates is held out to measure how well
the models generalise. Treat the numbers as a lower bound on difficulty, not as
real-world performance.

## The Brain

Each request is checked in this order: ban, rate limit, fixed rules, then the
trained models (if present in `data/models`). With no models the Gate runs on the
fixed rules only.

| Verdict | Meaning | What happens |
|---|---|---|
| attack | the pattern model is confident | `BRAIN_MODE=shadow` (default): logged only. `enforce`: blocked with 403 and counted as a strike |
| unusual | unlike normal traffic (anomaly detector) | logged and forwarded (the decoy will take these in a later phase) |
| normal | neither | forwarded, nothing logged |

Start in `shadow`, review `brain:*` rows in the attack log, then switch to
`enforce`. Thresholds come from training; override them with
`BRAIN_BLOCK_THRESHOLD` / `BRAIN_ANOMALY_THRESHOLD`.

Model files are Python pickles: anyone who can write to `data/models` can run
code in the Gate. Keep that folder private and never load models from untrusted
sources.

### Evaluation

`python -m scripts.evaluate_gate --sweep` runs the whole Gate in-process (your trained
models, a stand-in upstream) on hand-written payloads that are independent of the training
templates, on replayed real traffic, and on harmless but unusual input. One run:

| Test | Requests | Caught | Missed / false positives |
|---|---|---|---|
| Known families (SQLi, XSS, traversal, command injection) | 130 | 98% | 2 missed |
| Added families (SSTI, Log4Shell, NoSQL, SSRF, LDAP, CRLF, deserialisation, code injection, XXE) | 82 | 100% | 0 missed |
| **Unseen families** (prototype pollution, CSV injection, format string, XPath, JWT `none`, ...) | 52 | **62%** | 35% missed, 4% only flagged unusual |
| Real traffic replayed from the Gate log | 216 | - | 1 false positive* |
| Harmless but unusual input (URLs, code, maths, markdown, accents) | 71 | - | 4 flagged (6%) |

\* two more flagged requests were my own test attacks, correctly flagged. The false positive is a
harmless `?q={{name}}` that I typed while testing; the Brain scores it like a template injection.

How to read this:
- The "added families" row is high because I wrote rules and training data for those families
  after the first evaluation exposed them as gaps, then wrote fresh payloads to test them. It shows
  the rules work, not that the system generalises.
- The **unseen families** row is the honest generalisation number: 62%, with the model
  catching about half of what the rules never saw. It leaves out most of CSV injection, format
  strings, JWT `none` and XPath.
- Catching more unseen attacks costs false positives on harmless input; the sweep prints the
  trade-off per threshold. Shadow mode exists to measure this on your own traffic first.
- The corpora are small and hand-written, the traffic is one lab app, and the training data is
  synthetic. Real-world numbers will be worse.

## Decoy

The decoy is a stand-in for the protected app that answers with **fake data**. It is one
generic program; what it pretends to be is described by a YAML **profile**, so protecting a
different app means writing a profile, not code. `decoy/profiles/juice-shop.yml` is a full
example.

```yaml
collections:                 # tables of fake rows, generated at start-up
  users:
    count: 8
    fields: {id: sequence, email: email, role: {kind: choice, values: [customer, admin]}}
routes:                      # first match wins
  - path: /api/Users
    json: {status: success, data: {$collection: users}}
  - path: /api/Users/{id}
    json: {data: {$row: users}}
  - path: /login
    method: POST
    json: {token: {$fake: token}}      # the decoy accepts any login
fallback: {status: 404, html: "<h1>Not Found</h1>"}
```

Directives inside a response: `$fake` (a fresh fake value), `$collection` (rows, optional
`limit`), `$row` (the row whose `id` is in the path) and `$param` (a path parameter).
Fake kinds are a fixed list (names, emails, prices, tokens, ...); emails use reserved
`example.*` domains, so the decoy never holds an address of a real person. A profile is
validated when the decoy starts, and a mistake is reported with its position.

Safety by construction:
- The decoy never reads a request's query string or body, so nothing an attacker sends can be
  echoed back.
- It runs on a compose network with no route to the real app, Redis or the internet, as a
  non-root user with a read-only filesystem and no capabilities.
- Its answers still leave through Exit Guard. Keep fake tables below Exit Guard's limits
  (150 rows, 15 distinct emails per response) or the decoy's own answers will be blocked.
- Data is random per start (set `DECOY_SEED` to pin it). There are no card numbers or password
  hashes, on purpose.

The decoy is **optional**. It only starts when you ask for it (`docker compose --profile decoy up`
or `COMPOSE_PROFILES=decoy` in `.env`), and the Gate does not depend on it. `DECOY_MODE` sets what
the Gate does with unusual requests:

| `DECOY_MODE` | Unusual request |
|---|---|
| `off` (default) | forwarded to the real app and flagged `unusual` in the attack log |
| `shadow` | same, and the log also says where it would have gone |
| `on` | sent to the decoy |

Status: the decoy service exists and is tested, and `off` is fully working. Routing to the decoy
(`shadow` and `on`) and saving what it sees as training samples come next.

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
