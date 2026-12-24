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
models, a stand-in upstream) and measures it on hand-written payloads that are
independent of the training templates, on replayed real traffic, and on harmless
but unusual input. Result of one run (BRAIN_MODE has no effect on these counts):

| Test | Requests | Fixed rules | Brain adds | Missed / false positives |
|---|---|---|---|---|
| Known families (SQLi, XSS, traversal, command injection) | 130 | 66% | +31% | 3% missed |
| Unseen families (SSTI, Log4Shell, NoSQL, SSRF, LDAP, CRLF, XXE, deserialisation, eval) | 42 | 10% | +38% | **52% missed** |
| Real traffic replayed from the Gate log | 190 | 0 | 0 | 0 false positives* |
| Harmless but unusual input (URLs, code, maths, markdown, accents) | 72 | 0 | 1 | 1% false positives |

\* the log also held two of my own test attacks, which were correctly flagged.

What this means:
- Known attack families are well covered; the models mostly add evasions the fixed rules miss.
- Families the models never saw are mostly **not** caught (SSTI, NoSQL, LDAP and deserialisation almost
  never). That is the gap the decoy and the Wheel (learning from what slips through) are for.
- Lowering the block threshold catches more unseen attacks but flags more harmless input, so the
  threshold is a trade-off, not a free setting (the sweep prints it).
- The corpora are small and hand-written, the traffic is one lab app, and the training data is
  synthetic. Real-world numbers will be worse.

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
