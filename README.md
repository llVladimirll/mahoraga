# Mahoraga

**An adaptive web firewall that contains attacks it doesn't recognise in a decoy, then learns to block them.**

*Survive first, then learn to resist.*

![Mahoraga in action](mahoraga-live-demo.gif)

Mahoraga sits in front of a web app and inspects every request. It blocks attacks by pattern, can send
requests it is unsure about to a decoy full of fake data, and learns from confirmed attackers so the same
attack is blocked next time.

> **Status:** Phases 1 to 7 are built and tested: Gate, rules and memory, Exit Guard, Brain, Decoy, Wheel
> and Dashboard. The optional kernel reflexes (8) are not started. This is a portfolio and
> learning project, run against a deliberately vulnerable lab app. Read [Known limitations](#known-limitations)
> before trusting any number in this file.

## Results

**Frozen blind set:** 110 attacks from 12 families with no training data and no rule when the set was
written, plus 258 harmless requests. Nothing was tuned against it.

| Configuration | Attacks stopped | Harmless requests flagged |
|---|---|---|
| saved threshold (about 0.22), no veto | 66 of 110 (60%) | 7 of 258 (2.7%) |
| **threshold 0.10, with the veto** | **87 of 110 (79%)** | **5 of 258 (1.9%)** |

These runs predate some later changes. With the tokenizer added, the second setup stopped the same 87 and
flagged 6 of 258; the code has changed since and was deliberately [not re-measured](docs/EVALUATION.md#the-blind-set).

**Development corpora**, at the saved threshold:

| Test | Requests | Caught |
|---|---|---|
| Known families (SQLi, XSS, traversal, command injection) | 130 | 98% |
| Families I added rules for after seeing them missed | 98 | 99% |
| **Unseen families** (no rules, no training data) | 46 | **39%** |
| Harmless but unusual input | 71 | 2 flagged (3%) |

Every number is from data I generated or wrote for one lab app; real traffic will score worse. Full
methodology, caveats and a disclosed leak: [docs/EVALUATION.md](docs/EVALUATION.md).

## How it works

```
client -> Gate: bans, rate limit, trap and honeytoken check, fixed + learned rules, Brain
            |
            +-- attack -------------------> 403
            +-- unusual or uncertain -----> decoy (fake data) ---+
            +-- normal -------------------> real app ------------+--> Exit Guard --> client

Wheel (separate container, on a schedule): confirmed attackers' samples -> attack families -> instant
expiring rules, plus retraining that is promoted only if it passes an exam -> the Gate hot-loads both.
Awareness (in the Gate): calm / alert / critical from recent hostile events -> stricter Brain, extra traps.
```

This is the full setup. By default the Brain only logs, and the decoy and the Wheel are off.

| Phase | Part | What it does |
|---|---|---|
| 1 | Gate | reverse proxy that forwards, logs and returns 403/429/502 |
| 2 | Rules + Memory | rate limit, bans, keyword rules (Redis); attack log (SQLite) |
| 3 | [Exit Guard](docs/DESIGN.md#exit-guard) | blocks responses that leak bulk rows, emails, hashes, card numbers or are oversized |
| 4 | [Brain](docs/BRAIN.md) | normaliser (Eyes), pattern model, anomaly detector |
| 5 | [Decoy](docs/DESIGN.md#decoy) | fake-data honeypot described by a YAML definition; traps and honeytokens |
| 6 | [Wheel](docs/DESIGN.md#wheel) | learns rules and models from confirmed attackers; awareness levels |
| 7 | [Dashboard](docs/DASHBOARD.md) | login, live attack monitor with a "mark as normal" button for false alarms, Wheel view, and a decoy editor (YAML with a checker, or a form) |
| 8 | Kernel reflexes (eBPF) | not started, optional |

## Run the lab

```
cp .env.example .env
docker compose up --build        # Gate + Juice Shop + Redis; open http://127.0.0.1:8080
```

The optional parts are compose profiles, so the default lab stays small:

```
COMPOSE_PROFILES=decoy,wheel,dashboard   # in .env: starts the decoy, the Wheel and the dashboard
DECOY_MODE=on                    # in .env: unusual and uncertain requests go to the decoy
```

- The repository ships **no trained models**: until you [train your own](docs/BRAIN.md#training-the-brain-offline),
  the Gate runs on the fixed rules only.
- With models, the Brain starts in `BRAIN_MODE=shadow` (log only). Review the log, then switch to `enforce`.
- Keep it on a local or host-only network and attack only your own containers. The Gate port is bound to
  `127.0.0.1`, and Redis has no password and no published port; keep it that way.
- The Gate speaks plain HTTP. Put TLS termination in front of it for anything beyond the lab.
- On a Linux host, run `mkdir -p data/decoy && chown 10001 data data/decoy` once.
- `python -m wheel.manage` inspects and undoes what the Wheel learned ([details](docs/DESIGN.md#wheel)).

Tests:

```
pip install -r gate/requirements.txt -r brain/requirements-train.txt -r wheel/requirements.txt
pytest
```

<details>
<summary><b>Protect a different app:</b> the decoy is a YAML definition, not code</summary>

```yaml
app: my-app
fallback: 404                     # mimic | 404 (see below)
honeytokens: { track: true }
traps:                            # paths no real app has; {hex} is random per install
  - /admin/export-{hex}
endpoints:
  - path: /api/items
    response:
      type: list
      count: [10, 30]             # a number, or [min, max]
      item:
        id: int
        name: { type: product_name }
        price: { type: float, range: [1, 99] }
  - path: /api/login
    method: POST
    response:
      type: object
      fields:
        token: { type: honeytoken }
        email: { type: email }
```

Every field and option: [docs/DESIGN.md](docs/DESIGN.md#decoy).
</details>

## How well it works

It is strong on attack families it has rules for and much weaker on ones it has never seen: 39% on my
development corpus. Lowering the threshold catches more, and a second stage withdraws flags on requests that
look normal for that field; on the blind set that costs 4 of 91 detections and removes 9 of 14 false alarms.
[docs/EVALUATION.md](docs/EVALUATION.md) has every table, the misses, and a leak I caught in my own evaluation.

## Known limitations

- **It misses things.** Most unseen-family attacks get through at the saved threshold, and attacks written in
  ordinary punctuation can pass the veto (4 of 110 blind attacks did).
- **The data is synthetic** and the traffic is one lab app, run by scripted visitors.
- **False positives are not zero.** With the decoy on, a misjudged person can see fake data for up to 10 minutes.
- **The fixed rules are lists of names and patterns I know**, and they block some harmless text.
- **Learning is slow on purpose:** only sessions confirmed hostile are learned from.
- **A client is its source address**, so people behind one NAT share a rate limit, a ban and a decoy session.
- **Redis has no persistence here.** If it is down, bans and rate limits fail open; the rules and Brain keep working.
- **WebSockets are not proxied**, and very large uploads and downloads are untested.
- **The decoy won't fool a careful human** who compares it with the real app.
- **This is a lab, not a hardened product:** no TLS, one dashboard password, and models are Python pickles.

The full list, with reasons: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Design notes and trade-offs

- **Contain before blocking.** The decoy takes only the requests the Gate is unsure about. If it is down,
  each request goes where it would have gone without it.
- **Small classic models on the request path.** Training compares TF-IDF + Logistic Regression with a Random
  Forest and picks the best that scores a request in under 3 ms; an Isolation Forest flags the unusual.
- **Bans are by address.** That is simple and fast, but one attacker can get a shared address banned.
- **Safe with the code public.** Trap names and honeytokens come from a random per-install key, and trained
  models are never committed.

More, including the promotion exam and future work: [docs/DESIGN.md](docs/DESIGN.md).

## Dashboard

![Dashboard](mahoraga-dashboard.gif)

A live attack feed, the Wheel's history and a decoy editor. It is optional:

```
DASHBOARD_PASSWORD=<at least 12 characters>      # in .env; there is no default, and it will not start without one
COMPOSE_PROFILES=decoy,dashboard                 # in .env
mkdir -p data/decoy-config                       # once; on a Linux host also: chown 10003 data/decoy-config
docker compose up -d --build
```

Open `http://127.0.0.1:8090`. Features and how it is locked down: [docs/DASHBOARD.md](docs/DASHBOARD.md).

## License

MIT. See [LICENSE](LICENSE).
