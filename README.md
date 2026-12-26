# Mahoraga

An adaptive web firewall (a learning WAF). It blocks attacks by pattern, safely
contains attacks it does not recognise, and learns from them so the same attack
is blocked next time.

**Survive first, then learn to resist.**

> **Status:** Phases 1 to 7 are built and tested: Gate, rules and memory, Exit Guard, Brain, Decoy, Wheel
> and Dashboard. The optional kernel reflexes (8) are not started. This is a portfolio and
> learning project, run against a deliberately vulnerable lab app. Read [Known limitations](#known-limitations)
> before trusting any number in this file.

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

| Phase | Part | What it does |
|---|---|---|
| 1 | Gate | reverse proxy that forwards, logs and returns 403/429/502 |
| 2 | Rules + Memory | rate limit, bans, keyword rules (Redis); attack log (SQLite) |
| 3 | Exit Guard | blocks responses that leak bulk rows, emails, hashes, card numbers or are oversized |
| 4 | Brain | normaliser (Eyes), pattern model, anomaly detector |
| 5 | Decoy | fake-data honeypot described by a YAML definition; traps and honeytokens |
| 6 | Wheel | learns rules and models from confirmed attackers; awareness levels |
| 7 | Dashboard | login, live attack monitor with a "mark as normal" button for false alarms, Wheel view, and a decoy editor (YAML with a checker, or a form) |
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

Things to know before you run it:
- Keep it on a local or host-only network and attack only your own containers. The Gate port is bound
  to `127.0.0.1`, and Redis has no password and no published port; keep it that way.
- On a Linux host, run `mkdir -p data/decoy && chown 10001 data data/decoy` once, so the Gate (uid 10001)
  can write its database and the per-install key.
- The dashboard needs a password and a folder it may write to; see [Dashboard](#dashboard).
- The Gate speaks plain HTTP. Put TLS termination in front of it for anything beyond the lab.
- `python -m wheel.manage` (`list`, `remove`, `models`, `rollback`, `awareness`) inspects and undoes what
  the Wheel learned, for example `docker compose --profile wheel run --rm wheel python -m wheel.manage list`.

## Tests

```
pip install -r gate/requirements.txt -r brain/requirements-train.txt -r wheel/requirements.txt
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
| unusual | unlike normal traffic (anomaly detector) | logged and forwarded; with `DECOY_MODE=on` sent to the decoy instead |
| normal | neither | forwarded, nothing logged |

Start in `shadow`, review `brain:*` rows in the attack log, then switch to
`enforce`. Thresholds come from training; override them with
`BRAIN_BLOCK_THRESHOLD` / `BRAIN_ANOMALY_THRESHOLD`.

Model files are Python pickles: anyone who can write to `data/models` can run
code in the Gate. Keep that folder private and never load models from untrusted
sources.

### Two stages: a sensitive model, then a veto from per-field profiles

A pattern model asks whether text resembles attack text. That has no good answer for `password reset help` or an
administrator's password, because attack text and unusual normal text overlap. A profile asks something else:
is this the kind of value this parameter takes? A login `email` is an address, a `password` is an opaque secret,
a product id is a number, and a search box takes plain words with ordinary punctuation.

```
python -m scripts.journeys --target http://127.0.0.1:3999 --visitors 200   # record scripted shoppers (your own lab only)
python -m brain.profile build                                              # learn the profile -> data/models/profile.json
python -m brain.profile show                                               # one line per endpoint field
```

- **What the journeys are.** Scripted visitors who browse, search, register, log in, fill a basket, write reviews and
  leave feedback. Only requests the app accepted are kept, plus
  searches with an apostrophe: Juice Shop builds that query from raw text and answers with a 500, which is the
  app's flaw and not a malformed request. Mahoraga scores `O'Brien` as normal (0.01) and forwards it, and it
  stops the real injection (`' OR 1=1--`, 0.99), so a person typing a name into this lab's search box gets the
  shop's error either way. A virtual patch that escaped apostrophes would hide it, and would also hide the
  vulnerability the lab exists to test, so it is future work and not built. They are synthetic, so a profile built from them
  describes Juice Shop as I scripted it, not the internet. Run them against the app directly (a throwaway
  container on a local port), not through a Gate that is in enforce mode with the decoy on: a flagged request
  would be answered with fake data and recorded as if the app had accepted it. The script refuses any target that
  is not this machine.
- **What a profile keeps.** Shapes and counts: each field's kind (number, email, secret, token, prose, ...),
  its length range and which punctuation it has contained. It does not keep what anyone typed, except a short list
  for a field that takes a handful of public, non-secret choices after at least 100 requests. Free-text fields
  such as `q` or `comment` are never treated as a fixed choice, however few words they have seen.
- **What it checks.** `Profile.check` lists how a request departs from its endpoint's profile: an unknown endpoint
  or field, a value that is still encoded after parsing, a comment marker or line break, characters like
  `< > { } [ ] | \ $ = ^` in a text field that has never held them, or a value of the wrong kind. A secret field
  accepts anything a password can hold. A `$` before a digit is a price.
- **What it cannot do alone.** A profile says whether a value is *shaped* like normal input, not whether it is
  safe. Attacks written in ordinary punctuation, such as `; ls -la`, `/etc/passwd`, `' OR ...` or a URL to an
  internal address, are normal-shaped. So a profile never overrules the model on its own.

**The veto.** Stage one is the pattern model, which can be made more sensitive (a lower `BRAIN_BLOCK_THRESHOLD`)
because stage two removes the extra false alarms. A flag is withdrawn only when **all** of these hold:

1. a profile exists (`data/models/profile.json`) and `BRAIN_VETO` is not `off`;
2. no fixed rule matched (rules run first and block outright);
3. the score is below `BRAIN_CONFIDENT_THRESHOLD`: a confident flag always stands;
4. the firewall is **Calm**: at Alert and Critical nothing is withdrawn;
5. every field of the request is the kind of value its endpoint normally takes (an unknown endpoint, an unknown
   field, a different method, a long value or an unusual character all stop the veto);
6. the **danger signals** in `brain/guard.py` find nothing in any value.

The danger signals are the safety net for the cases a shape check cannot see: SQL structure (`union select`,
`select <columns> from`, a quote then `or 1`, a quote then `--`), a shell separator followed by a command, file and
internal-address targets, script and event-handler markers, code-execution calls, and format-string or JWT
payloads. They are deliberately looser than the fixed rules, because a signal only withholds a veto and never blocks
anything. The price is that harmless text containing such a structure stays flagged: a Windows path, `path:
/home/user/notes.txt`, or a phrase like `select name from users`. Each pattern is tested on its own for speed
against 4,000-character hostile input; one pattern (a newline followed by `\s*`) was quadratic and is now bounded.

**A second voice that reads instead of matching.** `brain/tokens.py` reads each value the way SQL, HTML and a shell
would, and reports into the same signal groups. Patterns match text, so every new way of writing the same thing needs a
new pattern; a scanner asks how an interpreter would read it:
- **SQL** is split into strings, numbers, keywords, operators and comments, then checked for structure (`union select`,
  `select <columns> from`, a stacked `; drop`, `1 having 1=1`, `order by 3`, `or 1=1`). It is read as written and as
  if the text came after its first quote, so `O'Brien tea` (a name) and `' or 1=1--` (a break-out) are told apart by
  what follows the quote. A column list has commas between names, English has a phrase: `select a size from the list`
  is not SQL.
- **HTML** is read tag by tag: an event handler on any tag, including one nobody listed (`<foo onbar=1>`), a script URL
  with whitespace hidden inside the scheme, an executable element, and text after a quote read as the rest of an
  attribute list (`" onmouseover="...`).
- **Shell** is split at separators and substitutions, and the first word of each piece is cleaned of quote and
  `${IFS}` tricks before it is compared with known commands: `; w'h'oami`, `|w\h\oami`, `; {cat,notes.txt}`.

A JSON document is read through its keys and values, not its own quotes, so `{"comment": "delete my account"}` does
not look like a quote followed by `delete`. Every scanner is bounded and tested on 100,000-character hostile input.
On the development data it adds 4 of 130 known SQL injections the patterns did not describe (`1 having 1=1`) and 20
of 1,320 mutated variants, and costs no extra harmless value (6 of 71 odd-but-harmless inputs, 48 of 3,000 generated
and 7 of 6,000 recorded ones set off a signal with or without it). On the blind set it changed nothing for attacks: 87
of 110 stopped, the same four vetoed. It does not touch the 19 missed ones, because those are regex denial of
service, server-side JavaScript and OGNL, which are not SQL, HTML or shell.

A withdrawn flag is forwarded, **written down** as `brain:veto` / `vetoed` (shown as "Logged only" on the
dashboard), and is not a strike, not decoyed and not a training sample. It is the one place you can see what the
veto let through.

### Marking a false alarm as normal

The veto cannot know every harmless request. When the Brain still flags one, an operator can tell the Gate to let
that exact pattern through for a limited time, from the dashboard's Monitor page (see [Dashboard](#dashboard)).

- **Naming a request.** When the Brain flags a request, the Gate computes a fingerprint: a hash of the method, the
  path shape and every non-secret field, normalised so `Kiwi%20Smoothie` and `kiwi+smoothie` agree. It never includes
  an address or a session. Fields whose names look like secrets (`password`, `token`, `api_key`, `answer`, ...) are left
  out, and a request with nothing but secrets has no fingerprint, so it cannot be exempted. An id in the path counts as a
  field, so product 1 and product 2 are different patterns.
- **What the log keeps.** The attack-log row stores the fingerprint and a scrubbed summary of at most 200 characters
  (emails become `[email]`, passwords are redacted), so the operator sees what they are approving. The fingerprint
  itself is never sent to the browser: the button sends only the row's id and the server looks the pattern up.
- **What an exemption does.** It is a Redis key (`exempt:<fingerprint>`) that expires: 7 days by default, at most 30.
  A Brain flag with a matching fingerprint is forwarded and written down as `brain:exempt` / `exempted`. It is not a
  strike, not decoyed and not a training sample.
- **What it never overrules.** Fixed and learned rules run before the Brain and are never exempted. The danger guard
  is checked on every use, so exempting a flagged request that carries SQL, HTML, shell, path or URL structure changes
  nothing (it is still stopped), and an improved guard applies to exemptions already granted. Bans, the rate limit and Exit Guard are untouched. If Redis cannot be
  read, the flag stands. It applies in shadow mode too.
- **It is not training.** Marking a request normal does not teach the model; after it expires the same request is
  flagged again. The lasting fix is more normal examples in the training data.

`BRAIN_EXEMPTIONS=off` makes the Gate ignore exemptions. `DASHBOARD_EXEMPTION_DAYS` and
`DASHBOARD_EXEMPTION_MAX_DAYS` set the default and the longest length.

```
python -m scripts.journeys --target http://127.0.0.1:3999 --visitors 300   # record scripted shoppers (your own lab only)
python -m brain.profile build                                              # learn the profile -> data/models/profile.json
# in .env:  BRAIN_BLOCK_THRESHOLD=0.10    then:  docker compose up -d gate
```

The Gate picks up a new `profile.json` without a restart (`MODEL_RELOAD_SECONDS`). `0.10` is what suited the models
I trained on my development corpora. The saved threshold moved between 0.17 and 0.32 across retrains, so choose
yours with `python -m scripts.evaluate_gate --sweep`, which prints each threshold with the veto active. Keep
`BRAIN_MODE=shadow` while you look at the `vetoed` rows.

### The secret-file rule

Scanners ask for files that must never be served by name: `/.env`, `/.git/config`, `/backup.sql`. One fixed rule,
`secret-file`, refuses them with a 403 and counts a strike, so a scanner is banned after a few probes
(`BAN_AFTER_BLOCKS`).

- **What it covers.** Credential and environment files (`.env*`, `.htpasswd`, `.npmrc`, `.netrc`, `.aws/`, `.ssh/`,
  `id_rsa`, `authorized_keys`, `.docker/config.json`), version-control and editor folders (`.git`, `.svn`, `.hg`,
  `.idea`, `.vscode`), application configuration (`wp-config`, `web.config`, `appsettings*.json`, `database.yml`,
  `secrets.yml`, `credentials.json`, `terraform.tfstate`), and dumps, backups and leftovers (`.sql`, `.sqlite`, `.bak`,
  `.swp`, `.orig`, `file.php~`, `backup.zip`, `db.sql.gz`, `www.tar.gz`).
- **Path only.** It never looks at a query or a body. In a search or a comment the same words (`.env`, `backup.sql`)
  are ordinary writing, and blocking them would punish the person typing. The cost is that `?file=.env` is not covered
  (`../` and absolute system paths in a query still are, by the other rules).
- **What it leaves alone.** A name has to start a path segment, so `/.well-known/` (certificates, `security.txt`),
  `/.github/`, `/api/environment`, `/blog/how-to-backup-your-database`, `/downloads/website.zip` and `/id_rsa.pub`
  are allowed through. The path is normalised first, so `/%2eenv`, `//.env`, `/./.env`, `/.env;.png`, `/.env%00.png` and `/x/..;/.env` are still caught.
- **A trap is never pre-empted.** A trap path is by design a file a scanner goes looking for (the shipped
  definition has `/ftp/backup-{hex}.sql.bak`), so when a trap or a stolen honeytoken has fired, the Gate switches this
  rule off for that request and the decoy still answers it and records it as the strongest evidence. A test checks every shipped trap.
- **Effect on the lab.** Juice Shop deliberately serves backup files from `/ftp` (`*.md.bak`, `package.json.bak`).
  Requests for them now get a 403, which is the rule doing its job but changes what a Juice Shop challenge can reach.
  There is no switch to turn it off.

On the 39 scanner probes in my test harness it stops all 14 that ask for a secret file (`.git/`, `.svn/`, `.env`,
`.htaccess`, `.DS_Store`, `web.config`, `backup.sql`, `backup.zip`, `db.sql`, `dump.sql`, `.aws/credentials`, `id_rsa`), and
the pattern model flags 3 more, 17 of 39 against 3 before. It flags none of 371 normal paths (recorded shop visits
and my harmless corpora). The other 22 are not secret files: admin panels (`/admin`, `/phpmyadmin/`), WordPress and PHP
script names (`/wp-login.php`, `/xmlrpc.php`), API documents (`/swagger.json`), management endpoints (`/actuator/env`)
and consoles. They are ordinary routes in some applications, so a fixed rule would block real users, and I left them
alone. These figures come from the harness that is not published (see below), and the rule's own tests are in
`tests/test_secret_files.py` (121 cases, including the false alarms it must not raise).

### The prototype-pollution rule

Prototype pollution sets an attribute on every object an application creates by reaching the shared prototype through
a key or a path (`__proto__[admin]=true`). One fixed rule, `prototype-pollution`, refuses it.

- **What it matches.** The name `__proto__` anywhere in a path, query or body, and `constructor` followed by
  `prototype` in the forms an app would walk them: `constructor.prototype`, `constructor[prototype]`,
  `["constructor"]["prototype"]` and `"constructor": {"prototype"`. The text is normalised first, so `%5F%5Fproto%5F%5F`,
  `__PROTO__`, full-width characters and JSON keys written with unicode escapes are caught.
- **No word boundary on purpose.** `__pro__proto__to__` is what an attacker sends to a filter that removes
  `__proto__` once, and it leaves exactly that behind. So `__proto__` matches as a plain substring.
- **JSON keys.** A rule reads one piece of text at a time and each JSON key is its own piece, so a nested
  `{"constructor": {"prototype": ...}}` would never appear as one string. For that one nesting the body inspector adds the
  text `constructor.prototype`; every other document is inspected exactly as before (a test pins this).
- **What it leaves alone.** `constructor` and `prototype` on their own are ordinary words (a job title, a product
  stage, `{"constructor": "Toyota"}`), so they pass, as do `constructor.prototypes` and `reconstructor.prototype`.
- **What it costs.** Someone who writes `__proto__` or `constructor.prototype` in a comment or a search is blocked and
  counted as a strike. That is a rare thing to type, and it is the price of not trusting where the word appears.

On my development corpora: 16 of 16 fresh payloads (query, JSON value, encoded and filter-evading forms) are stopped, and
none of 10,775 harmless requests (my corpora, generated normal traffic and recorded shop visits) is flagged. These are payloads I wrote after designing the
rule, so they show it works, not that it generalises. The six older payloads that first exposed the gap are no longer used
(a family with a rule is no longer "unseen"). **The blind set was not re-measured after this rule**, so its figures predate
it. The Gate answers such a request with a 403 and a strike; nothing else changed.

### Evaluation

**In short.** Out of the box the Brain runs in `shadow` mode with no profile, so nothing is blocked by the model and
the veto is off. To use the two-stage design you record journeys, build a profile, lower the threshold and watch
the `vetoed` rows first (see above). On the frozen blind set that setup stops 79% of attacks and flags 1.9% of
harmless requests, against 60% and 2.7% at the saved threshold without it. It is not zero: a few harmless requests
are still flagged, and an operator can mark one as normal from the dashboard ([details](#marking-a-false-alarm-as-normal)).
Every number comes from data I generated or wrote for one lab app, run by scripted visitors, and none of them
includes exemptions. Real traffic will score worse. The rest of this section says exactly what each figure measures.

`python -m scripts.evaluate_gate --sweep` runs the whole Gate in-process (your trained
models, a stand-in upstream) on hand-written payloads that are independent of the training
templates, on replayed real traffic, and on harmless but unusual input. One run:

| Test | Requests | Caught | Missed / false positives |
|---|---|---|---|
| Known families (SQLi, XSS, traversal, command injection) | 130 | 98% | 3 missed |
| Added families (SSTI, Log4Shell, NoSQL, SSRF, LDAP, CRLF, deserialisation, code injection, XXE, prototype pollution) | 98 | 99% | 1 missed |
| **Unseen families** (CSV injection, format string, XPath, JWT `none`, ...) | 46 | **39%** | 52% missed, 9% only flagged unusual |
| Harmless but unusual input (URLs, code, maths, markdown, accents) | 71 | - | 2 flagged (3%) |
| Everyday requests, odd-but-harmless text and normal logins (a second corpus from my own test harness, **not published**) | 79 | - | 3 flagged (4%) |

The first four rows reproduce with `python -m scripts.evaluate_gate`. The last one does not: its corpus is not in this
repository (see below). The three requests flagged in the last row are `SELECT is a SQL keyword`, `{"name":"apple","qty":2}` and `{{name}}`.
The last one is a template placeholder, and a template-injection probe such as `{{config}}` looks exactly
like it, so the Brain scores it as an attack. I left that ambiguity alone on purpose.

**A false-positive fix, and what it cost.** An earlier version of this table had 62% for unseen families and
flagged 10 of those 79 everyday requests, including a normal administrator login and plain words like
`password reset help`. The generator now produces far more ordinary text that borrows attack vocabulary
(sentences with `admin`, `select`, `drop`; placeholders; short queries; code and JSON in a search box;
administrator-style logins), so the model was retrained. A test keeps the 71-request corpus out of the training data. The
79-request corpus has no such test, because it is not in the repository, and when I compared it by hand with the
default training set (seed 42) it was **not fully held out**: 6 of its 59 requests that carry text also appear in
the training split (`q=café`, `q=naïve`, `q=100% juice`, `q=insert coin`, `q=script writer` and an empty `q=`) and 4
in the test split, which is used to measure the models and choose the threshold (including `q={{name}}`, one of the
three flagged). All six training matches are ordinary searches the model scores as normal, so none of them is
among the 3 flagged and leaving them out still gives 3 flagged of 73. Even so, treat that row as less independent
than the rest. At the same threshold the new model flags about half as many harmless requests
(3 against 6 at 0.20) with about the same attack detection (46% against 48% of unseen families at 0.20), and the
saved threshold moved from 0.13 to about 0.22. The price shows in two places: unseen families fall from 62% to
40% (46% if you set `BRAIN_BLOCK_THRESHOLD=0.2`), and the pattern model now scores fewer scanner paths such as
`/wp-login.php` as attacks (3 of 39 recon probes, down from 9). Plain paths with no query or body are not
inspected by the anomaly detector, so those probes only ever had the pattern model. Fixed rules for secret
files were the proper answer, and are now built (see [The secret-file rule](#the-secret-file-rule)).

**The blind set.** `scripts/blind_corpus.py` holds 110 attack requests from 12 families that have no rule and no
training data (OGNL, Velocity/FreeMarker, Shellshock, LaTeX, server-side JavaScript, CSS and Markdown injection,
argument injection, SMTP injection, regex denial of service, path normalisation, mass assignment), 242 harmless
inputs and 16 logins. It is frozen by a hash that a test checks, was written before the second stage existed, and
is measured once per design (`python -m scripts.evaluate_blind`). Nothing was tuned against it.

| configuration | attacks stopped (of 110) | harmless requests flagged (of 258) |
|---|---|---|
| first models, saved threshold | 92 (84%) | 11 (4.3%) |
| current models, saved threshold (about 0.22) | 66 (60%) | 7 (2.7%) |
| current models, threshold 0.13 | 83 (75%) | 10 (3.9%) |
| current models, threshold 0.10, no profile | 91 (83%) | 14 (5.4%) |
| **current models, threshold 0.10, with the veto** | **87 (79%)** | **5 (1.9%)** |

The veto does what it was built for: at the same threshold it removes 9 of the 14 false alarms (64%) and
costs 4 of the 91 detections. Against the current models at their saved threshold it catches 79% instead of 60%
and flags fewer harmless requests (1.9% instead of 2.7%).

How to read it:
- **It is not zero.** Five harmless requests are still flagged. Two are one URL (`http://localhost:3000/#/search`,
  once in a search and once in a comment) stopped by a **fixed** SSRF rule, not the model, because a developer's
  localhost link looks like an SSRF probe. One is `unusual`, which is forwarded or decoyed and never blocked.
  Two are the pattern model on `{}` and `regex for names: ^[a-zA-Z ]+$`. So in `enforce` mode four would be blocked.
- **The four attacks the veto let through** are written in plain punctuation: `#evaluate("1+1")`, `-exec id ;`,
  `EHLO attacker.test` and `/;/admin`. No danger signal describes them. A fifth of the attacks (19) are missed
  outright, mostly regex denial of service, server-side JavaScript and OGNL.
- **"Blind" means not tuned on, not written by a stranger.** I wrote these sets, I know how my generator writes
  things, and the threshold of 0.10 was chosen on the development corpora above. A different author would
  probably have written harder attacks and stranger harmless text.
- **258 harmless requests is a small sample.** One request is 0.4 points, so differences of a few requests
  between rows are not meaningful. This is one run on one trained model.
- **The profile describes scripted shoppers** I wrote for Juice Shop, not real users.
- **A leak I caught, and what it changed.** The first run of the last row used a guard that contained three SMTP
  command markers (`rcpt to`, `mail from`, `bcc`) which I had added because I knew the blind set had an SMTP
  family. I found them by comparing every word in the guard with the blind set, removed them, and measured the
  clean guard once. The result was identical (87 of 110, 5 of 258), so the markers changed nothing, but the number
  reported is the clean one. `tests/test_guard.py` now repeats that comparison, so a blind-only word in the guard
  fails the build.
- **The tokenizer run, and a change made after it.** Adding `brain/tokens.py` gave 87 of 110 attacks stopped (the same
  four vetoed) and 6 of 258 harmless requests flagged, one more than the table above. The extra one was
  `He said "drop by tomorrow" and I did`: the tokenizer treated `drop` as a break-out clause after the quote. I then
  removed `drop`, `insert`, `update` and `delete` from the words that count after a quote, because they are ordinary
  verbs and the real statements (`drop table`, `insert into`, `delete from`, `update x set`) are found anyway. That
  change was made after looking at this blind result, so I have **not** re-measured it on the blind set: doing so
  would be tuning against it. It is tested on sentences I wrote at the time, and the 6 of 258 above is the number
  measured. The tokenizer also dropped three words (`background`, `end`, `storage`) that the blind-set comparison
  showed also appear in the blind set; they were rare HTML attributes and events, not needed.

How to read this:
- The "added families" row is high because I wrote rules (and, for most, training data) for those families
  after the first evaluation exposed them as gaps, then wrote fresh payloads to test them. It shows
  the rules work, not that the system generalises.
- The **unseen families** row is the honest generalisation number: 39%, with the model
  catching a little under half of what the rules never saw. It leaves out most of CSV injection, format
  strings, JWT `none` and XPath. It was 40% of 52 requests until prototype pollution, which the model caught half the
  time, got a rule and moved to the added families (see [The prototype-pollution rule](#the-prototype-pollution-rule)),
  which is why that percentage barely moved: the family was removed from the set, and the model did not improve.
  The earlier "62% to 40%" comparison above was measured on the 52-request set.
- Catching more unseen attacks costs false positives on harmless input; the sweep prints the
  trade-off per threshold. Shadow mode exists to measure this on your own traffic first.
- The corpora are small and hand-written, the traffic is one lab app, and the training data is
  synthetic. Real-world numbers will be worse.

## Decoy

The decoy answers with **fake data** instead of the real app's. It is one generic program; what
it pretends to be is described by a YAML **definition**, so protecting a different app means
writing a definition, not code. `decoy/definitions/juice-shop.yaml` is a complete example.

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

- **Types:** `int`, `float`, `string`, `sentence`, `word`, `name`, `product_name`, `email`,
  `bool`, `uuid`, `datetime` (and `first_name`, `city`, `url`, ... see `decoy/fakedata.py`).
  Hints: `range: [min, max]` for numbers, `locale: ja_JP` for names and text. Objects and lists
  nest. Fixed text is `{type: const, value: ...}`; a bare word is always a type name, so a typo
  is an error and not text that leaks into responses.
- **Shared tables** (`collections`, with `type: collection` / `type: row`) keep data consistent
  between endpoints: a product has the same id and name in the list and on its detail page.
- **Consistent per client:** data is seeded from (install key, session, path), so one client
  sees the same fake data every time and two clients see different data.
- **Fallback:** `404` (default) answers unknown paths like the real app. `mimic` answers with a
  generic success only under prefixes the definition already uses (`/rest`, `/api`) and 404s the
  rest, so a scanner does not find that every path exists. Inferring the shape of a real answer
  from traffic is future work and is not built.
- **Mistakes are caught at start-up** with a message that names the endpoint and field.

**Traps and honeytokens** use a random per-install key (`data/decoy/install.key`, created by
the Gate on first start, mode 0600, never committed). Trap paths are the definition's templates
with `{hex}` filled from that key, so no two installs share trap names. The decoy plants a trap
link as bait (e.g. in `robots.txt`). The **Gate checks every request** for a trap path or one of
our honeytokens, not only requests sent to the decoy:

| Seen in traffic | Logged as | Meaning |
|---|---|---|
| a trap path | `decoy:trap` / `trap-hit` / `attacker-confirmed` | nobody asks for a path no app has, except an attacker or scanner |
| a honeytoken | `decoy:honeytoken` / `honeytoken-used` / `theft-confirmed` | the token could only have come from a decoy answer |

Both count as a strike toward a ban, and the request is still handled by the other checks. A
honeytoken is a signed, JWT-shaped token: the Gate recognises one with the install key and
stores nothing. The Authorization and Cookie headers are only compared against it, never
logged.

Safety by construction:
- A decoy implements `DecoyBackend.handle(request)` and is given only a **method, a path and a
  session id**: never the query string, headers, cookies or body. It cannot echo or store what a
  client sent, and a real user who was flagged by mistake leaks nothing to it. A tarpit or a full
  mirror could implement the same interface later.
- It runs in its own container on a network with no route to the real app, Redis or the
  internet, as a non-root user with a read-only filesystem and no capabilities. It mounts only
  its definition and the install key, both read-only. (It can reach the Gate, which is how the
  Gate calls it.)
- Its answers still leave through Exit Guard, so keep fake tables below Exit Guard's limits
  (150 rows, 15 distinct emails per response). There are no card numbers or password hashes,
  and emails use the reserved `example.*` domains.

The decoy is **optional**. It only starts when you ask for it (`docker compose --profile decoy up`
or `COMPOSE_PROFILES=decoy` in `.env`), and the Gate does not depend on it.

### Routing

Routing is tiered. The decoy is a softer answer than a block, so it only takes requests the
Gate is not sure about:

| Request | Decoy `off` (default) | Decoy `shadow` | Decoy `on` |
|---|---|---|---|
| fixed-rule hit | blocked (403) | blocked | blocked, always, even for a client already on the decoy |
| **confident** attack (score at or above `BRAIN_CONFIDENT_THRESHOLD`) | blocked in `enforce`, logged in `shadow` | same | same |
| **uncertain** attack (above the block threshold, below the confident one) | blocked in `enforce`, logged in `shadow` | same, plus `would-decoy` | **sent to the decoy** |
| unusual | forwarded and flagged `unusual` | same, plus `would-decoy` | **sent to the decoy** |
| trap path or stolen honeytoken | logged, strike | same | logged, strike, **sent to the decoy** |
| normal | forwarded | forwarded | forwarded |

- **Sticky.** Once a client is sent to the decoy it stays there for `DECOY_STICKY_SECONDS`
  (default 600, one Redis key per client). Fake login tokens keep working, the attacker's next
  steps are captured, and the real app and the decoy are never mixed within one session.
  The cost is that a real user the models misjudged sees fake data for up to ten minutes.
- **Never more permissive than with the decoy off.** If the decoy is down, slow or broken, a
  request goes where it would have gone without it: attacks the Brain would block in `enforce`
  are still blocked (also for sticky clients), anything else is forwarded.
- **Exit Guard still applies** to the decoy's answers.
- **What the decoy is told.** Only the method, the path and an opaque session id (a keyed hash of
  the client address). Never the query string, body, cookies, Authorization header or address.
- `DECOY_MODE=on` needs the install key (`data/decoy/install.key`); without it the Gate logs a
  warning and behaves as `off`.

### Training samples

Every request routed to the decoy (or, in `shadow`, that would have been) is saved in the
`samples` table of `data/mahoraga.db`, for the Wheel to cluster in Phase 6. A routed request may
come from a real user the models misjudged, so samples are **scrubbed before they are stored**:
values of password, token, cookie, key and card fields are replaced by `[redacted]`, emails by
`[email]`, JWT-like strings, long hex strings and card-like numbers are masked, and the client is
identified only by the opaque session id. A field value that the models recognise as an attack
(an injection typed into a password box) is kept, because that is what the Wheel learns from.
Scrubbing is best effort on free text, so treat `data/` as private.

On a Linux VM run `mkdir -p data/decoy && chown 10001 data data/decoy` once, like the `data`
folder, so the Gate can write the key.

## Wheel

The Wheel is how Mahoraga learns. It runs in its own container, on a schedule, outside the request
path: a slow or crashing turn cannot affect traffic. It is optional (`docker compose --profile wheel up`,
or `COMPOSE_PROFILES=decoy,wheel` in `.env`), reads the attack log and the decoy's samples, and
writes only its own results into `data/`. It has no published port and no access to the decoy.

A turn **collects** what it may learn from, **groups** it into attack families, activates an instant,
expiring **rule** for each family that has a safe one, and **retrains** the models when enough has been
learned, promoting the new model only if it passes the exam. The awareness levels (below) are computed
by the Gate, not the Wheel; the Wheel only records the level in its turn log.

### What it may learn from

The decoy sees real attackers and real users the models misjudged. Learning from the second group
would teach the firewall to block innocent people, and an attacker could try to feed it samples on
purpose. So the Wheel learns **only from confirmed sessions**, where something other than the
models' own opinion showed hostile intent:

| Evidence | Why it is trusted |
|---|---|
| a **trap path** hit, or a **honeytoken** used | both exist only inside the decoy, and the trap names are random per install, so a real user cannot stumble on one |
| `WHEEL_MIN_RULE_HITS` (default 3) **blocked attacks** from fixed rules, or from the pattern model at or above `BRAIN_CONFIDENT_THRESHOLD` | one alone is not enough: a single false positive must not turn a real user into a training example |

Never evidence: rate limiting, Exit Guard, decoy routing itself, and the Wheel's own mini-rules
(otherwise a bad rule would confirm its own victims and reinforce itself).

**Evidence vouches only for its own visit.** A session id is derived from the client address, so
behind a shared address (a NAT, an office, a proxy) one session can be many people. A sample is
learned only if it falls within `WHEEL_VISIT_MINUTES` (default 30) of a confirming signal, so a trap
hit today says nothing about a stranger who shared the address last week. (Two people on the same
address at the same moment still cannot be told apart; that is a known limit.)

Even then the input is bounded: only the last `WHEEL_WINDOW_DAYS` (default 7)
count, duplicates are dropped (after decoding, so an encoded copy is the same sample), one session
can contribute at most `WHEEL_SESSION_CAP` samples (50), and one turn at most `WHEEL_MAX_SAMPLES`
(2000, newest first). A session is identified only by the opaque id that the Gate stores next to
each attack row, so the Wheel never needs the install key or any client address.

Each turn is a row in the `wheel_turns` table (status, what it saw, what it kept, what it learned),
and a failed turn is recorded and reported, never silent. Run one turn by hand with
`docker compose run --rm wheel python -m wheel.run`.

### Families and instant rules

1. **Families.** The confirmed samples that carry input (a plain page or API listing the attacker
   browsed is reconnaissance and is dropped) are normalised like the Gate normalises them and
   clustered by character n-gram similarity. The number of families is not preset, and a group
   smaller than `WHEEL_MIN_FAMILY_SIZE` (3) is noise.
2. **A rule per family.** The rule is built from the token sequences that at least
   `WHEEL_MIN_COVERAGE` (80%) of the family shares, so it catches the next variation and not only
   the requests already seen. A rule must contain a suspicious character (a quote, bracket,
   `$`, `..` and so on): plain words appear in every normal request. Up to 3 rules per family.
3. **The safety check.** A rule goes live only if it matches **none** of a normal-traffic corpus:
   `WHEEL_BENIGN_SIZE` generated normal requests, plus the real, scrubbed requests the decoy
   served to sessions that were never confirmed hostile. One normal request matched rejects it.
   (Requests the models themselves flagged as attacks are not counted as normal.)
4. **Activation.** Rules go into Redis, one expiring key each (`WHEEL_RULE_TTL_HOURS`, default 168).
   A rule the Wheel learns again is refreshed, otherwise it expires on its own, so a bad rule
   fixes itself. One turn adds at most `WHEEL_MAX_NEW_RULES` (10). Every activated rule is kept in
   the `wheel_rules` table for audit.

The Gate re-reads the rules every `LEARNED_RULES_REFRESH_SECONDS` (default 10; 0 turns the feature
off), so a new rule needs no restart. A learned rule is tried after the fixed rules, sees through
the same encodings, and a hit is blocked and counts as a strike like any other (logged as
`wheel:<id>`). If Redis is down, the last known rules keep applying.

**Rules are not trusted when they are read.** A learned rule is literal text joined by `\s*`
(any whitespace) and nothing else: no groups, alternation, classes or other quantifiers, so a
rule can never be slow or catastrophic, even if someone tampered with Redis. Anything that does
not fit that format, or is too short to be a real rule, is ignored with a warning.

See and remove rules by hand: `docker compose run --rm wheel python -m wheel.manage list` and
`... remove RULE_ID`. Other commands (`models`, `rollback`) are described below.

**Limits.** The rules are crude: literal fragments, not understanding. The safety check is only
as good as its corpus of normal traffic, which is why rules expire and a turn can add only a few.
A family seen from a single attacker can still produce a rule (bounded by the per-session cap and
the safety check); raise `WHEEL_MIN_FAMILY_SIZE` if that worries you.

### Retraining and the promotion exam

A rule is an instant patch. When enough has been confirmed (`WHEEL_MIN_RETRAIN_SAMPLES`, default
20 samples with input) and the cooldown has passed (`WHEEL_RETRAIN_COOLDOWN_HOURS`, default 6,
counted from the last attempt whether it succeeded or not), the Wheel also **retrains the model**:

1. **A candidate is trained**, never over the live model. It is the same kind as the model in use
   and learns from the generated training data plus the confirmed samples (and the examples kept
   from earlier families, so nothing is forgotten when samples age out of the window). A quarter of
   the confirmed samples, chosen by a hash of their content, are held out of training for the exam.
   The anomaly detector learns only from normal traffic, so it is copied unchanged.
2. **The exam.** The candidate is compared with the model in use, each judged by its own saved
   threshold. It is promoted only if **all** of these hold:
   - *normal traffic*: its false-positive rate on generated normal requests it has never seen rises
     by at most `WHEEL_MAX_FPR_INCREASE` (0.002);
   - *harmless input*: at most `WHEEL_MAX_EXTRA_ODD_FLAGS` (1) more odd-but-harmless requests and real,
     never-confirmed decoy requests are flagged than before;
   - *old-attack replay*: recall on the hand-written known, added and unseen payloads and on families
     learned earlier falls by at most `WHEEL_MAX_RECALL_DROP` (0.01);
   - *something learned*: recall on the held-out confirmed attacks rises by at least `WHEEL_MIN_GAIN` (0.1).
3. **The swap.** A passing candidate is written to `data/models/versions/N/` in full, then `current`
   is switched to it in one atomic step. The Gate checks every `MODEL_RELOAD_SECONDS` (15; 0 turns it
   off) and loads the new models **without a restart**. A model that cannot be read never replaces one
   that works. The original files in `data/models/` are never touched.
4. **A failed exam changes nothing.** The live model stays, the staging folder is deleted, and the
   attempt is recorded with every check that failed (`wheel_models` table, and the turn summary).
5. **Rules that are no longer needed are retired.** Once the new model flags at least
   `WHEEL_RETIRE_COVERAGE` (0.8) of a rule's stored examples, the rule is removed early, **but only
   when `BRAIN_MODE=enforce`**: in shadow mode the model only logs, so the rule is the only thing
   blocking that family and must stay.

`python -m wheel.manage models` shows the versions and recent attempts, and `rollback` goes back one
version (and finally to the original models). Versions beyond `WHEEL_KEEP_VERSIONS` (5) are deleted,
never the one in use.

**What the exam shows in practice.** (Measured with the model from before the false-positive retrain; I have not repeated it.) With that model, a candidate that learned an unseen
family (format-string payloads, 0% to 100% recall on held-out samples) was **rejected** when
trained with each sample repeated 10 times: it also flagged 8 more harmless inputs such as
`50% off` and `Tom & Jerry`, because punctuation-heavy text started to look suspicious. Repeating
each sample once (`WHEEL_LEARN_WEIGHT=1`, the default) passed 3 of 5 unseen families, with the same
100% recall on held-out samples. I picked that default after seeing those numbers, and the odd-input
corpus is part of the exam, so treat 3 of 5 as indicative, not as a measurement on independent data.
A rejection is the exam doing its job: the old model stays and the learned rule keeps protecting.

**Limits.** The exam is only as good as its corpora: generated normal traffic and a short hand-written
list of odd inputs are not your real users. Held-out recall is measured on samples that resemble the
ones it trained on (same attacker, same family), so it shows the model learned the family, not that it
generalises to variants an attacker has not tried yet. One attacker who earns a trap hit still
supplies the confirmed samples, bounded by the per-session cap and the exam.

## Awareness levels

The Gate has three levels of alertness, **Calm**, **Alert** and **Critical**. It computes them itself,
live (the Wheel runs only every half hour and is optional, so it only *reads* the level).

**What raises it.** Every hostile event is kept in Redis for `AWARENESS_WINDOW_SECONDS` (600) with the
opaque session it came from: a trap path asked for, a decoy honeytoken used, a request blocked by a rule,
or an attack the model is confident about. Rate-limit throttles, Exit Guard blocks and ordinary traffic
never count. The level follows **distinct sources**, not event counts:

| level | when |
|---|---|
| Alert | events from `AWARENESS_ALERT_SESSIONS` (2) different sessions, **or** one confirmed honeytoken theft |
| Critical | events from `AWARENESS_CRITICAL_SESSIONS` (4) different sessions, **or** a theft plus a second session |

So one attacker, however noisy, stays Calm; by stealing a honeytoken it can reach Alert but **never
Critical on its own**. The settings refuse a configuration where one source could reach Critical.
(A source here is one client address, so a distributed attacker is several sources, which is the point.)

**What it changes.**

| | Calm | Alert | Critical |
|---|---|---|---|
| Brain thresholds | normal | x `AWARENESS_ALERT_FACTOR` (0.9) | x `AWARENESS_CRITICAL_FACTOR` (0.8) |
| Rate limit | normal | normal | suspicious clients only get x `AWARENESS_CRITICAL_RATE_FACTOR` (0.25) |
| Extra traps | not watched, not served, not advertised | same | live |

- **Thresholds** apply to both the pattern and the anomaly threshold, so more borderline requests are
  called attacks and, with the decoy on, are sent to it. The factor is clamped to 0.8 to 1.0 in the Brain
  itself: raising the alarm can make it somewhat stricter, never wildly so, and never more lenient.
- **The rate cut** applies only to clients that already have a strike or sit on the decoy. Everyone else
  keeps the normal limit, so an attacker cannot use Critical to throttle real users.
- **Extra traps** are the definition's `armed_traps:` (random per install, like the others). At Critical
  the Gate watches them, tells the decoy to serve them (the `X-Mahoraga-Armed` header, which carries no
  client data) and the decoy's `robots.txt` starts advertising them through `armed_body`. Before that
  nothing links to them, and the definition loader refuses to let a normal page mention one.

**How it falls.** A raised level lasts at least `AWARENESS_HOLD_SECONDS` (300), then drops **one step at
a time** once events have aged out of the window, so it cannot flap. With no new events it always returns
to Calm: the stored level expires with its events. If Redis is down, the last known level stays (Calm at
start) and requests are never stopped because of it.

`python -m wheel.manage awareness` shows the level, the recent evidence and the last changes. Every
change is also kept (counts only, no addresses) in the `awareness_changes` table, and the Wheel notes
the level in each turn's summary. `AWARENESS=off` turns the whole feature off.

**Limits.** The thresholds are defaults, not measurements: I have not seen real attack traffic, only
my own tests. A distributed attacker with four addresses can still push the firewall to Critical, which
is what the level exists to notice, but then the Brain is stricter and suspicious clients are rate-cut for
a while. The tightening is bounded to 20% so a false alarm costs little.

## Dashboard

A web page for watching the firewall work and for editing the decoy. It is optional: the Gate, the decoy
and the Wheel run the same without it.

```
DASHBOARD_PASSWORD=<at least 12 characters>      # in .env; there is no default, and it will not start without one
COMPOSE_PROFILES=decoy,dashboard                 # in .env
mkdir -p data/decoy-config                       # once; on a Linux host also: chown 10003 data/decoy-config
docker compose up -d --build
```

Open `http://127.0.0.1:8090` and sign in. Run `docker compose up -d` again after changing `.env`;
`docker compose restart` keeps the old values.

**Monitor.** A live feed of what the Gate logged (new rows arrive within about a second), with
counters, a chart of attacks over time, the current awareness level and filters. Click a row to see
its details. Rows with hostile text in them are shown as plain text, never as markup.

**Marking a false alarm as normal.** Open a row the Brain flagged and a box offers "Mark as normal": a length (by default
1, 7 or 30 days), an optional note and the button. It says plainly that the pattern is let through for everyone, not only that
client, and that a fixed rule or a danger signal still stops it. The "Marked as normal" card lists what is let through,
how long is left and a Revoke button. Rows stopped by a fixed rule have no button. How it works, and what it cannot
override, is under [Marking a false alarm as normal](#marking-a-false-alarm-as-normal).

**Wheel.** A read-only view of what the Wheel did: its turns (with how many samples it kept and families it
found), the instant rules it activated and the retrained models it promoted or refused. It cannot change any of it; use `wheel.manage` for that.

**Decoy.** Edit the decoy's definition (see [Decoy](#decoy)) two ways:
- **YAML:** a code editor that runs the server's own checker as you type. A problem is underlined on its line
  and listed with a jump-to-line button, and Save stays disabled until the definition is valid.
- **Form:** the common settings (app name, fallback, headers, traps, honeytokens and endpoints with a simple
  response builder). Anything the form does not cover, such as shared tables, is kept untouched. Saving from
  the form rewrites the YAML, so comments in it are lost.

Both tabs offer a preview of an endpoint's fake response and a diff against the live version. Every save is a
numbered version (the last 50 are kept, each with a note), and rolling back is one click and makes a new version.

**How a save goes live.** The dashboard validates the definition and writes it to `data/decoy-config`. The
decoy and the Gate check that folder every few seconds, switch to the new definition only if it fully
validates, and keep the old one if it does not. No restart is needed; allow about 5 seconds. For those few
seconds the Gate and the decoy can disagree about trap names. Delete the contents of `data/decoy-config`
(`active.yaml`, `history.json`, `versions/`) to go back to the shipped definition.

How it is locked down:
- **Login.** One admin password. A wrong password five times in a row locks that client out for five minutes.
  The session cookie is `HttpOnly` and `SameSite=Strict`, and every change needs a CSRF token. Set
  `DASHBOARD_COOKIE_SECURE=true` once TLS is in front of it.
- **Network.** Published on `127.0.0.1` only. It answers only to the host names in `DASHBOARD_ALLOWED_HOSTS`
  (a defence against DNS rebinding), and shares a network only with Redis, so it has no route to the real app,
  the Gate or the decoy.
- **Files.** It reads the attack log through a read-only mount and may write only `data/decoy-config` (and, in
  Redis, the `exempt:` keys of the false-alarm button). The
  install key, the trained models and the training data are hidden from it by empty in-memory mounts.
- **Page.** The content security policy allows no inline script or style and no outside resources, and the
  front end is built into the image, so the running container has no Node and no source.

Not built: user accounts, and a status line showing whether the decoy has loaded the newest version (the decoy
has no route to Redis, so the dashboard cannot ask it). Check `docker compose logs decoy` if in doubt.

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

**Robustness**
- **Request bodies are capped** (`MAX_BODY_BYTES`, default 256 KiB). Inspecting a body costs CPU on the
  Gate's single event loop, so before the cap a few 2 MB uploads made a normal request wait about 14 seconds.
  Larger bodies now get a `413`, are logged as `body-too-large`, still count toward the rate limit, and are not
  counted as strikes. Raise the limit if your app takes bigger uploads, knowing what it costs.
- **Deeply nested JSON** (thousands of levels) is inspected as plain text. It used to crash the request with a 500.

**Detection**
- **The parse can only withhold a veto.** It reads SQL, HTML and shell. Nothing in it understands regular expressions,
  JavaScript, OGNL, XPath, LDAP or template syntax, and a number comparison such as `1 < 2 and 2 < 3` reads as a
  tautology. Where text after a quote starts with a clause word (`union`, `select`, `order by`, `limit`), the veto is
  withheld even when it is an ordinary sentence.
- **The veto trusts a profile of scripted visitors.** A value that fits the profile and sets off no danger signal is
  withdrawn from the model's flag, so an attack that looks like ordinary input and uses no known structure gets through
  (4 of 110 blind attacks did). The danger signals are patterns I wrote, so they inherit my blind spots.
- **The Brain misses things.** On my own hand-written payloads it catches 98% of the known families
  and 99% of the ones I later added rules for, but only about 39% of families it has never seen (no rules, no training data).
  Those numbers come from a small corpus I wrote after seeing the failures, so treat them as
  indicative, not as real-world performance. See [Evaluation](#evaluation).
- **The training data is synthetic**, generated from templates, so the models learn my templates'
  style. Real traffic would score worse on recall and differently on false positives.
- **Shadow mode is the default for a reason.** At the saved threshold about 3% of odd-but-harmless input
  (JSON in a query, `{{name}}`) is flagged, down from 6% before the retrain that taught the model more ordinary
  text, and that retrain cost about a third of the unseen-family catches. Raising the threshold removes the rest
  and loses more of them. The decoy exists so a false positive costs a user fake data,
  not a block, and it is not a cure: a misjudged person sees fake data for up to 10 minutes.
- **An exemption is narrow, temporary and trusts the operator.** It covers one exact pattern: another path id, another
  field or another method is another pattern, so a flagged page-2 search needs its own exemption. It applies to every
  client, not only the one that sent it, and expires on its own. Anyone with the dashboard password can create one, so
  read the summary before clicking: approving a payload by mistake lets it through (still not past a fixed rule or a
  danger signal). A Redis restart or flush deletes every exemption, and nothing keeps a history of who exempted what
  once one is revoked or expires (the dashboard cannot write the attack log; only the Gate's `brain:exempt` rows show
  an exemption being used). None of the evaluation figures above includes exemptions, since they act only after an
  operator marks a row.
- **The secret-file rule is a list.** It is a list of names I know scanners ask for, so a file with an unusual name
  is not covered, and it reads the path only. It has no off switch, and it also blocks backup files the lab app
  serves on purpose. Admin panels, WordPress and PHP script probes, API documents and management endpoints are
  left to the Brain, which stops few of them.
- **The prototype-pollution rule matches names, not effects.** It stops `__proto__` and `constructor.prototype` in any
  form it can decode, but not other ways to corrupt an object (Python's `__class__` and `__init__.__globals__`, a
  setter called with a path built from several fields, or a library that is vulnerable through a different key). It also
  blocks someone who writes those names in a comment.
- **Learned rules are crude.** They are literal fragments that several confirmed requests share, tested
  against a corpus of normal requests. A rule only generalises within its shape, and it is only as safe
  as that corpus.
- **Learning is slow on purpose.** The Wheel learns only from sessions confirmed hostile (a trap hit,
  a used honeytoken, repeated rule hits), so a family is learned only after an attacker has been caught
  once. One confirmed attacker can still contribute up to 50 samples per session.
- **The awareness thresholds are defaults I chose, not measurements**, because I have no real attack
  traffic. A distributed attacker with several addresses can still push the Gate to Critical; the
  effect is bounded (thresholds tighten by at most 20%, only suspicious clients are rate-cut).

**Identity and state**
- **A client is its source address.** People behind one NAT share a rate limit, a ban and a decoy
  session. The Gate does not trust `X-Forwarded-For` from clients; behind a proxy it sees the proxy.
- **Redis has no persistence here.** Bans, counters, decoy stickiness, awareness state and learned rules
  are lost when it restarts (the Wheel re-learns rules from SQLite on its next turn). If Redis is down the
  Gate fails open for bans and rate limits, while the fixed rules and the Brain keep working.

**Responses and the decoy**
- **Exit Guard blocks, it does not redact**, and it also scans the decoy's answers, so the decoy cannot
  serve a believable bulk leak without an Exit Guard exception, which I have not built.
- **The decoy proves little against a human who compares it with the real app.** Its answers follow
  the definition, not the real application's logic, and Faker data has no real relationships.
  It is built to waste an automated attacker's time and to produce training samples and
  confirmed-attacker signals, not to fool a careful manual tester.
- **Very large uploads and downloads are untested**; the Gate buffers bodies.

**Protocol and operations**
- **WebSockets are not proxied.** The Gate handles plain HTTP only. A WebSocket
  upgrade is refused (400) and clients such as socket.io fall back to HTTP
  long-polling, which the Gate fully inspects. Passing WebSocket frames through
  blindly would bypass the rules, so it is left out until frames can be inspected.
- **Models are Python pickles.** Keep `data/models` private and writable only by the Wheel.
- **This is a lab, not a hardened product.** There is no TLS, no authentication on `wheel.manage`
  (it needs Redis and `data/` access). The dashboard has one admin password and no user accounts.
- **The dashboard is trusted with Redis and with the decoy.** Its code reads awareness state and the exemptions and
  writes only the `exempt:` keys, but a compromised dashboard could write anything to Redis (bans, learned rules, exemptions), and
  anyone who signs in can change what the decoy serves and which flagged patterns the Gate lets through. It receives only
  the variables it needs, but the Gate and the Wheel receive the whole `.env`, including its password. A
  published port needs a network with outbound access, so unlike the decoy it is not cut off from the internet.
- **Dashboard sessions live in memory.** Restarting the container signs everyone out.

## Future work

Planned in the build order: the optional eBPF kernel reflexes (phase 8).
Ideas that need more evidence or design before building:
- Train and calibrate on real labelled traffic or a public dataset, and keep unseen families held out.
- Inspect WebSocket frames instead of refusing the upgrade.
- An Exit Guard exception for decoy traffic, so a decoy can offer a believable bulk lure.
- Learn the decoy's response shapes from real traffic, with values always generated, never copied.
- Benchmark against open-appsec, CrowdSec and ModSecurity; "Beat Mahoraga" tests with slow, disguised
  and poisoning attacks.
- A CI workflow for GitHub that runs the tests and builds the images.
- Virtual patching (rewriting a request to neutralise a known app bug, for example apostrophes in the shop's search).
- Dashboard: user accounts, an audit trail for exemptions, and a "decoy has loaded version N" indicator.

Out of scope: host protection (file integrity, process monitoring, SSH guard) and a CVE watcher.
Not planned, and never going to be: counter-attack ("hack-back"). It is illegal and wrong; defence stays
with the decoy, tarpitting, honeytokens, logging and abuse reports.

## License

MIT. See [LICENSE](LICENSE).
