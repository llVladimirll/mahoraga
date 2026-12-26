# The Brain

[Back to the README](../README.md)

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

## Two stages: a sensitive model, then a veto from per-field profiles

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

```
python -m scripts.journeys --target http://127.0.0.1:3999 --visitors 300   # record scripted shoppers (your own lab only)
python -m brain.profile build                                              # learn the profile -> data/models/profile.json
# in .env:  BRAIN_BLOCK_THRESHOLD=0.10    then:  docker compose up -d gate
```

The Gate picks up a new `profile.json` without a restart (`MODEL_RELOAD_SECONDS`). `0.10` is what suited the models
I trained on my development corpora. The saved threshold moved between 0.17 and 0.32 across retrains, so choose
yours with `python -m scripts.evaluate_gate --sweep`, which prints each threshold with the veto active. Keep
`BRAIN_MODE=shadow` while you look at the `vetoed` rows.

## Marking a false alarm as normal

The veto cannot know every harmless request. When the Brain still flags one, an operator can tell the Gate to let
that exact pattern through for a limited time, from the dashboard's Monitor page (see [Dashboard](DASHBOARD.md)).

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

## The secret-file rule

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
alone. These figures come from the harness that is not published (see [Evaluation](EVALUATION.md)), and the rule's own tests are in
`tests/test_secret_files.py` (121 cases, including the false alarms it must not raise).

## The prototype-pollution rule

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
