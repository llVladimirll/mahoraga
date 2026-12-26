# Evaluation

[Back to the README](../README.md)

**In short.** Out of the box the Brain runs in `shadow` mode with no profile, so nothing is blocked by the model and
the veto is off. To use the two-stage design you record journeys, build a profile, lower the threshold and watch
the `vetoed` rows first (see [The Brain](BRAIN.md#two-stages-a-sensitive-model-then-a-veto-from-per-field-profiles)). On the frozen blind set that setup stops 79% of attacks and flags 1.9% of
harmless requests, against 60% and 2.7% at the saved threshold without it. It is not zero: a few harmless requests
are still flagged, and an operator can mark one as normal from the dashboard ([details](BRAIN.md#marking-a-false-alarm-as-normal)).
Every number comes from data I generated or wrote for one lab app, run by scripted visitors, and none of them
includes exemptions. Real traffic will score worse. The rest of this section says exactly what each figure measures.

## Development corpora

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

## The false-positive fix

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
files were the proper answer, and are now built (see [The secret-file rule](BRAIN.md#the-secret-file-rule)).

## The blind set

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
  `EHLO attacker.test` and `/;/admin`. No danger signal describes them. 19 of the 110 attacks are missed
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

## Reading the development corpora

How to read the first table:
- The "added families" row is high because I wrote rules (and, for most, training data) for those families
  after the first evaluation exposed them as gaps, then wrote fresh payloads to test them. It shows
  the rules work, not that the system generalises.
- The **unseen families** row is the honest generalisation number: 39%, with the model
  catching 12 of the 40 the rules did not stop (16 counting the 4 only flagged unusual). It leaves out most of CSV injection, format
  strings, JWT `none` and XPath. It was 40% of 52 requests until prototype pollution, which the model caught half the
  time, got a rule and moved to the added families (see [The prototype-pollution rule](BRAIN.md#the-prototype-pollution-rule)),
  which is why that percentage barely moved: the family was removed from the set, and the model did not improve.
  The earlier "62% to 40%" comparison above was measured on the 52-request set.
- Catching more unseen attacks costs false positives on harmless input; the sweep prints the
  trade-off per threshold. Shadow mode exists to measure this on your own traffic first.
- The corpora are small and hand-written, the traffic is one lab app, and the training data is
  synthetic. Real-world numbers will be worse.
