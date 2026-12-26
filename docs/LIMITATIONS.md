# Known limitations

[Back to the README](../README.md)

## Robustness

- **Request bodies are capped** (`MAX_BODY_BYTES`, default 256 KiB). Inspecting a body costs CPU on the
  Gate's single event loop, so before the cap a few 2 MB uploads made a normal request wait about 14 seconds.
  Larger bodies now get a `413`, are logged as `body-too-large`, still count toward the rate limit, and are not
  counted as strikes. Raise the limit if your app takes bigger uploads, knowing what it costs.
- **Deeply nested JSON** (thousands of levels) is inspected as plain text. It used to crash the request with a 500.

## Detection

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
  indicative, not as real-world performance. See [Evaluation](EVALUATION.md).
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
  an exemption being used). None of the [evaluation](EVALUATION.md) figures includes exemptions, since they act only after an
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

## Identity and state

- **A client is its source address.** People behind one NAT share a rate limit, a ban and a decoy
  session. The Gate does not trust `X-Forwarded-For` from clients; behind a proxy it sees the proxy.
- **Redis has no persistence here.** Bans, counters, decoy stickiness, awareness state and learned rules
  are lost when it restarts (the Wheel re-learns rules from SQLite on its next turn). If Redis is down the
  Gate fails open for bans and rate limits, while the fixed rules and the Brain keep working.

## Responses and the decoy

- **Exit Guard blocks, it does not redact**, and it also scans the decoy's answers, so the decoy cannot
  serve a believable bulk leak without an Exit Guard exception, which I have not built.
- **The decoy proves little against a human who compares it with the real app.** Its answers follow
  the definition, not the real application's logic, and Faker data has no real relationships.
  It is built to waste an automated attacker's time and to produce training samples and
  confirmed-attacker signals, not to fool a careful manual tester.
- **Very large uploads and downloads are untested**; the Gate buffers bodies.

## Protocol and operations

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
