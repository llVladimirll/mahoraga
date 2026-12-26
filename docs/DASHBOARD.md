# Dashboard

[Back to the README](../README.md)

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
override, is under [Marking a false alarm as normal](BRAIN.md#marking-a-false-alarm-as-normal).

**Wheel.** A read-only view of what the Wheel did: its turns (with how many samples it kept and families it
found), the instant rules it activated and the retrained models it promoted or refused. It cannot change any of it; use `wheel.manage` for that.

**Decoy.** Edit the decoy's definition (see [Decoy](DESIGN.md#decoy)) two ways:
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
