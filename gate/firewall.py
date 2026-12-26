"""Request pipeline: ban check, rate limit, keyword rules, Brain."""

import asyncio
import logging
import time
from functools import partial
from dataclasses import dataclass, replace

from redis.exceptions import RedisError

from brain.brain import Brain
from brain.exempt import fingerprint
from brain.eyes import body_parts
from brain.guard import request_danger
from brain.rules import match_request, match_rules
from decoy.watch import DecoyWatch
from gate.awareness import Awareness, Posture, session_of
from gate.learned_rules import LearnedRules
from gate.scrub import scrub_body, scrub_text
from exit_guard.guard import ExitGuard, GuardLimits
from gate.config import Settings
from memory.attack_log import AttackLog
from memory.exemptions import Exemptions
from memory.fast_store import FastStore
from memory.samples import SampleStore

log = logging.getLogger("gate.firewall")


@dataclass(frozen=True)
class Decision:
    """A verdict that stops the request before it reaches the app."""

    status: int
    reason: str
    retry_after: int | None = None
    decoy: bool = False  # answer from the decoy instead of stopping or forwarding
    session: str = ""  # the opaque session id the decoy will see
    armed: bool = False  # tell the decoy its extra traps are live (highest awareness level)
    fallback: "Decision | None" = None  # what to do if the decoy cannot answer (None = forward)


class Firewall:
    """Decides whether a request may be forwarded. Returns None to allow."""

    def __init__(
        self,
        settings: Settings,
        store: FastStore,
        attack_log: AttackLog,
        brain: Brain | None = None,
        watch: DecoyWatch | None = None,
        samples: SampleStore | None = None,
        learned: LearnedRules | None = None,
        awareness: Awareness | None = None,
        exemptions: Exemptions | None = None,
    ) -> None:
        self._s = settings
        self._store = store
        self._attacks = attack_log
        self._brain = brain or Brain()
        self._watch = watch
        self._samples = samples
        self._learned = learned
        self._awareness = awareness
        self._exemptions = exemptions
        self._reload_checked = time.monotonic()
        self._reloading = False
        # Routing to the decoy needs the install key (for session ids), so no watch means no decoy.
        self._decoy_on = settings.decoy_mode == "on" and watch is not None
        if settings.decoy_mode == "on" and watch is None:
            log.warning("DECOY_MODE=on needs the install key; the decoy will not be used")
        self._exit_guard = ExitGuard(
            GuardLimits(
                max_bytes=settings.exit_guard_max_bytes,
                bulk_rows=settings.exit_guard_bulk_rows,
                max_emails=settings.exit_guard_max_emails,
            )
        )

    async def inspect_response(
        self,
        *,
        client_ip: str,
        method: str,
        path: str,
        query: str,
        content_type: str,
        body: bytes,
    ) -> Decision | None:
        """Exit Guard: stop a response that leaks data. Logged, but no ban strike."""
        if not self._s.exit_guard_enabled:
            return None
        rule = self._exit_guard.inspect(content_type, body)
        if rule is None:
            return None
        await self._record(client_ip, method, path, query, rule, "response-blocked")
        return Decision(502, rule)

    async def inspect(
        self, *, client_ip: str, method: str, path: str, query: str, body: bytes, credentials: str = "",
        too_large: bool = False,
    ) -> Decision | None:
        """Return a Decision to stop the request, or None to let it through.

        ``credentials`` is the text of the Authorization and Cookie headers. It is only
        compared against honeytokens, never logged or stored.
        """
        posture = await self._posture()
        early = await self._check_ban_and_rate(client_ip, method, path, query, posture)
        if early:
            return early
        if too_large:  # logged, but not a strike: a big upload is not proof of an attack
            await self._record(client_ip, method, path, query, "body-too-large", "blocked")
            return Decision(413, "body-too-large")
        signal = await self._check_decoy_signals(client_ip, method, path, query, body, credentials, posture)

        text = body.decode("utf-8", errors="ignore")
        learned = await self._learned.current() if self._learned else ()
        rule = match_request(path, query, body_parts(text), extra=learned, secret_files=signal is None)  # a trap is not pre-empted
        if rule:  # a rule hit (fixed first, then learned) is blocked, never sent to the decoy
            await self._record(client_ip, method, path, query, rule.id, "blocked")
            await self._add_strike(client_ip)
            await self._note(client_ip, "rule")
            return Decision(403, rule.id)

        request = _Request(client_ip, method, path, query, text, posture)
        if signal:  # a trap path or a stolen honeytoken: the client is an attacker
            return await self._send_or_note(request, signal, verdict=signal, record_row=False)
        if self._decoy_on and await self._on_decoy(client_ip):
            # The Brain still looks, but only to know what to do if the decoy cannot answer.
            return await self._to_decoy(request, "sticky", verdict="sticky", mark=False,
                                        fallback=await self._brain_fallback(request))
        return await self._check_brain(request)

    async def _posture(self) -> Posture:
        """How worried the firewall is right now (Calm when awareness is off)."""
        return await self._awareness.posture() if self._awareness else Posture()

    async def _note(self, client_ip: str, kind: str) -> None:
        """Count a hostile event toward the awareness level (a no-op when awareness is off)."""
        if self._awareness:
            await self._awareness.note(self._session(client_ip), kind)

    def _session(self, client_ip: str) -> str:
        return self._watch.session_for(client_ip) if self._watch is not None else session_of(client_ip)

    async def _check_ban_and_rate(
        self, client_ip: str, method: str, path: str, query: str, posture: Posture = Posture()
    ) -> Decision | None:
        try:
            if await self._store.is_banned(client_ip):
                return Decision(403, "banned")
            count = await self._store.count_request(client_ip, self._s.rate_limit_window)
        except RedisError:
            # Fail open: a memory outage must not take the protected app down.
            # Rules and the Brain below do not need Redis, so they still run.
            log.warning("fast memory unavailable; skipping ban and rate-limit checks")
            return None
        if count > self._s.rate_limit_requests:
            await self._record(client_ip, method, path, query, "rate-limit", "throttled")
            return Decision(429, "rate-limit", retry_after=self._s.rate_limit_window)
        reduced = max(1, int(self._s.rate_limit_requests * posture.rate_factor))
        if posture.rate_factor < 1 and count > reduced and await self._is_suspicious(client_ip):
            # Critical: a client that already earned a strike, or sits on the decoy, gets a smaller allowance.
            await self._record(client_ip, method, path, query, "rate-limit:critical", "throttled")
            return Decision(429, "rate-limit", retry_after=self._s.rate_limit_window)
        return None

    async def _is_suspicious(self, client_ip: str) -> bool:
        """Has this client already shown hostile behaviour (a strike) or been put on the decoy?"""
        try:
            return await self._store.strikes(client_ip) > 0 or await self._store.is_on_decoy(client_ip)
        except RedisError:
            return False

    async def _check_decoy_signals(
        self, client_ip: str, method: str, path: str, query: str, body: bytes, credentials: str,
        posture: Posture = Posture(),
    ) -> str | None:
        """Log (and count as a strike) a request for a trap path or one using a honeytoken.

        Neither is a mistake a real user makes: trap paths exist in no real app, and a
        honeytoken can only have come from a decoy answer. The request is not stopped here;
        the other checks still run. Returns ``"trap"`` or ``"honeytoken"`` (or None) so the
        caller can send the client to the decoy.
        """
        if self._watch is None:
            return None
        signal = None
        if self._watch.is_trap(path, armed=posture.armed):
            await self._record(client_ip, method, path, query, "decoy:trap", "trap-hit", verdict="attacker-confirmed")
            await self._add_strike(client_ip)
            await self._note(client_ip, "trap")
            signal = "trap"
        text = body.decode("utf-8", errors="ignore")
        if self._watch.stolen_tokens(credentials, path, query, text):
            await self._record(client_ip, method, path, query, "decoy:honeytoken", "honeytoken-used",
                               verdict="theft-confirmed")
            await self._add_strike(client_ip)
            await self._note(client_ip, "honeytoken")
            signal = "honeytoken"
        return signal

    async def _add_strike(self, client_ip: str) -> None:
        """Count a blocked request against ``client_ip`` and ban repeat offenders."""
        try:
            strikes = await self._store.add_strike(client_ip, self._s.ban_seconds)
            if strikes >= self._s.ban_after_blocks:
                await self._store.ban(client_ip, self._s.ban_seconds)
        except RedisError:
            log.warning("fast memory unavailable; strike not recorded")

    async def _check_brain(self, request: "_Request") -> Decision | None:
        """Ask the trained models, then decide: block, send to the decoy, or let through.

        * confident attack: blocked (enforce mode) or logged (shadow mode), never decoyed
        * uncertain attack, or unusual request: the decoy's job, when it is enabled
        With the decoy off, those two get the Phase 4 treatment: blocked or logged for an
        attack, forwarded and flagged ``unusual`` otherwise.
        """
        assessment = await self._assess(request)
        if assessment is not None and assessment.vetoed:
            # The model flagged it; the profile stage found every field ordinary and no danger signal. Forwarded,
            # but written down: this is the one place an operator can see what the veto let through.
            await self._record(*request.head, "brain:veto", "vetoed", assessment.score, "normal", assessment.anomaly)
            return None
        if assessment is None or assessment.verdict == "normal":
            return None
        request = await self._named(request)
        if await self._exempted(request):
            # An operator said this exact pattern is normal. Written down like a veto, so it can be reviewed.
            await self._record(*request.head, "brain:exempt", "exempted", assessment.score, "normal", assessment.anomaly,
                               **request.tags)
            return None

        enforce = self._s.brain_mode == "enforce"
        uncertain = assessment.verdict == "attack" and (assessment.score or 0) < self._s.brain_confident_threshold
        if assessment.verdict == "unusual" or uncertain:
            would_block = Decision(403, "brain:pattern") if (assessment.verdict == "attack" and enforce) else None
            routed = await self._send_or_note(
                request, "uncertain-attack" if uncertain else "unusual", verdict=assessment.verdict,
                assessment=assessment, fallback=would_block,
            )
            if routed:
                return routed

        if assessment.verdict == "attack":
            if not uncertain:
                await self._note(request.client_ip, "brain")  # the model is confident: evidence for awareness
            action = "blocked" if enforce else "shadow-block"
            await self._record(*request.head, "brain:pattern", action, assessment.score, "attack", assessment.anomaly,
                               **request.tags)
            if enforce:
                await self._add_strike(request.client_ip)
                return Decision(403, "brain:pattern")
        else:
            # Decoy off or shadow: the request goes to the real app, flagged for review.
            await self._record(*request.head, "brain:anomaly", "unusual", assessment.score, "unusual", assessment.anomaly,
                               **request.tags)
        return None

    async def _named(self, request: "_Request") -> "_Request":
        """The request with its fingerprint and a scrubbed summary, so the dashboard can offer to exempt it."""
        try:
            name, detail = await asyncio.to_thread(self._name_of, request)
        except Exception:  # naming is a convenience; it must never stop a request
            log.exception("could not fingerprint a flagged request")
            return request
        return replace(request, fingerprint=name, detail=detail)

    @staticmethod
    def _name_of(request: "_Request") -> tuple[str | None, str | None]:
        name = fingerprint(request.method, request.path, request.query, request.text)
        if name is None:
            return None, None
        parts = [part for part in (scrub_text(request.query), scrub_body(request.text) if request.text else "") if part]
        return name, " ".join(parts)  # the log keeps the first 200 characters

    async def _exempted(self, request: "_Request") -> bool:
        """Has an operator marked this exact pattern as normal? Never when a danger signal fires in it."""
        if self._exemptions is None or not self._s.brain_exemptions or request.fingerprint is None:
            return False
        try:
            if not await self._exemptions.is_exempt(request.fingerprint):
                return False
        except RedisError:
            log.warning("fast memory unavailable; exemptions not checked")
            return False
        try:
            return not await asyncio.to_thread(request_danger, request.path, request.query, request.text)
        except Exception:  # whatever goes wrong, the flag stands
            log.exception("danger check failed; the flag stands")
            return False

    async def _maybe_reload_models(self) -> None:
        """Every ``model_reload_seconds``, pick up a model the Wheel promoted. Never blocks or breaks a request."""
        interval = self._s.model_reload_seconds
        if interval <= 0 or self._reloading or time.monotonic() - self._reload_checked < interval:
            return
        self._reloading = True  # one reload at a time; other requests carry on with the models in use
        self._reload_checked = time.monotonic()
        try:
            await asyncio.to_thread(self._brain.reload_if_changed)
        except Exception:
            log.exception("could not check for new models; keeping the ones in use")
        finally:
            self._reloading = False

    async def _assess(self, request: "_Request"):
        """The Brain's assessment, or None if there are no models or the Brain failed."""
        await self._maybe_reload_models()
        if not self._brain.loaded:
            return None
        try:
            return await asyncio.to_thread(
                partial(
                    self._brain.assess, request.path, request.query, request.text, request.posture.block_factor,
                    method=request.method if self._s.brain_veto else None,
                    confident=self._s.brain_confident_threshold,
                )
            )
        except Exception:  # a model fault must never stop traffic
            log.exception("brain failed; request allowed")
            return None

    async def _brain_fallback(self, request: "_Request") -> Decision | None:
        """A 403 if the Brain would block this request in enforce mode, else None."""
        if self._s.brain_mode != "enforce":
            return None
        assessment = await self._assess(request)
        if assessment is not None and assessment.verdict == "attack":
            return Decision(403, "brain:pattern")
        return None

    async def _send_or_note(
        self, request: "_Request", reason: str, *, verdict: str, assessment=None,
        fallback: Decision | None = None, record_row: bool = True,
    ) -> Decision | None:
        """Decoy on: route the request there. Shadow: note where it would have gone. Off: nothing."""
        if self._decoy_on:
            return await self._to_decoy(request, reason, verdict=verdict, assessment=assessment,
                                        fallback=fallback)
        if self._s.decoy_mode == "shadow":
            if record_row:
                await self._record(*request.head, f"decoy:{reason}", "would-decoy",
                                   getattr(assessment, "score", None), verdict, getattr(assessment, "anomaly", None),
                                   **request.tags)
            await self._save_sample(request, "shadow", reason, assessment)
        return None

    async def _to_decoy(
        self, request: "_Request", reason: str, *, verdict: str, assessment=None,
        fallback: Decision | None = None, mark: bool = True,
    ) -> Decision:
        """Answer from the decoy, and keep this client there for a while so its session stays coherent."""
        if mark:
            await self._mark_on_decoy(request.client_ip)
        await self._record(*request.head, f"decoy:{reason}", "decoyed",
                           getattr(assessment, "score", None), verdict, getattr(assessment, "anomaly", None),
                           **request.tags)
        await self._save_sample(request, "decoy", reason, assessment)
        return Decision(200, f"decoy:{reason}", decoy=True, session=self._watch.session_for(request.client_ip),
                        armed=request.posture.armed, fallback=fallback)

    async def decoy_failed(self, decision: Decision, *, client_ip: str, method: str, path: str, query: str) -> Decision | None:
        """The decoy could not answer: do what would have happened with the decoy off.

        The decoy must never make the firewall more permissive, so a request that was going to
        be blocked still is. Returns the Decision to apply, or None to forward to the real app.
        """
        await self._record(client_ip, method, path, query, "decoy:unavailable", "decoy-unavailable")
        fallback = decision.fallback
        if fallback:
            await self._record(client_ip, method, path, query, fallback.reason, "blocked")
            await self._add_strike(client_ip)
        return fallback

    async def _on_decoy(self, client_ip: str) -> bool:
        try:
            return await self._store.is_on_decoy(client_ip)
        except RedisError:
            log.warning("fast memory unavailable; decoy stickiness skipped")
            return False

    async def _mark_on_decoy(self, client_ip: str) -> None:
        try:
            await self._store.send_to_decoy(client_ip, self._s.decoy_sticky_seconds)
        except RedisError:
            log.warning("fast memory unavailable; this client will not stay on the decoy")

    async def _save_sample(self, request: "_Request", source: str, reason: str, assessment=None) -> None:
        """Keep the scrubbed request as a training sample. Never lets a storage fault stop traffic."""
        if self._samples is None or self._watch is None:
            return
        try:
            await asyncio.to_thread(self._write_sample, request, source, reason, assessment)
        except Exception:
            log.exception("could not save a sample")

    def _write_sample(self, request: "_Request", source: str, reason: str, assessment) -> None:
        is_attack = self._looks_like_an_attack
        self._samples.record(
            session=self._watch.session_for(request.client_ip), method=request.method, path=request.path,
            query=scrub_text(request.query, is_attack), body=scrub_body(request.text, is_attack),
            source=source, reason=reason,
            score=getattr(assessment, "score", None), anomaly=getattr(assessment, "anomaly", None),
        )

    def _looks_like_an_attack(self, value: str) -> bool:
        """Is this field value itself an attack payload (so worth keeping in a sample)?"""
        if match_rules(value):
            return True
        return self._brain.loaded and self._brain.assess("/", "", value).verdict == "attack"

    async def _record(
        self,
        client_ip: str,
        method: str,
        path: str,
        query: str,
        rule: str,
        action: str,
        score: float | None = None,
        verdict: str | None = None,
        anomaly: float | None = None,
        fingerprint: str | None = None,
        detail: str | None = None,
    ) -> None:
        session = self._watch.session_for(client_ip) if self._watch is not None else None
        await asyncio.to_thread(
            self._attacks.record,
            client_ip=client_ip, method=method, path=path, query=query,
            rule=rule, action=action, score=score, verdict=verdict, anomaly=anomaly, session=session,
            fingerprint=fingerprint, detail=detail,
        )


@dataclass(frozen=True)
class _Request:
    """The parts of a request the pipeline passes around after reading the body."""

    client_ip: str
    method: str
    path: str
    query: str
    text: str  # the body, decoded
    posture: Posture = Posture()  # how worried the firewall was when this request arrived
    fingerprint: str | None = None  # set once the Brain has flagged the request (see ``brain.exempt``)
    detail: str | None = None  # a scrubbed, shortened view of what it carried

    @property
    def head(self) -> tuple[str, str, str, str]:
        """(client_ip, method, path, query): the leading arguments of ``Firewall._record``."""
        return self.client_ip, self.method, self.path, self.query

    @property
    def tags(self) -> dict:
        """Extra keyword arguments for ``Firewall._record``: what the dashboard needs to exempt this request."""
        return {"fingerprint": self.fingerprint, "detail": self.detail}
