"""The blind set only means something while it stays blind: frozen, and unseen by every model and exam."""

import json
from urllib.parse import parse_qsl, unquote_plus

from brain import datagen
from scripts import blind_corpus as blind
from scripts.eval_corpus import ADDED, BENIGN_ODD, KNOWN, UNSEEN


def norm(text: str) -> str:
    return " ".join(unquote_plus(str(text)).lower().split())


def test_the_blind_set_is_frozen():
    assert blind.content_hash() == blind.FROZEN_SHA256, (
        "the blind set changed; it is frozen so that numbers on it stay comparable. If a payload was wrong, "
        "change it and the hash in the same commit and say why in the message.")


def test_the_blind_set_is_big_enough_to_mean_something():
    assert len(blind.BLIND_ATTACKS) >= 10 and sum(len(p) for p in blind.BLIND_ATTACKS.values()) >= 50
    assert len(blind.BLIND_HARMLESS) >= 100 and len(blind.BLIND_LOGINS) >= 10


def test_no_blind_text_is_in_the_other_corpora():
    earlier = {norm(p) for corpus in (KNOWN, ADDED, UNSEEN) for payloads in corpus.values() for p in payloads}
    earlier |= {norm(t) for t in BENIGN_ODD}
    mine = {norm(p) for payloads in blind.BLIND_ATTACKS.values() for p in payloads} | {norm(t) for t in blind.BLIND_HARMLESS}
    assert not (mine & earlier), sorted(mine & earlier)
    assert not (set(blind.BLIND_ATTACKS) & (set(KNOWN) | set(ADDED) | set(UNSEEN))), "a blind family is not unseen"


def test_no_blind_text_is_in_the_training_data():
    mine = {norm(p) for payloads in blind.BLIND_ATTACKS.values() for p in payloads} | {norm(t) for t in blind.BLIND_HARMLESS}
    mine |= {norm(password) for _, password in blind.BLIND_LOGINS} | {norm(email) for email, _ in blind.BLIND_LOGINS}
    seen = set()
    for sample in datagen.generate(seed=5, scale=0.5):
        seen.add(norm(sample.query))
        seen.update(norm(value) for _, value in parse_qsl(sample.query))
        try:
            seen.update(norm(v) for v in json.loads(sample.body).values())
        except (ValueError, AttributeError):
            seen.add(norm(sample.body))
    assert not (mine & seen), sorted(mine & seen)


def test_the_requests_are_built_for_every_text():
    attacks, harmless = list(blind.blind_attack_requests()), list(blind.blind_harmless_requests())
    assert len(attacks) == 2 * sum(len(p) for p in blind.BLIND_ATTACKS.values())
    assert sum(1 for r in harmless if r[0] == "login") == len(blind.BLIND_LOGINS)
    assert all(r[0] in {"harmless", "login"} for r in harmless)
