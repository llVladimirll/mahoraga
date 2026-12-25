"""What the Gate needs from the decoy: trap paths and honeytoken checks.

The Gate must notice a trap request or a stolen token on *every* request, not only on
requests already sent to the decoy. This module is that part, kept apart from the fake-data
generator so the Gate image does not need Faker or any decoy code beyond these few files.
"""

import logging
from collections.abc import Iterable
from pathlib import Path

from decoy import traps
from decoy.honeytoken import Honeytoken, HoneytokenTracker
from decoy.install import load_or_create_key

log = logging.getLogger("gate.decoy")


class DecoyWatch:
    """Recognises trap paths and honeytokens in incoming traffic."""

    def __init__(
        self, trap_paths: Iterable[str], tracker: HoneytokenTracker, armed_trap_paths: Iterable[str] = ()
    ) -> None:
        self._traps = {traps.normalise(path) for path in trap_paths}
        self._armed_traps = {traps.normalise(path) for path in armed_trap_paths}
        self._tracker = tracker

    @classmethod
    def load(cls, definition: Path | None, key_file: Path) -> "DecoyWatch":
        """Create or read the install key and resolve this install's trap paths.

        A missing or broken definition only means there are no traps to watch for: the Gate
        must keep working without the decoy.
        """
        key = load_or_create_key(key_file)
        paths: tuple[str, ...] = ()
        armed: tuple[str, ...] = ()
        if definition is not None:
            try:
                paths = traps.resolve(traps.load_templates(definition), key)
                armed = traps.resolve(traps.load_armed_templates(definition), key)
            except traps.TrapError as error:
                log.warning("no trap paths will be watched: %s", error)
        return cls(paths, HoneytokenTracker(key), armed)

    def session_for(self, client_ip: str) -> str:
        """The opaque session id the decoy sees for this client."""
        return self._tracker.session_id_for(client_ip)

    def is_trap(self, path: str, armed: bool = False) -> bool:
        """True if ``path`` is one of this install's trap paths (the extra ones count only when ``armed``)."""
        path = traps.normalise(path)
        return path in self._traps or (armed and path in self._armed_traps)

    def stolen_tokens(self, *texts: str) -> list[Honeytoken]:
        """Honeytokens of this install found in ``texts`` (e.g. an Authorization header)."""
        return self._tracker.find(*texts)
