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
from decoy.runtime import Reloader

log = logging.getLogger("gate.decoy")


class DecoyWatch:
    """Recognises trap paths and honeytokens in incoming traffic."""

    def __init__(
        self,
        trap_paths: Iterable[str],
        tracker: HoneytokenTracker,
        armed_trap_paths: Iterable[str] = (),
        reloader: "Reloader[tuple[frozenset[str], frozenset[str]]] | None" = None,
    ) -> None:
        self._traps = frozenset(traps.normalise(path) for path in trap_paths)
        self._armed_traps = frozenset(traps.normalise(path) for path in armed_trap_paths)
        self._tracker = tracker
        self._reloader = reloader  # follows the definition the dashboard saves; None: the traps never change

    def _sets(self) -> tuple[frozenset[str], frozenset[str]]:
        """The current trap sets, after a look at the live definition (at most every few seconds)."""
        if self._reloader is not None:
            return self._reloader.current()
        return self._traps, self._armed_traps

    @classmethod
    def load(cls, definition: Path | None, key_file: Path, runtime_dir: Path | None = None,
             **reloader_options) -> "DecoyWatch":
        """Create or read the install key and resolve this install's trap paths.

        A missing or broken definition only means there are no traps to watch for: the Gate
        must keep working without the decoy. With ``runtime_dir``, the traps follow the
        definition saved there (the same file the decoy follows), without a restart.
        """
        key = load_or_create_key(key_file)

        def read(path: Path) -> tuple[frozenset[str], frozenset[str]]:
            return (frozenset(traps.normalise(p) for p in traps.resolve(traps.load_templates(path), key)),
                    frozenset(traps.normalise(p) for p in traps.resolve(traps.load_armed_templates(path), key)))

        reloader = None
        paths: tuple[str, ...] = ()
        armed: tuple[str, ...] = ()
        if definition is not None:
            try:
                reloader = Reloader(definition, runtime_dir, read, label="trap paths", **reloader_options)
                paths, armed = (), ()  # the reloader holds the sets
            except (traps.TrapError, RuntimeError, OSError) as error:
                log.warning("no trap paths will be watched: %s", error)
        return cls(paths, HoneytokenTracker(key), armed, reloader)

    def session_for(self, client_ip: str) -> str:
        """The opaque session id the decoy sees for this client."""
        return self._tracker.session_id_for(client_ip)

    def is_trap(self, path: str, armed: bool = False) -> bool:
        """True if ``path`` is one of this install's trap paths (the extra ones count only when ``armed``)."""
        path = traps.normalise(path)
        plain, extra = self._sets()
        return path in plain or (armed and path in extra)

    def stolen_tokens(self, *texts: str) -> list[Honeytoken]:
        """Honeytokens of this install found in ``texts`` (e.g. an Authorization header)."""
        return self._tracker.find(*texts)
