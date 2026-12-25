"""A decoy that follows the live definition: the runtime file written by the dashboard, or the shipped one."""

from pathlib import Path

from decoy.backend import DecoyBackend, DecoyRequest, DecoyResponse
from decoy.faker_backend import FakerDecoy
from decoy.runtime import Reloader


class ReloadingDecoy(DecoyBackend):
    """Answers like a ``FakerDecoy``, and rebuilds it when the definition file changes (see ``decoy.runtime``)."""

    def __init__(self, shipped: Path, runtime_dir: Path | None, key: bytes, **reloader_options) -> None:
        self._reloader: Reloader[FakerDecoy] = Reloader(
            shipped, runtime_dir, lambda path: FakerDecoy.load(path, key), label="decoy definition", **reloader_options)

    @property
    def source(self) -> Path | None:
        """The file the live definition was read from."""
        return self._reloader.source

    def handle(self, request: DecoyRequest) -> DecoyResponse:
        return self._reloader.current().handle(request)
