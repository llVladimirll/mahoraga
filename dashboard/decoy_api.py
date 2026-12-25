"""The decoy configuration routes of the dashboard (login required; every change also needs the CSRF token).

The editor sends text; the server decides. Nothing is saved unless ``decoy_check.check`` finds no
errors, and a save that was made from an out-of-date copy is refused (409) so two people editing
at once cannot silently overwrite each other.
"""

import asyncio
import logging
from collections.abc import Callable
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from dashboard.decoy_check import PreviewError, Report, check, preview, to_document, to_text
from dashboard.decoy_store import Conflict, DecoyConfigStore, StoreUnavailable, UnknownVersion
from decoy.fakedata import KINDS
from decoy.schema import FALLBACKS, MAX_FILE_BYTES, MAX_LIST_ITEMS, MAX_TABLE_ROWS, METHODS, STATIC_TYPES

log = logging.getLogger("dashboard.decoy")

MAX_BODY_BYTES = MAX_FILE_BYTES * 2 + 4_096  # JSON escaping can roughly double the text


class Definition(BaseModel):
    text: str = Field(max_length=MAX_FILE_BYTES)


class Save(Definition):
    note: str = Field("", max_length=400)
    base_version: int = Field(ge=0)


class Document(BaseModel):
    document: dict


class Rollback(BaseModel):
    version: int = Field(ge=1)
    base_version: int = Field(ge=0)


class Preview(Definition):
    method: str = Field("GET", max_length=10)
    path: str = Field(max_length=300)


def register(app: FastAPI, *, store: DecoyConfigStore, shipped: Path, current_session: Callable,
             checked_session: Callable) -> None:
    """Add the ``/api/decoy/*`` routes to ``app``."""

    try:  # a crash can leave active.yaml behind the history; fix it now, not at the next save
        if store.repair():
            log.warning("active.yaml did not match the saved history after an interruption; it was restored")
    except StoreUnavailable as error:
        log.info("decoy configuration cannot be written yet: %s", error)

    def small_body(request: Request) -> None:
        length = request.headers.get("content-length", "0")
        if not length.isdigit() or int(length) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="request too large")

    def shipped_text() -> str:
        try:
            return shipped.read_text(encoding="utf-8")
        except OSError as error:
            raise HTTPException(status_code=503, detail="the shipped decoy definition cannot be read") from error

    def storage(call, *args, **kwargs):
        try:
            return call(*args, **kwargs)
        except StoreUnavailable as error:
            raise HTTPException(status_code=503, detail=str(error)) from error

    def invalid(report) -> HTTPException:
        return HTTPException(status_code=422, detail={"message": "the definition has errors", "report": report.as_dict()})

    @app.get("/api/decoy/definition")
    async def definition(_=Depends(current_session)) -> dict:
        def load() -> dict:
            text, source = store.active_text(), "runtime"
            if text is None:
                text, source = shipped_text(), "shipped"
            return {"text": text, "source": source, "version": store.current_version(), "writable": store.writable(),
                    "versions": [v.as_dict() for v in store.versions()[:20]], "report": check(text).as_dict()}
        return await asyncio.to_thread(storage, load)

    @app.get("/api/decoy/schema")
    async def schema(_=Depends(current_session)) -> dict:
        """What the form may offer, taken from the validator itself so the two cannot drift apart."""
        return {"kinds": sorted(KINDS - {"sequence"}), "methods": sorted(METHODS), "fallbacks": list(FALLBACKS),
                "static_types": sorted(STATIC_TYPES), "max_bytes": MAX_FILE_BYTES, "max_list_items": MAX_LIST_ITEMS,
                "max_table_rows": MAX_TABLE_ROWS}

    @app.post("/api/decoy/to-form", dependencies=[Depends(small_body)])
    async def to_form(body: Definition, _=Depends(checked_session)) -> dict:
        document, issues = await asyncio.to_thread(to_document, body.text)
        if document is None:
            raise invalid(Report(errors=issues))
        return {"document": document, "problems": [i.as_dict() for i in issues]}

    @app.post("/api/decoy/to-yaml", dependencies=[Depends(small_body)])
    async def to_yaml(body: Document, _=Depends(checked_session)) -> dict:
        try:
            return {"text": await asyncio.to_thread(to_text, body.document)}
        except ValueError as error:
            raise HTTPException(status_code=422, detail={"message": str(error)}) from error

    @app.post("/api/decoy/validate", dependencies=[Depends(small_body)])
    async def validate(body: Definition, _=Depends(checked_session)) -> dict:
        return (await asyncio.to_thread(check, body.text)).as_dict()

    @app.post("/api/decoy/preview", dependencies=[Depends(small_body)])
    async def preview_route(body: Preview, _=Depends(checked_session)) -> dict:
        method = body.method.upper()
        if method not in METHODS or not body.path.startswith("/"):
            raise HTTPException(status_code=422, detail="method must be an HTTP method and path must start with '/'")
        try:
            return await asyncio.to_thread(preview, body.text, method, body.path)
        except PreviewError as error:
            raise invalid(error.report) from error

    @app.post("/api/decoy/definition", dependencies=[Depends(small_body)])
    async def save(body: Save, _=Depends(checked_session)) -> dict:
        report = await asyncio.to_thread(check, body.text)
        if not report.ok:
            raise invalid(report)

        def write() -> dict:
            if body.text == (store.active_text() or shipped_text()):
                return {"unchanged": True, "version": store.current_version(), "warnings": [w.as_dict() for w in report.warnings]}
            info = store.save(body.text, body.note, base_version=body.base_version)
            log.info("decoy definition saved: version %d (%d bytes, sha256 %s...) %s", info.version, info.bytes, info.sha256[:12], info.note)
            return {"unchanged": False, "version": info.version, "saved": info.as_dict(), "warnings": [w.as_dict() for w in report.warnings]}

        try:
            return await asyncio.to_thread(storage, write)
        except Conflict as error:
            raise HTTPException(status_code=409, detail={"message": str(error), "current": error.current}) from error

    @app.get("/api/decoy/versions")
    async def versions(_=Depends(current_session)) -> dict:
        return {"versions": [v.as_dict() for v in await asyncio.to_thread(storage, store.versions)],
                "active": await asyncio.to_thread(storage, store.current_version)}

    @app.get("/api/decoy/versions/{number}")
    async def version(number: int, _=Depends(current_session)) -> dict:
        try:
            text = await asyncio.to_thread(storage, store.read_version, number)
        except UnknownVersion as error:
            raise HTTPException(status_code=404, detail="no such version") from error
        meta = next((v for v in store.versions() if v.version == number), None)
        return {"version": number, "text": text, "info": meta.as_dict() if meta else None}

    @app.post("/api/decoy/rollback")
    async def rollback(body: Rollback, _=Depends(checked_session)) -> dict:
        try:
            old = await asyncio.to_thread(storage, store.read_version, body.version)
        except UnknownVersion as error:
            raise HTTPException(status_code=404, detail="no such version") from error
        report = await asyncio.to_thread(check, old)  # the rules may have tightened since it was saved
        if not report.ok:
            raise invalid(report)
        try:
            info = await asyncio.to_thread(storage, store.rollback, body.version, base_version=body.base_version)
        except Conflict as error:
            raise HTTPException(status_code=409, detail={"message": str(error), "current": error.current}) from error
        log.info("decoy definition rolled back to version %d, now version %d", body.version, info.version)
        return {"version": info.version, "saved": info.as_dict()}
