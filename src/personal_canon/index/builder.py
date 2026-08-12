"""Deterministic, all-or-nothing construction of the derived search index."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import tempfile
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import suppress
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path

from personal_canon.errors import PersonalCanonError

from .schema import (
    INDEX_SCHEMA_VERSION,
    SENSITIVITY_RANKS,
    assert_current_schema,
    initialize_schema,
)

_SCOPE_PATTERN = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)*$")
_MISSING = object()
_UNSET = object()


class IndexBuildError(PersonalCanonError):
    """The vault could not be converted into a valid disposable index."""


@dataclass(frozen=True, slots=True)
class IndexBuildResult:
    """Summary of a completed atomic rebuild."""

    index_path: Path
    schema_version: int
    vault_digest: str
    page_count: int
    claim_count: int
    built_at_utc: str


@dataclass(frozen=True, slots=True)
class _PreparedClaim:
    claim_id: str
    statement: str
    kind: str
    confidence: str
    status: str
    sensitivity: str
    sensitivity_rank: int
    do_not_personalize: bool
    qualifiers: tuple[str, ...]
    source_ids: tuple[str, ...]
    scopes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _PreparedPage:
    page_id: str
    title: str
    classification: str
    revision: str
    tags: tuple[str, ...]
    aliases: tuple[str, ...]
    narrative: str
    claims: tuple[_PreparedClaim, ...]


@dataclass(frozen=True, slots=True)
class _PreparedSource:
    source_id: str
    schema_version: str
    source_type: str
    observed_at: str
    location: str
    content_digest: str
    retention: str
    notes: str
    sensitivity: str


def rebuild_index(
    vault_path: str | Path,
    index_path: str | Path,
    *,
    loader: Callable[[Path], object] | None = None,
    built_at: datetime | None = None,
) -> IndexBuildResult:
    """Rebuild the entire derived index and atomically replace the old one.

    Parsing and validation finish before the destination is touched.  The new
    database is then built in the destination directory, integrity checked,
    flushed, and installed with :func:`os.replace`.  A failed rebuild leaves an
    existing index intact.

    ``loader`` is an injection seam for tests.  In normal operation it defaults
    to :func:`personal_canon.vault.parser.load_vault`.
    """

    vault_root = Path(vault_path).expanduser().resolve(strict=True)
    destination = Path(index_path).expanduser().resolve(strict=False)
    if _is_within(destination, vault_root):
        raise IndexBuildError("the derived index must be outside the canonical vault")

    load = loader or _default_loader()
    loaded = load(vault_root)
    sources = _prepare_sources(loaded)
    source_sensitivities = {
        source.source_id: source.sensitivity for source in sources
    }
    pages = _prepare_pages(_extract_pages(loaded), source_sensitivities)
    vault_digest = _digest_vault(pages, sources)
    built_at_utc = _format_utc(built_at or datetime.now(UTC))
    claim_count = sum(len(page.claims) for page in pages)

    destination.parent.mkdir(parents=True, exist_ok=True)
    file_descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.",
        suffix=".tmp",
        dir=destination.parent,
    )
    os.close(file_descriptor)
    temporary_path = Path(temporary_name)

    try:
        _build_database(
            temporary_path,
            pages,
            vault_digest=vault_digest,
            built_at_utc=built_at_utc,
        )
        _flush_file(temporary_path)
        # Windows ACLs are not represented faithfully by POSIX mode bits.
        with suppress(OSError):
            temporary_path.chmod(0o600)
        os.replace(temporary_path, destination)
        _flush_directory(destination.parent)
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise

    return IndexBuildResult(
        index_path=destination,
        schema_version=INDEX_SCHEMA_VERSION,
        vault_digest=vault_digest,
        page_count=len(pages),
        claim_count=claim_count,
        built_at_utc=built_at_utc,
    )


def read_index_metadata(index_path: str | Path) -> dict[str, str]:
    """Read rebuild metadata without opening the index for mutation."""

    path = Path(index_path).expanduser().resolve(strict=True)
    connection = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    try:
        assert_current_schema(connection)
        rows = connection.execute(
            "SELECT key, value FROM index_metadata ORDER BY key"
        ).fetchall()
    finally:
        connection.close()
    return {str(key): str(value) for key, value in rows}


def calculate_vault_digest(
    vault_path: str | Path,
    *,
    loader: Callable[[Path], object] | None = None,
) -> str:
    """Calculate the canonical state fingerprint used by index metadata."""

    vault_root = Path(vault_path).expanduser().resolve(strict=True)
    loaded = (loader or _default_loader())(vault_root)
    sources = _prepare_sources(loaded)
    source_sensitivities = {
        source.source_id: source.sensitivity for source in sources
    }
    pages = _prepare_pages(_extract_pages(loaded), source_sensitivities)
    return _digest_vault(pages, sources)


def _default_loader() -> Callable[[Path], object]:
    try:
        from personal_canon.vault.parser import load_vault
    except (ImportError, ModuleNotFoundError) as exc:  # pragma: no cover - integration guard
        raise IndexBuildError("the vault parser is unavailable") from exc
    return load_vault


def _extract_pages(loaded: object) -> Iterable[object]:
    if loaded is None:
        raise IndexBuildError("the vault loader returned no pages")
    if isinstance(loaded, Mapping):
        if "pages" in loaded:
            return _require_iterable(loaded["pages"], "pages")
        return loaded.values()
    pages = getattr(loaded, "pages", _MISSING)
    if pages is not _MISSING:
        return _require_iterable(pages, "pages")
    return _require_iterable(loaded, "vault result")


def _prepare_sources(loaded: object) -> tuple[_PreparedSource, ...]:
    if isinstance(loaded, Mapping):
        raw_sources = loaded.get("sources", ())
    else:
        raw_sources = getattr(loaded, "sources", ())
    if raw_sources is None:
        return ()
    sources = _require_iterable(raw_sources, "sources")
    result: list[_PreparedSource] = []
    seen: set[str] = set()
    for source in sources:
        if isinstance(source, str):
            continue
        source_id = _required_text(source, "source_id")
        sensitivity = _first_text_field(
            source,
            ("sensitivity", "classification"),
            default="general",
        )
        _sensitivity_rank(sensitivity)
        if source_id in seen:
            raise IndexBuildError(f"duplicate source ID: {source_id!r}")
        seen.add(source_id)
        result.append(
            _PreparedSource(
                source_id=source_id,
                schema_version=_enum_text(
                    _field(source, "schema_version", default="")
                ),
                source_type=_enum_text(_field(source, "source_type", default="")),
                observed_at=_enum_text(_field(source, "observed_at", default="")),
                location=_enum_text(_field(source, "location", default="")),
                content_digest=_enum_text(
                    _field(source, "content_digest", default="")
                ),
                retention=_enum_text(_field(source, "retention", default="")),
                notes=_enum_text(_field(source, "notes", default="")),
                sensitivity=sensitivity,
            )
        )
    return tuple(sorted(result, key=lambda source: source.source_id))


def _require_iterable(value: object, label: str) -> Iterable[object]:
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, Iterable):
        raise IndexBuildError(f"{label} is not a page collection")
    return value


def _prepare_pages(
    raw_pages: Iterable[object],
    source_sensitivities: Mapping[str, str],
) -> tuple[_PreparedPage, ...]:
    prepared = tuple(
        _prepare_page(page, source_sensitivities) for page in raw_pages
    )
    prepared = tuple(sorted(prepared, key=lambda page: page.page_id))
    page_ids = [page.page_id for page in prepared]
    claim_ids = [claim.claim_id for page in prepared for claim in page.claims]
    _reject_duplicates(page_ids, "page ID")
    _reject_duplicates(claim_ids, "claim ID")
    return prepared


def _prepare_page(
    page: object,
    source_sensitivities: Mapping[str, str],
) -> _PreparedPage:
    page_id = _required_text(page, "page_id")
    _validate_scope(page_id, "page ID")
    title = _required_text(page, "title")
    classification = _required_text(page, "classification")
    _sensitivity_rank(classification)
    tags = _text_sequence(_field(page, "tags", default=()))
    aliases = _text_sequence(_field(page, "aliases", default=()))
    narrative = _first_text_field(
        page,
        ("body", "content", "narrative", "markdown_body"),
        default="",
    )

    claims = tuple(
        sorted(
            (
                _prepare_claim(
                    claim,
                    page_id,
                    classification,
                    source_sensitivities,
                )
                for claim in _require_iterable(
                    _field(page, "claims", default=()), "claims"
                )
            ),
            key=lambda claim: claim.claim_id,
        )
    )

    supplied_revision = _first_text_field(
        page,
        ("revision", "content_digest", "digest"),
        default="",
    )
    if supplied_revision:
        revision = supplied_revision
    else:
        revision_payload = {
            "page_id": page_id,
            "title": title,
            "classification": classification,
            "tags": tags,
            "aliases": aliases,
            "narrative": narrative,
            "claims": [asdict(claim) for claim in claims],
        }
        revision = "sha256:" + hashlib.sha256(_canonical_json(revision_payload)).hexdigest()

    return _PreparedPage(
        page_id=page_id,
        title=title,
        classification=classification,
        revision=revision,
        tags=tags,
        aliases=aliases,
        narrative=narrative,
        claims=claims,
    )


def _prepare_claim(
    claim: object,
    page_id: str,
    page_classification: str,
    source_sensitivities: Mapping[str, str],
) -> _PreparedClaim:
    claim_id = _required_text(claim, "claim_id")
    statement = _required_text(claim, "statement")
    kind = _required_text(claim, "kind")
    confidence = _required_text(claim, "confidence")
    status = _required_text(claim, "status")
    claim_sensitivity = _required_text(claim, "sensitivity")

    raw_sources = _field(claim, "sources", default=())
    source_values = tuple(_require_iterable(raw_sources, "sources"))
    source_ids = tuple(sorted({_source_id(source) for source in source_values}))

    sensitivity_candidates = [page_classification, claim_sensitivity]
    sensitivity_candidates.extend(
        source_sensitivities[source_id]
        for source_id in source_ids
        if source_id in source_sensitivities
    )
    for source in source_values:
        if not isinstance(source, str):
            source_sensitivity = _first_text_field(
                source,
                ("sensitivity", "classification"),
                default="",
            )
            if source_sensitivity:
                sensitivity_candidates.append(source_sensitivity)
    sensitivity = max(sensitivity_candidates, key=_sensitivity_rank)
    sensitivity_rank = _sensitivity_rank(sensitivity)

    scope_tags = _text_sequence(_field(claim, "scope_tags", default=()))
    scopes = {page_id}
    for scope in scope_tags:
        _validate_scope(scope, "claim scope")
        if scope != page_id and not scope.startswith(f"{page_id}."):
            raise IndexBuildError(
                f"claim {claim_id!r} has a scope outside its page domain"
            )
        scopes.add(scope)

    return _PreparedClaim(
        claim_id=claim_id,
        statement=statement,
        kind=kind,
        confidence=confidence,
        status=status,
        sensitivity=sensitivity,
        sensitivity_rank=sensitivity_rank,
        do_not_personalize=bool(
            _field(claim, "do_not_personalize", default=False)
        ),
        qualifiers=_text_sequence(_field(claim, "qualifiers", default=())),
        source_ids=source_ids,
        scopes=tuple(sorted(scopes)),
    )


def _build_database(
    database_path: Path,
    pages: Sequence[_PreparedPage],
    *,
    vault_digest: str,
    built_at_utc: str,
) -> None:
    connection = sqlite3.connect(database_path)
    try:
        connection.execute("PRAGMA journal_mode = DELETE")
        connection.execute("PRAGMA synchronous = FULL")
        connection.execute("PRAGMA foreign_keys = ON")
        with connection:
            initialize_schema(connection)
            claim_rowid = 0
            for page in pages:
                connection.execute(
                    """
                    INSERT INTO pages (page_id, title, classification, revision)
                    VALUES (?, ?, ?, ?)
                    """,
                    (page.page_id, page.title, page.classification, page.revision),
                )
                for claim in page.claims:
                    claim_rowid += 1
                    connection.execute(
                        """
                        INSERT INTO claims (
                            rowid, claim_id, page_id, statement, kind, confidence,
                            status, sensitivity, sensitivity_rank,
                            do_not_personalize, qualifiers_json, source_ids_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            claim_rowid,
                            claim.claim_id,
                            page.page_id,
                            claim.statement,
                            claim.kind,
                            claim.confidence,
                            claim.status,
                            claim.sensitivity,
                            claim.sensitivity_rank,
                            int(claim.do_not_personalize),
                            _json_text(claim.qualifiers),
                            _json_text(claim.source_ids),
                        ),
                    )
                    connection.executemany(
                        "INSERT INTO claim_scopes (claim_id, scope) VALUES (?, ?)",
                        ((claim.claim_id, scope) for scope in claim.scopes),
                    )
                    connection.execute(
                        """
                        INSERT INTO claim_fts (
                            rowid, claim_id, statement, page_title, tags,
                            aliases, qualifiers
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            claim_rowid,
                            claim.claim_id,
                            claim.statement,
                            page.title,
                            " ".join(page.tags),
                            " ".join(page.aliases),
                            " ".join(claim.qualifiers),
                        ),
                    )

            metadata = {
                "schema_version": str(INDEX_SCHEMA_VERSION),
                "vault_digest": vault_digest,
                "built_at_utc": built_at_utc,
                "page_count": str(len(pages)),
                "claim_count": str(claim_rowid),
            }
            connection.executemany(
                "INSERT INTO index_metadata (key, value) VALUES (?, ?)",
                sorted(metadata.items()),
            )

        integrity = connection.execute("PRAGMA integrity_check").fetchone()
        if integrity is None or integrity[0] != "ok":
            raise IndexBuildError("the rebuilt index failed its integrity check")
    except sqlite3.Error as exc:
        raise IndexBuildError("unable to build the SQLite FTS5 index") from exc
    finally:
        connection.close()


def _digest_vault(
    pages: Sequence[_PreparedPage],
    sources: Sequence[_PreparedSource],
) -> str:
    payload = {
        "pages": [asdict(page) for page in pages],
        "sources": [asdict(source) for source in sources],
    }
    return "sha256:" + hashlib.sha256(_canonical_json(payload)).hexdigest()


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _json_text(values: Sequence[str]) -> str:
    return json.dumps(values, ensure_ascii=False, separators=(",", ":"))


def _field(value: object, name: str, *, default: object = _UNSET) -> object:
    if isinstance(value, Mapping):
        result = value.get(name, _MISSING)
    else:
        result = getattr(value, name, _MISSING)
    if result is _MISSING:
        if default is _UNSET:
            raise IndexBuildError(f"vault model is missing required field {name!r}")
        return default
    return result


def _required_text(value: object, name: str) -> str:
    result = _enum_text(_field(value, name))
    if not result:
        raise IndexBuildError(f"vault field {name!r} must not be empty")
    return result


def _first_text_field(
    value: object,
    names: Sequence[str],
    *,
    default: str,
) -> str:
    for name in names:
        candidate = _field(value, name, default=_MISSING)
        if candidate is not _MISSING and candidate is not None:
            return _enum_text(candidate)
    return default


def _enum_text(value: object) -> str:
    if isinstance(value, Enum):
        value = value.value
    if value is None:
        return ""
    return str(value)


def _text_sequence(value: object) -> tuple[str, ...]:
    values = _require_iterable(value, "list field")
    return tuple(_enum_text(item) for item in values)


def _source_id(source: object) -> str:
    source_id = (
        source if isinstance(source, str) else _required_text(source, "source_id")
    )
    if not source_id:
        raise IndexBuildError("source IDs must not be empty")
    return source_id


def _sensitivity_rank(sensitivity: str) -> int:
    try:
        return SENSITIVITY_RANKS[sensitivity]
    except KeyError as exc:
        raise IndexBuildError(f"unknown sensitivity {sensitivity!r}") from exc


def _validate_scope(scope: str, label: str) -> None:
    if not _SCOPE_PATTERN.fullmatch(scope):
        raise IndexBuildError(f"{label} {scope!r} is malformed")


def _reject_duplicates(values: Sequence[str], label: str) -> None:
    seen: set[str] = set()
    for value in values:
        if value in seen:
            raise IndexBuildError(f"duplicate {label}: {value!r}")
        seen.add(value)


def _format_utc(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise IndexBuildError("build timestamps must be timezone-aware")
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _is_within(path: Path, directory: Path) -> bool:
    try:
        path.relative_to(directory)
    except ValueError:
        return False
    return True


def _flush_file(path: Path) -> None:
    # Windows' CRT rejects fsync/commit on a read-only descriptor.
    with path.open("r+b") as handle:
        os.fsync(handle.fileno())


def _flush_directory(path: Path) -> None:
    if os.name == "nt" or not hasattr(os, "O_DIRECTORY"):
        return
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
