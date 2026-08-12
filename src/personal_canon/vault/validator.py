"""Strict schema and cross-vault validation.

All values entering these functions are treated as untrusted, even when they
came from a local file. Unknown keys and future schema versions are rejected
without interpretation.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from enum import Enum
from pathlib import Path
from typing import TypeVar

from personal_canon.errors import (
    DuplicateIdentifierError,
    UnsupportedSchemaVersion,
    VaultValidationError,
)
from personal_canon.models import (
    SUPPORTED_SCHEMA_VERSION,
    Claim,
    ClaimKind,
    ClaimStatus,
    Confidence,
    Sensitivity,
    SourceRecord,
    VaultPage,
    VaultSnapshot,
)


@dataclass(frozen=True, slots=True)
class ValidationLimits:
    max_file_bytes: int = 1_048_576
    max_front_matter_bytes: int = 262_144
    max_depth: int = 12
    max_list_length: int = 256
    max_mapping_items: int = 256
    max_total_nodes: int = 10_000
    max_string_length: int = 16_384
    max_statement_length: int = 4_096

    def __post_init__(self) -> None:
        for name in self.__dataclass_fields__:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")


DEFAULT_LIMITS = ValidationLimits()

PAGE_REQUIRED_FIELDS = frozenset(
    {"schema_version", "page_id", "title", "classification", "claims"}
)
PAGE_OPTIONAL_FIELDS = frozenset(
    {
        "tags",
        "aliases",
        "summary",
        "created_at",
        "updated_at",
        "related_pages",
        "owner_notes",
    }
)
CLAIM_REQUIRED_FIELDS = frozenset(
    {"claim_id", "statement", "kind", "confidence", "status", "sensitivity", "sources"}
)
CLAIM_OPTIONAL_FIELDS = frozenset(
    {
        "valid_from",
        "valid_to",
        "first_observed_at",
        "last_confirmed_at",
        "qualifiers",
        "scope_tags",
        "supersedes",
        "contradicted_by",
        "reviewed_by",
        "reviewed_at",
        "do_not_personalize",
        "owner_authored",
    }
)
SOURCE_REQUIRED_FIELDS = frozenset(
    {"source_id", "source_type", "observed_at", "location", "content_digest", "retention"}
)
SOURCE_OPTIONAL_FIELDS = frozenset({"schema_version", "notes", "sensitivity"})

_SCOPE_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*(?:\.[a-z][a-z0-9]*(?:-[a-z0-9]+)*)*$")
_OPAQUE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{2,127}$")
_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_DIGEST_RE = re.compile(r"^sha256:[A-Za-z0-9._-]{1,128}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$"
)

_E = TypeVar("_E", bound=Enum)


def _error(
    message: str, *, path: Path | None, field: str | None
) -> VaultValidationError:
    return VaultValidationError(message, path=path, field=field)


def enforce_metadata_limits(
    value: object,
    *,
    limits: ValidationLimits = DEFAULT_LIMITS,
    path: Path | None = None,
) -> None:
    """Bound parsed YAML complexity, including aliases and recursive graphs."""

    node_count = 0
    active: set[int] = set()

    def visit(item: object, depth: int, field: str) -> None:
        nonlocal node_count
        node_count += 1
        if node_count > limits.max_total_nodes:
            raise _error(
                f"metadata exceeds {limits.max_total_nodes} parsed nodes",
                path=path,
                field=field,
            )
        if depth > limits.max_depth:
            raise _error(
                f"metadata depth exceeds {limits.max_depth}", path=path, field=field
            )
        if isinstance(item, str):
            if len(item) > limits.max_string_length:
                raise _error(
                    f"string exceeds {limits.max_string_length} characters",
                    path=path,
                    field=field,
                )
            return
        if isinstance(item, Mapping):
            if len(item) > limits.max_mapping_items:
                raise _error(
                    f"mapping exceeds {limits.max_mapping_items} items",
                    path=path,
                    field=field,
                )
            identity = id(item)
            if identity in active:
                raise _error("recursive YAML aliases are not allowed", path=path, field=field)
            active.add(identity)
            try:
                for key, child in item.items():
                    if not isinstance(key, str):
                        raise _error("mapping keys must be strings", path=path, field=field)
                    visit(child, depth + 1, f"{field}.{key}" if field else key)
            finally:
                active.remove(identity)
            return
        if isinstance(item, Sequence) and not isinstance(item, (str, bytes, bytearray)):
            if len(item) > limits.max_list_length:
                raise _error(
                    f"list exceeds {limits.max_list_length} items",
                    path=path,
                    field=field,
                )
            identity = id(item)
            if identity in active:
                raise _error("recursive YAML aliases are not allowed", path=path, field=field)
            active.add(identity)
            try:
                for index, child in enumerate(item):
                    visit(child, depth + 1, f"{field}[{index}]")
            finally:
                active.remove(identity)

    visit(value, 0, "front_matter")


def _mapping(
    value: object,
    *,
    required: frozenset[str],
    optional: frozenset[str],
    path: Path | None,
    field: str,
) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise _error("must be a mapping", path=path, field=field)
    keys = set(value)
    if any(not isinstance(key, str) for key in keys):
        raise _error("keys must be strings", path=path, field=field)
    missing = sorted(required - keys)
    if missing:
        raise _error(f"missing required fields: {', '.join(missing)}", path=path, field=field)
    unknown = sorted(keys - required - optional)
    if unknown:
        raise _error(f"unknown fields: {', '.join(unknown)}", path=path, field=field)
    return value


def _schema_version(value: object, *, path: Path | None, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _error("must be an integer", path=path, field=field)
    if value != SUPPORTED_SCHEMA_VERSION:
        raise UnsupportedSchemaVersion(value, path=path, field=field)
    return value


def _text(
    value: object,
    *,
    path: Path | None,
    field: str,
    max_length: int,
    single_line: bool = False,
) -> str:
    if not isinstance(value, str):
        raise _error("must be a string", path=path, field=field)
    if not value.strip():
        raise _error("must not be empty", path=path, field=field)
    if len(value) > max_length:
        raise _error(f"exceeds {max_length} characters", path=path, field=field)
    if "\x00" in value or any(ord(char) < 32 and char not in "\t\n\r" for char in value):
        raise _error("contains control characters", path=path, field=field)
    if single_line and ("\n" in value or "\r" in value):
        raise _error("must be a single line", path=path, field=field)
    return value


def _optional_text(
    value: object,
    *,
    path: Path | None,
    field: str,
    max_length: int,
    single_line: bool = False,
) -> str | None:
    if value is None:
        return None
    return _text(
        value,
        path=path,
        field=field,
        max_length=max_length,
        single_line=single_line,
    )


def _boolean(value: object, *, path: Path | None, field: str) -> bool:
    if not isinstance(value, bool):
        raise _error("must be a boolean", path=path, field=field)
    return value


def _enum(
    value: object, enum_type: type[_E], *, path: Path | None, field: str
) -> _E:
    if isinstance(value, enum_type):
        return value
    if not isinstance(value, str):
        raise _error("must be a string enum value", path=path, field=field)
    try:
        return enum_type(value)
    except ValueError as exc:
        allowed = ", ".join(member.value for member in enum_type)
        raise _error(
            f"unknown value {value!r}; expected one of: {allowed}",
            path=path,
            field=field,
        ) from exc


def validate_scope(value: object, *, path: Path | None = None, field: str = "scope") -> str:
    scope = _text(value, path=path, field=field, max_length=255, single_line=True)
    if not _SCOPE_RE.fullmatch(scope):
        raise _error("malformed hierarchical scope", path=path, field=field)
    return scope


def _opaque_id(value: object, *, path: Path | None, field: str) -> str:
    identifier = _text(value, path=path, field=field, max_length=128, single_line=True)
    if not _OPAQUE_ID_RE.fullmatch(identifier):
        raise _error("malformed opaque identifier", path=path, field=field)
    return identifier


def _token(value: object, *, path: Path | None, field: str) -> str:
    token = _text(value, path=path, field=field, max_length=64, single_line=True)
    if not _TOKEN_RE.fullmatch(token):
        raise _error("malformed token", path=path, field=field)
    return token


def _date(value: object, *, path: Path | None, field: str) -> date | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        raise _error("must be an ISO calendar date, not a timestamp", path=path, field=field)
    if isinstance(value, date):
        return value
    if not isinstance(value, str) or not _DATE_RE.fullmatch(value):
        raise _error("must use YYYY-MM-DD", path=path, field=field)
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise _error("invalid calendar date", path=path, field=field) from exc


def _datetime(value: object, *, path: Path | None, field: str) -> datetime | None:
    if value is None:
        return None
    parsed: datetime
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and _DATETIME_RE.fullmatch(value):
        try:
            parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
        except ValueError as exc:
            raise _error("invalid timestamp", path=path, field=field) from exc
    else:
        raise _error("must be an RFC 3339 timestamp with timezone", path=path, field=field)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise _error("timestamp must include a timezone", path=path, field=field)
    return parsed.astimezone(UTC)


def _string_list(
    value: object,
    *,
    path: Path | None,
    field: str,
    limits: ValidationLimits,
    item_max_length: int = 512,
    allow_empty: bool = True,
) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise _error("must be a list", path=path, field=field)
    if len(value) > limits.max_list_length:
        raise _error(
            f"list exceeds {limits.max_list_length} items", path=path, field=field
        )
    result = tuple(
        _text(
            item,
            path=path,
            field=f"{field}[{index}]",
            max_length=item_max_length,
            single_line=True,
        )
        for index, item in enumerate(value)
    )
    if not allow_empty and not result:
        raise _error("must not be empty", path=path, field=field)
    if len(set(result)) != len(result):
        raise _error("must not contain duplicates", path=path, field=field)
    return result


def claim_from_mapping(
    value: object,
    *,
    page_id: str,
    page_classification: Sensitivity,
    path: Path | None = None,
    field: str = "claim",
    limits: ValidationLimits = DEFAULT_LIMITS,
    canonical: bool = True,
) -> Claim:
    data = _mapping(
        value,
        required=CLAIM_REQUIRED_FIELDS,
        optional=CLAIM_OPTIONAL_FIELDS,
        path=path,
        field=field,
    )
    claim_id = _opaque_id(data["claim_id"], path=path, field=f"{field}.claim_id")
    statement = _text(
        data["statement"],
        path=path,
        field=f"{field}.statement",
        max_length=limits.max_statement_length,
    )
    kind = _enum(data["kind"], ClaimKind, path=path, field=f"{field}.kind")
    confidence = _enum(
        data["confidence"], Confidence, path=path, field=f"{field}.confidence"
    )
    status = _enum(data["status"], ClaimStatus, path=path, field=f"{field}.status")
    if canonical and status is ClaimStatus.CANDIDATE:
        raise _error(
            "candidate claims belong in proposals, not canonical pages",
            path=path,
            field=f"{field}.status",
        )
    sensitivity = _enum(
        data["sensitivity"], Sensitivity, path=path, field=f"{field}.sensitivity"
    )
    if sensitivity.rank < page_classification.rank:
        raise _error(
            "claim sensitivity is less restrictive than its page classification",
            path=path,
            field=f"{field}.sensitivity",
        )

    owner_authored = _boolean(
        data.get("owner_authored", False), path=path, field=f"{field}.owner_authored"
    )
    sources = _string_list(
        data["sources"],
        path=path,
        field=f"{field}.sources",
        limits=limits,
        item_max_length=128,
    )
    sources = tuple(
        _opaque_id(source, path=path, field=f"{field}.sources") for source in sources
    )
    if not sources and not owner_authored:
        raise _error(
            "claims require at least one source unless owner_authored is true",
            path=path,
            field=f"{field}.sources",
        )

    valid_from = _date(data.get("valid_from"), path=path, field=f"{field}.valid_from")
    valid_to = _date(data.get("valid_to"), path=path, field=f"{field}.valid_to")
    if valid_from is not None and valid_to is not None and valid_to < valid_from:
        raise _error("must not precede valid_from", path=path, field=f"{field}.valid_to")

    first_observed = _datetime(
        data.get("first_observed_at"), path=path, field=f"{field}.first_observed_at"
    )
    last_confirmed = _datetime(
        data.get("last_confirmed_at"), path=path, field=f"{field}.last_confirmed_at"
    )
    if (
        first_observed is not None
        and last_confirmed is not None
        and last_confirmed < first_observed
    ):
        raise _error(
            "must not precede first_observed_at",
            path=path,
            field=f"{field}.last_confirmed_at",
        )

    qualifiers = _string_list(
        data.get("qualifiers", []),
        path=path,
        field=f"{field}.qualifiers",
        limits=limits,
        item_max_length=limits.max_statement_length,
    )
    raw_scope_tags = _string_list(
        data.get("scope_tags", []),
        path=path,
        field=f"{field}.scope_tags",
        limits=limits,
        item_max_length=255,
    )
    scope_tags = tuple(
        validate_scope(scope, path=path, field=f"{field}.scope_tags")
        for scope in raw_scope_tags
    )
    for scope in scope_tags:
        if scope != page_id and not scope.startswith(page_id + "."):
            raise _error(
                f"scope {scope!r} escapes page domain {page_id!r}",
                path=path,
                field=f"{field}.scope_tags",
            )

    supersedes = tuple(
        _opaque_id(item, path=path, field=f"{field}.supersedes")
        for item in _string_list(
            data.get("supersedes", []),
            path=path,
            field=f"{field}.supersedes",
            limits=limits,
            item_max_length=128,
        )
    )
    contradicted_by = tuple(
        _opaque_id(item, path=path, field=f"{field}.contradicted_by")
        for item in _string_list(
            data.get("contradicted_by", []),
            path=path,
            field=f"{field}.contradicted_by",
            limits=limits,
            item_max_length=128,
        )
    )
    if claim_id in supersedes or claim_id in contradicted_by:
        raise _error("a claim cannot reference itself", path=path, field=field)

    reviewed_by_raw = data.get("reviewed_by")
    reviewed_by = (
        _opaque_id(reviewed_by_raw, path=path, field=f"{field}.reviewed_by")
        if reviewed_by_raw is not None
        else None
    )
    reviewed_at = _datetime(
        data.get("reviewed_at"), path=path, field=f"{field}.reviewed_at"
    )
    if (reviewed_by is None) != (reviewed_at is None):
        raise _error(
            "reviewed_by and reviewed_at must be provided together", path=path, field=field
        )

    return Claim(
        claim_id=claim_id,
        statement=statement,
        kind=kind,
        confidence=confidence,
        status=status,
        sensitivity=sensitivity,
        sources=sources,
        valid_from=valid_from,
        valid_to=valid_to,
        first_observed_at=first_observed,
        last_confirmed_at=last_confirmed,
        qualifiers=qualifiers,
        scope_tags=scope_tags,
        supersedes=supersedes,
        contradicted_by=contradicted_by,
        reviewed_by=reviewed_by,
        reviewed_at=reviewed_at,
        do_not_personalize=_boolean(
            data.get("do_not_personalize", False),
            path=path,
            field=f"{field}.do_not_personalize",
        ),
        owner_authored=owner_authored,
    )


def page_from_mapping(
    value: object,
    *,
    body: str,
    path: Path | None,
    revision: str,
    limits: ValidationLimits = DEFAULT_LIMITS,
) -> VaultPage:
    data = _mapping(
        value,
        required=PAGE_REQUIRED_FIELDS,
        optional=PAGE_OPTIONAL_FIELDS,
        path=path,
        field="front_matter",
    )
    schema_version = _schema_version(
        data["schema_version"], path=path, field="schema_version"
    )
    page_id = validate_scope(data["page_id"], path=path, field="page_id")
    title = _text(data["title"], path=path, field="title", max_length=512, single_line=True)
    classification = _enum(
        data["classification"], Sensitivity, path=path, field="classification"
    )
    claims_raw = data["claims"]
    if not isinstance(claims_raw, (list, tuple)):
        raise _error("must be a list", path=path, field="claims")
    if len(claims_raw) > limits.max_list_length:
        raise _error(
            f"list exceeds {limits.max_list_length} items", path=path, field="claims"
        )
    claims = tuple(
        claim_from_mapping(
            claim,
            page_id=page_id,
            page_classification=classification,
            path=path,
            field=f"claims[{index}]",
            limits=limits,
        )
        for index, claim in enumerate(claims_raw)
    )
    seen_claims: set[str] = set()
    for claim in claims:
        if claim.claim_id in seen_claims:
            raise DuplicateIdentifierError(
                "claim", claim.claim_id, first_path=path, second_path=path
            )
        seen_claims.add(claim.claim_id)

    tags = _string_list(
        data.get("tags", []), path=path, field="tags", limits=limits, item_max_length=128
    )
    aliases = _string_list(
        data.get("aliases", []),
        path=path,
        field="aliases",
        limits=limits,
        item_max_length=512,
    )
    related_pages = tuple(
        validate_scope(item, path=path, field="related_pages")
        for item in _string_list(
            data.get("related_pages", []),
            path=path,
            field="related_pages",
            limits=limits,
            item_max_length=255,
        )
    )
    created_at = _datetime(data.get("created_at"), path=path, field="created_at")
    updated_at = _datetime(data.get("updated_at"), path=path, field="updated_at")
    if created_at is not None and updated_at is not None and updated_at < created_at:
        raise _error("must not precede created_at", path=path, field="updated_at")
    if not isinstance(body, str):
        raise _error("Markdown body must be text", path=path, field="body")

    return VaultPage(
        schema_version=schema_version,
        page_id=page_id,
        title=title,
        classification=classification,
        claims=claims,
        tags=tags,
        aliases=aliases,
        summary=_optional_text(
            data.get("summary"), path=path, field="summary", max_length=limits.max_string_length
        ),
        created_at=created_at,
        updated_at=updated_at,
        related_pages=related_pages,
        owner_notes=_optional_text(
            data.get("owner_notes"),
            path=path,
            field="owner_notes",
            max_length=limits.max_string_length,
        ),
        body=body,
        path=path,
        revision=revision,
    )


def source_from_mapping(
    value: object,
    *,
    catalog_schema_version: int,
    path: Path | None,
    field: str,
) -> SourceRecord:
    data = _mapping(
        value,
        required=SOURCE_REQUIRED_FIELDS,
        optional=SOURCE_OPTIONAL_FIELDS,
        path=path,
        field=field,
    )
    schema_version = _schema_version(
        data.get("schema_version", catalog_schema_version),
        path=path,
        field=f"{field}.schema_version",
    )
    if schema_version != catalog_schema_version:
        raise _error(
            "record schema differs from its catalog", path=path, field=f"{field}.schema_version"
        )
    source_id = _opaque_id(data["source_id"], path=path, field=f"{field}.source_id")
    source_type = _token(data["source_type"], path=path, field=f"{field}.source_type")
    observed_at = _datetime(
        data["observed_at"], path=path, field=f"{field}.observed_at"
    )
    assert observed_at is not None
    location = _text(
        data["location"],
        path=path,
        field=f"{field}.location",
        max_length=2_048,
        single_line=True,
    )
    digest = _text(
        data["content_digest"],
        path=path,
        field=f"{field}.content_digest",
        max_length=136,
        single_line=True,
    )
    if not _DIGEST_RE.fullmatch(digest):
        raise _error(
            "must be a sha256: digest token", path=path, field=f"{field}.content_digest"
        )
    return SourceRecord(
        schema_version=schema_version,
        source_id=source_id,
        source_type=source_type,
        observed_at=observed_at,
        location=location,
        content_digest=digest,
        retention=_token(data["retention"], path=path, field=f"{field}.retention"),
        notes=_optional_text(
            data.get("notes"), path=path, field=f"{field}.notes", max_length=4_096
        ),
        sensitivity=_enum(
            data.get("sensitivity", Sensitivity.GENERAL.value),
            Sensitivity,
            path=path,
            field=f"{field}.sensitivity",
        ),
        path=path,
    )


def source_catalog_from_mapping(
    value: object,
    *,
    path: Path | None,
    limits: ValidationLimits = DEFAULT_LIMITS,
) -> tuple[SourceRecord, ...]:
    data = _mapping(
        value,
        required=frozenset({"schema_version", "sources"}),
        optional=frozenset(),
        path=path,
        field="source_catalog",
    )
    schema_version = _schema_version(
        data["schema_version"], path=path, field="schema_version"
    )
    raw_sources = data["sources"]
    if not isinstance(raw_sources, (list, tuple)):
        raise _error("must be a list", path=path, field="sources")
    if len(raw_sources) > limits.max_list_length:
        raise _error(
            f"list exceeds {limits.max_list_length} items", path=path, field="sources"
        )
    records = tuple(
        source_from_mapping(
            item,
            catalog_schema_version=schema_version,
            path=path,
            field=f"sources[{index}]",
        )
        for index, item in enumerate(raw_sources)
    )
    seen: set[str] = set()
    for source in records:
        if source.source_id in seen:
            raise DuplicateIdentifierError(
                "source", source.source_id, first_path=path, second_path=path
            )
        seen.add(source.source_id)
    return records


def _enum_value(value: object) -> object:
    return value.value if isinstance(value, Enum) else value


def _iso_datetime(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return value.isoformat()
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def claim_to_mapping(claim: Claim, *, include_defaults: bool = True) -> dict[str, object]:
    """Convert a claim to primitive schema values in canonical field order."""

    result: dict[str, object] = {
        "claim_id": claim.claim_id,
        "statement": claim.statement,
        "kind": _enum_value(claim.kind),
        "confidence": _enum_value(claim.confidence),
        "status": _enum_value(claim.status),
        "sensitivity": _enum_value(claim.sensitivity),
        "sources": list(claim.sources),
    }
    optional: tuple[tuple[str, object, object], ...] = (
        (
            "valid_from",
            claim.valid_from.isoformat()
            if isinstance(claim.valid_from, date)
            else claim.valid_from,
            None,
        ),
        (
            "valid_to",
            claim.valid_to.isoformat()
            if isinstance(claim.valid_to, date)
            else claim.valid_to,
            None,
        ),
        ("first_observed_at", _iso_datetime(claim.first_observed_at), None),
        ("last_confirmed_at", _iso_datetime(claim.last_confirmed_at), None),
        ("qualifiers", list(claim.qualifiers), []),
        ("scope_tags", list(claim.scope_tags), []),
        ("supersedes", list(claim.supersedes), []),
        ("contradicted_by", list(claim.contradicted_by), []),
        ("reviewed_by", claim.reviewed_by, None),
        ("reviewed_at", _iso_datetime(claim.reviewed_at), None),
        ("do_not_personalize", claim.do_not_personalize, False),
        ("owner_authored", claim.owner_authored, False),
    )
    for name, value, default in optional:
        if include_defaults or value != default:
            result[name] = value
    return result


def page_to_mapping(page: VaultPage, *, include_defaults: bool = True) -> dict[str, object]:
    """Convert a page to primitive front-matter values in canonical order."""

    result: dict[str, object] = {
        "schema_version": page.schema_version,
        "page_id": page.page_id,
        "title": page.title,
        "classification": _enum_value(page.classification),
        "claims": [
            claim_to_mapping(claim, include_defaults=include_defaults)
            for claim in page.claims
        ],
    }
    optional: tuple[tuple[str, object, object], ...] = (
        ("tags", list(page.tags), []),
        ("aliases", list(page.aliases), []),
        ("summary", page.summary, None),
        ("created_at", _iso_datetime(page.created_at), None),
        ("updated_at", _iso_datetime(page.updated_at), None),
        ("related_pages", list(page.related_pages), []),
        ("owner_notes", page.owner_notes, None),
    )
    for name, value, default in optional:
        if include_defaults or value != default:
            result[name] = value
    return result


def validate_claim(
    claim: Claim,
    *,
    page_id: str,
    page_classification: Sensitivity,
    limits: ValidationLimits = DEFAULT_LIMITS,
    canonical: bool = True,
) -> None:
    claim_from_mapping(
        claim_to_mapping(claim),
        page_id=validate_scope(page_id, field="page_id"),
        page_classification=_enum(
            page_classification, Sensitivity, path=None, field="classification"
        ),
        limits=limits,
        canonical=canonical,
    )


def validate_page(
    page: VaultPage, *, limits: ValidationLimits = DEFAULT_LIMITS
) -> None:
    page_from_mapping(
        page_to_mapping(page),
        body=page.body,
        path=page.path,
        revision=page.revision,
        limits=limits,
    )


def validate_vault(
    root: str | Path, *, limits: ValidationLimits = DEFAULT_LIMITS
) -> VaultSnapshot:
    """Parse and cross-validate every canonical page and source catalog."""

    # Local imports avoid a parser/validator import cycle while keeping this
    # aggregate API convenient for index builders and diagnostics.
    from personal_canon.vault.parser import parse_page, parse_source_file
    from personal_canon.vault.traversal import (
        canonical_vault_root,
        iter_source_files,
        iter_vault_pages,
    )

    resolved_root = canonical_vault_root(root)
    page_paths = sorted(iter_vault_pages(resolved_root), key=lambda item: str(item).casefold())
    source_paths = sorted(iter_source_files(resolved_root), key=lambda item: str(item).casefold())
    pages = tuple(
        parse_page(path, vault_root=resolved_root, limits=limits) for path in page_paths
    )
    sources = tuple(
        source
        for path in source_paths
        for source in parse_source_file(path, vault_root=resolved_root, limits=limits)
    )

    page_ids: dict[str, Path | None] = {}
    claim_ids: dict[str, Path | None] = {}
    source_ids: dict[str, SourceRecord] = {}
    for page in pages:
        if page.page_id in page_ids:
            raise DuplicateIdentifierError(
                "page",
                page.page_id,
                first_path=page_ids[page.page_id],
                second_path=page.path,
            )
        page_ids[page.page_id] = page.path
        for claim in page.claims:
            if claim.claim_id in claim_ids:
                raise DuplicateIdentifierError(
                    "claim",
                    claim.claim_id,
                    first_path=claim_ids[claim.claim_id],
                    second_path=page.path,
                )
            claim_ids[claim.claim_id] = page.path
    for source in sources:
        if source.source_id in source_ids:
            raise DuplicateIdentifierError(
                "source",
                source.source_id,
                first_path=source_ids[source.source_id].path,
                second_path=source.path,
            )
        source_ids[source.source_id] = source

    for page in pages:
        for claim in page.claims:
            for source_id in claim.sources:
                referenced_source = source_ids.get(source_id)
                if referenced_source is None:
                    raise _error(
                        f"unknown source reference {source_id!r}",
                        path=page.path,
                        field=f"claim {claim.claim_id}.sources",
                    )
                if claim.sensitivity.rank < referenced_source.sensitivity.rank:
                    raise _error(
                        f"claim is less restrictive than source {source_id!r}",
                        path=page.path,
                        field=f"claim {claim.claim_id}.sensitivity",
                    )
            for relation_name, references in (
                ("supersedes", claim.supersedes),
                ("contradicted_by", claim.contradicted_by),
            ):
                for referenced_claim in references:
                    if referenced_claim not in claim_ids:
                        raise _error(
                            f"unknown claim reference {referenced_claim!r}",
                            path=page.path,
                            field=f"claim {claim.claim_id}.{relation_name}",
                        )

    return VaultSnapshot(root=resolved_root, pages=pages, sources=sources)


__all__ = [
    "CLAIM_OPTIONAL_FIELDS",
    "CLAIM_REQUIRED_FIELDS",
    "DEFAULT_LIMITS",
    "PAGE_OPTIONAL_FIELDS",
    "PAGE_REQUIRED_FIELDS",
    "SOURCE_OPTIONAL_FIELDS",
    "SOURCE_REQUIRED_FIELDS",
    "ValidationLimits",
    "claim_from_mapping",
    "claim_to_mapping",
    "enforce_metadata_limits",
    "page_from_mapping",
    "page_to_mapping",
    "source_catalog_from_mapping",
    "source_from_mapping",
    "validate_claim",
    "validate_page",
    "validate_scope",
    "validate_vault",
]
