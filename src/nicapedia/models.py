"""Typed canonical models shared by the vault and downstream subsystems."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime
from enum import StrEnum
from pathlib import Path

SUPPORTED_SCHEMA_VERSION = 1


class ClaimKind(StrEnum):
    EXPLICIT_FACT = "explicit_fact"
    EXPLICIT_PREFERENCE = "explicit_preference"
    HISTORICAL_FACT = "historical_fact"
    CURRENT_STATE = "current_state"
    INFERENCE = "inference"
    TENTATIVE_OBSERVATION = "tentative_observation"
    NONLITERAL_OR_HUMOR = "nonliteral_or_humor"
    CORRECTION = "correction"


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CONFIRMED = "confirmed"


class ClaimStatus(StrEnum):
    CURRENT = "current"
    HISTORICAL = "historical"
    SUPERSEDED = "superseded"
    DISPUTED = "disputed"
    RETRACTED = "retracted"
    CANDIDATE = "candidate"


class Sensitivity(StrEnum):
    GENERAL = "general"
    CONTEXTUAL = "contextual"
    SENSITIVE = "sensitive"
    SEALED = "sealed"
    PROHIBITED = "prohibited"

    @property
    def rank(self) -> int:
        """Return the privacy ordering used for page-floor validation."""

        return _SENSITIVITY_RANK[self]


_SENSITIVITY_RANK = {
    Sensitivity.GENERAL: 0,
    Sensitivity.CONTEXTUAL: 1,
    Sensitivity.SENSITIVE: 2,
    Sensitivity.SEALED: 3,
    Sensitivity.PROHIBITED: 4,
}


@dataclass(frozen=True, slots=True)
class Claim:
    claim_id: str
    statement: str
    kind: ClaimKind
    confidence: Confidence
    status: ClaimStatus
    sensitivity: Sensitivity
    sources: tuple[str, ...]
    valid_from: date | None = None
    valid_to: date | None = None
    first_observed_at: datetime | None = None
    last_confirmed_at: datetime | None = None
    qualifiers: tuple[str, ...] = field(default_factory=tuple)
    scope_tags: tuple[str, ...] = field(default_factory=tuple)
    supersedes: tuple[str, ...] = field(default_factory=tuple)
    contradicted_by: tuple[str, ...] = field(default_factory=tuple)
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    do_not_personalize: bool = False
    owner_authored: bool = False


@dataclass(frozen=True, slots=True)
class VaultPage:
    schema_version: int
    page_id: str
    title: str
    classification: Sensitivity
    claims: tuple[Claim, ...]
    tags: tuple[str, ...] = field(default_factory=tuple)
    aliases: tuple[str, ...] = field(default_factory=tuple)
    summary: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    related_pages: tuple[str, ...] = field(default_factory=tuple)
    owner_notes: str | None = None
    body: str = ""
    path: Path | None = field(default=None, compare=False)
    revision: str = field(default="", compare=False)

    @property
    def claim_ids(self) -> tuple[str, ...]:
        return tuple(claim.claim_id for claim in self.claims)


@dataclass(frozen=True, slots=True)
class SourceRecord:
    schema_version: int
    source_id: str
    source_type: str
    observed_at: datetime
    location: str
    content_digest: str
    retention: str
    notes: str | None = None
    sensitivity: Sensitivity = Sensitivity.GENERAL
    path: Path | None = field(default=None, compare=False)


@dataclass(frozen=True, slots=True)
class VaultSnapshot:
    root: Path
    pages: tuple[VaultPage, ...]
    sources: tuple[SourceRecord, ...]

    @property
    def claims(self) -> tuple[Claim, ...]:
        return tuple(claim for page in self.pages for claim in page.claims)


# Small compatibility aliases keep downstream imports readable without creating
# parallel model classes.
Page = VaultPage
Source = SourceRecord
Classification = Sensitivity


__all__ = [
    "SUPPORTED_SCHEMA_VERSION",
    "Claim",
    "ClaimKind",
    "ClaimStatus",
    "Classification",
    "Confidence",
    "Page",
    "Sensitivity",
    "Source",
    "SourceRecord",
    "VaultPage",
    "VaultSnapshot",
]
