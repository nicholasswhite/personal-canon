"""Append-only, data-minimized control-plane audit events."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass

from .policy import utc_now

_LABEL_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,160}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class AuditError(ValueError):
    """Raised when an audit event would violate minimization constraints."""


@dataclass(frozen=True, slots=True)
class AuditEvent:
    event_id: str
    timestamp_utc: str
    event_type: str
    project_id: str | None
    actor_type: str
    decision: str
    requested_scopes: tuple[str, ...]
    matched_scopes: tuple[str, ...]
    result_claim_ids: tuple[str, ...]
    result_count: int | None
    proposal_id: str | None
    policy_revision: int | None
    latency_ms: int | None
    reason_code: str | None
    query_digest: str | None


def digest_query(query: str) -> str:
    """Create an optional query fingerprint without retaining query text."""

    if not isinstance(query, str):
        raise AuditError("query must be text")
    return "sha256:" + hashlib.sha256(query.encode("utf-8")).hexdigest()


def _labels(values: Iterable[str], *, field: str) -> tuple[str, ...]:
    try:
        result = tuple(values)
    except TypeError as exc:
        raise AuditError(f"{field} must be an iterable") from exc
    if len(result) > 128:
        raise AuditError(f"{field} exceeds the audit cardinality limit")
    for value in result:
        if not isinstance(value, str) or not _SAFE_ID_RE.fullmatch(value):
            raise AuditError(f"{field} contains a non-identifier value")
    return tuple(sorted(set(result)))


def append_audit_event(
    connection: sqlite3.Connection,
    *,
    event_type: str,
    actor_type: str,
    decision: str,
    project_id: str | None = None,
    requested_scopes: Iterable[str] = (),
    matched_scopes: Iterable[str] = (),
    result_claim_ids: Iterable[str] = (),
    result_count: int | None = None,
    proposal_id: str | None = None,
    policy_revision: int | None = None,
    latency_ms: int | None = None,
    reason_code: str | None = None,
    query_digest: str | None = None,
    timestamp_utc: str | None = None,
) -> AuditEvent:
    """Append a minimized event.

    There is deliberately no free-form message or metadata parameter.  Full
    query text, result text, proposal bodies, and credentials therefore cannot
    enter the audit store through this API.
    """

    for field, label_value in (
        ("event_type", event_type),
        ("actor_type", actor_type),
        ("decision", decision),
    ):
        if not isinstance(label_value, str) or not _LABEL_RE.fullmatch(label_value):
            raise AuditError(f"invalid {field}")
    if reason_code is not None and not _LABEL_RE.fullmatch(reason_code):
        raise AuditError("invalid reason_code")
    for field, identifier in (("project_id", project_id), ("proposal_id", proposal_id)):
        if identifier is not None and not _SAFE_ID_RE.fullmatch(identifier):
            raise AuditError(f"invalid {field}")
    for field, numeric_value in (
        ("result_count", result_count),
        ("policy_revision", policy_revision),
        ("latency_ms", latency_ms),
    ):
        if numeric_value is not None and (
            not isinstance(numeric_value, int)
            or isinstance(numeric_value, bool)
            or numeric_value < 0
        ):
            raise AuditError(f"invalid {field}")
    if query_digest is not None and not _DIGEST_RE.fullmatch(query_digest):
        raise AuditError("query_digest must be a SHA-256 fingerprint")

    scopes = _labels(requested_scopes, field="requested_scopes")
    matched = _labels(matched_scopes, field="matched_scopes")
    claim_ids = _labels(result_claim_ids, field="result_claim_ids")
    event = AuditEvent(
        event_id="aud_" + secrets.token_urlsafe(18),
        timestamp_utc=timestamp_utc or utc_now(),
        event_type=event_type,
        project_id=project_id,
        actor_type=actor_type,
        decision=decision,
        requested_scopes=scopes,
        matched_scopes=matched,
        result_claim_ids=claim_ids,
        result_count=result_count,
        proposal_id=proposal_id,
        policy_revision=policy_revision,
        latency_ms=latency_ms,
        reason_code=reason_code,
        query_digest=query_digest,
    )
    connection.execute(
        """
        INSERT INTO audit_events (
            event_id, timestamp_utc, event_type, project_id, actor_type,
            decision, requested_scopes_json, matched_scopes_json,
            result_claim_ids_json, result_count, proposal_id, policy_revision,
            latency_ms, reason_code, query_digest
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event.event_id,
            event.timestamp_utc,
            event.event_type,
            event.project_id,
            event.actor_type,
            event.decision,
            json.dumps(event.requested_scopes, separators=(",", ":")),
            json.dumps(event.matched_scopes, separators=(",", ":")),
            json.dumps(event.result_claim_ids, separators=(",", ":")),
            event.result_count,
            event.proposal_id,
            event.policy_revision,
            event.latency_ms,
            event.reason_code,
            event.query_digest,
        ),
    )
    return event


def audit_event_from_row(row: sqlite3.Row) -> AuditEvent:
    return AuditEvent(
        event_id=row["event_id"],
        timestamp_utc=row["timestamp_utc"],
        event_type=row["event_type"],
        project_id=row["project_id"],
        actor_type=row["actor_type"],
        decision=row["decision"],
        requested_scopes=tuple(json.loads(row["requested_scopes_json"])),
        matched_scopes=tuple(json.loads(row["matched_scopes_json"])),
        result_claim_ids=tuple(json.loads(row["result_claim_ids_json"])),
        result_count=row["result_count"],
        proposal_id=row["proposal_id"],
        policy_revision=row["policy_revision"],
        latency_ms=row["latency_ms"],
        reason_code=row["reason_code"],
        query_digest=row["query_digest"],
    )


__all__ = [
    "AuditError",
    "AuditEvent",
    "append_audit_event",
    "audit_event_from_row",
    "digest_query",
]
