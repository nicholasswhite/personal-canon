"""Authoritative project policy models and deterministic evaluation."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

PolicyAction = Literal["read", "proposal"]
RuleKind = Literal["allow", "deny", "proposal"]

SENSITIVITIES = ("general", "contextual", "sensitive", "sealed", "prohibited")
_SENSITIVITY_SET = frozenset(SENSITIVITIES)
_GRANTABLE_SENSITIVITIES = SENSITIVITIES[:3]
_SCOPE_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$"
)


class PolicyError(ValueError):
    """Base error for invalid policy data."""


class PolicyConflictError(PolicyError):
    """Raised when an optimistic revision check fails."""


@dataclass(frozen=True, slots=True)
class Policy:
    """One immutable authoritative policy revision."""

    policy_id: str
    project_id: str
    revision: int
    purpose: str
    allow_scopes: tuple[str, ...]
    deny_scopes: tuple[str, ...]
    proposal_scopes: tuple[str, ...]
    allowed_sensitivities: tuple[str, ...]
    maximum_results: int
    include_provenance: bool
    expires_at: str | None
    enabled: bool
    created_at: str
    created_by: str

    @property
    def sensitivity_ceiling(self) -> str | None:
        """Highest readable sensitivity, for ordinal index filtering."""

        return self.allowed_sensitivities[-1] if self.allowed_sensitivities else None


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Fail-closed policy evaluation result."""

    allowed: bool
    reason_code: str
    project_id: str
    scope: str
    action: str
    policy_id: str | None = None
    policy_revision: int | None = None
    matched_allow_scopes: tuple[str, ...] = ()
    matched_deny_scopes: tuple[str, ...] = ()
    effective_maximum_results: int = 0
    include_provenance: bool = False
    sensitivity_ceiling: str | None = None


def validate_scope(scope: str) -> str:
    """Validate and return a canonical hierarchical scope."""

    if not isinstance(scope, str) or not _SCOPE_RE.fullmatch(scope):
        raise PolicyError(f"malformed scope: {scope!r}")
    return scope


def normalize_scopes(scopes: Iterable[str]) -> tuple[str, ...]:
    """Validate, de-duplicate, and deterministically order scopes."""

    try:
        canonical = {validate_scope(scope) for scope in scopes}
    except TypeError as exc:
        raise PolicyError("scopes must be an iterable of strings") from exc
    return tuple(sorted(canonical))


def normalize_sensitivities(values: Iterable[str]) -> tuple[str, ...]:
    """Normalize sensitivity grants to one cumulative ceiling.

    Index filtering is ordinal, so a sparse set such as ``general,sensitive``
    must not have ambiguous semantics.  The highest requested grant expands to
    the complete prefix through that level.  ``sealed`` requires an interactive
    approval mechanism and ``prohibited`` is never readable; both are
    ungrantable in the MVP.
    """

    try:
        selected = set(values)
    except TypeError as exc:
        raise PolicyError("allowed sensitivities must be an iterable") from exc
    unknown = selected - _SENSITIVITY_SET
    if unknown:
        raise PolicyError(f"unknown sensitivities: {sorted(unknown)!r}")
    forbidden = selected & {"sealed", "prohibited"}
    if forbidden:
        raise PolicyError(
            f"sensitivities are not grantable in the MVP: {sorted(forbidden)!r}"
        )
    if not selected:
        return ()
    ceiling_index = max(_GRANTABLE_SENSITIVITIES.index(value) for value in selected)
    return _GRANTABLE_SENSITIVITIES[: ceiling_index + 1]


def scope_matches(rule_scope: str, requested_scope: str) -> bool:
    """Return whether an exact or parent rule covers a requested scope."""

    return requested_scope == rule_scope or requested_scope.startswith(rule_scope + ".")


def canonical_utc_timestamp(value: str | datetime) -> str:
    """Validate a timezone-aware timestamp and serialize it in UTC."""

    if isinstance(value, str):
        candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError as exc:
            raise PolicyError("timestamp must be ISO 8601") from exc
    elif isinstance(value, datetime):
        parsed = value
    else:
        raise PolicyError("timestamp must be a string or datetime")
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise PolicyError("timestamp must include a timezone")
    return parsed.astimezone(UTC).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def utc_now() -> str:
    return canonical_utc_timestamp(datetime.now(UTC))


def policy_from_connection(
    connection: sqlite3.Connection, project_id: str
) -> Policy | None:
    """Load the latest immutable policy revision for a project."""

    row = connection.execute(
        """
        SELECT h.policy_id, h.project_id, r.revision, r.purpose, r.maximum_results,
               r.include_provenance, r.expires_at, r.enabled, r.created_at,
               r.created_by
          FROM policy_heads AS h
          JOIN policy_revisions AS r ON r.policy_id = h.policy_id
         WHERE h.project_id = ?
         ORDER BY r.revision DESC
         LIMIT 1
        """,
        (project_id,),
    ).fetchone()
    if row is None:
        return None
    rule_rows = connection.execute(
        """
        SELECT rule_kind, scope
          FROM policy_rules
         WHERE policy_id = ? AND revision = ?
         ORDER BY rule_kind, scope
        """,
        (row["policy_id"], row["revision"]),
    ).fetchall()
    rules: dict[str, list[str]] = {"allow": [], "deny": [], "proposal": []}
    for rule in rule_rows:
        rules[rule["rule_kind"]].append(rule["scope"])
    sensitivity_rows = connection.execute(
        """
        SELECT sensitivity
          FROM policy_sensitivities
         WHERE policy_id = ? AND revision = ?
        """,
        (row["policy_id"], row["revision"]),
    ).fetchall()
    sensitivities = tuple(
        value
        for value in SENSITIVITIES
        if any(item["sensitivity"] == value for item in sensitivity_rows)
    )
    return Policy(
        policy_id=row["policy_id"],
        project_id=row["project_id"],
        revision=row["revision"],
        purpose=row["purpose"],
        allow_scopes=tuple(rules["allow"]),
        deny_scopes=tuple(rules["deny"]),
        proposal_scopes=tuple(rules["proposal"]),
        allowed_sensitivities=sensitivities,
        maximum_results=row["maximum_results"],
        include_provenance=bool(row["include_provenance"]),
        expires_at=row["expires_at"],
        enabled=bool(row["enabled"]),
        created_at=row["created_at"],
        created_by=row["created_by"],
    )


def evaluate_policy(
    connection: sqlite3.Connection,
    *,
    project_id: str,
    scope: str,
    action: str = "read",
    sensitivity: str = "general",
    requested_results: int | None = None,
    now: str | datetime | None = None,
) -> PolicyDecision:
    """Evaluate current policy, returning denials for malformed input.

    Deny rules are checked before action-specific grants.  This evaluator never
    trusts a client-side descriptor and reads only the current server-side
    policy revision.
    """

    project = connection.execute(
        "SELECT revoked_at FROM projects WHERE project_id = ?", (project_id,)
    ).fetchone()
    if project is None:
        return PolicyDecision(False, "unregistered_project", project_id, scope, action)
    if project["revoked_at"] is not None:
        return PolicyDecision(False, "project_revoked", project_id, scope, action)

    try:
        validate_scope(scope)
    except PolicyError:
        return PolicyDecision(False, "malformed_scope", project_id, scope, action)
    if action not in ("read", "proposal"):
        return PolicyDecision(False, "malformed_action", project_id, scope, action)
    if sensitivity not in _SENSITIVITY_SET:
        return PolicyDecision(False, "unknown_sensitivity", project_id, scope, action)
    if requested_results is not None and (
        not isinstance(requested_results, int)
        or isinstance(requested_results, bool)
        or requested_results < 1
    ):
        return PolicyDecision(
            False, "invalid_result_limit", project_id, scope, action
        )

    policy = policy_from_connection(connection, project_id)
    if policy is None:
        return PolicyDecision(False, "no_policy", project_id, scope, action)
    def current_decision(
        allowed: bool,
        reason_code: str,
        *,
        matched_allow_scopes: tuple[str, ...] = (),
        matched_deny_scopes: tuple[str, ...] = (),
        effective_maximum_results: int = 0,
    ) -> PolicyDecision:
        return PolicyDecision(
            allowed=allowed,
            reason_code=reason_code,
            project_id=project_id,
            scope=scope,
            action=action,
            policy_id=policy.policy_id,
            policy_revision=policy.revision,
            matched_allow_scopes=matched_allow_scopes,
            matched_deny_scopes=matched_deny_scopes,
            effective_maximum_results=effective_maximum_results,
            include_provenance=policy.include_provenance,
            sensitivity_ceiling=policy.sensitivity_ceiling,
        )

    if not policy.enabled:
        return current_decision(False, "policy_disabled")

    effective_now = canonical_utc_timestamp(now or datetime.now(UTC))
    if policy.expires_at is not None and effective_now >= policy.expires_at:
        return current_decision(False, "policy_expired")

    matching_denies = tuple(
        rule for rule in policy.deny_scopes if scope_matches(rule, scope)
    )
    if matching_denies:
        return current_decision(
            False, "explicit_deny", matched_deny_scopes=matching_denies
        )

    grant_scopes = policy.allow_scopes if action == "read" else policy.proposal_scopes
    matching_allows = tuple(rule for rule in grant_scopes if scope_matches(rule, scope))
    if not matching_allows:
        reason = "no_matching_allow" if action == "read" else "no_proposal_grant"
        return current_decision(False, reason)

    if action == "read" and (
        sensitivity in ("sealed", "prohibited")
        or sensitivity not in policy.allowed_sensitivities
    ):
        return current_decision(
            False,
            "sensitivity_not_allowed",
            matched_allow_scopes=matching_allows,
        )

    effective_limit = policy.maximum_results
    if requested_results is not None:
        effective_limit = min(requested_results, effective_limit)
    return current_decision(
        True,
        "allowed",
        matched_allow_scopes=matching_allows,
        effective_maximum_results=effective_limit,
    )


__all__ = [
    "SENSITIVITIES",
    "Policy",
    "PolicyAction",
    "PolicyConflictError",
    "PolicyDecision",
    "PolicyError",
    "RuleKind",
    "canonical_utc_timestamp",
    "evaluate_policy",
    "normalize_scopes",
    "normalize_sensitivities",
    "policy_from_connection",
    "scope_matches",
    "utc_now",
    "validate_scope",
]
