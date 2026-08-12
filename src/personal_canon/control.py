"""SQLite control plane for Personal Canon.

This database is intentionally separate from the disposable search index.  It
contains authoritative project bindings and policies plus proposals and audit
history that must be backed up rather than rebuilt from the vault.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .audit import AuditEvent, append_audit_event, audit_event_from_row
from .policy import (
    Policy,
    PolicyConflictError,
    PolicyDecision,
    PolicyError,
    canonical_utc_timestamp,
    normalize_scopes,
    normalize_sensitivities,
    policy_from_connection,
    utc_now,
    validate_scope,
)
from .policy import (
    evaluate_policy as evaluate_policy_from_connection,
)
from .projects import (
    Project,
    ProjectError,
    ProjectNotFoundError,
    ProjectRegistration,
    ProjectRevokedError,
    hash_gateway_token,
    new_gateway_token,
    new_project_id,
    normalize_project_root,
    project_from_row,
    validate_project_id,
)

SCHEMA_VERSION = 1
APPLICATION_ID = 0x5043414E  # ASCII "PCAN"

_OPAQUE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,200}$")
_OPERATIONS = frozenset(("add_claim", "amend_claim", "change_status", "add_qualifier"))
_CONFIDENCES = frozenset(("low", "medium", "high", "confirmed"))
_REVIEW_STATUSES = frozenset(("deferred", "accepted", "rejected"))
_TERMINAL_STATUSES = frozenset(("accepted", "rejected"))


class ControlPlaneError(RuntimeError):
    """Base control-plane storage error."""


class SchemaVersionError(ControlPlaneError):
    """Raised when a control database schema is incompatible."""


class ProposalError(ControlPlaneError):
    """Base proposal storage/state error."""


class ProposalNotFoundError(ProposalError):
    """Raised when a proposal does not exist."""


class ProposalAuthorizationError(ProposalError):
    """Raised after a denied proposal attempt has been audited."""

    def __init__(self, decision: PolicyDecision):
        super().__init__("project is not authorized to submit this proposal")
        self.decision = decision


class ProposalStateError(ProposalError):
    """Raised for an invalid or raced review transition."""


@dataclass(frozen=True, slots=True)
class ProposalReview:
    review_id: str
    proposal_id: str
    status: str
    reviewed_at: str
    reviewed_by: str
    note: str | None
    metadata: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class Proposal:
    proposal_id: str
    submitted_at: str
    submitted_by_project: str
    operation: str
    page_id: str
    base_revision: str
    candidate: Mapping[str, Any]
    basis: str
    confidence: str
    source_refs: tuple[str, ...]
    status: str
    latest_review: ProposalReview | None


_SCHEMA_SQL = """
CREATE TABLE control_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE projects (
    project_id TEXT PRIMARY KEY,
    canonical_root TEXT NOT NULL UNIQUE,
    display_name TEXT,
    purpose TEXT NOT NULL,
    gateway_token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    revoked_by TEXT,
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1)
) STRICT;

CREATE TABLE policy_heads (
    policy_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL UNIQUE REFERENCES projects(project_id)
) STRICT;

CREATE TABLE policy_revisions (
    policy_id TEXT NOT NULL REFERENCES policy_heads(policy_id),
    revision INTEGER NOT NULL CHECK (revision >= 1),
    purpose TEXT NOT NULL,
    maximum_results INTEGER NOT NULL CHECK (maximum_results BETWEEN 1 AND 100),
    include_provenance INTEGER NOT NULL CHECK (include_provenance IN (0, 1)),
    expires_at TEXT,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL,
    PRIMARY KEY (policy_id, revision)
) STRICT;

CREATE TABLE policy_rules (
    policy_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    rule_kind TEXT NOT NULL CHECK (rule_kind IN ('allow', 'deny', 'proposal')),
    scope TEXT NOT NULL,
    PRIMARY KEY (policy_id, revision, rule_kind, scope),
    FOREIGN KEY (policy_id, revision)
        REFERENCES policy_revisions(policy_id, revision)
) STRICT;

CREATE TABLE policy_sensitivities (
    policy_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    sensitivity TEXT NOT NULL
        CHECK (sensitivity IN ('general', 'contextual', 'sensitive')),
    PRIMARY KEY (policy_id, revision, sensitivity),
    FOREIGN KEY (policy_id, revision)
        REFERENCES policy_revisions(policy_id, revision)
) STRICT;

CREATE TABLE proposals (
    proposal_id TEXT PRIMARY KEY,
    submitted_at TEXT NOT NULL,
    submitted_by_project TEXT NOT NULL REFERENCES projects(project_id),
    operation TEXT NOT NULL
        CHECK (operation IN ('add_claim', 'amend_claim', 'change_status', 'add_qualifier')),
    page_id TEXT NOT NULL,
    base_revision TEXT NOT NULL,
    candidate_json TEXT NOT NULL,
    basis TEXT NOT NULL,
    confidence TEXT NOT NULL CHECK (confidence IN ('low', 'medium', 'high', 'confirmed')),
    source_refs_json TEXT NOT NULL,
    initial_status TEXT NOT NULL DEFAULT 'pending_review'
        CHECK (initial_status = 'pending_review')
) STRICT;

CREATE TABLE proposal_reviews (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    review_id TEXT NOT NULL UNIQUE,
    proposal_id TEXT NOT NULL REFERENCES proposals(proposal_id),
    status TEXT NOT NULL CHECK (status IN ('deferred', 'accepted', 'rejected')),
    reviewed_at TEXT NOT NULL,
    reviewed_by TEXT NOT NULL,
    note TEXT,
    metadata_json TEXT NOT NULL
) STRICT;

CREATE INDEX proposal_reviews_by_proposal
    ON proposal_reviews(proposal_id, sequence DESC);
CREATE INDEX proposals_by_project
    ON proposals(submitted_by_project, submitted_at);

CREATE TABLE audit_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp_utc TEXT NOT NULL,
    event_type TEXT NOT NULL,
    project_id TEXT,
    actor_type TEXT NOT NULL,
    decision TEXT NOT NULL,
    requested_scopes_json TEXT NOT NULL,
    matched_scopes_json TEXT NOT NULL,
    result_claim_ids_json TEXT NOT NULL,
    result_count INTEGER CHECK (result_count IS NULL OR result_count >= 0),
    proposal_id TEXT,
    policy_revision INTEGER CHECK (policy_revision IS NULL OR policy_revision >= 0),
    latency_ms INTEGER CHECK (latency_ms IS NULL OR latency_ms >= 0),
    reason_code TEXT,
    query_digest TEXT
) STRICT;

CREATE INDEX audit_events_by_project_time
    ON audit_events(project_id, sequence DESC);
CREATE INDEX audit_events_by_type_time
    ON audit_events(event_type, sequence DESC);

CREATE TRIGGER policy_heads_no_update
BEFORE UPDATE ON policy_heads BEGIN
    SELECT RAISE(ABORT, 'policy heads are immutable');
END;
CREATE TRIGGER policy_heads_no_delete
BEFORE DELETE ON policy_heads BEGIN
    SELECT RAISE(ABORT, 'policy heads are immutable');
END;
CREATE TRIGGER policy_revisions_no_update
BEFORE UPDATE ON policy_revisions BEGIN
    SELECT RAISE(ABORT, 'policy revisions are immutable');
END;
CREATE TRIGGER policy_revisions_no_delete
BEFORE DELETE ON policy_revisions BEGIN
    SELECT RAISE(ABORT, 'policy revisions are immutable');
END;
CREATE TRIGGER policy_rules_no_update
BEFORE UPDATE ON policy_rules BEGIN
    SELECT RAISE(ABORT, 'policy rules are immutable');
END;
CREATE TRIGGER policy_rules_no_delete
BEFORE DELETE ON policy_rules BEGIN
    SELECT RAISE(ABORT, 'policy rules are immutable');
END;
CREATE TRIGGER policy_sensitivities_no_update
BEFORE UPDATE ON policy_sensitivities BEGIN
    SELECT RAISE(ABORT, 'policy sensitivities are immutable');
END;
CREATE TRIGGER policy_sensitivities_no_delete
BEFORE DELETE ON policy_sensitivities BEGIN
    SELECT RAISE(ABORT, 'policy sensitivities are immutable');
END;
CREATE TRIGGER proposals_no_update
BEFORE UPDATE ON proposals BEGIN
    SELECT RAISE(ABORT, 'proposals are immutable');
END;
CREATE TRIGGER proposals_no_delete
BEFORE DELETE ON proposals BEGIN
    SELECT RAISE(ABORT, 'proposals are immutable');
END;
CREATE TRIGGER proposal_reviews_no_update
BEFORE UPDATE ON proposal_reviews BEGIN
    SELECT RAISE(ABORT, 'proposal reviews are immutable');
END;
CREATE TRIGGER proposal_reviews_no_delete
BEFORE DELETE ON proposal_reviews BEGIN
    SELECT RAISE(ABORT, 'proposal reviews are immutable');
END;
CREATE TRIGGER audit_events_no_update
BEFORE UPDATE ON audit_events BEGIN
    SELECT RAISE(ABORT, 'audit events are append-only');
END;
CREATE TRIGGER audit_events_no_delete
BEFORE DELETE ON audit_events BEGIN
    SELECT RAISE(ABORT, 'audit events are append-only');
END;
"""


def _bounded_text(
    value: str | None,
    *,
    field: str,
    maximum: int,
    optional: bool = False,
) -> str | None:
    if value is None and optional:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be non-empty text")
    if len(value) > maximum:
        raise ValueError(f"{field} exceeds {maximum} characters")
    return value


def _canonical_json(value: object, *, field: str, maximum: int) -> str:
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must contain JSON-compatible data") from exc
    if len(encoded.encode("utf-8")) > maximum:
        raise ValueError(f"{field} exceeds {maximum} encoded bytes")
    return encoded


class ControlPlane:
    """Authoritative, transactional control-plane facade."""

    def __init__(self, database_path: str | os.PathLike[str]):
        self.database_path = Path(database_path).expanduser().resolve(strict=False)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        with suppress(OSError):
            self.database_path.parent.chmod(0o700)
        self._initialize()
        self._restrict_storage_permissions()

    def _restrict_storage_permissions(self) -> None:
        """Best-effort POSIX modes; Windows relies on inherited directory ACLs."""

        for path in (
            self.database_path,
            Path(f"{self.database_path}-wal"),
            Path(f"{self.database_path}-shm"),
            Path(f"{self.database_path}-journal"),
        ):
            if path.exists():
                with suppress(OSError):
                    path.chmod(0o600)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.database_path,
            timeout=10.0,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def _initialize(self) -> None:
        connection = self._connect()
        try:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                existing = connection.execute(
                    """
                    SELECT name FROM sqlite_master
                     WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                    """
                ).fetchall()
                if existing:
                    raise SchemaVersionError(
                        "refusing to initialize an unversioned non-empty database"
                    )
                connection.execute("PRAGMA journal_mode = WAL")
                connection.execute("PRAGMA synchronous = FULL")
                connection.execute("BEGIN IMMEDIATE")
                try:
                    connection.executescript(_SCHEMA_SQL)
                    connection.execute(
                        "INSERT INTO control_metadata(key, value) VALUES (?, ?)",
                        ("schema_version", str(SCHEMA_VERSION)),
                    )
                    connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                    connection.execute(f"PRAGMA application_id = {APPLICATION_ID}")
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
            elif version != SCHEMA_VERSION:
                raise SchemaVersionError(
                    f"control schema {version} is incompatible with {SCHEMA_VERSION}"
                )
            application_id = connection.execute("PRAGMA application_id").fetchone()[0]
            if application_id != APPLICATION_ID:
                raise SchemaVersionError(
                    "control database identity is incompatible; initialize a new runtime"
                )
            metadata = connection.execute(
                "SELECT value FROM control_metadata WHERE key = 'schema_version'"
            ).fetchone()
            if metadata is None or metadata[0] != str(SCHEMA_VERSION):
                raise SchemaVersionError("control schema metadata is inconsistent")
        finally:
            connection.close()
            self._restrict_storage_permissions()

    @property
    def schema_version(self) -> int:
        return SCHEMA_VERSION

    @contextmanager
    def _transaction(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
            self._restrict_storage_permissions()

    # -- Projects ---------------------------------------------------------

    def register_project(
        self,
        root: str | os.PathLike[str],
        *,
        purpose: str,
        display_name: str | None = None,
        actor: str = "admin",
    ) -> ProjectRegistration:
        canonical_root = normalize_project_root(root)
        purpose_value = _bounded_text(purpose, field="purpose", maximum=1000)
        display_value = _bounded_text(
            display_name, field="display_name", maximum=200, optional=True
        )
        _bounded_text(actor, field="actor", maximum=160)
        with self._transaction(write=True) as connection:
            existing = connection.execute(
                "SELECT * FROM projects WHERE canonical_root = ?", (canonical_root,)
            ).fetchone()
            if existing is not None:
                return ProjectRegistration(
                    project=project_from_row(existing), gateway_token=None, created=False
                )
            project_id = new_project_id()
            token = new_gateway_token()
            created_at = utc_now()
            connection.execute(
                """
                INSERT INTO projects (
                    project_id, canonical_root, display_name, purpose,
                    gateway_token_hash, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    project_id,
                    canonical_root,
                    display_value,
                    purpose_value,
                    hash_gateway_token(token),
                    created_at,
                ),
            )
            row = connection.execute(
                "SELECT * FROM projects WHERE project_id = ?", (project_id,)
            ).fetchone()
            assert row is not None
            append_audit_event(
                connection,
                event_type="project_registration",
                actor_type="admin",
                decision="created",
                project_id=project_id,
                reason_code="registered",
            )
            return ProjectRegistration(project_from_row(row), token, True)

    def get_project(self, project_id: str) -> Project:
        validate_project_id(project_id)
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT * FROM projects WHERE project_id = ?", (project_id,)
            ).fetchone()
            if row is None:
                raise ProjectNotFoundError("project is not registered")
            return project_from_row(row)

    def resolve_project(self, root: str | os.PathLike[str]) -> Project | None:
        canonical_root = normalize_project_root(root)
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT * FROM projects WHERE canonical_root = ?", (canonical_root,)
            ).fetchone()
            return None if row is None else project_from_row(row)

    def list_projects(self, *, include_revoked: bool = False) -> tuple[Project, ...]:
        sql = "SELECT * FROM projects"
        if not include_revoked:
            sql += " WHERE revoked_at IS NULL"
        sql += " ORDER BY created_at, project_id"
        with self._transaction() as connection:
            return tuple(project_from_row(row) for row in connection.execute(sql))

    def authenticate_gateway_token(self, token: str) -> Project | None:
        try:
            digest = hash_gateway_token(token)
        except ProjectError:
            return None
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM projects
                 WHERE gateway_token_hash = ? AND revoked_at IS NULL
                """,
                (digest,),
            ).fetchone()
            return None if row is None else project_from_row(row)

    def rotate_gateway_token(
        self, project_id: str, *, actor: str = "admin"
    ) -> str:
        validate_project_id(project_id)
        _bounded_text(actor, field="actor", maximum=160)
        token = new_gateway_token()
        with self._transaction(write=True) as connection:
            row = connection.execute(
                "SELECT * FROM projects WHERE project_id = ?", (project_id,)
            ).fetchone()
            if row is None:
                raise ProjectNotFoundError("project is not registered")
            if row["revoked_at"] is not None:
                raise ProjectRevokedError("revoked project credentials cannot be rotated")
            connection.execute(
                """
                UPDATE projects
                   SET gateway_token_hash = ?, revision = revision + 1
                 WHERE project_id = ?
                """,
                (hash_gateway_token(token), project_id),
            )
            append_audit_event(
                connection,
                event_type="project_token_rotation",
                actor_type="admin",
                decision="rotated",
                project_id=project_id,
                reason_code="credential_replaced",
            )
        return token

    def revoke_project(self, project_id: str, *, actor: str = "admin") -> Project:
        validate_project_id(project_id)
        actor_value = _bounded_text(actor, field="actor", maximum=160)
        with self._transaction(write=True) as connection:
            row = connection.execute(
                "SELECT * FROM projects WHERE project_id = ?", (project_id,)
            ).fetchone()
            if row is None:
                raise ProjectNotFoundError("project is not registered")
            if row["revoked_at"] is None:
                connection.execute(
                    """
                    UPDATE projects
                       SET revoked_at = ?, revoked_by = ?, revision = revision + 1
                     WHERE project_id = ?
                    """,
                    (utc_now(), actor_value, project_id),
                )
                append_audit_event(
                    connection,
                    event_type="project_revocation",
                    actor_type="admin",
                    decision="revoked",
                    project_id=project_id,
                    reason_code="owner_revoked",
                )
                row = connection.execute(
                    "SELECT * FROM projects WHERE project_id = ?", (project_id,)
                ).fetchone()
                assert row is not None
            return project_from_row(row)

    # -- Policies ---------------------------------------------------------

    def set_policy(
        self,
        project_id: str,
        *,
        purpose: str,
        allow_scopes: Iterable[str] = (),
        deny_scopes: Iterable[str] = (),
        proposal_scopes: Iterable[str] = (),
        allowed_sensitivities: Iterable[str] = ("general",),
        maximum_results: int = 8,
        include_provenance: bool = True,
        expires_at: str | None = None,
        enabled: bool = True,
        expected_revision: int | None = None,
        actor: str = "admin",
    ) -> Policy:
        validate_project_id(project_id)
        purpose_value = _bounded_text(purpose, field="purpose", maximum=1000)
        actor_value = _bounded_text(actor, field="actor", maximum=160)
        allows = normalize_scopes(allow_scopes)
        denies = normalize_scopes(deny_scopes)
        proposals = normalize_scopes(proposal_scopes)
        sensitivities = normalize_sensitivities(allowed_sensitivities)
        if (
            not isinstance(maximum_results, int)
            or isinstance(maximum_results, bool)
            or not 1 <= maximum_results <= 100
        ):
            raise PolicyError("maximum_results must be between 1 and 100")
        if not isinstance(include_provenance, bool) or not isinstance(enabled, bool):
            raise PolicyError("policy flags must be booleans")
        expiry = canonical_utc_timestamp(expires_at) if expires_at is not None else None
        if expected_revision is not None and (
            not isinstance(expected_revision, int)
            or isinstance(expected_revision, bool)
            or expected_revision < 0
        ):
            raise PolicyError("expected_revision must be a non-negative integer")

        with self._transaction(write=True) as connection:
            project_row = connection.execute(
                "SELECT revoked_at FROM projects WHERE project_id = ?", (project_id,)
            ).fetchone()
            if project_row is None:
                raise ProjectNotFoundError("project is not registered")
            if project_row["revoked_at"] is not None:
                raise ProjectRevokedError("cannot change policy for a revoked project")
            head = connection.execute(
                "SELECT policy_id FROM policy_heads WHERE project_id = ?", (project_id,)
            ).fetchone()
            if head is None:
                policy_id = "pol_" + secrets.token_urlsafe(18)
                current_revision = 0
                connection.execute(
                    "INSERT INTO policy_heads(policy_id, project_id) VALUES (?, ?)",
                    (policy_id, project_id),
                )
            else:
                policy_id = head["policy_id"]
                current_revision = connection.execute(
                    "SELECT MAX(revision) FROM policy_revisions WHERE policy_id = ?",
                    (policy_id,),
                ).fetchone()[0]
            if expected_revision is not None and expected_revision != current_revision:
                raise PolicyConflictError(
                    f"expected policy revision {expected_revision}, found {current_revision}"
                )
            revision = current_revision + 1
            created_at = utc_now()
            connection.execute(
                """
                INSERT INTO policy_revisions (
                    policy_id, revision, purpose, maximum_results,
                    include_provenance, expires_at, enabled, created_at, created_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    policy_id,
                    revision,
                    purpose_value,
                    maximum_results,
                    int(include_provenance),
                    expiry,
                    int(enabled),
                    created_at,
                    actor_value,
                ),
            )
            for kind, scopes in (
                ("allow", allows),
                ("deny", denies),
                ("proposal", proposals),
            ):
                connection.executemany(
                    """
                    INSERT INTO policy_rules(policy_id, revision, rule_kind, scope)
                    VALUES (?, ?, ?, ?)
                    """,
                    ((policy_id, revision, kind, scope) for scope in scopes),
                )
            connection.executemany(
                """
                INSERT INTO policy_sensitivities(policy_id, revision, sensitivity)
                VALUES (?, ?, ?)
                """,
                ((policy_id, revision, value) for value in sensitivities),
            )
            append_audit_event(
                connection,
                event_type="policy_change",
                actor_type="admin",
                decision="updated" if current_revision else "created",
                project_id=project_id,
                requested_scopes=allows + denies + proposals,
                policy_revision=revision,
                reason_code="authoritative_policy",
            )
            policy = policy_from_connection(connection, project_id)
            assert policy is not None
            return policy

    def get_policy(self, project_id: str) -> Policy | None:
        validate_project_id(project_id)
        with self._transaction() as connection:
            return policy_from_connection(connection, project_id)

    def evaluate_policy(
        self,
        project_id: str,
        scope: str,
        *,
        action: str = "read",
        sensitivity: str = "general",
        requested_results: int | None = None,
        now: str | None = None,
    ) -> PolicyDecision:
        with self._transaction() as connection:
            return evaluate_policy_from_connection(
                connection,
                project_id=project_id,
                scope=scope,
                action=action,
                sensitivity=sensitivity,
                requested_results=requested_results,
                now=now,
            )

    def audit_query_decision(
        self,
        decision: PolicyDecision,
        *,
        result_claim_ids: Iterable[str] = (),
        result_count: int | None = None,
        latency_ms: int | None = None,
        query_digest: str | None = None,
    ) -> AuditEvent:
        claim_ids = tuple(result_claim_ids)
        if not decision.allowed and (claim_ids or (result_count not in (None, 0))):
            raise ValueError("denied query audit events cannot identify protected results")
        count = len(claim_ids) if result_count is None else result_count
        matching = decision.matched_allow_scopes + decision.matched_deny_scopes
        requested: tuple[str, ...] = ()
        with suppress(PolicyError):
            requested = (validate_scope(decision.scope),)
        with self._transaction(write=True) as connection:
            return append_audit_event(
                connection,
                event_type="query",
                actor_type="project",
                decision="allow" if decision.allowed else "deny",
                project_id=decision.project_id
                if _OPAQUE_ID_RE.fullmatch(decision.project_id)
                else None,
                requested_scopes=requested,
                matched_scopes=matching,
                result_claim_ids=claim_ids,
                result_count=count,
                policy_revision=decision.policy_revision,
                latency_ms=latency_ms,
                reason_code=decision.reason_code,
                query_digest=query_digest,
            )

    # -- Proposals --------------------------------------------------------

    def submit_proposal(
        self,
        project_id: str,
        *,
        operation: str,
        page_id: str,
        base_revision: str,
        candidate: Mapping[str, Any],
        basis: str,
        confidence: str,
        source_refs: Iterable[str],
    ) -> Proposal:
        validate_project_id(project_id)
        if operation not in _OPERATIONS:
            raise ProposalError("unsupported proposal operation")
        validate_scope(page_id)
        revision_value = _bounded_text(
            base_revision, field="base_revision", maximum=300
        )
        basis_value = _bounded_text(basis, field="basis", maximum=8000)
        if confidence not in _CONFIDENCES:
            raise ProposalError("invalid proposal confidence")
        if not isinstance(candidate, Mapping):
            raise ProposalError("candidate must be a JSON object")
        candidate_json = _canonical_json(
            dict(candidate), field="candidate", maximum=131_072
        )
        refs = tuple(sorted(set(source_refs)))
        if len(refs) > 128 or any(
            not isinstance(ref, str) or not _OPAQUE_ID_RE.fullmatch(ref) for ref in refs
        ):
            raise ProposalError("source_refs must contain safe opaque identifiers")
        refs_json = _canonical_json(refs, field="source_refs", maximum=32_768)

        denied: PolicyDecision | None = None
        proposal_id: str | None = None
        with self._transaction(write=True) as connection:
            decision = evaluate_policy_from_connection(
                connection,
                project_id=project_id,
                scope=page_id,
                action="proposal",
                sensitivity=str(candidate.get("sensitivity", "general")),
            )
            if not decision.allowed:
                append_audit_event(
                    connection,
                    event_type="proposal_submission",
                    actor_type="project",
                    decision="deny",
                    project_id=project_id,
                    requested_scopes=(page_id,),
                    matched_scopes=decision.matched_deny_scopes,
                    policy_revision=decision.policy_revision,
                    reason_code=decision.reason_code,
                )
                denied = decision
            else:
                proposal_id = "prop_" + secrets.token_urlsafe(18)
                connection.execute(
                    """
                    INSERT INTO proposals (
                        proposal_id, submitted_at, submitted_by_project,
                        operation, page_id, base_revision, candidate_json, basis,
                        confidence, source_refs_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        proposal_id,
                        utc_now(),
                        project_id,
                        operation,
                        page_id,
                        revision_value,
                        candidate_json,
                        basis_value,
                        confidence,
                        refs_json,
                    ),
                )
                append_audit_event(
                    connection,
                    event_type="proposal_submission",
                    actor_type="project",
                    decision="submitted",
                    project_id=project_id,
                    requested_scopes=(page_id,),
                    matched_scopes=decision.matched_allow_scopes,
                    proposal_id=proposal_id,
                    policy_revision=decision.policy_revision,
                    reason_code="pending_review",
                )
        if denied is not None:
            raise ProposalAuthorizationError(denied)
        assert proposal_id is not None
        return self.get_proposal(proposal_id)

    def get_proposal(self, proposal_id: str) -> Proposal:
        if not isinstance(proposal_id, str) or not _OPAQUE_ID_RE.fullmatch(proposal_id):
            raise ProposalError("malformed proposal ID")
        with self._transaction() as connection:
            return self._proposal_from_connection(connection, proposal_id)

    def _proposal_from_connection(
        self, connection: sqlite3.Connection, proposal_id: str
    ) -> Proposal:
        row = connection.execute(
            "SELECT * FROM proposals WHERE proposal_id = ?", (proposal_id,)
        ).fetchone()
        if row is None:
            raise ProposalNotFoundError("proposal does not exist")
        review_row = connection.execute(
            """
            SELECT * FROM proposal_reviews
             WHERE proposal_id = ?
             ORDER BY sequence DESC LIMIT 1
            """,
            (proposal_id,),
        ).fetchone()
        review = None if review_row is None else self._review_from_row(review_row)
        return Proposal(
            proposal_id=row["proposal_id"],
            submitted_at=row["submitted_at"],
            submitted_by_project=row["submitted_by_project"],
            operation=row["operation"],
            page_id=row["page_id"],
            base_revision=row["base_revision"],
            candidate=json.loads(row["candidate_json"]),
            basis=row["basis"],
            confidence=row["confidence"],
            source_refs=tuple(json.loads(row["source_refs_json"])),
            status="pending_review" if review is None else review.status,
            latest_review=review,
        )

    @staticmethod
    def _review_from_row(row: sqlite3.Row) -> ProposalReview:
        return ProposalReview(
            review_id=row["review_id"],
            proposal_id=row["proposal_id"],
            status=row["status"],
            reviewed_at=row["reviewed_at"],
            reviewed_by=row["reviewed_by"],
            note=row["note"],
            metadata=json.loads(row["metadata_json"]),
        )

    def list_proposals(
        self,
        *,
        project_id: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> tuple[Proposal, ...]:
        if project_id is not None:
            validate_project_id(project_id)
        if status is not None and status not in (
            "pending_review",
            "deferred",
            "accepted",
            "rejected",
        ):
            raise ProposalError("invalid proposal status")
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 1000:
            raise ProposalError("limit must be between 1 and 1000")
        sql = "SELECT p.proposal_id FROM proposals AS p"
        clauses: list[str] = []
        params: list[object] = []
        if project_id is not None:
            clauses.append("p.submitted_by_project = ?")
            params.append(project_id)
        if status is not None:
            clauses.append(
                """
                COALESCE(
                    (
                        SELECT r.status
                        FROM proposal_reviews AS r
                        WHERE r.proposal_id = p.proposal_id
                        ORDER BY r.sequence DESC
                        LIMIT 1
                    ),
                    'pending_review'
                ) = ?
                """
            )
            params.append(status)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY p.submitted_at DESC, p.proposal_id DESC LIMIT ?"
        params.append(limit)
        with self._transaction() as connection:
            return tuple(
                self._proposal_from_connection(connection, row["proposal_id"])
                for row in connection.execute(sql, params)
            )

    def review_proposal(
        self,
        proposal_id: str,
        *,
        status: str,
        reviewed_by: str,
        note: str | None = None,
        metadata: Mapping[str, Any] | None = None,
        expected_status: str | None = None,
        index_rebuilt: bool = False,
    ) -> Proposal:
        if not isinstance(proposal_id, str) or not _OPAQUE_ID_RE.fullmatch(proposal_id):
            raise ProposalError("malformed proposal ID")
        if status not in _REVIEW_STATUSES:
            raise ProposalStateError("review status must be deferred, accepted, or rejected")
        if index_rebuilt and status != "accepted":
            raise ProposalStateError("index_rebuilt is valid only for acceptance")
        reviewer = _bounded_text(reviewed_by, field="reviewed_by", maximum=160)
        note_value = _bounded_text(note, field="note", maximum=8000, optional=True)
        metadata_value: Mapping[str, Any] = metadata or {}
        if not isinstance(metadata_value, Mapping):
            raise ProposalError("review metadata must be a JSON object")
        metadata_json = _canonical_json(
            dict(metadata_value), field="review metadata", maximum=131_072
        )
        if expected_status is not None and expected_status not in (
            "pending_review",
            "deferred",
        ):
            raise ProposalStateError("expected_status must be a non-terminal status")

        with self._transaction(write=True) as connection:
            proposal = self._proposal_from_connection(connection, proposal_id)
            if proposal.status in _TERMINAL_STATUSES:
                raise ProposalStateError("accepted or rejected proposals are terminal")
            if expected_status is not None and proposal.status != expected_status:
                raise ProposalStateError(
                    f"expected proposal status {expected_status}, found {proposal.status}"
                )
            review_id = "rev_" + secrets.token_urlsafe(18)
            connection.execute(
                """
                INSERT INTO proposal_reviews (
                    review_id, proposal_id, status, reviewed_at, reviewed_by,
                    note, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    review_id,
                    proposal_id,
                    status,
                    utc_now(),
                    reviewer,
                    note_value,
                    metadata_json,
                ),
            )
            append_audit_event(
                connection,
                event_type="proposal_review",
                actor_type="admin",
                decision=status,
                project_id=proposal.submitted_by_project,
                requested_scopes=(proposal.page_id,),
                proposal_id=proposal_id,
                reason_code="owner_review",
            )
            if index_rebuilt:
                append_audit_event(
                    connection,
                    event_type="index_rebuild",
                    actor_type="admin",
                    decision="completed",
                    project_id=proposal.submitted_by_project,
                    proposal_id=proposal_id,
                    reason_code="proposal_acceptance",
                )
            return self._proposal_from_connection(connection, proposal_id)

    # -- Audit ------------------------------------------------------------

    def record_audit_event(self, **fields: Any) -> AuditEvent:
        """Append an event through the fixed, minimized audit schema."""

        with self._transaction(write=True) as connection:
            return append_audit_event(connection, **fields)

    def list_audit_events(
        self,
        *,
        project_id: str | None = None,
        event_type: str | None = None,
        limit: int = 100,
    ) -> tuple[AuditEvent, ...]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        clauses: list[str] = []
        params: list[object] = []
        if project_id is not None:
            clauses.append("project_id = ?")
            params.append(project_id)
        if event_type is not None:
            clauses.append("event_type = ?")
            params.append(event_type)
        sql = "SELECT * FROM audit_events"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY sequence DESC LIMIT ?"
        params.append(limit)
        with self._transaction() as connection:
            return tuple(
                audit_event_from_row(row) for row in connection.execute(sql, params)
            )


__all__ = [
    "APPLICATION_ID",
    "SCHEMA_VERSION",
    "ControlPlane",
    "ControlPlaneError",
    "Proposal",
    "ProposalAuthorizationError",
    "ProposalError",
    "ProposalNotFoundError",
    "ProposalReview",
    "ProposalStateError",
    "SchemaVersionError",
]
