"""Application service boundary for scoped reads and proposal review.

The service is deliberately the only layer that composes project identity,
authoritative policy, the disposable search index, canonical vault writes, and
minimized audit events.  Callers never supply effective grants themselves.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from personal_canon.audit import digest_query
from personal_canon.config import Settings
from personal_canon.control import ControlPlane, Proposal, ProposalAuthorizationError
from personal_canon.errors import PersonalCanonError, VaultError
from personal_canon.index import (
    SearchResult,
    calculate_vault_digest,
    read_index_metadata,
    rebuild_index,
    search_index,
)
from personal_canon.models import Claim, ClaimStatus, SourceRecord, VaultPage
from personal_canon.policy import PolicyDecision, PolicyError, utc_now, validate_scope
from personal_canon.projects import Project
from personal_canon.util import atomic_write_json, new_id
from personal_canon.vault import append_claim, claim_from_mapping, load_vault, parse_page

QueryStatus = Literal["ok", "no_authorized_results"]
ReviewStatus = Literal["accepted", "rejected", "deferred"]


class ServiceError(PersonalCanonError):
    """An application workflow could not be completed safely."""


class ProjectAuthenticationError(ServiceError, PermissionError):
    """A caller could not be resolved to an active registered project."""


class ProposalValidationError(ServiceError, ValueError):
    """A submitted proposal is inconsistent with canonical vault state."""


class QueryValidationError(ServiceError, ValueError):
    """A query request has an invalid shape or exceeds a safe bound."""


class ProposalApplicationError(ServiceError):
    """An accepted proposal could not be applied completely."""


class ProposalPermissionError(ServiceError, PermissionError):
    """An authenticated project lacks proposal authority."""


@dataclass(frozen=True, slots=True)
class QueryResponse:
    """Project-safe query response.

    Denied and empty searches intentionally share one status and contain no
    internal policy reason, protected scope, vault path, or existence signal.
    """

    status: QueryStatus
    results: tuple[SearchResult, ...] = ()
    schema_version: int = 1


@dataclass(frozen=True, slots=True)
class ProposalSubmission:
    proposal_id: str
    status: str
    schema_version: int = 1


class PersonalCanonService:
    """Compose the control plane, canonical vault, and disposable index."""

    def __init__(
        self,
        settings: Settings,
        *,
        control: ControlPlane | None = None,
    ) -> None:
        settings.validate()
        self.settings = settings
        self.control = control or ControlPlane(settings.control_db)
        self.vault_path = settings.vault_path.expanduser().resolve(strict=True)
        self.index_path = settings.index_db.expanduser().resolve(strict=False)

    def rebuild_index(self) -> None:
        """Rebuild the disposable index from canonical Markdown."""

        rebuild_index(self.vault_path, self.index_path)

    def query(
        self,
        question: str,
        *,
        project_root: str | Path | None = None,
        token: str | None = None,
        scope: str | None = None,
        max_results: int | None = None,
    ) -> QueryResponse:
        """Resolve identity, enforce policy, search, and append one audit event."""

        started = time.perf_counter_ns()
        query_fingerprint = digest_query(question) if isinstance(question, str) else None
        try:
            _validate_query_request(question, scope=scope, max_results=max_results)
        except QueryValidationError:
            project = self._resolve_project(project_root=project_root, token=token)
            self.control.record_audit_event(
                event_type="query",
                actor_type="project",
                decision="deny",
                project_id=None if project is None else project.project_id,
                result_count=0,
                latency_ms=_elapsed_ms(started),
                reason_code="invalid_query",
                query_digest=query_fingerprint,
            )
            raise
        assert query_fingerprint is not None
        project = self._resolve_project(project_root=project_root, token=token)
        if project is None:
            self.control.record_audit_event(
                event_type="query",
                actor_type="project",
                decision="deny",
                result_count=0,
                latency_ms=_elapsed_ms(started),
                reason_code="unresolved_identity",
                query_digest=query_fingerprint,
            )
            return QueryResponse("no_authorized_results")

        # Canonical Markdown can be edited without Personal Canon. Fail closed when
        # the disposable index no longer represents the current vault; an old
        # classification must never survive an owner's restriction/retraction.
        try:
            metadata = read_index_metadata(self.index_path)
            index_is_current = metadata.get("vault_digest") == calculate_vault_digest(
                self.vault_path
            )
        except Exception:
            index_is_current = False
        if not index_is_current:
            self.control.record_audit_event(
                event_type="query",
                actor_type="project",
                decision="deny",
                project_id=project.project_id,
                result_count=0,
                latency_ms=_elapsed_ms(started),
                reason_code="stale_index",
                query_digest=query_fingerprint,
            )
            return QueryResponse("no_authorized_results")

        allow_scopes: tuple[str, ...]
        deny_scopes: tuple[str, ...]
        ceiling: str
        if scope is not None:
            decision = self.control.evaluate_policy(
                project.project_id,
                scope,
                action="read",
                requested_results=max_results,
            )
            if not decision.allowed or decision.sensitivity_ceiling is None:
                self._audit_query(
                    decision,
                    query_fingerprint=query_fingerprint,
                    started=started,
                )
                return QueryResponse("no_authorized_results")
            policy = self.control.get_policy(project.project_id)
            assert policy is not None
            allow_scopes = (scope,)
            deny_scopes = policy.deny_scopes
            ceiling = decision.sensitivity_ceiling
            limit = decision.effective_maximum_results
            audit_decision = decision
        else:
            policy = self.control.get_policy(project.project_id)
            if policy is None or not policy.allow_scopes:
                decision = self.control.evaluate_policy(
                    project.project_id,
                    "profile",
                    action="read",
                    requested_results=max_results,
                )
                self._audit_query(
                    decision,
                    query_fingerprint=query_fingerprint,
                    started=started,
                )
                return QueryResponse("no_authorized_results")
            # Evaluate every authoritative allow root.  This validates project
            # activity, policy enable/expiry, sensitivity, and deny precedence
            # without manufacturing a broader synthetic scope.
            decisions = tuple(
                self.control.evaluate_policy(
                    project.project_id,
                    allowed_scope,
                    action="read",
                    requested_results=max_results,
                )
                for allowed_scope in policy.allow_scopes
            )
            allowed_decisions = tuple(item for item in decisions if item.allowed)
            if not allowed_decisions:
                self._audit_query(
                    decisions[0],
                    query_fingerprint=query_fingerprint,
                    started=started,
                )
                return QueryResponse("no_authorized_results")
            audit_decision = allowed_decisions[0]
            allow_scopes = tuple(item.scope for item in allowed_decisions)
            deny_scopes = policy.deny_scopes
            resolved_ceiling = audit_decision.sensitivity_ceiling
            assert resolved_ceiling is not None
            ceiling = resolved_ceiling
            limit = min(item.effective_maximum_results for item in allowed_decisions)

        results = tuple(
            search_index(
                self.index_path,
                question,
                allow_scopes=allow_scopes,
                deny_scopes=deny_scopes,
                sensitivity_ceiling=ceiling,
                max_results=limit,
            )
        )
        if not policy.include_provenance:
            results = tuple(replace(result, source_ids=()) for result in results)
        if scope is None:
            self.control.record_audit_event(
                event_type="query",
                actor_type="project",
                decision="allow",
                project_id=project.project_id,
                requested_scopes=allow_scopes,
                matched_scopes=tuple(
                    matched
                    for item in allowed_decisions
                    for matched in item.matched_allow_scopes
                ),
                result_claim_ids=(result.claim_id for result in results),
                result_count=len(results),
                policy_revision=audit_decision.policy_revision,
                latency_ms=_elapsed_ms(started),
                reason_code="allowed",
                query_digest=query_fingerprint,
            )
        else:
            self.control.audit_query_decision(
                audit_decision,
                result_claim_ids=(result.claim_id for result in results),
                result_count=len(results),
                latency_ms=_elapsed_ms(started),
                query_digest=query_fingerprint,
            )
        if not results:
            return QueryResponse("no_authorized_results")
        return QueryResponse("ok", results)

    def audit_transport_denial(
        self,
        *,
        operation: Literal["query", "proposal"],
        reason_code: str,
        token: str | None = None,
    ) -> None:
        """Record a body-free denial that occurred before service dispatch.

        The loopback gateway uses this for authentication, media-type, size,
        JSON, and request-shape failures.  Neither request content nor bearer
        credentials enter the fixed audit schema.
        """

        project = self._resolve_project(project_root=None, token=token) if token else None
        self.control.record_audit_event(
            event_type="query" if operation == "query" else "proposal_submission",
            actor_type="project",
            decision="deny",
            project_id=None if project is None else project.project_id,
            result_count=0 if operation == "query" else None,
            reason_code=reason_code,
        )

    def submit_proposal(
        self,
        *,
        candidate: Mapping[str, Any],
        basis: str,
        confidence: str,
        project_root: str | Path | None = None,
        token: str | None = None,
        operation: str = "add_claim",
        page_id: str | None = None,
        base_revision: str | None = None,
        source_refs: tuple[str, ...] | None = None,
    ) -> ProposalSubmission:
        """Validate a candidate against current vault state, then store it."""

        project = self._resolve_project(project_root=project_root, token=token)
        if project is None:
            self.control.record_audit_event(
                event_type="proposal_submission",
                actor_type="project",
                decision="deny",
                reason_code="unresolved_identity",
            )
            raise ProjectAuthenticationError("project authentication failed")
        try:
            if not isinstance(candidate, Mapping):
                raise ProposalValidationError("candidate must be an object")
            target_page_id = page_id or _mapping_text(candidate, "page_id")
        except ProposalValidationError as exc:
            self.control.record_audit_event(
                event_type="proposal_submission",
                actor_type="project",
                decision="deny",
                project_id=project.project_id,
                reason_code="invalid_proposal",
            )
            raise ProposalValidationError("proposal candidate is invalid") from exc
        authorization = self.control.evaluate_policy(
            project.project_id,
            target_page_id,
            action="proposal",
            # Proposal grants are scope-based. Candidate sensitivity is
            # validated only after authorization so malformed content cannot
            # become a page-existence oracle.
            sensitivity="general",
        )
        if not authorization.allowed:
            requested_scopes: tuple[str, ...] = ()
            with suppress(PolicyError):
                requested_scopes = (validate_scope(target_page_id),)
            self.control.record_audit_event(
                event_type="proposal_submission",
                actor_type="project",
                decision="deny",
                project_id=project.project_id,
                requested_scopes=requested_scopes,
                matched_scopes=authorization.matched_deny_scopes,
                policy_revision=authorization.policy_revision,
                reason_code=authorization.reason_code,
            )
            raise ProposalPermissionError(
                "project is not authorized to submit this proposal"
            )
        try:
            if operation != "add_claim":
                raise ProposalValidationError("only add_claim proposals are supported")
            if not isinstance(basis, str) or not basis.strip() or len(basis) > 8000:
                raise ProposalValidationError(
                    "basis must be non-empty text up to 8000 characters"
                )
            if confidence not in {"low", "medium", "high", "confirmed"}:
                raise ProposalValidationError("invalid proposal confidence")
            page = self._page_by_id(target_page_id)
            claim_mapping = _candidate_claim_mapping(candidate)
            claim_mapping.setdefault("claim_id", _proposal_claim_id())
            claim_mapping.setdefault("kind", "tentative_observation")
            claim_mapping.setdefault("confidence", confidence)
            claim_mapping.setdefault("status", "candidate")
            claim_mapping.setdefault("sensitivity", page.classification.value)
            if source_refs is not None:
                claim_mapping.setdefault("sources", list(source_refs))
            if claim_mapping.get("confidence") != confidence:
                raise ProposalValidationError(
                    "candidate confidence must match proposal confidence"
                )
            claim = claim_from_mapping(
                claim_mapping,
                page_id=page.page_id,
                page_classification=page.classification,
                path=page.path,
                canonical=False,
            )
            refs = source_refs if source_refs is not None else claim.sources
            if tuple(sorted(set(refs))) != tuple(sorted(set(claim.sources))):
                raise ProposalValidationError(
                    "source_refs must exactly match the candidate claim sources"
                )
            self._validate_claim_sources(
                claim,
                load_vault(self.vault_path).sources,
                error_type=ProposalValidationError,
            )
            revision = base_revision or page.revision
            if revision != page.revision:
                raise ProposalValidationError("proposal base revision is stale")
        except (ProposalValidationError, ValueError, VaultError) as exc:
            self.control.record_audit_event(
                event_type="proposal_submission",
                actor_type="project",
                decision="deny",
                project_id=project.project_id,
                requested_scopes=(target_page_id,),
                matched_scopes=authorization.matched_allow_scopes,
                policy_revision=authorization.policy_revision,
                reason_code="invalid_proposal",
            )
            raise ProposalValidationError("proposal candidate is invalid") from exc

        try:
            proposal = self.control.submit_proposal(
                project.project_id,
                operation=operation,
                page_id=page.page_id,
                base_revision=revision,
                candidate=claim_mapping,
                basis=basis,
                confidence=confidence,
                source_refs=refs,
            )
        except ProposalAuthorizationError as exc:
            raise ProposalPermissionError(
                "project is not authorized to submit this proposal"
            ) from exc
        return ProposalSubmission(proposal.proposal_id, proposal.status)

    def review_proposal(
        self,
        proposal_id: str,
        *,
        status: ReviewStatus,
        reviewed_by: str,
        note: str | None = None,
    ) -> Proposal:
        """Reject/defer without mutation, or atomically apply an accepted claim."""

        proposal = self.control.get_proposal(proposal_id)
        if status != "accepted":
            return self.control.review_proposal(
                proposal_id,
                status=status,
                reviewed_by=reviewed_by,
                note=note,
                expected_status=proposal.status,
            )
        if proposal.operation != "add_claim":
            raise ProposalApplicationError("only add_claim proposals can be accepted")

        page = self._page_by_id(proposal.page_id)
        claim = claim_from_mapping(
            proposal.candidate,
            page_id=page.page_id,
            page_classification=page.classification,
            path=page.path,
            canonical=False,
        )
        if claim.status is ClaimStatus.CANDIDATE:
            claim = replace(claim, status=ClaimStatus.CURRENT)
        claim = replace(
            claim,
            reviewed_by=reviewed_by,
            reviewed_at=datetime.now(UTC),
        )
        if tuple(sorted(claim.sources)) != tuple(sorted(proposal.source_refs)):
            raise ProposalApplicationError("stored proposal source references conflict")
        self._validate_claim_sources(
            claim,
            load_vault(self.vault_path).sources,
            error_type=ProposalApplicationError,
        )
        assert page.path is not None

        original_bytes = page.path.read_bytes()
        backup_path = self._write_recovery_backup(
            proposal=proposal,
            page=page,
            original_bytes=original_bytes,
        )

        # Never write the accepted review first.  A stale or failed canonical
        # write leaves the proposal pending/deferred and auditable for retry.
        written: VaultPage | None = None
        try:
            written = append_claim(
                page.path,
                claim,
                expected_revision=proposal.base_revision,
                vault_root=self.vault_path,
            )
            rebuild_index(self.vault_path, self.index_path)
            reviewed = self.control.review_proposal(
                proposal_id,
                status="accepted",
                reviewed_by=reviewed_by,
                note=note,
                metadata={
                    "page_revision": written.revision,
                    "recovery_backup": backup_path.name,
                },
                expected_status=proposal.status,
                index_rebuilt=True,
            )
        except Exception as exc:
            try:
                committed = self.control.get_proposal(proposal_id)
            except Exception:
                committed = None
            if committed is not None and committed.status == "accepted":
                return committed
            if written is not None:
                self._restore_canonical_page(
                    page.path,
                    original_bytes,
                    expected_revision=written.revision,
                    vault_root=self.vault_path,
                )
                try:
                    rebuild_index(self.vault_path, self.index_path)
                except Exception:
                    # An index built from the briefly changed page must never
                    # remain queryable after rollback. It is disposable and
                    # can be rebuilt by the owner from canonical Markdown.
                    with suppress(OSError):
                        self.index_path.unlink(missing_ok=True)
            raise ProposalApplicationError(
                "proposal acceptance failed and canonical bytes were restored"
            ) from exc
        return reviewed

    def _resolve_project(
        self,
        *,
        project_root: str | Path | None,
        token: str | None,
    ) -> Project | None:
        if (project_root is None) == (token is None):
            return None
        if token is not None:
            return self.control.authenticate_gateway_token(token)
        assert project_root is not None
        try:
            project = self.control.resolve_project(project_root)
        except (OSError, ValueError):
            return None
        return project if project is not None and project.active else None

    def _require_project(
        self,
        *,
        project_root: str | Path | None,
        token: str | None,
    ) -> Project:
        project = self._resolve_project(project_root=project_root, token=token)
        if project is None:
            raise ProjectAuthenticationError("project authentication failed")
        return project

    def _page_by_id(self, page_id: str) -> VaultPage:
        snapshot = load_vault(self.vault_path)
        matching = tuple(page for page in snapshot.pages if page.page_id == page_id)
        if len(matching) != 1:
            raise ProposalValidationError("target page does not exist")
        return matching[0]

    def _audit_query(
        self,
        decision: PolicyDecision,
        *,
        query_fingerprint: str,
        started: int,
    ) -> None:
        self.control.audit_query_decision(
            decision,
            result_count=0,
            latency_ms=_elapsed_ms(started),
            query_digest=query_fingerprint,
        )

    @staticmethod
    def _validate_claim_sources(
        claim: Claim,
        sources: tuple[SourceRecord, ...],
        *,
        error_type: type[ProposalValidationError] | type[ProposalApplicationError],
    ) -> None:
        source_by_id = {source.source_id: source for source in sources}
        if not set(claim.sources).issubset(source_by_id):
            raise error_type("candidate references an unknown source")
        if any(
            claim.sensitivity.rank < source_by_id[source_id].sensitivity.rank
            for source_id in claim.sources
        ):
            raise error_type("candidate sensitivity is lower than a source")

    def _write_recovery_backup(
        self,
        *,
        proposal: Proposal,
        page: VaultPage,
        original_bytes: bytes,
    ) -> Path:
        recovery_directory = self.settings.runtime_path / "recovery"
        backup_path = recovery_directory / f"{proposal.proposal_id}.md"
        metadata_path = recovery_directory / f"{proposal.proposal_id}.json"
        if backup_path.exists() or metadata_path.exists():
            if not (backup_path.is_file() and metadata_path.is_file()):
                raise ProposalApplicationError("recovery backup is incomplete")
            try:
                metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ProposalApplicationError("recovery backup is unreadable") from exc
            expected_metadata = {
                "proposal_id": proposal.proposal_id,
                "page_id": page.page_id,
                "base_revision": proposal.base_revision,
            }
            if (
                not isinstance(metadata, dict)
                or any(metadata.get(key) != value for key, value in expected_metadata.items())
                or backup_path.read_bytes() != original_bytes
            ):
                raise ProposalApplicationError("recovery backup does not match proposal")
            return backup_path
        try:
            _atomic_write_bytes(backup_path, original_bytes, mode=0o600)
            atomic_write_json(
                metadata_path,
                {
                    "proposal_id": proposal.proposal_id,
                    "page_id": page.page_id,
                    "base_revision": proposal.base_revision,
                    "created_at": utc_now(),
                },
            )
            with suppress(OSError):
                metadata_path.chmod(0o600)
        except Exception:
            backup_path.unlink(missing_ok=True)
            metadata_path.unlink(missing_ok=True)
            raise
        return backup_path

    @staticmethod
    def _restore_canonical_page(
        path: Path,
        original_bytes: bytes,
        *,
        expected_revision: str,
        vault_root: Path,
    ) -> None:
        current = parse_page(path, vault_root=vault_root)
        if current.revision != expected_revision:
            raise ProposalApplicationError(
                "canonical page changed during rollback; use retained recovery backup"
            )
        try:
            _atomic_write_bytes(path, original_bytes)
        except OSError as exc:
            raise VaultError("failed to restore canonical page from backup") from exc


def _candidate_claim_mapping(candidate: Mapping[str, Any]) -> dict[str, Any]:
    mapping = dict(candidate)
    mapping.pop("page_id", None)
    return mapping


def _mapping_text(mapping: Mapping[str, Any], key: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value:
        raise ProposalValidationError(f"candidate requires {key}")
    return value


def _validate_query_request(
    question: object,
    *,
    scope: object,
    max_results: object,
) -> None:
    if not isinstance(question, str):
        raise QueryValidationError("question must be text")
    if len(question) > 4096:
        raise QueryValidationError("question exceeds 4096 characters")
    if scope is not None and not isinstance(scope, str):
        raise QueryValidationError("scope must be text")
    if isinstance(scope, str):
        try:
            validate_scope(scope)
        except PolicyError as exc:
            raise QueryValidationError("scope is malformed") from exc
    if max_results is not None and (
        not isinstance(max_results, int)
        or isinstance(max_results, bool)
        or not 1 <= max_results <= 100
    ):
        raise QueryValidationError("max_results must be between 1 and 100")


def _proposal_claim_id() -> str:
    return new_id("clm")


def _atomic_write_bytes(path: Path, content: bytes, *, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if mode is not None:
            with suppress(OSError):
                temporary.chmod(mode)
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def _elapsed_ms(started: int) -> int:
    return max(0, (time.perf_counter_ns() - started) // 1_000_000)


__all__ = [
    "PersonalCanonService",
    "ProjectAuthenticationError",
    "ProposalApplicationError",
    "ProposalPermissionError",
    "ProposalSubmission",
    "ProposalValidationError",
    "QueryResponse",
    "QueryValidationError",
    "ServiceError",
]
