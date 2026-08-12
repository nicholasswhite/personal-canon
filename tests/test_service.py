from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

import personal_canon.service as service_module
from personal_canon.config import Settings
from personal_canon.control import ControlPlane
from personal_canon.models import ClaimStatus
from personal_canon.service import (
    PersonalCanonService,
    ProjectAuthenticationError,
    ProposalApplicationError,
    ProposalPermissionError,
    ProposalValidationError,
    QueryValidationError,
)
from personal_canon.vault import load_vault

EXAMPLE_VAULT = Path(__file__).parents[1] / "examples" / "fictional-vault"


def _service(
    tmp_path: Path,
    *,
    allow_scopes: tuple[str, ...] = (
        "profile.communication-style",
        "profile.health",
        "projects.orbit-atlas",
    ),
    deny_scopes: tuple[str, ...] = (),
    proposal_scopes: tuple[str, ...] = ("projects.orbit-atlas",),
    include_provenance: bool = True,
) -> tuple[PersonalCanonService, Path, str, str]:
    vault = tmp_path / "vault"
    runtime = tmp_path / "runtime"
    project_root = tmp_path / "project"
    shutil.copytree(EXAMPLE_VAULT, vault)
    project_root.mkdir()
    settings = Settings(vault, runtime)
    control = ControlPlane(settings.control_db)
    registration = control.register_project(project_root, purpose="Fictional service test")
    assert registration.gateway_token is not None
    control.set_policy(
        registration.project.project_id,
        purpose="Fictional service policy",
        allow_scopes=allow_scopes,
        deny_scopes=deny_scopes,
        proposal_scopes=proposal_scopes,
        allowed_sensitivities=("general", "contextual", "sensitive"),
        maximum_results=20,
        include_provenance=include_provenance,
    )
    service = PersonalCanonService(settings, control=control)
    service.rebuild_index()
    return service, project_root, registration.gateway_token, registration.project.project_id


def _candidate(
    *,
    statement: str = "Orbit Atlas prefers fictional offline chart exports.",
    source_id: str = "src_demo_project_001",
) -> dict[str, Any]:
    return {
        "statement": statement,
        "kind": "tentative_observation",
        "confidence": "medium",
        "status": "candidate",
        "sensitivity": "contextual",
        "sources": [source_id],
        "qualifiers": ["Synthetic proposal for service testing."],
    }


def _orbit_page(service: PersonalCanonService):
    return next(
        page
        for page in load_vault(service.vault_path).pages
        if page.page_id == "projects.orbit-atlas"
    )


def _submit(
    service: PersonalCanonService,
    token: str,
    *,
    candidate: dict[str, Any] | None = None,
):
    return service.submit_proposal(
        token=token,
        page_id="projects.orbit-atlas",
        candidate=candidate or _candidate(),
        basis="A fictional project note supports this candidate.",
        confidence="medium",
    )


def test_explicit_scope_never_searches_other_authorized_grants(tmp_path: Path) -> None:
    service, project_root, _token, _project_id = _service(tmp_path)

    response = service.query(
        "Rowan",
        project_root=project_root,
        scope="profile.communication-style",
    )

    assert response.schema_version == 1
    assert response.status == "ok"
    assert {result.page_id for result in response.results} == {
        "profile.communication-style"
    }
    assert all("moon-dust" not in result.statement for result in response.results)


def test_scope_none_searches_effective_allow_roots_and_audits_all(tmp_path: Path) -> None:
    service, _project_root, token, project_id = _service(
        tmp_path,
        deny_scopes=("profile.health",),
    )

    response = service.query("Rowan", token=token)

    assert response.status == "ok"
    assert {result.page_id for result in response.results} == {
        "profile.communication-style"
    }
    event = service.control.list_audit_events(
        project_id=project_id,
        event_type="query",
        limit=1,
    )[0]
    assert event.decision == "allow"
    assert event.requested_scopes == (
        "profile.communication-style",
        "projects.orbit-atlas",
    )
    assert event.matched_scopes == event.requested_scopes
    assert event.query_digest is not None


def test_denied_empty_and_unknown_identity_are_generic_and_minimized(
    tmp_path: Path,
) -> None:
    service, project_root, _token, project_id = _service(
        tmp_path,
        deny_scopes=("profile.health",),
    )

    denied = service.query("silver moon-dust", project_root=project_root, scope="profile.health")
    empty = service.query(
        "wordthatdoesnotexist",
        project_root=project_root,
        scope="profile.communication-style",
    )
    unknown = service.query("private question text", token="not-a-token")

    assert denied.status == empty.status == unknown.status == "no_authorized_results"
    assert denied.results == empty.results == unknown.results == ()
    events = service.control.list_audit_events(event_type="query", limit=3)
    assert events[0].project_id is None
    assert events[0].reason_code == "unresolved_identity"
    assert events[0].query_digest is not None
    assert events[1].project_id == project_id and events[1].decision == "allow"
    assert events[2].project_id == project_id and events[2].decision == "deny"
    assert all(event.result_claim_ids == () for event in events if event.decision == "deny")
    assert all("private question text" not in repr(event) for event in events)


def test_policy_can_suppress_provenance_in_response(tmp_path: Path) -> None:
    service, _project_root, token, _project_id = _service(
        tmp_path,
        include_provenance=False,
    )

    response = service.query(
        "evidence recommendations",
        token=token,
        scope="profile.communication-style",
    )

    assert response.status == "ok"
    assert response.results
    assert all(result.source_ids == () for result in response.results)


def test_query_shape_is_bounded_before_index_use(tmp_path: Path) -> None:
    service, _root, token, project_id = _service(tmp_path)

    with pytest.raises(QueryValidationError, match="4096"):
        service.query("q" * 4097, token=token)
    with pytest.raises(QueryValidationError, match="max_results"):
        service.query("feedback", token=token, max_results=101)

    events = service.control.list_audit_events(
        project_id=project_id, event_type="query", limit=2
    )
    assert len(events) == 2
    assert all(event.decision == "deny" for event in events)
    assert all(event.reason_code == "invalid_query" for event in events)
    assert all(event.result_count == 0 and event.result_claim_ids == () for event in events)
    assert events[0].query_digest is not None
    assert "q" * 4097 not in repr(events)


def test_transport_denials_are_minimized_and_resolve_valid_tokens(tmp_path: Path) -> None:
    service, _root, token, project_id = _service(tmp_path)

    service.audit_transport_denial(
        operation="query", reason_code="invalid_transport", token=token
    )
    service.audit_transport_denial(
        operation="proposal", reason_code="authentication_required"
    )

    query_event = service.control.list_audit_events(event_type="query", limit=1)[0]
    proposal_event = service.control.list_audit_events(
        event_type="proposal_submission", limit=1
    )[0]
    assert query_event.project_id == project_id
    assert query_event.decision == "deny"
    assert query_event.reason_code == "invalid_transport"
    assert query_event.query_digest is None
    assert proposal_event.project_id is None
    assert proposal_event.reason_code == "authentication_required"
    assert token not in repr((query_event, proposal_event))


def test_manual_restriction_makes_stale_index_fail_closed(tmp_path: Path) -> None:
    service, project_root, _token, project_id = _service(tmp_path)
    page = next(
        page
        for page in load_vault(service.vault_path).pages
        if page.page_id == "profile.communication-style"
    )
    assert page.path is not None
    before = service.query(
        "evidence recommendations",
        project_root=project_root,
        scope=page.page_id,
    )
    assert before.status == "ok"

    text = page.path.read_text(encoding="utf-8")
    page.path.write_text(
        text.replace("sensitivity: general", "sensitivity: prohibited"),
        encoding="utf-8",
    )

    denied = service.query(
        "evidence recommendations",
        project_root=project_root,
        scope=page.page_id,
    )
    assert denied.status == "no_authorized_results"
    event = service.control.list_audit_events(
        project_id=project_id, event_type="query", limit=1
    )[0]
    assert event.reason_code == "stale_index"
    assert event.result_claim_ids == ()


def test_proposal_submit_is_validated_and_never_mutates_vault(tmp_path: Path) -> None:
    service, _project_root, token, _project_id = _service(tmp_path)
    page = _orbit_page(service)
    assert page.path is not None
    before = page.path.read_bytes()

    submission = _submit(service, token)

    assert submission.schema_version == 1
    assert submission.status == "pending_review"
    assert page.path.read_bytes() == before
    proposal = service.control.get_proposal(submission.proposal_id)
    assert proposal.base_revision == page.revision
    assert proposal.source_refs == ("src_demo_project_001",)
    assert proposal.candidate["claim_id"].startswith("clm_")


def test_unknown_source_is_rejected_before_proposal_storage(tmp_path: Path) -> None:
    service, _project_root, token, _project_id = _service(tmp_path)

    with pytest.raises(ProposalValidationError, match="candidate is invalid"):
        _submit(service, token, candidate=_candidate(source_id="src_unknown_fictional"))

    assert service.control.list_proposals() == ()


def test_invalid_and_policy_denied_proposals_are_audited_and_permission_errors(
    tmp_path: Path,
) -> None:
    service, _project_root, _token, _project_id = _service(
        tmp_path,
        proposal_scopes=(),
    )

    with pytest.raises(ProjectAuthenticationError):
        _submit(service, "not-a-token")
    invalid_event = service.control.list_audit_events(
        event_type="proposal_submission", limit=1
    )[0]
    assert invalid_event.project_id is None
    assert invalid_event.decision == "deny"
    assert invalid_event.reason_code == "unresolved_identity"

    service_allowed, _root, valid_token, project_id = _service(
        tmp_path / "denied",
        proposal_scopes=(),
    )
    before_count = len(
        service_allowed.control.list_audit_events(
            project_id=project_id, event_type="proposal_submission"
        )
    )
    with pytest.raises(ProposalPermissionError):
        _submit(service_allowed, valid_token)
    after = service_allowed.control.list_audit_events(
        project_id=project_id, event_type="proposal_submission"
    )
    assert len(after) == before_count + 1
    assert after[0].decision == "deny"


def test_policy_preauthorization_prevents_page_existence_oracle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, _root, token, project_id = _service(tmp_path, proposal_scopes=())

    def fail_vault_read(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("vault must not be read before policy authorization")

    monkeypatch.setattr(service_module, "load_vault", fail_vault_read)
    messages = []
    for page_id in ("projects.orbit-atlas", "projects.nonexistent-fictional"):
        with pytest.raises(ProposalPermissionError) as caught:
            service.submit_proposal(
                token=token,
                page_id=page_id,
                candidate=_candidate(),
                basis="Fictional basis.",
                confidence="medium",
            )
        messages.append(str(caught.value))

    assert messages[0] == messages[1]
    assert service.control.list_proposals() == ()
    events = service.control.list_audit_events(
        project_id=project_id,
        event_type="proposal_submission",
        limit=2,
    )
    assert len(events) == 2
    assert all(event.decision == "deny" for event in events)
    assert all(event.result_claim_ids == () for event in events)
    assert all("Orbit Atlas" not in repr(event) for event in events)


def test_malformed_authorized_candidate_is_generic_and_audited(tmp_path: Path) -> None:
    service, _root, token, project_id = _service(tmp_path)
    private_statement = "Private fictional malformed candidate words."
    malformed = _candidate(statement=private_statement)
    malformed["kind"] = "not-a-real-kind"

    with pytest.raises(ProposalValidationError) as caught:
        _submit(service, token, candidate=malformed)

    assert str(caught.value) == "proposal candidate is invalid"
    assert str(service.vault_path) not in str(caught.value)
    assert private_statement not in str(caught.value)
    event = service.control.list_audit_events(
        project_id=project_id,
        event_type="proposal_submission",
        limit=1,
    )[0]
    assert event.decision == "deny"
    assert event.reason_code == "invalid_proposal"
    assert private_statement not in repr(event)


def test_reject_and_defer_do_not_mutate_canonical_bytes(tmp_path: Path) -> None:
    service, _project_root, token, _project_id = _service(tmp_path)
    page = _orbit_page(service)
    assert page.path is not None
    original = page.path.read_bytes()

    rejected = _submit(service, token, candidate=_candidate(statement="Rejected fictional claim."))
    assert service.review_proposal(
        rejected.proposal_id,
        status="rejected",
        reviewed_by="owner",
    ).status == "rejected"
    deferred = _submit(service, token, candidate=_candidate(statement="Deferred fictional claim."))
    assert service.review_proposal(
        deferred.proposal_id,
        status="deferred",
        reviewed_by="owner",
    ).status == "deferred"
    assert page.path.read_bytes() == original


def test_accept_promotes_candidate_rebuilds_and_retains_exact_backup(tmp_path: Path) -> None:
    service, _project_root, token, _project_id = _service(tmp_path)
    page = _orbit_page(service)
    assert page.path is not None
    original = page.path.read_bytes()
    submission = _submit(service, token)

    accepted = service.review_proposal(
        submission.proposal_id,
        status="accepted",
        reviewed_by="owner",
    )

    assert accepted.status == "accepted"
    updated = next(
        item for item in load_vault(service.vault_path).pages if item.page_id == page.page_id
    )
    added_id = str(service.control.get_proposal(submission.proposal_id).candidate["claim_id"])
    added = next(claim for claim in updated.claims if claim.claim_id == added_id)
    assert added.status is ClaimStatus.CURRENT
    assert added.reviewed_by == "owner"
    assert added.reviewed_at is not None and added.reviewed_at.tzinfo is not None
    backup = service.settings.runtime_path / "recovery" / f"{submission.proposal_id}.md"
    assert backup.read_bytes() == original
    response = service.query("offline chart exports", token=token, scope=page.page_id)
    assert {result.claim_id for result in response.results} >= {added_id}
    assert service.control.list_audit_events(event_type="index_rebuild", limit=1)[
        0
    ].proposal_id == submission.proposal_id


def test_failed_index_rebuild_rolls_back_bytes_and_leaves_proposal_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, _project_root, token, _project_id = _service(tmp_path)
    page = _orbit_page(service)
    assert page.path is not None
    original = page.path.read_bytes()
    submission = _submit(service, token)

    def fail_rebuild(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("synthetic rebuild failure")

    monkeypatch.setattr(service_module, "rebuild_index", fail_rebuild)
    with pytest.raises(ProposalApplicationError, match="restored"):
        service.review_proposal(
            submission.proposal_id,
            status="accepted",
            reviewed_by="owner",
        )

    assert page.path.read_bytes() == original
    assert service.control.get_proposal(submission.proposal_id).status == "pending_review"
    backup = service.settings.runtime_path / "recovery" / f"{submission.proposal_id}.md"
    assert backup.read_bytes() == original
    assert not service.index_path.exists()


def test_stale_acceptance_never_overwrites_intervening_manual_edit(tmp_path: Path) -> None:
    service, _project_root, token, _project_id = _service(tmp_path)
    page = _orbit_page(service)
    assert page.path is not None
    submission = _submit(service, token)
    edited = page.path.read_text(encoding="utf-8").replace(
        "A fictional project domain used for proposal authorization.",
        "A fictional project domain with an intervening owner edit.",
    )
    page.path.write_text(edited, encoding="utf-8", newline="")
    edited_bytes = page.path.read_bytes()

    with pytest.raises(ProposalApplicationError):
        service.review_proposal(
            submission.proposal_id,
            status="accepted",
            reviewed_by="owner",
        )

    assert page.path.read_bytes() == edited_bytes
    assert service.control.get_proposal(submission.proposal_id).status == "pending_review"


def test_failed_review_commit_rolls_back_bytes_and_index(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, _project_root, token, _project_id = _service(tmp_path)
    page = _orbit_page(service)
    assert page.path is not None
    original = page.path.read_bytes()
    submission = _submit(service, token)
    original_review = service.control.review_proposal

    def fail_accepted_review(*args: Any, **kwargs: Any):
        if kwargs.get("status") == "accepted":
            raise RuntimeError("synthetic review commit failure")
        return original_review(*args, **kwargs)

    monkeypatch.setattr(service.control, "review_proposal", fail_accepted_review)
    with pytest.raises(ProposalApplicationError, match="restored"):
        service.review_proposal(
            submission.proposal_id,
            status="accepted",
            reviewed_by="owner",
        )

    assert page.path.read_bytes() == original
    assert service.control.get_proposal(submission.proposal_id).status == "pending_review"
    response = service.query("offline chart exports", token=token, scope=page.page_id)
    proposal = service.control.get_proposal(submission.proposal_id)
    assert proposal.candidate["claim_id"] not in {
        result.claim_id for result in response.results
    }
    rebuild_events = service.control.list_audit_events(
        event_type="index_rebuild", limit=100
    )
    assert not any(event.proposal_id == submission.proposal_id for event in rebuild_events)
