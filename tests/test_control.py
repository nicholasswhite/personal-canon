from __future__ import annotations

import os
import sqlite3
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from personal_canon.audit import digest_query
from personal_canon.control import (
    APPLICATION_ID,
    SCHEMA_VERSION,
    ControlPlane,
    ProposalAuthorizationError,
    ProposalStateError,
    SchemaVersionError,
)
from personal_canon.policy import PolicyConflictError, PolicyError


def make_control(tmp_path: Path) -> tuple[ControlPlane, Path]:
    database = tmp_path / "runtime" / "control.db"
    return ControlPlane(database), database


def register(control: ControlPlane, tmp_path: Path):
    root = tmp_path / "project-alpha"
    root.mkdir(exist_ok=True)
    return control.register_project(
        root, purpose="Fictional Project Alpha acceptance fixture"
    )


def configure_policy(control: ControlPlane, project_id: str):
    return control.set_policy(
        project_id,
        purpose="Fictional least-privilege test policy",
        allow_scopes=("profile",),
        deny_scopes=("profile.health",),
        proposal_scopes=("projects.alpha",),
        allowed_sensitivities=("general", "contextual"),
        maximum_results=5,
    )


def test_schema_version_and_future_schema_refusal(tmp_path: Path) -> None:
    control, database = make_control(tmp_path)
    assert control.schema_version == SCHEMA_VERSION
    with sqlite3.connect(database) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        assert connection.execute("PRAGMA application_id").fetchone()[0] == APPLICATION_ID

    future_database = tmp_path / "future.db"
    with sqlite3.connect(future_database) as connection:
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    with pytest.raises(SchemaVersionError, match="incompatible"):
        ControlPlane(future_database)


def test_control_database_with_another_application_identity_fails_closed(
    tmp_path: Path,
) -> None:
    _control, database = make_control(tmp_path)
    with sqlite3.connect(database) as connection:
        connection.execute("PRAGMA application_id = 1")

    with pytest.raises(SchemaVersionError, match="identity is incompatible"):
        ControlPlane(database)


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode-bit behavior")
def test_control_storage_has_restrictive_posix_modes(tmp_path: Path) -> None:
    _control, database = make_control(tmp_path)

    assert stat.S_IMODE(database.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(database.stat().st_mode) == 0o600


def test_project_registration_is_stable_and_token_is_returned_once(
    tmp_path: Path,
) -> None:
    control, database = make_control(tmp_path)
    first = register(control, tmp_path)
    second = control.register_project(
        tmp_path / "project-alpha", purpose="A client cannot rewrite authority"
    )

    assert first.created is True
    assert first.gateway_token is not None
    assert first.gateway_token.startswith("pcn_")
    assert first.project.project_id.startswith("prj_")
    assert second.created is False
    assert second.project.project_id == first.project.project_id
    assert second.project.purpose == first.project.purpose
    assert second.gateway_token is None
    assert control.authenticate_gateway_token(first.gateway_token) == first.project

    with sqlite3.connect(database) as connection:
        stored = connection.execute(
            "SELECT gateway_token_hash FROM projects"
        ).fetchone()[0]
        assert stored.startswith("sha256:")
        assert stored != first.gateway_token


def test_token_rotation_and_revocation_fail_closed(tmp_path: Path) -> None:
    control, _ = make_control(tmp_path)
    registration = register(control, tmp_path)
    original = registration.gateway_token
    assert original is not None

    replacement = control.rotate_gateway_token(registration.project.project_id)
    assert replacement != original
    assert control.authenticate_gateway_token(original) is None
    assert control.authenticate_gateway_token(replacement) is not None

    revoked = control.revoke_project(registration.project.project_id)
    assert revoked.active is False
    assert revoked.revision == 3
    assert control.authenticate_gateway_token(replacement) is None
    decision = control.evaluate_policy(
        registration.project.project_id, "profile.communication-style"
    )
    assert (decision.allowed, decision.reason_code) == (False, "project_revoked")


def test_authoritative_policy_defaults_to_deny_and_denies_take_precedence(
    tmp_path: Path,
) -> None:
    control, _ = make_control(tmp_path)
    registration = register(control, tmp_path)
    project_id = registration.project.project_id

    missing = control.evaluate_policy(project_id, "profile.communication-style")
    assert (missing.allowed, missing.reason_code) == (False, "no_policy")

    policy = configure_policy(control, project_id)
    assert policy.revision == 1
    allowed = control.evaluate_policy(
        project_id,
        "profile.communication-style",
        sensitivity="general",
        requested_results=99,
    )
    assert allowed.allowed is True
    assert allowed.matched_allow_scopes == ("profile",)
    assert allowed.effective_maximum_results == 5

    denied = control.evaluate_policy(project_id, "profile.health.allergies")
    assert (denied.allowed, denied.reason_code) == (False, "explicit_deny")
    assert denied.matched_deny_scopes == ("profile.health",)

    unrelated = control.evaluate_policy(project_id, "career.history")
    assert (unrelated.allowed, unrelated.reason_code) == (
        False,
        "no_matching_allow",
    )


def test_sensitivity_disabled_expiry_and_policy_revision_checks(tmp_path: Path) -> None:
    control, _ = make_control(tmp_path)
    project_id = register(control, tmp_path).project.project_id
    first = configure_policy(control, project_id)

    sensitive = control.evaluate_policy(
        project_id, "profile.communication-style", sensitivity="sensitive"
    )
    sealed = control.evaluate_policy(
        project_id, "profile.communication-style", sensitivity="sealed"
    )
    assert sensitive.reason_code == "sensitivity_not_allowed"
    assert sealed.reason_code == "sensitivity_not_allowed"

    with pytest.raises(PolicyConflictError):
        control.set_policy(
            project_id,
            purpose="raced policy update",
            expected_revision=0,
        )

    disabled = control.set_policy(
        project_id,
        purpose="disabled policy revision",
        enabled=False,
        expected_revision=first.revision,
    )
    assert disabled.revision == 2
    assert control.evaluate_policy(
        project_id, "profile.communication-style"
    ).reason_code == "policy_disabled"

    expired_at = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    expired = control.set_policy(
        project_id,
        purpose="expired policy revision",
        allow_scopes=("profile",),
        allowed_sensitivities=("general",),
        expires_at=expired_at,
        expected_revision=disabled.revision,
    )
    assert expired.revision == 3
    assert control.evaluate_policy(
        project_id, "profile.communication-style"
    ).reason_code == "policy_expired"


def test_sensitivity_grant_is_a_cumulative_index_safe_ceiling(tmp_path: Path) -> None:
    control, _ = make_control(tmp_path)
    project_id = register(control, tmp_path).project.project_id
    policy = control.set_policy(
        project_id,
        purpose="Cumulative sensitivity fixture",
        allow_scopes=("profile",),
        # A sparse input is normalized rather than passed to index filtering as
        # an ambiguous set.
        allowed_sensitivities=("general", "sensitive"),
    )

    assert policy.allowed_sensitivities == (
        "general",
        "contextual",
        "sensitive",
    )
    assert policy.sensitivity_ceiling == "sensitive"
    contextual_decision = control.evaluate_policy(
        project_id, "profile.communication-style", sensitivity="contextual"
    )
    assert contextual_decision.allowed
    assert contextual_decision.sensitivity_ceiling == "sensitive"
    assert control.evaluate_policy(
        project_id, "profile.communication-style", sensitivity="sensitive"
    ).allowed
    assert not control.evaluate_policy(
        project_id, "profile.communication-style", sensitivity="sealed"
    ).allowed

    with pytest.raises(PolicyError, match="not grantable"):
        control.set_policy(
            project_id,
            purpose="Unsafe sealed grant",
            allow_scopes=("profile",),
            allowed_sensitivities=("sealed",),
        )


def test_malformed_policy_inputs_fail_closed(tmp_path: Path) -> None:
    control, _ = make_control(tmp_path)
    project_id = register(control, tmp_path).project.project_id
    configure_policy(control, project_id)

    malformed = control.evaluate_policy(project_id, "profile..health")
    unknown = control.evaluate_policy(
        project_id, "profile.communication-style", sensitivity="top-secret"
    )
    invalid_limit = control.evaluate_policy(
        project_id, "profile.communication-style", requested_results=0
    )
    assert malformed.reason_code == "malformed_scope"
    assert unknown.reason_code == "unknown_sensitivity"
    assert invalid_limit.reason_code == "invalid_result_limit"


def test_query_audit_is_minimized_and_append_only(tmp_path: Path) -> None:
    control, database = make_control(tmp_path)
    registration = register(control, tmp_path)
    project_id = registration.project.project_id
    configure_policy(control, project_id)
    decision = control.evaluate_policy(
        project_id, "profile.communication-style", requested_results=2
    )
    query = "What fictional feedback style is preferred?"
    event = control.audit_query_decision(
        decision,
        result_claim_ids=("clm_demo_communication_001",),
        latency_ms=3,
        query_digest=digest_query(query),
    )

    assert event.result_count == 1
    assert event.query_digest == digest_query(query)
    assert not hasattr(event, "query_text")
    assert not hasattr(event, "result_text")
    assert not hasattr(event, "token")

    with sqlite3.connect(database) as connection:
        columns = {
            row[1] for row in connection.execute("PRAGMA table_info(audit_events)")
        }
        assert "query_text" not in columns
        assert "result_text" not in columns
        assert "token" not in columns
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE audit_events SET decision = 'deny' WHERE event_id = ?",
                (event.event_id,),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "DELETE FROM audit_events WHERE event_id = ?", (event.event_id,)
            )


def test_denied_query_audit_cannot_identify_protected_results(tmp_path: Path) -> None:
    control, _ = make_control(tmp_path)
    project_id = register(control, tmp_path).project.project_id
    configure_policy(control, project_id)
    denied = control.evaluate_policy(project_id, "profile.health")

    with pytest.raises(ValueError, match="cannot identify protected results"):
        control.audit_query_decision(
            denied, result_claim_ids=("clm_secret",), result_count=1
        )
    event = control.audit_query_decision(denied)
    assert event.decision == "deny"
    assert event.result_claim_ids == ()
    assert event.result_count == 0


def test_proposals_are_scope_checked_immutable_and_reviewed_transactionally(
    tmp_path: Path,
) -> None:
    control, database = make_control(tmp_path)
    project_id = register(control, tmp_path).project.project_id
    configure_policy(control, project_id)

    with pytest.raises(ProposalAuthorizationError) as denied:
        control.submit_proposal(
            project_id,
            operation="add_claim",
            page_id="profile.communication-style",
            base_revision="sha256:fictional-base",
            candidate={"statement": "Fictional candidate", "sensitivity": "general"},
            basis="Fictional discussion",
            confidence="medium",
            source_refs=("src_demo_001",),
        )
    assert denied.value.decision.reason_code == "no_proposal_grant"
    assert control.list_proposals() == ()

    proposal = control.submit_proposal(
        project_id,
        operation="add_claim",
        page_id="projects.alpha",
        base_revision="sha256:fictional-base",
        candidate={
            "statement": "Project Alpha should work offline.",
            "kind": "tentative_observation",
            "sensitivity": "contextual",
        },
        basis="Fictional project discussion",
        confidence="medium",
        source_refs=("src_demo_project_001",),
    )
    assert proposal.status == "pending_review"

    with (
        sqlite3.connect(database) as connection,
        pytest.raises(sqlite3.IntegrityError, match="proposals are immutable"),
    ):
        connection.execute(
            "UPDATE proposals SET basis = 'rewritten' WHERE proposal_id = ?",
            (proposal.proposal_id,),
        )

    deferred = control.review_proposal(
        proposal.proposal_id,
        status="deferred",
        reviewed_by="owner",
        note="Needs fictional owner confirmation.",
        metadata={"narrow_to": "offline export"},
        expected_status="pending_review",
    )
    assert deferred.status == "deferred"
    assert deferred.candidate == proposal.candidate
    accepted = control.review_proposal(
        proposal.proposal_id,
        status="accepted",
        reviewed_by="owner",
        metadata={"accepted_candidate": dict(proposal.candidate)},
        expected_status="deferred",
    )
    assert accepted.status == "accepted"
    assert accepted.latest_review is not None
    assert accepted.latest_review.reviewed_by == "owner"
    with pytest.raises(ProposalStateError, match="terminal"):
        control.review_proposal(
            proposal.proposal_id, status="rejected", reviewed_by="owner"
        )

    event_types = [event.event_type for event in control.list_audit_events(limit=50)]
    assert event_types.count("proposal_submission") == 2
    assert event_types.count("proposal_review") == 2


def test_list_proposals_filters_latest_status_before_order_and_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    control, _database = make_control(tmp_path)
    project_id = register(control, tmp_path).project.project_id
    configure_policy(control, project_id)
    timestamp_counter = 0
    timestamp_base = datetime(2026, 1, 1, tzinfo=UTC)

    def ordered_timestamp() -> str:
        nonlocal timestamp_counter
        timestamp_counter += 1
        return (
            timestamp_base + timedelta(microseconds=timestamp_counter)
        ).isoformat(timespec="microseconds").replace("+00:00", "Z")

    monkeypatch.setattr("personal_canon.control.utc_now", ordered_timestamp)

    def submit(label: str):
        return control.submit_proposal(
            project_id,
            operation="add_claim",
            page_id="projects.alpha",
            base_revision="sha256:fictional-base",
            candidate={
                "statement": f"Fictional {label} candidate.",
                "kind": "tentative_observation",
                "sensitivity": "contextual",
            },
            basis="Fictional project discussion",
            confidence="medium",
            source_refs=("src_demo_project_001",),
        )

    older_pending = submit("older pending")
    older_deferred = submit("older deferred")
    control.review_proposal(
        older_deferred.proposal_id,
        status="deferred",
        reviewed_by="owner",
    )

    for index in range(3):
        newer_terminal = submit(f"newer terminal {index}")
        control.review_proposal(
            newer_terminal.proposal_id,
            status="rejected",
            reviewed_by="owner",
        )

    pending = control.list_proposals(
        project_id=project_id,
        status="pending_review",
        limit=1,
    )
    deferred = control.list_proposals(
        project_id=project_id,
        status="deferred",
        limit=1,
    )

    assert [proposal.proposal_id for proposal in pending] == [
        older_pending.proposal_id
    ]
    assert [proposal.proposal_id for proposal in deferred] == [
        older_deferred.proposal_id
    ]


def test_project_revocation_and_policy_change_are_auditable(tmp_path: Path) -> None:
    control, _ = make_control(tmp_path)
    project_id = register(control, tmp_path).project.project_id
    configure_policy(control, project_id)
    control.revoke_project(project_id)

    events = control.list_audit_events(project_id=project_id)
    assert {event.event_type for event in events} >= {
        "project_registration",
        "policy_change",
        "project_revocation",
    }
    assert all(event.timestamp_utc.endswith("Z") for event in events)
