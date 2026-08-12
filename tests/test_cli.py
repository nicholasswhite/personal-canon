from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

import pytest

import personal_canon.cli as cli
from personal_canon.config import load_settings
from personal_canon.control import ControlPlane
from personal_canon.service import PersonalCanonService, ProposalApplicationError
from personal_canon.vault import load_vault


def invoke(
    capsys: pytest.CaptureFixture[str],
    runtime: Path,
    *arguments: str,
) -> tuple[int, dict[str, Any]]:
    code = cli.main(["--runtime", str(runtime), *arguments])
    captured = capsys.readouterr()
    output = captured.out if captured.out else captured.err
    assert output, "CLI must return one JSON document"
    return code, json.loads(output)


def initialize(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> tuple[Path, Path]:
    vault = tmp_path / "external-vault"
    runtime = tmp_path / "runtime"
    code, payload = invoke(capsys, runtime, "init", "--vault", str(vault))
    assert code == 0
    assert payload["action"] == "initialized"
    return vault, runtime


def add_fictional_content(vault: Path) -> None:
    (vault / "sources.yaml").write_text(
        """schema_version: 1
sources:
  - source_id: src_fictional_comet_001
    source_type: owner_entry
    observed_at: 2026-05-01T12:00:00Z
    location: local://fictional/comet/001
    content_digest: sha256:fictional-comet-only
    retention: owner_controlled
    notes: Fictional CLI fixture.
""",
        encoding="utf-8",
    )
    profile = vault / "profile"
    profile.mkdir()
    (profile / "communication.md").write_text(
        """---
schema_version: 1
page_id: profile.communication
title: Fictional Communication
classification: general
claims:
  - claim_id: clm_fictional_comet_001
    statement: Aster prefers concise comet feedback during fictional reviews.
    kind: explicit_preference
    confidence: confirmed
    status: current
    sensitivity: general
    sources:
      - src_fictional_comet_001
---

# Fictional Communication

Synthetic content used only by CLI tests.
""",
        encoding="utf-8",
    )
    projects = vault / "projects"
    projects.mkdir()
    (projects / "alpha.md").write_text(
        """---
schema_version: 1
page_id: projects.alpha
title: Fictional Project Alpha
classification: general
claims: []
---

# Fictional Project Alpha

An empty target page for proposal tests.
""",
        encoding="utf-8",
    )


def register_project(
    capsys: pytest.CaptureFixture[str], runtime: Path, root: Path
) -> tuple[str, dict[str, Any]]:
    root.mkdir()
    code, payload = invoke(
        capsys,
        runtime,
        "project",
        "register",
        str(root),
        "--purpose",
        "Fictional local project fixture.",
    )
    assert code == 0
    registration = payload["registration"]
    return str(registration["project"]["project_id"]), registration


def test_vault_init_is_external_and_force_never_overwrites(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine = tmp_path / "engine"
    engine.mkdir()
    monkeypatch.setattr(cli, "discover_engine_root", lambda: engine)
    runtime = tmp_path / "runtime"

    code, payload = invoke(
        capsys, runtime, "vault", "init", str(engine / "private-vault")
    )
    assert code == 1
    assert payload["error"]["code"] == "path_boundary_error"

    vault = tmp_path / "external-vault"
    vault.mkdir()
    note = vault / "owner-note.txt"
    note.write_text("preserve exactly", encoding="utf-8")
    code, _ = invoke(capsys, runtime, "vault", "init", str(vault))
    assert code == 1

    code, payload = invoke(
        capsys, runtime, "vault", "init", str(vault), "--force"
    )
    assert code == 0
    assert payload["created"] is True
    assert note.read_text(encoding="utf-8") == "preserve exactly"
    before = {path.name: path.read_bytes() for path in vault.iterdir()}

    code, payload = invoke(
        capsys, runtime, "vault", "init", str(vault), "--force"
    )
    assert code == 1
    assert payload["error"]["code"] == "file_exists_error"
    assert {path.name: path.read_bytes() for path in vault.iterdir()} == before


def test_init_validate_index_status_and_doctor_use_separate_storage(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    vault, runtime = initialize(capsys, tmp_path)

    assert "fiction" not in (vault / "index.md").read_text(encoding="utf-8").casefold()
    assert "fiction" not in (vault / "sources.yaml").read_text(encoding="utf-8").casefold()
    assert not runtime.is_relative_to(vault)
    assert not vault.is_relative_to(runtime)
    init_events = ControlPlane(runtime / "control.sqlite3").list_audit_events(
        event_type="index_rebuild"
    )
    assert len(init_events) == 1
    assert init_events[0].actor_type == "admin"
    assert init_events[0].decision == "completed"
    assert init_events[0].result_count == 0
    assert init_events[0].reason_code == "full_rebuild"

    code, validation = invoke(capsys, runtime, "vault", "validate")
    assert code == 0
    assert validation["page_count"] == 1
    assert validation["claim_count"] == 0

    code, status = invoke(capsys, runtime, "index", "status")
    assert code == 0
    assert status["exists"] is True
    assert status["current"] is True
    assert status["metadata"]["claim_count"] == "0"

    code, doctor = invoke(capsys, runtime, "doctor")
    assert code == 0
    assert doctor["status"] == "ok"
    vault_check = next(item for item in doctor["checks"] if item["name"] == "vault")
    assert vault_check["detail"] == {"claims": 0, "pages": 1, "sources": 0}
    assert "body" not in json.dumps(doctor)


def test_index_status_and_doctor_detect_manual_vault_edits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    vault, runtime = initialize(capsys, tmp_path)
    index_page = vault / "index.md"
    index_page.write_text(
        index_page.read_text(encoding="utf-8")
        + "\nA fictional manual edit after the last rebuild.\n",
        encoding="utf-8",
    )

    code, status = invoke(capsys, runtime, "index", "status")
    assert code == 0
    assert status["exists"] is True
    assert status["current"] is False
    assert "fictional manual edit" not in json.dumps(status).casefold()

    code, doctor = invoke(capsys, runtime, "doctor")
    assert code == 1
    assert doctor["status"] == "unhealthy"
    search_check = next(
        item for item in doctor["checks"] if item["name"] == "search_index"
    )
    assert search_check == {
        "name": "search_index",
        "ok": False,
        "detail": "index is stale",
    }
    assert "fictional manual edit" not in json.dumps(doctor).casefold()

    code, _ = invoke(capsys, runtime, "index", "rebuild")
    assert code == 0
    code, status = invoke(capsys, runtime, "index", "status")
    assert code == 0
    assert status["current"] is True


def test_force_init_cannot_rebind_existing_policy_to_another_vault(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _vault, runtime = initialize(capsys, tmp_path)
    project = tmp_path / "project-alpha"
    project_id, _ = register_project(capsys, runtime, project)
    code, _ = invoke(capsys, runtime, "grant", project_id, "profile.communication")
    assert code == 0

    replacement = tmp_path / "replacement-vault"
    code, error = invoke(
        capsys,
        runtime,
        "init",
        "--vault",
        str(replacement),
        "--force",
    )

    assert code == 1
    assert error["error"]["code"] == "permission_error"
    assert not replacement.exists()


def test_policy_updates_preserve_every_existing_authoritative_field(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, runtime = initialize(capsys, tmp_path)
    project_root = tmp_path / "project-alpha"
    project_id, _ = register_project(capsys, runtime, project_root)

    code, first = invoke(
        capsys,
        runtime,
        "grant",
        project_id,
        "profile.communication",
        "--sensitivity",
        "contextual",
        "--maximum-results",
        "3",
        "--no-include-provenance",
        "--purpose",
        "Fictional preserved policy purpose.",
    )
    assert code == 0
    assert first["policy"]["revision"] == 1

    code, second = invoke(
        capsys, runtime, "deny", project_id, "profile.health"
    )
    assert code == 0
    policy = second["policy"]
    assert policy["allow_scopes"] == ["profile.communication"]
    assert policy["deny_scopes"] == ["profile.health"]
    assert policy["allowed_sensitivities"] == ["general", "contextual"]
    assert policy["maximum_results"] == 3
    assert policy["include_provenance"] is False
    assert policy["purpose"] == "Fictional preserved policy purpose."

    code, third = invoke(
        capsys,
        runtime,
        "grant",
        project_id,
        "projects.alpha",
        "--proposal",
    )
    assert code == 0
    assert third["policy"]["allow_scopes"] == ["profile.communication"]
    assert third["policy"]["deny_scopes"] == ["profile.health"]
    assert third["policy"]["proposal_scopes"] == ["projects.alpha"]
    assert third["policy"]["maximum_results"] == 3


def test_registered_root_queries_but_forged_descriptor_cannot_impersonate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    vault, runtime = initialize(capsys, tmp_path)
    add_fictional_content(vault)
    code, _ = invoke(capsys, runtime, "index", "rebuild")
    assert code == 0
    rebuild_events = ControlPlane(runtime / "control.sqlite3").list_audit_events(
        event_type="index_rebuild"
    )
    assert len(rebuild_events) == 2
    assert rebuild_events[0].result_count == 1
    assert rebuild_events[0].reason_code == "full_rebuild"

    alpha = tmp_path / "project-alpha"
    project_id, _ = register_project(capsys, runtime, alpha)
    code, _ = invoke(
        capsys, runtime, "grant", project_id, "profile.communication"
    )
    assert code == 0

    code, allowed = invoke(
        capsys,
        runtime,
        "query",
        "comet",
        "--project-root",
        str(alpha),
        "--scope",
        "profile.communication",
    )
    assert code == 0
    assert allowed["status"] == "ok"
    assert [item["claim_id"] for item in allowed["results"]] == [
        "clm_fictional_comet_001"
    ]

    beta = tmp_path / "project-beta"
    descriptor = beta / ".personal-canon" / "project.toml"
    descriptor.parent.mkdir(parents=True)
    descriptor.write_text(
        f'schema_version = 1\nproject_id = "{project_id}"\n', encoding="utf-8"
    )
    code, denied = invoke(
        capsys,
        runtime,
        "query",
        "comet",
        "--project-root",
        str(beta),
        "--scope",
        "profile.communication",
    )
    assert code == 0
    assert denied["status"] == "no_authorized_results"
    assert denied["results"] == []
    assert denied["schema_version"] == 1

    events = ControlPlane(runtime / "control.sqlite3").list_audit_events(limit=10)
    assert events[0].reason_code == "unresolved_identity"
    assert events[0].project_id is None

    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(
            ["query", "comet", "--project-id", project_id]
        )


def test_proposal_denial_is_audited_and_rejection_never_changes_vault(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    vault, runtime = initialize(capsys, tmp_path)
    add_fictional_content(vault)
    code, _ = invoke(capsys, runtime, "index", "rebuild")
    assert code == 0
    alpha = tmp_path / "project-alpha"
    project_id, _ = register_project(capsys, runtime, alpha)
    target = next(
        page for page in load_vault(vault).pages if page.page_id == "projects.alpha"
    )
    candidate = {
        "claim_id": "clm_fictional_candidate_001",
        "statement": "Fictional Project Alpha prefers local comet exports.",
        "kind": "tentative_observation",
        "confidence": "medium",
        "status": "current",
        "sensitivity": "general",
        "sources": ["src_fictional_comet_001"],
    }
    submit = (
        "proposal",
        "submit",
        "--project-root",
        str(alpha),
        "--page-id",
        "projects.alpha",
        "--base-revision",
        target.revision,
        "--candidate",
        json.dumps(candidate),
        "--basis",
        "Fictional project discussion.",
        "--confidence",
        "medium",
    )

    code, error = invoke(capsys, runtime, *submit)
    assert code == 1
    assert error["error"]["code"] == "proposal_permission_error"
    denied_events = ControlPlane(runtime / "control.sqlite3").list_audit_events(
        project_id=project_id,
        event_type="proposal_submission",
    )
    assert len(denied_events) == 1
    assert denied_events[0].decision == "deny"

    code, _ = invoke(
        capsys,
        runtime,
        "grant",
        project_id,
        "projects.alpha",
        "--proposal",
    )
    assert code == 0
    before = (vault / "projects" / "alpha.md").read_bytes()
    code, submitted = invoke(capsys, runtime, *submit)
    assert code == 0
    proposal_id = str(submitted["proposal"]["proposal_id"])

    code, rejected = invoke(
        capsys,
        runtime,
        "proposal",
        "reject",
        proposal_id,
        "--note",
        "Fictional owner declined this candidate.",
    )
    assert code == 0
    assert rejected["proposal"]["status"] == "rejected"
    assert (vault / "projects" / "alpha.md").read_bytes() == before


def test_project_admin_and_directive_destination_checks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, runtime = initialize(capsys, tmp_path)
    alpha = tmp_path / "project-alpha"
    project_id, registration = register_project(capsys, runtime, alpha)
    assert registration["gateway_token"]

    code, listing = invoke(capsys, runtime, "project", "list")
    assert code == 0
    assert [project["project_id"] for project in listing["projects"]] == [project_id]
    code, shown = invoke(capsys, runtime, "project", "show", project_id)
    assert code == 0
    assert shown["project"]["canonical_root"]

    other = tmp_path / "unregistered-destination"
    other.mkdir()
    code, error = invoke(
        capsys,
        runtime,
        "directive",
        "generate",
        project_id,
        "--project-root",
        str(other),
    )
    assert code == 1
    assert error["error"]["code"] == "permission_error"
    assert not (other / "PERSONAL_CANON.md").exists()

    code, generated = invoke(
        capsys, runtime, "directive", "generate", project_id
    )
    assert code == 0
    assert generated["action"] == "directive_generated"
    assert (alpha / "PERSONAL_CANON.md").is_file()
    with (alpha / ".personal-canon" / "project.toml").open("rb") as stream:
        descriptor = tomllib.load(stream)
    assert set(descriptor) == {"schema_version", "project_id", "endpoint"}

    code, rotated = invoke(
        capsys, runtime, "project", "rotate-token", project_id
    )
    assert code == 0
    assert rotated["gateway_token"] != registration["gateway_token"]
    code, revoked = invoke(capsys, runtime, "project", "revoke", project_id)
    assert code == 0
    assert revoked["project"]["revoked_at"] is not None


def test_failed_index_rebuild_does_not_record_completed_event(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    vault, runtime = initialize(capsys, tmp_path)
    (vault / "broken.md").write_text("# Missing front matter\n", encoding="utf-8")

    code, payload = invoke(capsys, runtime, "index", "rebuild")

    assert code == 1
    assert payload["error"]["code"] == "vault_parse_error"
    events = ControlPlane(runtime / "control.sqlite3").list_audit_events(
        event_type="index_rebuild"
    )
    assert len(events) == 1
    assert events[0].decision == "completed"


def prepare_fictional_recovery_proposal(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> tuple[Path, Path, str, str]:
    """Create one pending proposal whose target and source are wholly fictional."""

    vault, runtime = initialize(capsys, tmp_path)
    add_fictional_content(vault)
    code, _ = invoke(capsys, runtime, "index", "rebuild")
    assert code == 0
    alpha = tmp_path / "project-alpha"
    project_id, _ = register_project(capsys, runtime, alpha)
    code, _ = invoke(
        capsys,
        runtime,
        "grant",
        project_id,
        "projects.alpha",
        "--proposal",
    )
    assert code == 0
    target = next(
        page for page in load_vault(vault).pages if page.page_id == "projects.alpha"
    )
    statement = "Fictional Project Alpha prefers recoverable comet exports."
    candidate = {
        "statement": statement,
        "kind": "tentative_observation",
        "confidence": "medium",
        "status": "candidate",
        "sensitivity": "general",
        "sources": ["src_fictional_comet_001"],
    }
    code, submitted = invoke(
        capsys,
        runtime,
        "proposal",
        "submit",
        "--project-root",
        str(alpha),
        "--page-id",
        "projects.alpha",
        "--candidate",
        json.dumps(candidate),
        "--basis",
        "Fictional owner-review fixture.",
        "--confidence",
        "medium",
    )
    assert code == 0
    return vault, runtime, str(submitted["proposal"]["proposal_id"]), target.body


def proposal_recovery_check(payload: dict[str, Any]) -> dict[str, Any]:
    return next(
        check for check in payload["checks"] if check["name"] == "proposal_recovery"
    )


def test_doctor_flags_interrupted_acceptance_after_canonical_write(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vault, runtime, proposal_id, _ = prepare_fictional_recovery_proposal(
        capsys, tmp_path
    )

    def interrupt_before_control_commit(*args: object, **kwargs: object) -> None:
        raise SystemExit("fictional crash boundary")

    monkeypatch.setattr(
        ControlPlane, "review_proposal", interrupt_before_control_commit
    )
    with pytest.raises(SystemExit, match="fictional crash boundary"):
        PersonalCanonService(load_settings(runtime)).review_proposal(
            proposal_id,
            status="accepted",
            reviewed_by="fictional-owner",
        )

    assert ControlPlane(runtime / "control.sqlite3").get_proposal(
        proposal_id
    ).status == "pending_review"
    current = next(
        page for page in load_vault(vault).pages if page.page_id == "projects.alpha"
    )
    assert len(current.claims) == 1
    code, diagnosed = invoke(capsys, runtime, "doctor")

    assert code == 1
    assert diagnosed["status"] == "unhealthy"
    check = proposal_recovery_check(diagnosed)
    assert check["ok"] is False
    assert check["detail"]["status"] == "interrupted_acceptance_suspected"
    assert check["detail"]["suspected_acceptances"] == [
        {
            "proposal_id": proposal_id,
            "reason_code": "canonical_claim_applied_without_acceptance",
        }
    ]
    assert check["detail"]["guidance"] == (
        "interrupted proposal acceptance detected; restore from recovery "
        "backup before retry"
    )
    minimized_detail = json.dumps(check)
    assert str(vault) not in minimized_detail
    assert current.claims[0].statement not in minimized_detail
    assert "src_fictional_comet_001" not in minimized_detail


def test_doctor_does_not_flag_restored_pending_recovery_backup(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vault, runtime, proposal_id, _ = prepare_fictional_recovery_proposal(
        capsys, tmp_path
    )

    def fail_control_commit(*args: object, **kwargs: object) -> None:
        raise RuntimeError("fictional control failure")

    monkeypatch.setattr(ControlPlane, "review_proposal", fail_control_commit)
    with pytest.raises(ProposalApplicationError, match="canonical bytes were restored"):
        PersonalCanonService(load_settings(runtime)).review_proposal(
            proposal_id,
            status="accepted",
            reviewed_by="fictional-owner",
        )

    proposal = ControlPlane(runtime / "control.sqlite3").get_proposal(proposal_id)
    restored = next(
        page for page in load_vault(vault).pages if page.page_id == "projects.alpha"
    )
    assert proposal.status == "pending_review"
    assert restored.claims == ()
    code, diagnosed = invoke(capsys, runtime, "doctor")

    assert code == 0
    check = proposal_recovery_check(diagnosed)
    assert check["ok"] is True
    assert check["detail"]["status"] == "consistent"
    assert check["detail"]["open_records"] == 1
    assert check["detail"]["suspected_acceptances"] == []


def test_accepted_proposal_uses_service_and_updates_canonical_page(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    vault, runtime, proposal_id, before_body = prepare_fictional_recovery_proposal(
        capsys, tmp_path
    )
    assert all(
        page.claims == ()
        for page in load_vault(vault).pages
        if page.page_id == "projects.alpha"
    )

    code, accepted = invoke(
        capsys, runtime, "proposal", "accept", proposal_id
    )

    assert code == 0
    assert accepted["proposal"]["status"] == "accepted"
    updated = next(
        page for page in load_vault(vault).pages if page.page_id == "projects.alpha"
    )
    assert updated.body == before_body
    assert len(updated.claims) == 1
    assert updated.claims[0].status.value == "current"
    assert updated.claims[0].claim_id.startswith("clm_")
    assert (runtime / "recovery" / f"{proposal_id}.json").is_file()
    doctor_code, diagnosed = invoke(capsys, runtime, "doctor")
    assert doctor_code == 0
    check = proposal_recovery_check(diagnosed)
    assert check["ok"] is True
    assert check["detail"]["status"] == "consistent"
    assert check["detail"]["terminal_records"] == 1
    assert check["detail"]["suspected_acceptances"] == []
