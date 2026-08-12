"""Run the fictional, external-storage Personal Canon acceptance scenario.

The script creates one vault, one runtime, and two project roots under a
temporary system directory.  It prints only booleans and aggregate event
counts: no temporary paths, credentials, proposal bodies, or query text.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from typing import Any

from personal_canon.config import Settings
from personal_canon.control import ControlPlane
from personal_canon.index import calculate_vault_digest, search_index
from personal_canon.service import PersonalCanonService
from personal_canon.vault import load_vault

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_VAULT = ROOT / "examples" / "fictional-vault"
ALPHA_PAGE_ID = "projects.alpha"
ALPHA_PAGE = """---
schema_version: 1
page_id: projects.alpha
title: Fictional Project Alpha
classification: contextual
tags:
  - fictional
  - project
claims: []
---

# Fictional Project Alpha

An empty proposal target used only by the temporary acceptance demo.
"""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def _file_digests(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _candidate(statement: str) -> dict[str, Any]:
    return {
        "statement": statement,
        "kind": "tentative_observation",
        "confidence": "medium",
        "status": "candidate",
        "sensitivity": "contextual",
        "sources": ["src_demo_project_001"],
        "qualifiers": ["Synthetic acceptance-demo observation."],
    }


def _run(base: Path) -> dict[str, object]:
    vault = base / "vault"
    runtime = base / "runtime"
    alpha_root = base / "project-alpha"
    beta_root = base / "project-beta"
    shutil.copytree(EXAMPLE_VAULT, vault)
    alpha_root.mkdir()
    beta_root.mkdir()
    (vault / "projects" / "alpha.md").write_text(ALPHA_PAGE, encoding="utf-8")

    settings = Settings(vault, runtime)
    control = ControlPlane(settings.control_db)
    alpha = control.register_project(
        alpha_root,
        purpose="Fictional Project Alpha acceptance scenario.",
    ).project
    _beta_registration = control.register_project(
        beta_root,
        purpose="Fictional Project Beta default-deny scenario.",
    )
    control.set_policy(
        alpha.project_id,
        purpose="Permit communication context and Alpha proposals only.",
        allow_scopes=("profile",),
        deny_scopes=("profile.health",),
        proposal_scopes=(ALPHA_PAGE_ID,),
        allowed_sensitivities=("general",),
        maximum_results=5,
        include_provenance=True,
    )
    service = PersonalCanonService(settings, control=control)
    service.rebuild_index()

    allowed = service.query(
        "concise evidence",
        project_root=alpha_root,
        scope="profile.communication-style",
    )
    _require(allowed.status == "ok" and len(allowed.results) == 1, "allowed query failed")
    _require(
        allowed.results[0].source_ids == ("src_demo_owner_001",),
        "allowed result omitted safe provenance",
    )
    _require(not hasattr(allowed.results[0], "body"), "query exposed a whole page")

    denied_health = service.query(
        "silver moon-dust",
        project_root=alpha_root,
        scope="profile.health",
    )
    denied_beta = service.query(
        "concise evidence",
        project_root=beta_root,
        scope="profile.communication-style",
    )
    _require(
        denied_health.status == denied_beta.status == "no_authorized_results",
        "denial was not generic",
    )
    _require(not denied_health.results and not denied_beta.results, "denial exposed claims")

    initial_digest = calculate_vault_digest(vault)
    initial_files = _file_digests(vault)
    initial_page = next(
        page for page in load_vault(vault).pages if page.page_id == ALPHA_PAGE_ID
    )

    rejected_submission = service.submit_proposal(
        project_root=alpha_root,
        page_id=ALPHA_PAGE_ID,
        candidate=_candidate("Project Alpha may use a fictional violet compass rose."),
        basis="A synthetic review note suggested this candidate.",
        confidence="medium",
    )
    rejected_record = control.get_proposal(rejected_submission.proposal_id)
    _require(rejected_record.base_revision == initial_page.revision, "base revision missing")
    _require(calculate_vault_digest(vault) == initial_digest, "submission changed vault")
    service.review_proposal(
        rejected_submission.proposal_id,
        status="rejected",
        reviewed_by="fictional-owner",
        note="Rejected for the synthetic acceptance scenario.",
    )
    _require(calculate_vault_digest(vault) == initial_digest, "rejection changed vault")

    accepted_statement = (
        "Project Alpha should export fictional offline constellation annotations."
    )
    accepted_submission = service.submit_proposal(
        project_root=alpha_root,
        page_id=ALPHA_PAGE_ID,
        candidate=_candidate(accepted_statement),
        basis="A second synthetic review note supports offline export.",
        confidence="medium",
    )
    accepted_record_before = control.get_proposal(accepted_submission.proposal_id)
    accepted_claim_id = str(accepted_record_before.candidate["claim_id"])
    _require(calculate_vault_digest(vault) == initial_digest, "second submission changed vault")
    accepted = service.review_proposal(
        accepted_submission.proposal_id,
        status="accepted",
        reviewed_by="fictional-owner",
        note="Accepted for the synthetic acceptance scenario.",
    )

    final_digest = calculate_vault_digest(vault)
    final_files = _file_digests(vault)
    changed_files = tuple(
        sorted(
            path
            for path in set(initial_files) | set(final_files)
            if initial_files.get(path) != final_files.get(path)
        )
    )
    final_page = next(
        page for page in load_vault(vault).pages if page.page_id == ALPHA_PAGE_ID
    )
    accepted_claim = next(
        claim for claim in final_page.claims if claim.claim_id == accepted_claim_id
    )
    _require(final_digest != initial_digest, "acceptance did not change the vault")
    _require(changed_files == ("projects/alpha.md",), "acceptance changed an extra file")
    _require(final_page.revision != initial_page.revision, "page revision did not change")
    _require(accepted.status == "accepted", "proposal was not accepted")
    _require(
        accepted_claim.reviewed_by == "fictional-owner" and accepted_claim.reviewed_at is not None,
        "accepted claim is not attributable",
    )
    reflected = search_index(
        settings.index_db,
        "offline constellation annotations",
        allow_scopes=(ALPHA_PAGE_ID,),
        sensitivity_ceiling="contextual",
    )
    _require(
        [result.claim_id for result in reflected] == [accepted_claim_id],
        "accepted claim is missing from the rebuilt index",
    )

    control.revoke_project(alpha.project_id, actor="fictional-owner")
    revoked = service.query(
        "concise evidence",
        project_root=alpha_root,
        scope="profile.communication-style",
    )
    _require(revoked.status == "no_authorized_results", "revoked project retained access")

    events = control.list_audit_events(limit=1000)
    event_counts = Counter(event.event_type for event in events)
    required_events = {
        "project_registration": 2,
        "policy_change": 1,
        "query": 4,
        "proposal_submission": 2,
        "proposal_review": 2,
        "index_rebuild": 1,
        "project_revocation": 1,
    }
    _require(
        all(event_counts[name] >= count for name, count in required_events.items()),
        "required audit events are missing",
    )
    minimized_audit = json.dumps([asdict(event) for event in events], sort_keys=True)
    _require("concise evidence" not in minimized_audit, "audit retained query text")
    _require(accepted_statement not in minimized_audit, "audit retained proposal content")
    _require("token" not in minimized_audit.casefold(), "audit schema exposed a token field")
    _require(
        any(event.reason_code == "explicit_deny" for event in events),
        "deny precedence was not audited",
    )

    return {
        "status": "passed",
        "checks": {
            "allowed_claim_with_provenance": True,
            "health_denied_by_explicit_rule": True,
            "beta_default_denied": True,
            "submission_preserved_vault": True,
            "rejection_preserved_vault": True,
            "acceptance_changed_only_target_page": True,
            "accepted_claim_attributed": True,
            "accepted_claim_indexed": True,
            "audit_minimized_and_complete": True,
            "revocation_denied_access": True,
        },
        "audit_event_counts": dict(sorted(event_counts.items())),
    }


def main() -> int:
    try:
        with tempfile.TemporaryDirectory(prefix="personal-canon-acceptance-") as temporary:
            result = _run(Path(temporary))
    except Exception as exc:
        print(json.dumps({"status": "failed", "error": type(exc).__name__}))
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
