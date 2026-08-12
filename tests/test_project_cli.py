from __future__ import annotations

import json
import shutil
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

import personal_canon.project_cli as project_cli
from personal_canon.config import Settings
from personal_canon.control import ControlPlane
from personal_canon.service import PersonalCanonService


@dataclass(frozen=True, slots=True)
class ProjectEnvironment:
    runtime: Path
    vault: Path
    project_root: Path
    project_id: str
    control: ControlPlane


def environment(tmp_path: Path) -> ProjectEnvironment:
    repository = Path(__file__).parents[1]
    vault = tmp_path / "external-vault"
    shutil.copytree(repository / "examples" / "fictional-vault", vault)
    runtime = tmp_path / "runtime"
    settings = Settings(vault, runtime)
    settings.save(engine_root=tmp_path / "unrelated-engine")
    control = ControlPlane(settings.control_db)
    PersonalCanonService(settings, control=control).rebuild_index()
    project_root = tmp_path / "project-alpha"
    project_root.mkdir()
    registration = control.register_project(
        project_root, purpose="Fictional restricted CLI project."
    )
    project_id = registration.project.project_id
    control.set_policy(
        project_id,
        purpose="Fictional restricted CLI policy.",
        allow_scopes=("profile.communication-style",),
        proposal_scopes=("projects.orbit-atlas",),
        allowed_sensitivities=("general", "contextual"),
        maximum_results=4,
    )
    return ProjectEnvironment(runtime, vault, project_root, project_id, control)


def invoke(
    capsys: pytest.CaptureFixture[str],
    runtime: Path,
    *arguments: str,
) -> tuple[int, dict[str, Any], str, str]:
    code = project_cli.main(["--runtime", str(runtime), *arguments])
    captured = capsys.readouterr()
    serialized = captured.out or captured.err
    assert serialized
    return code, json.loads(serialized), captured.out, captured.err


@pytest.mark.parametrize(
    "arguments",
    [
        ("audit", "list"),
        ("doctor",),
        ("grant", "prj_forged", "profile"),
        ("deny", "prj_forged", "profile"),
        ("project", "list"),
        ("index", "rebuild"),
        ("proposal", "accept", "prop_forged"),
        ("query", "fictional", "--project-id", "prj_forged"),
    ],
)
def test_parser_has_no_admin_identity_or_review_surface(arguments: tuple[str, ...]) -> None:
    with pytest.raises(SystemExit) as caught:
        project_cli.build_parser().parse_args(list(arguments))

    assert caught.value.code == 2


def test_invalid_command_returns_only_generic_json_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    runtime = tmp_path / "private-runtime-name"

    code, payload, stdout, stderr = invoke(capsys, runtime, "audit", "list")

    assert code == 2
    assert stdout == ""
    assert payload == {
        "error": {
            "code": "invalid_arguments",
            "message": "The command was not accepted.",
        }
    }
    assert "audit" not in stderr
    assert str(runtime) not in stderr


def test_query_uses_current_directory_identity_and_returns_scoped_results(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = environment(tmp_path)
    monkeypatch.chdir(fixture.project_root)

    code, payload, stdout, stderr = invoke(
        capsys,
        fixture.runtime,
        "query",
        "concise evidence",
        "--scope",
        "profile.communication-style",
    )

    assert code == 0
    assert stderr == ""
    assert stdout
    assert payload["schema_version"] == 1
    assert payload["status"] == "ok"
    assert [item["claim_id"] for item in payload["results"]] == [
        "clm_demo_communication_001"
    ]


def test_proposal_submit_accepts_strict_bounded_at_file_and_defaults_root(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = environment(tmp_path)
    monkeypatch.chdir(fixture.project_root)
    candidate_path = fixture.project_root / "candidate.json"
    candidate_path.write_text(
        json.dumps(
            {
                "statement": "Orbit Atlas should use fictional comet annotations.",
                "kind": "tentative_observation",
                "confidence": "medium",
                "status": "candidate",
                "sensitivity": "contextual",
                "sources": ["src_demo_project_001"],
            }
        ),
        encoding="utf-8",
    )

    code, payload, stdout, stderr = invoke(
        capsys,
        fixture.runtime,
        "proposal",
        "submit",
        "--candidate",
        f"@{candidate_path}",
        "--page-id",
        "projects.orbit-atlas",
        "--basis",
        "Fictional project discussion.",
        "--confidence",
        "medium",
    )

    assert code == 0
    assert stderr == ""
    assert stdout
    assert payload["schema_version"] == 1
    assert payload["status"] == "pending_review"
    proposal = fixture.control.get_proposal(str(payload["proposal_id"]))
    assert proposal.page_id == "projects.orbit-atlas"
    assert proposal.base_revision.startswith("sha256:")
    assert proposal.candidate["statement"] == (
        "Orbit Atlas should use fictional comet annotations."
    )


def test_candidate_errors_do_not_echo_content_or_paths(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = environment(tmp_path)
    monkeypatch.chdir(fixture.project_root)
    private_text = "DO_NOT_ECHO_FICTIONAL_CANDIDATE"
    candidate_path = fixture.project_root / "private-candidate-name.json"
    candidate_path.write_text(
        '{"statement":"first","statement":"' + private_text + '"}',
        encoding="utf-8",
    )

    code, payload, stdout, stderr = invoke(
        capsys,
        fixture.runtime,
        "proposal",
        "submit",
        "--candidate",
        f"@{candidate_path}",
        "--page-id",
        "projects.orbit-atlas",
        "--basis",
        "Fictional validation fixture.",
        "--confidence",
        "low",
    )

    assert code == 1
    assert stdout == ""
    assert payload == {
        "error": {
            "code": "invalid_request",
            "message": "Request was not accepted.",
        }
    }
    assert private_text not in stderr
    assert str(candidate_path) not in stderr
    assert str(fixture.vault) not in stderr

    candidate_path.write_bytes(b"{" + b" " * project_cli.MAX_CANDIDATE_BYTES + b"}")
    code, payload, stdout, stderr = invoke(
        capsys,
        fixture.runtime,
        "proposal",
        "submit",
        "--candidate",
        f"@{candidate_path}",
        "--page-id",
        "projects.orbit-atlas",
        "--basis",
        "Fictional size fixture.",
        "--confidence",
        "low",
    )
    assert code == 1
    assert stdout == ""
    assert payload["error"]["code"] == "invalid_request"
    assert str(candidate_path) not in stderr


def test_unregistered_root_is_generic_and_does_not_trust_descriptor(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fixture = environment(tmp_path)
    forged_root = tmp_path / "forged-project"
    descriptor = forged_root / ".personal-canon" / "project.toml"
    descriptor.parent.mkdir(parents=True)
    descriptor.write_text(
        f'schema_version = 1\nproject_id = "{fixture.project_id}"\n',
        encoding="utf-8",
    )

    code, payload, stdout, stderr = invoke(
        capsys,
        fixture.runtime,
        "query",
        "concise evidence",
        "--project-root",
        str(forged_root),
        "--scope",
        "profile.communication-style",
    )

    assert code == 0
    assert stderr == ""
    assert stdout
    assert payload["status"] == "no_authorized_results"
    assert payload["results"] == []


def test_pyproject_registers_only_the_restricted_entrypoint_name() -> None:
    pyproject = Path(__file__).parents[1] / "pyproject.toml"
    with pyproject.open("rb") as stream:
        scripts = tomllib.load(stream)["project"]["scripts"]

    assert scripts["personal-canon-project"] == "personal_canon.project_cli:main"
