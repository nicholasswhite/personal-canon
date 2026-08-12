from __future__ import annotations

from pathlib import Path

from personal_canon.directive import generate_directive


def test_directive_contains_no_secret_or_authority(tmp_path: Path) -> None:
    project = tmp_path / "fictional-project"
    project.mkdir()

    result = generate_directive(
        project_id="prj_fictional_001",
        project_root=project,
        purpose="Maintain the fictional Orbit Atlas.",
        allow_scopes=("profile.communication-style",),
        deny_scopes=("profile.health",),
        proposal_scopes=("projects.orbit-atlas",),
    )

    directive = result.directive_path.read_text(encoding="utf-8")
    descriptor = result.descriptor_path.read_text(encoding="utf-8")
    assert result.directive_path == project / "PERSONAL_CANON.md"
    assert result.descriptor_path == project / ".personal-canon" / "project.toml"
    assert "profile.communication-style" in directive
    assert "profile.health" in directive
    assert "personal-canon-project query" in directive
    assert "personal-canon query" not in directive
    assert "bearer_token =" not in descriptor.casefold()
    assert "allow_scopes" not in descriptor
    assert "profile." not in descriptor
