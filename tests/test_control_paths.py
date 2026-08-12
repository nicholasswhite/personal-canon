from __future__ import annotations

import os
from pathlib import Path

import pytest

from personal_canon.projects import ProjectError, normalize_project_root


def test_windows_path_identity_normalizes_case_separators_and_dot_segments() -> None:
    first = normalize_project_root(
        r"C:\Workspace\Orbit\Notes\..\Notes",
        flavor="windows",
        must_exist=False,
    )
    second = normalize_project_root(
        "c:/workspace/ORBIT/notes/.",
        flavor="windows",
        must_exist=False,
    )

    assert first == second == r"c:\workspace\orbit\notes"


def test_windows_unc_path_identity_is_case_insensitive() -> None:
    first = normalize_project_root(
        r"\\Server\Share\Project", flavor="windows", must_exist=False
    )
    second = normalize_project_root(
        r"//server/share/PROJECT", flavor="windows", must_exist=False
    )

    assert first == second == r"\\server\share\project"


def test_registration_path_must_be_an_existing_directory(tmp_path: Path) -> None:
    with pytest.raises(ProjectError, match=r"existing directory|resolve"):
        normalize_project_root(tmp_path / "missing")

    file_path = tmp_path / "file.txt"
    file_path.write_text("fixture", encoding="utf-8")
    with pytest.raises(ProjectError, match="existing directory"):
        normalize_project_root(file_path)


@pytest.mark.skipif(os.name != "nt", reason="Windows filesystem case behavior")
def test_real_windows_directory_variants_resolve_to_one_identity(tmp_path: Path) -> None:
    project = tmp_path / "OrbitProject"
    project.mkdir()
    alternate = str(project).upper().replace("\\", "/") + "/."

    assert normalize_project_root(project) == normalize_project_root(alternate)
