from __future__ import annotations

import os
from pathlib import Path

import pytest

from personal_canon.errors import VaultPathError
from personal_canon.vault import iter_vault_pages, resolve_vault_path


def test_nested_pages_succeed_and_readme_is_ignored(tmp_path: Path) -> None:
    nested = tmp_path / "profile" / "nested"
    nested.mkdir(parents=True)
    page = nested / "style.md"
    page.write_text("fictional", encoding="utf-8")
    (tmp_path / "README.md").write_text("descriptive", encoding="utf-8")

    assert list(iter_vault_pages(tmp_path)) == [page.resolve()]


def test_relative_parent_escape_is_rejected(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()
    outside = tmp_path / "outside.md"
    outside.write_text("fictional", encoding="utf-8")

    with pytest.raises(VaultPathError, match="escapes"):
        resolve_vault_path(vault, "../outside.md")


def test_symlink_escape_is_rejected_when_supported(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "hidden.md").write_text("fictional", encoding="utf-8")
    link = vault / "escape"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("directory symlinks are unavailable without platform privileges")

    with pytest.raises(VaultPathError, match="escapes"):
        list(iter_vault_pages(vault))

@pytest.mark.skipif(os.name != "nt", reason="Windows junction-specific behavior")
def test_windows_junction_escape_is_rejected_if_fixture_can_be_created(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    junction = vault / "junction"
    result = os.system(f'mklink /J "{junction}" "{outside}" >NUL 2>NUL')
    if result != 0 or not junction.exists():
        pytest.skip("junction creation is unavailable")

    with pytest.raises(VaultPathError, match="escapes"):
        list(iter_vault_pages(vault))
