from __future__ import annotations

from pathlib import Path

import pytest

from scripts.inspect_release import _unsafe_reason
from scripts.public_hygiene import blocked_path_reason


@pytest.mark.parametrize(
    "path",
    (
        Path("runtime/control.toml"),
        Path("private-vault/profile.md"),
        Path(".personal-canon-runtime/config.toml"),
        Path("project/.personal-canon/credentials"),
        Path("project/.personal-canon/credentials.json"),
    ),
)
def test_public_hygiene_blocks_runtime_and_credentials(path: Path) -> None:
    assert blocked_path_reason(path) is not None


@pytest.mark.parametrize(
    "path",
    (
        "package/runtime/control.toml",
        "package/private-vault/profile.md",
        "package/.personal-canon-runtime/config.toml",
        "package/project/.personal-canon/credentials",
        "package/project/.personal-canon/credentials.json",
    ),
)
def test_archive_inspection_blocks_runtime_and_credentials(path: str) -> None:
    assert _unsafe_reason(path) is not None
