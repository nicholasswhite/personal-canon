from __future__ import annotations

import os
from pathlib import Path

import pytest

from personal_canon.config import (
    ConfigurationError,
    Settings,
    default_runtime_dir,
    load_settings,
)
from personal_canon.paths import path_identity


def test_settings_round_trip(tmp_path: Path) -> None:
    engine = tmp_path / "engine"
    vault = tmp_path / "vault"
    runtime = tmp_path / "runtime-data"
    engine.mkdir()
    vault.mkdir()
    settings = Settings(vault, runtime)

    settings.save(engine_root=engine)

    loaded = load_settings(runtime)
    assert path_identity(loaded.vault_path) == path_identity(vault)
    assert loaded.control_db.parent == runtime


def test_settings_reject_vault_inside_engine(tmp_path: Path) -> None:
    engine = tmp_path / "engine"
    vault = engine / "private-vault"
    runtime = tmp_path / "runtime"
    vault.mkdir(parents=True)

    with pytest.raises(ValueError, match="outside the engine"):
        Settings(vault, runtime).validate(engine_root=engine)


def test_settings_reject_vault_or_runtime_containing_engine(tmp_path: Path) -> None:
    parent = tmp_path / "shared-parent"
    engine = parent / "engine"
    engine.mkdir(parents=True)
    external = tmp_path / "external"

    with pytest.raises(ValueError, match="outside the engine"):
        Settings(parent, external / "runtime").validate(engine_root=engine)
    with pytest.raises(ValueError, match="outside the engine"):
        Settings(external / "vault", parent).validate(engine_root=engine)


def test_settings_reject_nested_runtime(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()

    with pytest.raises(ConfigurationError, match="physically separate"):
        Settings(vault, vault / "runtime").validate(engine_root=tmp_path / "elsewhere")


def test_default_runtime_directory_honors_personal_canon_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    override = tmp_path / "configured-runtime"
    monkeypatch.setenv("PERSONAL_CANON_RUNTIME", str(override))

    assert path_identity(default_runtime_dir(), must_exist=False) == path_identity(
        override, must_exist=False
    )


def test_default_runtime_directory_uses_personal_canon_platform_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PERSONAL_CANON_RUNTIME", raising=False)
    if os.name == "nt":
        base = tmp_path / "local-app-data"
        monkeypatch.setenv("LOCALAPPDATA", str(base))
        expected = base / "Personal Canon"
    else:
        expected = Path.home() / ".local" / "share" / "personal-canon"

    assert path_identity(default_runtime_dir(), must_exist=False) == path_identity(
        expected, must_exist=False
    )
