"""Owner-side configuration stored outside both source and vault."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path

from personal_canon.paths import canonical_path, discover_engine_root, require_separate
from personal_canon.util import atomic_write_text

CONFIG_FILENAME = "config.toml"


class ConfigurationError(ValueError):
    pass


def default_runtime_dir() -> Path:
    override = os.environ.get("PERSONAL_CANON_RUNTIME")
    if override:
        return canonical_path(override)
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return canonical_path(Path(base) / "Personal Canon")
    return canonical_path(Path.home() / ".local" / "share" / "personal-canon")


@dataclass(frozen=True, slots=True)
class Settings:
    vault_path: Path
    runtime_path: Path

    @property
    def control_db(self) -> Path:
        return self.runtime_path / "control.sqlite3"

    @property
    def index_db(self) -> Path:
        return self.runtime_path / "index.sqlite3"

    @property
    def config_file(self) -> Path:
        return self.runtime_path / CONFIG_FILENAME

    def validate(self, *, engine_root: Path | None = None) -> None:
        vault = canonical_path(self.vault_path)
        runtime = canonical_path(self.runtime_path)
        if vault == runtime or vault in runtime.parents or runtime in vault.parents:
            raise ConfigurationError("Vault and runtime directories must be physically separate")
        root = engine_root if engine_root is not None else discover_engine_root()
        if root is not None:
            require_separate(vault, root, label="Vault")
            require_separate(runtime, root, label="Runtime directory")

    def save(self, *, engine_root: Path | None = None) -> None:
        self.validate(engine_root=engine_root)
        self.runtime_path.mkdir(parents=True, exist_ok=True)
        rendered = (
            "schema_version = 1\n"
            f'vault_path = "{_toml_string(str(canonical_path(self.vault_path)))}"\n'
        )
        atomic_write_text(self.config_file, rendered, mode=0o600)


def load_settings(runtime_path: str | Path | None = None) -> Settings:
    runtime = canonical_path(runtime_path or default_runtime_dir())
    config_file = runtime / CONFIG_FILENAME
    if not config_file.is_file():
        raise ConfigurationError(
            f"Personal Canon is not initialized at {runtime}. "
            "Run 'personal-canon init --vault PATH'."
        )
    try:
        with config_file.open("rb") as stream:
            raw = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ConfigurationError(f"Cannot read configuration: {error}") from error
    if set(raw) != {"schema_version", "vault_path"} or raw["schema_version"] != 1:
        raise ConfigurationError("Unsupported or malformed configuration")
    if not isinstance(raw["vault_path"], str):
        raise ConfigurationError("vault_path must be a string")
    settings = Settings(canonical_path(raw["vault_path"]), runtime)
    settings.validate()
    return settings


def _toml_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')
