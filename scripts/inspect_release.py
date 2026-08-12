"""Inspect built archives for private, runtime, or unsafe paths."""

from __future__ import annotations

import argparse
import tarfile
import zipfile
from collections.abc import Iterable
from pathlib import Path, PurePosixPath

BLOCKED_PARTS = {
    "_handoff",
    ".env",
    ".git",
    ".personal-canon-runtime",
    "private-vault",
    "runtime",
}
BLOCKED_SUFFIXES = {
    ".db",
    ".key",
    ".pem",
    ".secret",
    ".sqlite",
    ".sqlite3",
    ".token",
}
BLOCKED_SIDECARS = ("-journal", "-shm", "-wal")


def _archive_names(path: Path) -> tuple[str, ...]:
    if path.name.endswith(".tar.gz"):
        with tarfile.open(path, "r:gz") as archive:
            return tuple(member.name for member in archive.getmembers())
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as archive:
            return tuple(archive.namelist())
    raise ValueError(f"unsupported release artifact: {path.name}")


def _unsafe_reason(name: str) -> str | None:
    normalized = name.replace("\\", "/")
    path = PurePosixPath(normalized)
    folded_parts = tuple(part.casefold() for part in path.parts)
    if path.is_absolute() or ".." in path.parts:
        return "unsafe archive path"
    if any(part in BLOCKED_PARTS for part in folded_parts):
        return "private/runtime path"
    if any(
        part == ".personal-canon" and folded_parts[index + 1].startswith("credentials")
        for index, part in enumerate(folded_parts[:-1])
    ):
        return "generated bridge credential"
    folded_name = path.name.casefold()
    if (
        ("-codex-handoff-" in folded_name and folded_name.endswith(".zip"))
        or folded_name.endswith("-codex-pickup-prompt.md")
        or folded_name.endswith("-project-handoff.md")
    ):
        return "local handoff artifact"
    if path.suffix.casefold() in BLOCKED_SUFFIXES:
        return "runtime/secret suffix"
    if path.name.casefold().endswith(BLOCKED_SIDECARS):
        return "database sidecar"
    return None


def _artifacts(target: Path) -> Iterable[Path]:
    if target.is_dir():
        return sorted(
            path
            for path in target.iterdir()
            if path.suffix == ".whl" or path.name.endswith(".tar.gz")
        )
    return (target,)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("target", type=Path, help="Artifact file or distribution directory.")
    target = parser.parse_args().target.resolve(strict=True)
    artifacts = tuple(_artifacts(target))
    if not artifacts:
        raise SystemExit("no release artifacts found")

    failures: list[str] = []
    counts: list[str] = []
    for artifact in artifacts:
        names = _archive_names(artifact)
        counts.append(f"{artifact.name}: {len(names)} entries")
        for name in names:
            reason = _unsafe_reason(name)
            if reason is not None:
                failures.append(f"{artifact.name}: {reason}: {name}")
    if failures:
        print("Release artifact inspection failed:")
        for failure in failures:
            print(f"- {failure}")
        return 1
    print("Release artifact inspection passed (" + "; ".join(counts) + ").")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
