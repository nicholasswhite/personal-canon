from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

import personal_canon.index.builder as builder_module
from personal_canon.index import (
    INDEX_SCHEMA_VERSION,
    IndexBuildError,
    calculate_vault_digest,
    read_index_metadata,
    rebuild_index,
)
from personal_canon.index.schema import INDEX_APPLICATION_ID
from personal_canon.models import (
    Claim,
    ClaimKind,
    ClaimStatus,
    Confidence,
    Sensitivity,
    VaultPage,
)

BUILT_AT = datetime(2026, 8, 12, 12, 0, tzinfo=UTC)


def _claim(claim_id: str, statement: str = "Fictional evidence belongs here.") -> Claim:
    return Claim(
        claim_id=claim_id,
        statement=statement,
        kind=ClaimKind.EXPLICIT_FACT,
        confidence=Confidence.CONFIRMED,
        status=ClaimStatus.CURRENT,
        sensitivity=Sensitivity.GENERAL,
        sources=("src_fictional_001",),
    )


def _page(page_id: str, claim: Claim) -> VaultPage:
    return VaultPage(
        schema_version=1,
        page_id=page_id,
        title=page_id.replace(".", " ").title(),
        classification=Sensitivity.GENERAL,
        claims=(claim,),
        tags=("fictional",),
        body="Synthetic narrative text.",
        revision=f"sha256:{page_id}",
    )


def _make_vault(tmp_path: Path) -> Path:
    vault = tmp_path / "vault"
    vault.mkdir()
    return vault


def test_full_rebuild_is_sorted_and_records_metadata(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    index_path = tmp_path / "runtime" / "index.sqlite3"
    pages = (
        _page("projects.orbit", _claim("clm_002")),
        _page("profile.communication", _claim("clm_001")),
    )

    first = rebuild_index(
        vault,
        index_path,
        loader=lambda _root: reversed(pages),
        built_at=BUILT_AT,
    )
    second = rebuild_index(
        vault,
        index_path,
        loader=lambda _root: pages,
        built_at=BUILT_AT,
    )

    assert first.vault_digest == second.vault_digest
    assert second.page_count == 2
    assert second.claim_count == 2
    assert second.schema_version == INDEX_SCHEMA_VERSION
    assert second.built_at_utc == "2026-08-12T12:00:00Z"
    assert read_index_metadata(index_path) == {
        "built_at_utc": "2026-08-12T12:00:00Z",
        "claim_count": "2",
        "page_count": "2",
        "schema_version": str(INDEX_SCHEMA_VERSION),
        "vault_digest": second.vault_digest,
    }
    assert calculate_vault_digest(vault, loader=lambda _root: pages) == second.vault_digest

    connection = sqlite3.connect(index_path)
    try:
        assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert connection.execute("PRAGMA user_version").fetchone() == (
            INDEX_SCHEMA_VERSION,
        )
        assert connection.execute("PRAGMA application_id").fetchone() == (
            INDEX_APPLICATION_ID,
        )
        assert connection.execute(
            "SELECT page_id FROM pages ORDER BY rowid"
        ).fetchall() == [("profile.communication",), ("projects.orbit",)]
        assert connection.execute(
            "SELECT claim_id FROM claims ORDER BY rowid"
        ).fetchall() == [("clm_001",), ("clm_002",)]
        assert connection.execute("SELECT count(*) FROM claim_fts").fetchone() == (2,)
    finally:
        connection.close()


def test_metadata_rejects_another_application_identity(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    index_path = tmp_path / "runtime" / "index.sqlite3"
    rebuild_index(
        vault,
        index_path,
        loader=lambda _root: (_page("profile.communication", _claim("clm_001")),),
        built_at=BUILT_AT,
    )
    with sqlite3.connect(index_path) as connection:
        connection.execute("PRAGMA application_id = 1")

    with pytest.raises(ValueError, match="identity is not supported"):
        read_index_metadata(index_path)


def test_failed_rebuild_preserves_previous_database_bytes(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    index_path = tmp_path / "runtime" / "index.sqlite3"
    rebuild_index(
        vault,
        index_path,
        loader=lambda _root: [_page("profile.safe", _claim("clm_safe"))],
        built_at=BUILT_AT,
    )
    previous_bytes = index_path.read_bytes()

    def fail_loader(_root: Path) -> object:
        raise RuntimeError("fictional parser failure")

    with pytest.raises(RuntimeError, match="fictional parser failure"):
        rebuild_index(vault, index_path, loader=fail_loader, built_at=BUILT_AT)

    assert index_path.read_bytes() == previous_bytes
    assert not list(index_path.parent.glob(f".{index_path.name}.*.tmp"))


def test_build_phase_failure_does_not_replace_previous_index(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vault = _make_vault(tmp_path)
    index_path = tmp_path / "runtime" / "index.sqlite3"
    pages = [_page("profile.safe", _claim("clm_safe"))]
    rebuild_index(
        vault,
        index_path,
        loader=lambda _root: pages,
        built_at=BUILT_AT,
    )
    previous_bytes = index_path.read_bytes()

    def fail_build(*_args: object, **_kwargs: object) -> None:
        raise IndexBuildError("synthetic build-phase failure")

    monkeypatch.setattr(builder_module, "_build_database", fail_build)
    with pytest.raises(IndexBuildError, match="build-phase"):
        rebuild_index(
            vault,
            index_path,
            loader=lambda _root: pages,
            built_at=BUILT_AT,
        )

    assert index_path.read_bytes() == previous_bytes
    assert not list(index_path.parent.glob(f".{index_path.name}.*.tmp"))


def test_rebuild_refuses_to_write_inside_canonical_vault(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)

    with pytest.raises(IndexBuildError, match="outside the canonical vault"):
        rebuild_index(
            vault,
            vault / "index.sqlite3",
            loader=lambda _root: [],
            built_at=BUILT_AT,
        )


def test_duplicate_claim_ids_fail_before_destination_is_created(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    index_path = tmp_path / "runtime" / "index.sqlite3"
    pages = (
        _page("profile.one", _claim("clm_duplicate")),
        _page("profile.two", _claim("clm_duplicate")),
    )

    with pytest.raises(IndexBuildError, match="duplicate claim ID"):
        rebuild_index(vault, index_path, loader=lambda _root: pages, built_at=BUILT_AT)

    assert not index_path.exists()
