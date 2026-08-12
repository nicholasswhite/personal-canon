from __future__ import annotations

import sqlite3
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

import pytest

from personal_canon.index import (
    InvalidSearchRequest,
    StaleIndexError,
    rebuild_index,
    search_index,
)
from personal_canon.models import (
    Claim,
    ClaimKind,
    ClaimStatus,
    Confidence,
    Sensitivity,
    SourceRecord,
    VaultPage,
    VaultSnapshot,
)

NOW = datetime(2026, 8, 12, 15, 30, tzinfo=UTC)


def _claim(
    claim_id: str,
    statement: str,
    *,
    sensitivity: Sensitivity = Sensitivity.GENERAL,
    source_id: str = "src_public",
    status: ClaimStatus = ClaimStatus.CURRENT,
    scope_tags: tuple[str, ...] = (),
    do_not_personalize: bool = False,
) -> Claim:
    return Claim(
        claim_id=claim_id,
        statement=statement,
        kind=ClaimKind.EXPLICIT_PREFERENCE,
        confidence=Confidence.HIGH,
        status=status,
        sensitivity=sensitivity,
        sources=(source_id,),
        qualifiers=("Synthetic qualifier.",),
        scope_tags=scope_tags,
        do_not_personalize=do_not_personalize,
    )


def _page(page_id: str, claims: tuple[Claim, ...]) -> VaultPage:
    return VaultPage(
        schema_version=1,
        page_id=page_id,
        title=page_id.replace(".", " ").replace("-", " ").title(),
        classification=Sensitivity.GENERAL,
        claims=claims,
        tags=("feedback",),
        body="A fictional narrative about feedback.",
        revision=f"sha256:{page_id}",
    )


def _source(source_id: str, sensitivity: Sensitivity) -> SourceRecord:
    return SourceRecord(
        schema_version=1,
        source_id=source_id,
        source_type="fictional_note",
        observed_at=NOW,
        location=f"local://fictional/{source_id}",
        content_digest=f"sha256:{source_id}",
        retention="owner_controlled",
        sensitivity=sensitivity,
    )


def _build_search_fixture(tmp_path: Path) -> Path:
    vault = tmp_path / "vault"
    vault.mkdir()
    communication_claims = (
        _claim("clm_allowed_a", "Rowan prefers direct feedback in design reviews."),
        _claim("clm_allowed_b", "Rowan prefers direct feedback in design reviews."),
        _claim(
            "clm_do_not_personalize",
            "A hidden fictional feedback observation.",
            do_not_personalize=True,
        ),
        _claim(
            "clm_candidate",
            "An unreviewed fictional feedback candidate.",
            status=ClaimStatus.CANDIDATE,
        ),
    )
    pages = (
        _page("profile.communication-style", communication_claims),
        _page(
            "profile.health",
            (
                _claim(
                    "clm_source_sensitive",
                    "A private fictional health feedback record.",
                    source_id="src_sensitive",
                ),
            ),
        ),
        _page(
            "profile.sealed",
            (
                _claim(
                    "clm_prohibited",
                    "A prohibited fictional feedback record.",
                    sensitivity=Sensitivity.PROHIBITED,
                ),
            ),
        ),
        _page(
            "projects.orbit",
            (
                _claim(
                    "clm_project_private",
                    "The fictional Orbit project uses feedback loops.",
                    sensitivity=Sensitivity.CONTEXTUAL,
                    scope_tags=("projects.orbit.private",),
                ),
            ),
        ),
    )
    snapshot = VaultSnapshot(
        root=vault,
        pages=pages,
        sources=(
            _source("src_public", Sensitivity.GENERAL),
            _source("src_sensitive", Sensitivity.SENSITIVE),
        ),
    )
    index_path = tmp_path / "runtime" / "index.sqlite3"
    rebuild_index(vault, index_path, loader=lambda _root: snapshot, built_at=NOW)
    return index_path


def test_parent_allow_and_child_deny_are_enforced_before_results(tmp_path: Path) -> None:
    index_path = _build_search_fixture(tmp_path)

    results = search_index(
        index_path,
        "feedback",
        allow_scopes=("profile",),
        deny_scopes=("profile.health",),
        sensitivity_ceiling=Sensitivity.PROHIBITED,
        max_results=10,
        retrieved_at=NOW,
    )

    assert [result.claim_id for result in results] == [
        "clm_allowed_a",
        "clm_allowed_b",
    ]
    # Candidate, do-not-personalize, denied, and prohibited rows are all absent.
    assert all("hidden" not in result.statement for result in results)
    assert all("private fictional health" not in result.statement for result in results)


def test_source_record_raises_effective_sensitivity_floor(tmp_path: Path) -> None:
    index_path = _build_search_fixture(tmp_path)

    assert search_index(
        index_path,
        "health feedback",
        allow_scopes=("profile.health",),
        sensitivity_ceiling=Sensitivity.GENERAL,
        retrieved_at=NOW,
    ) == []

    results = search_index(
        index_path,
        "health feedback",
        allow_scopes=("profile.health",),
        sensitivity_ceiling=Sensitivity.SENSITIVE,
        retrieved_at=NOW,
    )
    assert [result.claim_id for result in results] == ["clm_source_sensitive"]
    assert results[0].sensitivity == "sensitive"


def test_claim_subscope_can_be_allowed_and_matching_deny_wins(tmp_path: Path) -> None:
    index_path = _build_search_fixture(tmp_path)

    allowed = search_index(
        index_path,
        "Orbit feedback",
        allow_scopes=("projects.orbit.private",),
        sensitivity_ceiling=Sensitivity.CONTEXTUAL,
        retrieved_at=NOW,
    )
    assert [result.claim_id for result in allowed] == ["clm_project_private"]
    assert allowed[0].scopes == ("projects.orbit.private",)

    denied = search_index(
        index_path,
        "Orbit feedback",
        allow_scopes=("projects",),
        deny_scopes=("projects.orbit.private",),
        sensitivity_ceiling=Sensitivity.CONTEXTUAL,
        retrieved_at=NOW,
    )
    assert denied == []


def test_default_deny_unrelated_scope_and_sql_limit(tmp_path: Path) -> None:
    index_path = _build_search_fixture(tmp_path)

    assert search_index(
        index_path,
        "feedback",
        allow_scopes=(),
        sensitivity_ceiling=Sensitivity.PROHIBITED,
        retrieved_at=NOW,
    ) == []
    assert search_index(
        index_path,
        "feedback",
        allow_scopes=("career",),
        sensitivity_ceiling=Sensitivity.PROHIBITED,
        retrieved_at=NOW,
    ) == []

    limited = search_index(
        index_path,
        "feedback",
        allow_scopes=("profile.communication-style",),
        max_results=1,
        retrieved_at=NOW,
    )
    assert [result.claim_id for result in limited] == ["clm_allowed_a"]


def test_result_is_minimized_claim_metadata_and_safe_provenance(tmp_path: Path) -> None:
    index_path = _build_search_fixture(tmp_path)

    result = search_index(
        index_path,
        "direct feedback",
        allow_scopes=("profile.communication-style",),
        max_results=1,
        retrieved_at=NOW,
    )[0]

    assert set(asdict(result)) == {
        "claim_id",
        "page_id",
        "scopes",
        "statement",
        "kind",
        "confidence",
        "status",
        "sensitivity",
        "qualifiers",
        "source_ids",
        "retrieved_at",
    }
    assert result.source_ids == ("src_public",)
    assert result.scopes == ("profile.communication-style",)
    assert result.retrieved_at == "2026-08-12T15:30:00Z"
    assert not hasattr(result, "page_body")
    assert not hasattr(result, "source_body")
    assert not hasattr(result, "vault_path")
    assert not hasattr(result, "snippet")


def test_page_narrative_cannot_create_neighboring_content_match(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()
    page = VaultPage(
        schema_version=1,
        page_id="profile.safe",
        title="Safe Profile",
        classification=Sensitivity.GENERAL,
        claims=(_claim("clm_safe", "A fictional preference for concise reviews."),),
        body="quasarconfidential appears only in neighboring narrative text.",
        revision="sha256:safe",
    )
    index_path = tmp_path / "runtime" / "index.sqlite3"
    rebuild_index(vault, index_path, loader=lambda _root: [page], built_at=NOW)

    assert search_index(
        index_path,
        "quasarconfidential",
        allow_scopes=("profile.safe",),
        retrieved_at=NOW,
    ) == []


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"allow_scopes": "profile"}, "collection"),
        ({"allow_scopes": ("profile.*",)}, "malformed"),
        ({"allow_scopes": ("profile",), "max_results": 0}, "between"),
        (
            {"allow_scopes": ("profile",), "sensitivity_ceiling": "unknown"},
            "unknown sensitivity",
        ),
    ],
)
def test_malformed_policy_inputs_fail_closed(
    tmp_path: Path,
    kwargs: dict[str, object],
    message: str,
) -> None:
    index_path = _build_search_fixture(tmp_path)

    with pytest.raises(InvalidSearchRequest, match=message):
        search_index(index_path, "feedback", retrieved_at=NOW, **kwargs)  # type: ignore[arg-type]


def test_stale_schema_requires_rebuild(tmp_path: Path) -> None:
    index_path = _build_search_fixture(tmp_path)
    connection = sqlite3.connect(index_path)
    try:
        connection.execute("PRAGMA user_version = 999")
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(StaleIndexError, match="rebuilt"):
        search_index(
            index_path,
            "feedback",
            allow_scopes=("profile",),
            retrieved_at=NOW,
        )
