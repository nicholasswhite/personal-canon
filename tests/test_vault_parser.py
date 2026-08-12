from __future__ import annotations

from datetime import UTC, date
from pathlib import Path

import pytest

from personal_canon.errors import (
    DuplicateIdentifierError,
    UnsupportedSchemaVersion,
    VaultParseError,
    VaultValidationError,
)
from personal_canon.models import ClaimKind, Confidence, Sensitivity
from personal_canon.vault import (
    ValidationLimits,
    canonical_page_revision,
    load_vault,
    parse_page,
    parse_page_text,
)


def _page_text(
    *,
    page_id: str = "profile.starship-style",
    claim_id: str = "clm_fictional_001",
    statement: str = "Rowan prefers concise starship design reviews.",
    scope_tags: str = "",
    body: str = "# Starship Style\n\nA synthetic test page.\n",
) -> str:
    scopes = f"    scope_tags:\n      - {scope_tags}\n" if scope_tags else ""
    return f"""---
schema_version: 1
page_id: {page_id}
title: Starship Style
classification: general
tags:
  - fictional
claims:
  - claim_id: {claim_id}
    statement: {statement}
    kind: explicit_preference
    confidence: confirmed
    status: current
    sensitivity: general
    valid_from: 2026-01-12
    first_observed_at: 2026-01-12T15:30:00Z
    sources:
      - src_fictional_001
{scopes}---
{body}"""


def _sources_text(source_id: str = "src_fictional_001") -> str:
    return f"""schema_version: 1
sources:
  - source_id: {source_id}
    source_type: owner_entry
    observed_at: 2026-01-12T15:30:00Z
    location: local://fictional-log/001
    content_digest: sha256:fictional-test-only
    retention: owner_controlled
    notes: Synthetic source record.
"""


def test_valid_page_loads_into_strict_typed_dataclasses(tmp_path: Path) -> None:
    path = tmp_path / "profile" / "starship-style.md"
    path.parent.mkdir()
    path.write_text(_page_text(), encoding="utf-8")

    page = parse_page(path, vault_root=tmp_path)

    assert page.page_id == "profile.starship-style"
    assert page.classification is Sensitivity.GENERAL
    assert page.claims[0].kind is ClaimKind.EXPLICIT_PREFERENCE
    assert page.claims[0].confidence is Confidence.CONFIRMED
    assert page.claims[0].valid_from == date(2026, 1, 12)
    assert page.claims[0].first_observed_at is not None
    assert page.claims[0].first_observed_at.tzinfo == UTC
    assert page.body == "# Starship Style\n\nA synthetic test page.\n"
    assert page.revision.startswith("sha256:") and len(page.revision) == 71


@pytest.mark.parametrize(
    "text,error_type",
    [
        ("# No front matter\n", VaultParseError),
        (
            "---\npayload: !!python/object/apply:os.system ['echo unsafe']\n---\n",
            VaultParseError,
        ),
        (
            _page_text().replace("schema_version: 1", "schema_version: 77"),
            UnsupportedSchemaVersion,
        ),
        (
            _page_text().replace("confidence: confirmed", "confidence: certain"),
            VaultValidationError,
        ),
        (
            _page_text().replace("valid_from: 2026-01-12", "valid_from: 2026-99-55"),
            VaultParseError,
        ),
        (
            _page_text(scope_tags="profile.starship-style.safe").replace(
                "profile.starship-style.safe", "career.secret"
            ),
            VaultValidationError,
        ),
        (
            _page_text().replace(
                "  - fictional\n", "  - fictional\nunknown_field: value\n"
            ),
            VaultValidationError,
        ),
    ],
)
def test_malformed_unsafe_unknown_and_future_data_fails_closed(
    text: str, error_type: type[Exception]
) -> None:
    with pytest.raises(error_type):
        parse_page_text(text)


def test_limits_bound_size_depth_lists_and_statements() -> None:
    with pytest.raises(VaultParseError, match="file exceeds"):
        parse_page_text(_page_text(), limits=ValidationLimits(max_file_bytes=64))

    deep = _page_text().replace(
        "schema_version: 1", "schema_version: 1\nowner_notes:\n  level1:\n    level2: deep"
    )
    with pytest.raises(VaultValidationError, match="depth"):
        parse_page_text(deep, limits=ValidationLimits(max_depth=2))

    two_tags = _page_text().replace("  - fictional\n", "  - fictional\n  - synthetic\n")
    with pytest.raises(VaultValidationError, match="list exceeds"):
        parse_page_text(two_tags, limits=ValidationLimits(max_list_length=1))

    with pytest.raises(VaultValidationError, match="exceeds 12 characters"):
        parse_page_text(_page_text(), limits=ValidationLimits(max_statement_length=12))


def test_duplicate_yaml_mapping_keys_fail_closed() -> None:
    duplicate = _page_text().replace(
        "page_id: profile.starship-style",
        "page_id: profile.starship-style\npage_id: profile.redefined",
    )

    with pytest.raises(VaultParseError, match="invalid or unsafe YAML"):
        parse_page_text(duplicate)


def test_revision_normalizes_line_endings_unicode_and_terminal_newlines() -> None:
    composed = _page_text(statement="A fictional café preference.")
    decomposed = _page_text(statement="A fictional cafe\u0301 preference.").replace("\n", "\r\n")

    assert canonical_page_revision(composed) == canonical_page_revision(decomposed + "\r\n")


def test_cross_vault_duplicates_and_missing_sources_are_rejected(tmp_path: Path) -> None:
    (tmp_path / "sources.yaml").write_text(_sources_text(), encoding="utf-8")
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "one.md").write_text(
        _page_text(page_id="profile.one", claim_id="clm_duplicate"), encoding="utf-8"
    )
    (nested / "two.md").write_text(
        _page_text(page_id="profile.two", claim_id="clm_duplicate"), encoding="utf-8"
    )

    with pytest.raises(DuplicateIdentifierError, match="duplicate claim"):
        load_vault(tmp_path)

    (nested / "two.md").write_text(
        _page_text(page_id="profile.two", claim_id="clm_unique").replace(
            "src_fictional_001", "src_missing_001"
        ),
        encoding="utf-8",
    )
    with pytest.raises(VaultValidationError, match="unknown source reference"):
        load_vault(tmp_path)


def test_repository_fictional_example_vault_validates() -> None:
    source = Path(__file__).parents[1] / "examples" / "fictional-vault"
    if not source.exists():
        pytest.skip("parallel example fixture has not landed yet")

    snapshot = load_vault(source)

    assert snapshot.pages
    assert all(
        page.path is not None and page.path.name.casefold() != "readme.md"
        for page in snapshot.pages
    )
    assert all(
        "fictional" in source_record.notes.casefold()
        for source_record in snapshot.sources
        if source_record.notes
    )
