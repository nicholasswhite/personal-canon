from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from personal_canon.errors import DuplicateIdentifierError, StaleRevisionError
from personal_canon.models import Claim, ClaimKind, ClaimStatus, Confidence, Sensitivity
from personal_canon.vault import append_claim, parse_page, rewrite_page

PAGE = """---
schema_version: 1
page_id: projects.moon-garden
title: Moon Garden
classification: contextual
claims:
  - claim_id: clm_fictional_seed_001
    statement: The Moon Garden is an imaginary offline botany notebook.
    kind: explicit_fact
    confidence: confirmed
    status: current
    sensitivity: contextual
    sources:
      - src_fictional_moon_001
---
# Moon Garden

This Markdown body must remain byte-for-byte unchanged across front-matter updates.
"""


def _claim(claim_id: str = "clm_fictional_seed_002") -> Claim:
    return Claim(
        claim_id=claim_id,
        statement="The imaginary notebook should export without a network.",
        kind=ClaimKind.EXPLICIT_PREFERENCE,
        confidence=Confidence.HIGH,
        status=ClaimStatus.CURRENT,
        sensitivity=Sensitivity.CONTEXTUAL,
        sources=("src_fictional_moon_001",),
        scope_tags=("projects.moon-garden.export",),
    )


def test_append_claim_is_atomic_updates_revision_and_preserves_body(tmp_path: Path) -> None:
    page_path = tmp_path / "projects" / "moon-garden.md"
    page_path.parent.mkdir()
    page_path.write_text(PAGE, encoding="utf-8")
    before = parse_page(page_path, vault_root=tmp_path)
    body = before.body

    after = append_claim(
        page_path,
        _claim(),
        expected_revision=before.revision,
        vault_root=tmp_path,
    )

    assert after.body == body
    assert after.revision != before.revision
    assert after.claim_ids == ("clm_fictional_seed_001", "clm_fictional_seed_002")
    assert not list(page_path.parent.glob(f".{page_path.name}.*.tmp"))


def test_rewrite_preserves_markdown_body_and_rejects_stale_revision(tmp_path: Path) -> None:
    page_path = tmp_path / "projects" / "moon-garden.md"
    page_path.parent.mkdir()
    page_path.write_text(PAGE, encoding="utf-8")
    current = parse_page(page_path, vault_root=tmp_path)
    candidate = replace(current, title="Moon Garden Notes")

    written = rewrite_page(
        page_path,
        candidate,
        expected_revision=current.revision,
        vault_root=tmp_path,
    )

    assert written.title == "Moon Garden Notes"
    assert written.body == current.body
    with pytest.raises(StaleRevisionError):
        rewrite_page(
            page_path,
            candidate,
            expected_revision=current.revision,
            vault_root=tmp_path,
        )


def test_duplicate_claim_does_not_change_page_bytes(tmp_path: Path) -> None:
    page_path = tmp_path / "moon-garden.md"
    page_path.write_text(PAGE, encoding="utf-8")
    before = page_path.read_bytes()
    duplicate = _claim("clm_fictional_seed_001")

    with pytest.raises(DuplicateIdentifierError):
        append_claim(page_path, duplicate, vault_root=tmp_path)

    assert page_path.read_bytes() == before
