"""Safe parsing, validation, traversal, and mutation of canonical vaults."""

from __future__ import annotations

from personal_canon.vault.parser import (
    canonical_page_revision,
    load_vault,
    normalize_page_text,
    page_revision,
    parse_page,
    parse_page_text,
    parse_source_file,
    parse_source_text,
    parse_sources,
)
from personal_canon.vault.traversal import (
    canonical_vault_root,
    iter_source_files,
    iter_vault_files,
    iter_vault_pages,
    resolve_vault_path,
)
from personal_canon.vault.validator import (
    DEFAULT_LIMITS,
    ValidationLimits,
    claim_from_mapping,
    claim_to_mapping,
    enforce_metadata_limits,
    page_from_mapping,
    page_to_mapping,
    source_catalog_from_mapping,
    source_from_mapping,
    validate_claim,
    validate_page,
    validate_scope,
    validate_vault,
)
from personal_canon.vault.writer import (
    append_claim,
    append_claim_atomic,
    atomic_rewrite_page,
    render_page,
    rewrite_page,
)

__all__ = [
    "DEFAULT_LIMITS",
    "ValidationLimits",
    "append_claim",
    "append_claim_atomic",
    "atomic_rewrite_page",
    "canonical_page_revision",
    "canonical_vault_root",
    "claim_from_mapping",
    "claim_to_mapping",
    "enforce_metadata_limits",
    "iter_source_files",
    "iter_vault_files",
    "iter_vault_pages",
    "load_vault",
    "normalize_page_text",
    "page_from_mapping",
    "page_revision",
    "page_to_mapping",
    "parse_page",
    "parse_page_text",
    "parse_source_file",
    "parse_source_text",
    "parse_sources",
    "render_page",
    "resolve_vault_path",
    "rewrite_page",
    "source_catalog_from_mapping",
    "source_from_mapping",
    "validate_claim",
    "validate_page",
    "validate_scope",
    "validate_vault",
]
