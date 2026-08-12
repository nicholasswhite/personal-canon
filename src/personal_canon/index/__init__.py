"""Disposable SQLite FTS5 index and policy-filtered retrieval."""

from .builder import (
    IndexBuildError,
    IndexBuildResult,
    calculate_vault_digest,
    read_index_metadata,
    rebuild_index,
)
from .schema import INDEX_SCHEMA_VERSION, SENSITIVITY_RANKS
from .search import (
    IndexSearchError,
    InvalidSearchRequest,
    SearchResult,
    StaleIndexError,
    search_index,
)

__all__ = [
    "INDEX_SCHEMA_VERSION",
    "SENSITIVITY_RANKS",
    "IndexBuildError",
    "IndexBuildResult",
    "IndexSearchError",
    "InvalidSearchRequest",
    "SearchResult",
    "StaleIndexError",
    "calculate_vault_digest",
    "read_index_metadata",
    "rebuild_index",
    "search_index",
]
