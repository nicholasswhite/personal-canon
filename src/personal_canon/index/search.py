"""Policy-filtered claim retrieval from the disposable FTS5 index."""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path

from personal_canon.errors import PersonalCanonError

from .schema import INDEX_SCHEMA_VERSION, SENSITIVITY_RANKS, assert_current_schema

_SCOPE_PATTERN = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)*$")
_WORD_PATTERN = re.compile(r"[^\W_]+", re.UNICODE)
_MAX_QUERY_CHARACTERS = 4096
_MAX_QUERY_TERMS = 32
_MAX_POLICY_SCOPES = 128
_MAX_RESULTS = 100


class IndexSearchError(PersonalCanonError):
    """The derived index could not be searched safely."""


class StaleIndexError(IndexSearchError):
    """The index schema is missing or requires a full rebuild."""


class InvalidSearchRequest(IndexSearchError):
    """A query or authoritative policy input is malformed."""


@dataclass(frozen=True, slots=True)
class SearchResult:
    """A minimized, project-safe claim result.

    Raw page bodies, source bodies, FTS snippets, ranking internals, and vault
    paths are deliberately absent.
    """

    claim_id: str
    page_id: str
    scopes: tuple[str, ...]
    statement: str
    kind: str
    confidence: str
    status: str
    sensitivity: str
    qualifiers: tuple[str, ...]
    source_ids: tuple[str, ...]
    retrieved_at: str


def search_index(
    index_path: str | Path,
    query: str,
    *,
    allow_scopes: Iterable[str],
    deny_scopes: Iterable[str] = (),
    sensitivity_ceiling: str | Enum = "general",
    max_results: int = 10,
    retrieved_at: datetime | None = None,
) -> list[SearchResult]:
    """Return only FTS matches authorized by the supplied server-side policy.

    Scope and sensitivity predicates are evaluated in a materialized SQL
    candidate query before claims are joined to FTS results.  Denies are a
    separate ``NOT EXISTS`` predicate, so a matching deny always wins.  A scope
    grants itself and descendants separated by ``.``; it never uses wildcard or
    regular-expression matching.
    """

    allows = _normalize_scopes(allow_scopes, "allow")
    denies = _normalize_scopes(deny_scopes, "deny")
    ceiling_rank = _ceiling_rank(sensitivity_ceiling)
    limit = _validate_limit(max_results)
    fts_query = _compile_fts_query(query)
    timestamp = _format_utc(retrieved_at or datetime.now(UTC))

    # Default deny.  Avoid evaluating FTS entirely when policy grants nothing.
    if not allows or not fts_query:
        return []

    path = Path(index_path).expanduser()
    try:
        path = path.resolve(strict=True)
    except FileNotFoundError as exc:
        raise IndexSearchError("the search index does not exist") from exc

    allow_cte, allow_parameters = _rules_cte("allow_rules", allows)
    deny_cte, deny_parameters = _rules_cte("deny_rules", denies)
    sql = _policy_filtered_sql(allow_cte, deny_cte)
    parameters: tuple[object, ...] = (
        *allow_parameters,
        *deny_parameters,
        ceiling_rank,
        fts_query,
        limit,
    )

    connection = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA query_only = ON")
        connection.execute("PRAGMA foreign_keys = ON")
        _assert_searchable_schema(connection)
        rows = connection.execute(sql, parameters).fetchall()
    except StaleIndexError:
        raise
    except sqlite3.Error as exc:
        # Do not echo the query or database content into a project-facing error.
        raise IndexSearchError("unable to search the derived index") from exc
    finally:
        connection.close()

    try:
        return [
            SearchResult(
                claim_id=str(row["claim_id"]),
                page_id=str(row["page_id"]),
                scopes=_decode_scopes(row["authorized_scopes"]),
                statement=str(row["statement"]),
                kind=str(row["kind"]),
                confidence=str(row["confidence"]),
                status=str(row["status"]),
                sensitivity=str(row["sensitivity"]),
                qualifiers=_decode_string_list(row["qualifiers_json"]),
                source_ids=_decode_string_list(row["source_ids_json"]),
                retrieved_at=timestamp,
            )
            for row in rows
        ]
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise IndexSearchError("the derived index contains invalid result data") from exc


def _policy_filtered_sql(allow_cte: str, deny_cte: str) -> str:
    return f"""
        WITH
        {allow_cte},
        {deny_cte},
        authorized_claims(rowid) AS MATERIALIZED (
            SELECT c.rowid
            FROM claims AS c
            WHERE c.sensitivity_rank <= ?
              AND c.sensitivity <> 'prohibited'
              AND c.do_not_personalize = 0
              AND c.status NOT IN ('candidate', 'retracted')
              AND EXISTS (
                  SELECT 1
                  FROM claim_scopes AS allowed_scope
                  JOIN allow_rules AS allow_rule
                    ON allowed_scope.scope = allow_rule.scope
                    OR substr(
                        allowed_scope.scope,
                        1,
                        length(allow_rule.scope) + 1
                    ) = allow_rule.scope || '.'
                  WHERE allowed_scope.claim_id = c.claim_id
              )
              AND NOT EXISTS (
                  SELECT 1
                  FROM claim_scopes AS denied_scope
                  JOIN deny_rules AS deny_rule
                    ON denied_scope.scope = deny_rule.scope
                    OR substr(
                        denied_scope.scope,
                        1,
                        length(deny_rule.scope) + 1
                    ) = deny_rule.scope || '.'
                  WHERE denied_scope.claim_id = c.claim_id
              )
        )
        SELECT
            c.claim_id,
            c.page_id,
            (
                SELECT group_concat(matched_scope.scope, ',')
                FROM (
                    SELECT claim_scope.scope
                    FROM claim_scopes AS claim_scope
                    JOIN allow_rules AS allow_rule
                      ON claim_scope.scope = allow_rule.scope
                      OR substr(
                          claim_scope.scope,
                          1,
                          length(allow_rule.scope) + 1
                      ) = allow_rule.scope || '.'
                    WHERE claim_scope.claim_id = c.claim_id
                    GROUP BY claim_scope.scope
                    ORDER BY claim_scope.scope
                ) AS matched_scope
            ) AS authorized_scopes,
            c.statement,
            c.kind,
            c.confidence,
            c.status,
            c.sensitivity,
            c.qualifiers_json,
            c.source_ids_json
        FROM authorized_claims AS authorized
        JOIN claims AS c ON c.rowid = authorized.rowid
        JOIN claim_fts ON claim_fts.rowid = c.rowid
        WHERE claim_fts MATCH ?
        ORDER BY
            bm25(claim_fts, 0.0, 8.0, 3.0, 1.0, 1.0, 2.0),
            c.claim_id
        LIMIT ?
    """


def _rules_cte(name: str, scopes: tuple[str, ...]) -> tuple[str, tuple[str, ...]]:
    if not scopes:
        return f"{name}(scope) AS (SELECT CAST(NULL AS TEXT) WHERE 0)", ()
    placeholders = ", ".join("(?)" for _ in scopes)
    return f"{name}(scope) AS (VALUES {placeholders})", scopes


def _normalize_scopes(scopes: Iterable[str], label: str) -> tuple[str, ...]:
    if isinstance(scopes, (str, bytes)):
        raise InvalidSearchRequest(f"{label} scopes must be a collection")
    try:
        normalized = tuple(sorted(set(scopes)))
    except TypeError as exc:
        raise InvalidSearchRequest(f"{label} scopes must be strings") from exc
    if len(normalized) > _MAX_POLICY_SCOPES:
        raise InvalidSearchRequest(f"too many {label} scopes")
    for scope in normalized:
        if not isinstance(scope, str) or not _SCOPE_PATTERN.fullmatch(scope):
            raise InvalidSearchRequest(f"malformed {label} scope")
    return normalized


def _ceiling_rank(value: str | Enum) -> int:
    if isinstance(value, Enum):
        value = str(value.value)
    if not isinstance(value, str):
        raise InvalidSearchRequest("sensitivity ceiling must be a string")
    try:
        return SENSITIVITY_RANKS[value]
    except KeyError as exc:
        raise InvalidSearchRequest("unknown sensitivity ceiling") from exc


def _validate_limit(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise InvalidSearchRequest("maximum results must be an integer")
    if value < 1 or value > _MAX_RESULTS:
        raise InvalidSearchRequest(
            f"maximum results must be between 1 and {_MAX_RESULTS}"
        )
    return value


def _compile_fts_query(query: str) -> str:
    if not isinstance(query, str):
        raise InvalidSearchRequest("query must be a string")
    if len(query) > _MAX_QUERY_CHARACTERS:
        raise InvalidSearchRequest("query is too long")
    terms: list[str] = []
    seen: set[str] = set()
    for term in _WORD_PATTERN.findall(query.casefold()):
        if term not in seen:
            seen.add(term)
            terms.append(term)
        if len(terms) == _MAX_QUERY_TERMS:
            break
    return " OR ".join(f'"{term}"' for term in terms)


def _assert_searchable_schema(connection: sqlite3.Connection) -> None:
    try:
        assert_current_schema(connection)
        row = connection.execute(
            "SELECT value FROM index_metadata WHERE key = 'schema_version'"
        ).fetchone()
    except (sqlite3.Error, ValueError) as exc:
        raise StaleIndexError("the search index must be rebuilt") from exc
    if row is None or str(row[0]) != str(INDEX_SCHEMA_VERSION):
        raise StaleIndexError("the search index must be rebuilt")


def _decode_string_list(value: object) -> tuple[str, ...]:
    if not isinstance(value, str):
        raise TypeError("JSON list column is not text")
    decoded = json.loads(value)
    if not isinstance(decoded, list) or not all(
        isinstance(item, str) for item in decoded
    ):
        raise ValueError("JSON list column has invalid values")
    return tuple(decoded)


def _decode_scopes(value: object) -> tuple[str, ...]:
    if not isinstance(value, str) or not value:
        raise ValueError("authorized result has no matched scope")
    scopes = tuple(value.split(","))
    if any(not _SCOPE_PATTERN.fullmatch(scope) for scope in scopes):
        raise ValueError("authorized result contains a malformed scope")
    return scopes


def _format_utc(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise InvalidSearchRequest("retrieval timestamps must be timezone-aware")
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
