"""SQLite schema for Personal Canon's disposable search index.

Only knowledge derived from the canonical Markdown vault belongs in this
database.  Project registrations, policies, proposals, and audit records are
control-plane data and intentionally do not appear here.
"""

from __future__ import annotations

import sqlite3
from types import MappingProxyType

INDEX_SCHEMA_VERSION = 1
INDEX_APPLICATION_ID = 0x5043414E  # ASCII "PCAN"

SENSITIVITY_RANKS = MappingProxyType(
    {
        "general": 0,
        "contextual": 1,
        "sensitive": 2,
        "sealed": 3,
        "prohibited": 4,
    }
)


SCHEMA_STATEMENTS = (
    """
    CREATE TABLE index_metadata (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    ) STRICT
    """,
    """
    CREATE TABLE pages (
        page_id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        classification TEXT NOT NULL,
        revision TEXT NOT NULL
    ) STRICT
    """,
    """
    CREATE TABLE claims (
        rowid INTEGER PRIMARY KEY,
        claim_id TEXT NOT NULL UNIQUE,
        page_id TEXT NOT NULL REFERENCES pages(page_id) ON DELETE CASCADE,
        statement TEXT NOT NULL,
        kind TEXT NOT NULL,
        confidence TEXT NOT NULL,
        status TEXT NOT NULL,
        sensitivity TEXT NOT NULL,
        sensitivity_rank INTEGER NOT NULL CHECK (sensitivity_rank BETWEEN 0 AND 4),
        do_not_personalize INTEGER NOT NULL DEFAULT 0 CHECK (do_not_personalize IN (0, 1)),
        qualifiers_json TEXT NOT NULL,
        source_ids_json TEXT NOT NULL
    ) STRICT
    """,
    """
    CREATE TABLE claim_scopes (
        claim_id TEXT NOT NULL REFERENCES claims(claim_id) ON DELETE CASCADE,
        scope TEXT NOT NULL,
        PRIMARY KEY (claim_id, scope)
    ) STRICT, WITHOUT ROWID
    """,
    """
    CREATE INDEX claims_policy_filter
    ON claims (sensitivity_rank, do_not_personalize, status, claim_id)
    """,
    """
    CREATE INDEX claim_scopes_scope
    ON claim_scopes (scope, claim_id)
    """,
    """
    CREATE VIRTUAL TABLE claim_fts USING fts5(
        claim_id UNINDEXED,
        statement,
        page_title,
        tags,
        aliases,
        qualifiers,
        tokenize = 'unicode61 remove_diacritics 2'
    )
    """,
)


def initialize_schema(connection: sqlite3.Connection) -> None:
    """Create a new index schema in an empty SQLite database."""

    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute(f"PRAGMA application_id = {INDEX_APPLICATION_ID}")
    connection.execute(f"PRAGMA user_version = {INDEX_SCHEMA_VERSION}")
    for statement in SCHEMA_STATEMENTS:
        connection.execute(statement)


def schema_version(connection: sqlite3.Connection) -> int:
    """Return the on-disk schema version recorded by SQLite."""

    row = connection.execute("PRAGMA user_version").fetchone()
    return int(row[0]) if row is not None else 0


def assert_current_schema(connection: sqlite3.Connection) -> None:
    """Raise ``ValueError`` when an index needs to be rebuilt."""

    actual = schema_version(connection)
    if actual != INDEX_SCHEMA_VERSION:
        raise ValueError(
            f"index schema {actual} is not supported; rebuild schema "
            f"{INDEX_SCHEMA_VERSION}"
        )
    row = connection.execute("PRAGMA application_id").fetchone()
    application_id = int(row[0]) if row is not None else 0
    if application_id != INDEX_APPLICATION_ID:
        raise ValueError("index identity is not supported; rebuild the index")
