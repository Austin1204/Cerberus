"""Unit tests for the 12-entity Data Lake ORM schema and optional live Postgres check."""

from __future__ import annotations

import os

import pytest
from sqlalchemy import inspect, text

from app.db import models  # noqa: F401
from app.db.session import Base, create_db_engine

EXPECTED_TABLES = {
    "users",
    "assets",
    "vulnerabilities",
    "events",
    "alerts",
    "incidents",
    "evidence",
    "knowledge_items",
    "response_actions",
    "approvals",
    "verifications",
    "audit_entries",
}


def test_orm_metadata_contains_all_12_entities_and_required_columns() -> None:
    tables = Base.metadata.tables
    assert EXPECTED_TABLES.issubset(tables.keys())

    for table_name in ("events", "alerts", "incidents"):
        cols = set(tables[table_name].columns.keys())
        assert {"timestamp", "source"}.issubset(cols)

    event_indexes = {idx.name for idx in tables["events"].indexes}
    assert {"idx_events_timestamp", "idx_events_source_timestamp"}.issubset(event_indexes)

    knowledge_cols = set(tables["knowledge_items"].columns.keys())
    assert {"source", "provenance", "reliability", "retrieved_at"}.issubset(knowledge_cols)

    audit_cols = set(tables["audit_entries"].columns.keys())
    assert {"prev_hash", "hash"}.issubset(audit_cols)


def test_live_postgres_when_reachable() -> None:
    database_url = os.getenv("DATABASE_URL", "")
    if not database_url.startswith("postgresql"):
        pytest.skip("DATABASE_URL is not configured for PostgreSQL")

    pg_engine = create_db_engine(database_url)
    try:
        with pg_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            existing = set(inspect(conn).get_table_names())
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL not reachable: {exc}")
    finally:
        pg_engine.dispose()

    assert EXPECTED_TABLES.issubset(existing)
