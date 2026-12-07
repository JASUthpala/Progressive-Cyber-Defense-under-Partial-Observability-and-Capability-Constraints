
"""SQLite schema for importing historical, batch-scoped assessments.

This module is separate from init_db.py and does not modify the
existing evidence database unless explicitly given that database path.
"""

import sqlite3
from pathlib import Path

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS assessment_batches (
    batch_id TEXT PRIMARY KEY,
    scope_id TEXT,
    institution TEXT,
    project_name TEXT,
    assessment_mode TEXT,
    data_classification TEXT,
    created_utc TEXT,
    imported_at_utc TEXT NOT NULL DEFAULT
        (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    archive_sha256 TEXT,
    manifest_sha256 TEXT,
    schema_version TEXT NOT NULL DEFAULT '1.0',
    notes TEXT
);

CREATE TABLE IF NOT EXISTS assessment_files (
    file_id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    original_source_path TEXT,
    file_type TEXT NOT NULL,
    expected_sha256 TEXT,
    actual_sha256 TEXT,
    integrity_status TEXT,
    file_size_bytes INTEGER,
    expected_record_count INTEGER,
    imported_record_count INTEGER,
    import_status TEXT,

    FOREIGN KEY (batch_id)
        REFERENCES assessment_batches(batch_id),

    UNIQUE (batch_id, relative_path),
    UNIQUE (file_id, batch_id)
);

CREATE TABLE IF NOT EXISTS assessment_assets (
    assessment_asset_id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id TEXT NOT NULL,
    asset_ref TEXT NOT NULL,
    ip_address TEXT,
    technical_role TEXT,
    inferred_business_role TEXT,
    identification_status TEXT,
    business_criticality TEXT,
    administrator_validation TEXT,
    raw_record_json TEXT NOT NULL,

    FOREIGN KEY (batch_id)
        REFERENCES assessment_batches(batch_id),

    UNIQUE (batch_id, asset_ref)
);

CREATE TABLE IF NOT EXISTS assessment_records (
    record_id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id TEXT NOT NULL,
    file_id INTEGER NOT NULL,
    record_type TEXT NOT NULL,
    record_key TEXT NOT NULL,
    source_row_number INTEGER,
    asset_ref TEXT,
    ip_address TEXT,
    port INTEGER CHECK (
        port IS NULL OR port BETWEEN 1 AND 65535
    ),
    observed_at TEXT,
    record_updated_at TEXT,
    timestamp_precision TEXT,
    evidence_confidence_raw TEXT,
    validation_status TEXT,
    freshness_status TEXT,
    raw_record_json TEXT NOT NULL,

    FOREIGN KEY (file_id, batch_id)
        REFERENCES assessment_files(file_id, batch_id),

    FOREIGN KEY (batch_id, asset_ref)
        REFERENCES assessment_assets(batch_id, asset_ref),

    UNIQUE (batch_id, record_type, record_key),

    -- Required as the parent key for batch-safe record links.
    UNIQUE (batch_id, record_id)
);

CREATE TABLE IF NOT EXISTS assessment_record_links (
    link_id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id TEXT NOT NULL,
    source_record_id INTEGER NOT NULL,
    target_record_id INTEGER NOT NULL,
    link_type TEXT NOT NULL,
    referenced_key TEXT,

    FOREIGN KEY (batch_id)
        REFERENCES assessment_batches(batch_id),

    -- Both records must belong to the same batch as this link.
    FOREIGN KEY (batch_id, source_record_id)
        REFERENCES assessment_records(batch_id, record_id),

    FOREIGN KEY (batch_id, target_record_id)
        REFERENCES assessment_records(batch_id, record_id),

    UNIQUE (
        batch_id,
        source_record_id,
        target_record_id,
        link_type
    )
);

CREATE TABLE IF NOT EXISTS assessment_asset_relationships (
    relationship_id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id TEXT NOT NULL,
    relationship_group_id TEXT NOT NULL,
    relationship_type TEXT NOT NULL,
    shared_mac_address TEXT,
    ip_addresses_json TEXT,
    physical_identity TEXT,
    validation_status TEXT,
    raw_relationship_json TEXT NOT NULL,

    FOREIGN KEY (batch_id)
        REFERENCES assessment_batches(batch_id),

    UNIQUE (
        batch_id,
        relationship_group_id,
        relationship_type
    )
);

CREATE TABLE IF NOT EXISTS assessment_summaries (
    summary_id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id TEXT NOT NULL,
    summary_type TEXT NOT NULL,
    summary_key TEXT NOT NULL,
    raw_json TEXT NOT NULL,

    FOREIGN KEY (batch_id)
        REFERENCES assessment_batches(batch_id),

    UNIQUE (batch_id, summary_type, summary_key)
);

-- Indexes for common assessment queries.

CREATE INDEX IF NOT EXISTS idx_assessment_files_batch
    ON assessment_files(batch_id);

CREATE INDEX IF NOT EXISTS idx_assessment_assets_ip
    ON assessment_assets(batch_id, ip_address);

CREATE INDEX IF NOT EXISTS idx_assessment_records_type
    ON assessment_records(batch_id, record_type);

CREATE INDEX IF NOT EXISTS idx_assessment_records_asset
    ON assessment_records(batch_id, asset_ref);

CREATE INDEX IF NOT EXISTS idx_assessment_records_ip_port
    ON assessment_records(batch_id, ip_address, port);

CREATE INDEX IF NOT EXISTS idx_assessment_records_observed
    ON assessment_records(observed_at);

CREATE INDEX IF NOT EXISTS idx_assessment_links_batch
    ON assessment_record_links(batch_id);

CREATE INDEX IF NOT EXISTS idx_assessment_relationships_batch
    ON assessment_asset_relationships(batch_id);

CREATE INDEX IF NOT EXISTS idx_assessment_summaries_batch
    ON assessment_summaries(batch_id);
"""

def initialize_assessment_schema(db_path):
    """Create assessment tables in the database specified by db_path."""

    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(db_path)

    try:
        connection.execute("PRAGMA foreign_keys = ON")

        foreign_keys_enabled = connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0]

        if foreign_keys_enabled != 1:
            raise RuntimeError(
                "SQLite foreign-key enforcement is disabled."
            )

        connection.executescript(SCHEMA_SQL)
        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()