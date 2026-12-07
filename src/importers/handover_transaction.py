
"""
Transactional importer for Hirushi's historical UWU handover.

Default behaviour: validate and prepare only.
Actual database writes require: --execute

The importer:
- Uses the existing handover_importer plan builders.
- Preserves source records and raw JSON.
- Inserts all seven assessment-table datasets.
- Uses one SQLite transaction.
- Rolls back all inserts if any operation fails.
- Verifies counts and foreign keys before committing.

This is an offline historical evidence import only.
It performs no network activity or live assessment.
"""

import argparse
import hashlib
import json
import sqlite3
import sys
from pathlib import Path

from src.importers import handover_importer as plan

# ============================================================
# EXPECTED DATABASE COUNTS
# ============================================================

EXPECTED_COUNTS = {
    "assessment_files": plan.EXPECTED_FILE_TOTAL,
    "assessment_assets": plan.EXPECTED_ASSET_TOTAL,
    "assessment_records": plan.EXPECTED_CSV_TOTAL,
    "assessment_record_links": plan.EXPECTED_LINK_TOTAL,
    "assessment_asset_relationships": (
        plan.EXPECTED_SHARED_MAC_TOTAL
    ),
    "assessment_summaries": plan.EXPECTED_SUMMARY_TOTAL,
}

# ============================================================
# GENERAL HELPERS
# ============================================================

def calculate_sha256(path):
    digest = hashlib.sha256()

    with open(path, "rb") as source:
        for chunk in iter(
            lambda: source.read(1024 * 1024),
            b"",
        ):
            digest.update(chunk)

    return digest.hexdigest()

def get_archive_sha256():
    """
    Return the original archive hash if the archive is present.

    Never substitute the extracted folder's hash or infer
    an archive hash from another source.
    """

    archive_path = (
        Path.home()
        / "Desktop"
        / "UWU_Evidence_Handover_v2_20261207T071106725611Z.tar.gz"
    )

    if archive_path.is_file():
        return calculate_sha256(archive_path)

    return None

def verify_plan_counts(
    file_inventory,
    assets,
    records,
    links,
    relationships,
    summaries,
):
    actual = {
        "assessment_files": len(file_inventory),
        "assessment_assets": len(assets),
        "assessment_records": len(records),
        "assessment_record_links": len(links),
        "assessment_asset_relationships": len(
            relationships
        ),
        "assessment_summaries": len(summaries),
    }

    for table, expected in EXPECTED_COUNTS.items():
        if actual[table] != expected:
            raise RuntimeError(
                f"{table}: expected {expected}, "
                f"prepared {actual[table]}"
            )

    return actual

def prepare_import_plan():
    """
    Revalidate the archive and prepare all import records.

    No database writes are performed here.
    """

    print("=" * 75)
    print("HIRUSHI HANDOVER - TRANSACTIONAL IMPORT PREPARATION")
    print("=" * 75)

    if not plan.DATASET_ROOT.is_dir():
        raise FileNotFoundError(
            f"Dataset not found: {plan.DATASET_ROOT}"
        )

    # --------------------------------------------------------
    # Archive validation
    # --------------------------------------------------------

    from src.importers.handover_validation import (
        validate_handover_archive,
    )

    validation = validate_handover_archive()

    if validation.get("validation_status") != "PASS":
        raise RuntimeError(
            "Archive integrity validation failed. "
            "Import stopped."
        )

    print("\n[PASS] Archive integrity validation")

    # --------------------------------------------------------
    # Production database checks
    # --------------------------------------------------------

    database = plan.inspect_database()

    if database["batch_exists"]:
        raise RuntimeError(
            f"Batch {plan.BATCH_ID} already exists."
        )

    print("[PASS] Production database schema")
    print("[PASS] Batch does not already exist")
    print("[PASS] Existing foreign-key integrity")

    # --------------------------------------------------------
    # Build source plans
    # --------------------------------------------------------

    manifest = plan.read_json(plan.MANIFEST_FILE)

    if manifest.get("batch_id") != plan.BATCH_ID:
        raise RuntimeError(
            "Manifest batch ID does not match importer "
            f"configuration: {manifest.get('batch_id')!r}"
        )

    scope = plan.read_json("metadata/scope.json")

    checksum_inventory = plan.load_checksum_inventory()

    file_inventory = plan.build_file_inventory(
        manifest,
        checksum_inventory,
    )

    assets, ip_to_asset = plan.build_asset_plan()

    records, record_lookup, record_issues = (
        plan.build_record_plan(
            assets,
            ip_to_asset,
            file_inventory,
        )
    )

    links = plan.build_link_plan(record_lookup)

    relationships = plan.build_shared_mac_plan()

    summaries = plan.build_summary_plan()

    # --------------------------------------------------------
    # Verify all prepared counts
    # --------------------------------------------------------

    actual_counts = verify_plan_counts(
        file_inventory,
        assets,
        records,
        links,
        relationships,
        summaries,
    )

    # --------------------------------------------------------
    # Validate asset references
    # --------------------------------------------------------

    for record in records:
        asset_ref = record["asset_ref"]

        if (
            asset_ref is not None
            and asset_ref not in assets
        ):
            raise RuntimeError(
                f"Invalid asset reference: {asset_ref}"
            )

    # --------------------------------------------------------
    # Validate relationship endpoints
    # --------------------------------------------------------

    known_records = {
        id(record)
        for record in records
    }

    for link in links:
        if id(link["source"]) not in known_records:
            raise RuntimeError(
                "Unknown relationship source record."
            )

        if id(link["target"]) not in known_records:
            raise RuntimeError(
                "Unknown relationship target record."
            )

    # --------------------------------------------------------
    # Validate scope-level records
    # --------------------------------------------------------

    scope_records = [
        record
        for record in records
        if (
            json.loads(
                record["raw_record_json"]
            ).get("Asset_ID") == "SCOPE"
        )
    ]

    if len(scope_records) != 11:
        raise RuntimeError(
            "Expected 11 SCOPE-level records, "
            f"found {len(scope_records)}."
        )

    for record in scope_records:
        if record["asset_ref"] is not None:
            raise RuntimeError(
                "SCOPE-level record incorrectly has "
                "an asset reference."
            )

    # --------------------------------------------------------
    # Return prepared data
    # --------------------------------------------------------

    return {
        "manifest": manifest,
        "scope": scope,
        "file_inventory": file_inventory,
        "assets": assets,
        "records": records,
        "links": links,
        "relationships": relationships,
        "summaries": summaries,
        "record_issues": record_issues,
        "counts": actual_counts,
    }

# ============================================================
# BATCH METADATA
# ============================================================

def build_batch_metadata(prepared):
    manifest = prepared["manifest"]
    scope = prepared["scope"]

    manifest_path = (
        plan.DATASET_ROOT / plan.MANIFEST_FILE
    )

    return {
        "batch_id": plan.BATCH_ID,
        "scope_id": scope.get("scope_id"),
        "institution": scope.get("institution"),
        "project_name": scope.get("project"),
        "assessment_mode": manifest.get(
            "mode",
            scope.get("default_mode"),
        ),
        "data_classification": manifest.get(
            "classification",
            scope.get("data_classification"),
        ),
        "created_utc": manifest.get("created_utc"),
        "archive_sha256": get_archive_sha256(),
        "manifest_sha256": calculate_sha256(
            manifest_path
        ),
        "schema_version": str(
            manifest.get("schema_version", "1.0")
        ),
        "notes": (
            "Historical offline evidence import only. "
            "No live assessment or network activity performed. "
            "Administrator validation remains pending where "
            "indicated by the source evidence."
        ),
    }

# ============================================================
# DATABASE CONNECTION
# ============================================================

def connect_for_import():
    conn = sqlite3.connect(
        plan.DB_PATH,
        timeout=30,
    )

    conn.row_factory = sqlite3.Row

    conn.execute("PRAGMA foreign_keys = ON")

    enabled = conn.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0]

    if enabled != 1:
        conn.close()

        raise RuntimeError(
            "SQLite foreign-key enforcement is disabled."
        )

    return conn

# ============================================================
# INSERT BATCH
# ============================================================

def insert_batch(conn, batch):
    conn.execute(
        """
        INSERT INTO assessment_batches (
            batch_id,
            scope_id,
            institution,
            project_name,
            assessment_mode,
            data_classification,
            created_utc,
            archive_sha256,
            manifest_sha256,
            schema_version,
            notes
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            batch["batch_id"],
            batch["scope_id"],
            batch["institution"],
            batch["project_name"],
            batch["assessment_mode"],
            batch["data_classification"],
            batch["created_utc"],
            batch["archive_sha256"],
            batch["manifest_sha256"],
            batch["schema_version"],
            batch["notes"],
        ),
    )

# ============================================================
# INSERT FILES
# ============================================================

def insert_files(conn, prepared):
    manifest = prepared["manifest"]

    source_paths = {
        item["file"]: item.get("original_source")
        for item in manifest["files"]
    }

    file_ids = {}

    for relative_path, item in sorted(
        prepared["file_inventory"].items()
    ):
        suffix = Path(relative_path).suffix.lower()

        file_type = (
            suffix.lstrip(".")
            if suffix
            else "unknown"
        )

        if relative_path == plan.CHECKSUM_FILE:
            file_type = "checksum_inventory"

        cursor = conn.execute(
            """
            INSERT INTO assessment_files (
                batch_id,
                relative_path,
                original_source_path,
                file_type,
                expected_sha256,
                actual_sha256,
                integrity_status,
                file_size_bytes,
                expected_record_count,
                imported_record_count,
                import_status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                plan.BATCH_ID,
                relative_path,
                source_paths.get(relative_path),
                file_type,
                item["expected_sha256"],
                item["actual_sha256"],
                item["integrity_status"],
                item["file_size_bytes"],
                item["expected_record_count"],
                item["imported_record_count"],
                "IMPORTED",
            ),
        )

        file_ids[relative_path] = cursor.lastrowid

    return file_ids

# ============================================================
# INSERT ASSETS
# ============================================================

def insert_assets(conn, assets):
    for asset in assets.values():
        conn.execute(
            """
            INSERT INTO assessment_assets (
                batch_id,
                asset_ref,
                ip_address,
                technical_role,
                inferred_business_role,
                identification_status,
                business_criticality,
                administrator_validation,
                raw_record_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                plan.BATCH_ID,
                asset["asset_ref"],
                asset["ip_address"],
                asset["technical_role"],
                asset["inferred_business_role"],
                asset["identification_status"],
                asset["business_criticality"],
                asset["administrator_validation"],
                asset["raw_record_json"],
            ),
        )

# ============================================================
# INSERT ASSESSMENT RECORDS
# ============================================================

def insert_records(conn, records, file_ids):
    record_ids = {}

    for record in records:
        relative_path = record["file_path"]

        if relative_path not in file_ids:
            raise RuntimeError(
                f"Missing assessment file ID: {relative_path}"
            )

        cursor = conn.execute(
            """
            INSERT INTO assessment_records (
                batch_id,
                file_id,
                record_type,
                record_key,
                source_row_number,
                asset_ref,
                ip_address,
                port,
                observed_at,
                record_updated_at,
                timestamp_precision,
                evidence_confidence_raw,
                validation_status,
                freshness_status,
                raw_record_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                plan.BATCH_ID,
                file_ids[relative_path],
                record["record_type"],
                record["record_key"],
                record["source_row_number"],
                record["asset_ref"],
                record["ip_address"],
                record["port"],
                record["observed_at"],
                record["record_updated_at"],
                record["timestamp_precision"],
                record["evidence_confidence_raw"],
                record["validation_status"],
                record["freshness_status"],
                record["raw_record_json"],
            ),
        )

        record_ids[id(record)] = cursor.lastrowid

    return record_ids

# ============================================================
# INSERT RELATIONSHIP LINKS
# ============================================================

def insert_links(conn, links, record_ids):
    for link in links:
        source_id = record_ids.get(
            id(link["source"])
        )

        target_id = record_ids.get(
            id(link["target"])
        )

        if source_id is None or target_id is None:
            raise RuntimeError(
                "Unable to resolve a relationship endpoint."
            )

        conn.execute(
            """
            INSERT INTO assessment_record_links (
                batch_id,
                source_record_id,
                target_record_id,
                link_type,
                referenced_key
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                plan.BATCH_ID,
                source_id,
                target_id,
                link["link_type"],
                link["referenced_key"],
            ),
        )

# ============================================================
# INSERT SHARED-MAC RELATIONSHIPS
# ============================================================

def insert_relationships(conn, relationships):
    for relationship in relationships:
        conn.execute(
            """
            INSERT INTO assessment_asset_relationships (
                batch_id,
                relationship_group_id,
                relationship_type,
                shared_mac_address,
                ip_addresses_json,
                physical_identity,
                validation_status,
                raw_relationship_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                plan.BATCH_ID,
                relationship["relationship_group_id"],
                relationship["relationship_type"],
                relationship["shared_mac_address"],
                relationship["ip_addresses_json"],
                relationship["physical_identity"],
                relationship["validation_status"],
                relationship["raw_relationship_json"],
            ),
        )

# ============================================================
# INSERT SUMMARIES
# ============================================================

def insert_summaries(conn, summaries):
    for summary in summaries:
        conn.execute(
            """
            INSERT INTO assessment_summaries (
                batch_id,
                summary_type,
                summary_key,
                raw_json
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                plan.BATCH_ID,
                summary["summary_type"],
                summary["summary_key"],
                summary["raw_json"],
            ),
        )

# ============================================================
# VERIFY DATABASE BEFORE COMMIT
# ============================================================

def verify_transaction(conn):
    print("\nTRANSACTION VERIFICATION")

    for table, expected in EXPECTED_COUNTS.items():
        actual = conn.execute(
            f"""
            SELECT COUNT(*)
            FROM {table}
            WHERE batch_id = ?
            """,
            (plan.BATCH_ID,),
        ).fetchone()[0]

        print(f"  {table}: {actual}/{expected}")

        if actual != expected:
            raise RuntimeError(
                f"Count verification failed for {table}: "
                f"expected {expected}, found {actual}."
            )

    batch_count = conn.execute(
        """
        SELECT COUNT(*)
        FROM assessment_batches
        WHERE batch_id = ?
        """,
        (plan.BATCH_ID,),
    ).fetchone()[0]

    if batch_count != 1:
        raise RuntimeError(
            f"Expected one batch record; found {batch_count}."
        )

    # Verify exactly 11 SCOPE records have NULL asset_ref.
    scope_count = conn.execute(
        """
        SELECT COUNT(*)
        FROM assessment_records
        WHERE batch_id = ?
          AND json_extract(raw_record_json, '$.Asset_ID') = 'SCOPE'
          AND asset_ref IS NULL
        """,
        (plan.BATCH_ID,),
    ).fetchone()[0]

    print(f"  SCOPE records with NULL asset_ref: {scope_count}/11")

    if scope_count != 11:
        raise RuntimeError(
            "SCOPE record verification failed."
        )

    # Check foreign-key integrity.
    foreign_key_errors = conn.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()

    if foreign_key_errors:
        raise RuntimeError(
            "Foreign-key verification failed: "
            f"{[tuple(row) for row in foreign_key_errors]}"
        )

    print("  Foreign-key check: PASS")

    # Check SQLite database integrity.
    integrity = conn.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0]

    print(f"  SQLite integrity check: {integrity}")

    if integrity != "ok":
        raise RuntimeError(
            f"SQLite integrity check failed: {integrity}"
        )

    # Verify all three relationship types.
    link_counts = {
        row["link_type"]: row["total"]
        for row in conn.execute(
            """
            SELECT link_type, COUNT(*) AS total
            FROM assessment_record_links
            WHERE batch_id = ?
            GROUP BY link_type
            """,
            (plan.BATCH_ID,),
        )
    }

    expected_links = {
        "action_for_gap": 111,
        "gap_for_finding": 111,
        "quality_for_finding": 85,
    }

    if link_counts != expected_links:
        raise RuntimeError(
            "Relationship type counts do not match: "
            f"{link_counts}"
        )

    print("  Relationship type counts: PASS")

# ============================================================
# TRANSACTIONAL IMPORT
# ============================================================

def execute_import(prepared):
    batch = build_batch_metadata(prepared)

    conn = connect_for_import()

    transaction_started = False

    try:
        # Acquire a write reservation and prevent another
        # process from inserting the same batch concurrently.
        conn.execute("BEGIN IMMEDIATE")
        transaction_started = True

        existing = conn.execute(
            """
            SELECT batch_id
            FROM assessment_batches
            WHERE batch_id = ?
            """,
            (plan.BATCH_ID,),
        ).fetchone()

        if existing:
            raise RuntimeError(
                f"Batch {plan.BATCH_ID} already exists. "
                "Import refused."
            )

        print("\nDATABASE INSERTION")

        print("  Inserting batch metadata...")
        insert_batch(conn, batch)

        print("  Inserting assessment files...")
        file_ids = insert_files(conn, prepared)

        print("  Inserting assessment assets...")
        insert_assets(conn, prepared["assets"])

        print("  Inserting assessment records...")
        record_ids = insert_records(
            conn,
            prepared["records"],
            file_ids,
        )

        print("  Inserting relationship links...")
        insert_links(
            conn,
            prepared["links"],
            record_ids,
        )

        print("  Inserting shared-MAC relationships...")
        insert_relationships(
            conn,
            prepared["relationships"],
        )

        print("  Inserting summary records...")
        insert_summaries(
            conn,
            prepared["summaries"],
        )

        # All checks happen before COMMIT.
        verify_transaction(conn)

        print("\nAll verification checks passed.")
        print("Committing transaction...")

        conn.commit()
        transaction_started = False

        print("[PASS] Transaction committed.")

    except Exception:
        if transaction_started:
            conn.rollback()
            print("\n[ROLLBACK] Transaction rolled back.")
            print("No partial batch import was retained.")

        raise

    finally:
        conn.close()

# ============================================================
# POST-COMMIT VERIFICATION
# ============================================================

def verify_committed_import():
    uri = f"file:{plan.DB_PATH}?mode=ro"

    conn = sqlite3.connect(
        uri,
        uri=True,
    )

    try:
        print("\nPOST-COMMIT VERIFICATION")

        for table, expected in EXPECTED_COUNTS.items():
            actual = conn.execute(
                f"""
                SELECT COUNT(*)
                FROM {table}
                WHERE batch_id = ?
                """,
                (plan.BATCH_ID,),
            ).fetchone()[0]

            print(f"  {table}: {actual}")

            if actual != expected:
                raise RuntimeError(
                    f"Post-commit count mismatch in {table}."
                )

        batch = conn.execute(
            """
            SELECT
                batch_id,
                scope_id,
                institution,
                assessment_mode,
                data_classification,
                created_utc,
                imported_at_utc,
                archive_sha256,
                manifest_sha256
            FROM assessment_batches
            WHERE batch_id = ?
            """,
            (plan.BATCH_ID,),
        ).fetchone()

        if batch is None:
            raise RuntimeError(
                "Committed batch could not be found."
            )

        print("\nBATCH METADATA")

        for key, value in zip(
            (
                "batch_id",
                "scope_id",
                "institution",
                "assessment_mode",
                "data_classification",
                "created_utc",
                "imported_at_utc",
                "archive_sha256",
                "manifest_sha256",
            ),
            batch,
        ):
            print(f"  {key}: {value}")

        print("\n[PASS] Committed batch verified.")

    finally:
        conn.close()

# ============================================================
# MAIN
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description=(
            "Import Hirushi's historical offline handover "
            "into the production assessment database."
        )
    )

    parser.add_argument(
        "--execute",
        action="store_true",
        help=(
            "Execute the production database import. "
            "Without this option, only prepare and validate."
        ),
    )

    args = parser.parse_args()

    print(f"Production database: {plan.DB_PATH}")
    print(f"Batch ID: {plan.BATCH_ID}")

    prepared = prepare_import_plan()

    print("\n[PASS] All import plan checks")

    for table, count in prepared["counts"].items():
        print(f"  {table}: {count}")

    if prepared["record_issues"]:
        print("\nSOURCE VALUE NOTES")

        for issue in prepared["record_issues"]:
            print(f"  {issue}")

    if not args.execute:
        print("\n" + "=" * 75)
        print("PREPARATION STATUS: PASS")
        print("IMPORT EXECUTED: NO")
        print("DATABASE MODIFIED: NO")
        print("=" * 75)

        return

    print("\n" + "=" * 75)
    print("PRODUCTION IMPORT AUTHORIZED")
    print("=" * 75)

    execute_import(prepared)

    verify_committed_import()

    print("\n" + "=" * 75)
    print("PRODUCTION IMPORT STATUS: SUCCESS")
    print(f"Batch ID: {plan.BATCH_ID}")
    print("Database modified: YES")
    print("=" * 75)

if __name__ == "__main__":
    try:
        main()

    except Exception as error:
        print("\n" + "=" * 75)
        print("IMPORT STOPPED")
        print("=" * 75)
        print(f"Reason: {error}")
        sys.exit(1)