cat > tests/test_end_to_end.py <<'PY'
import hashlib
import sqlite3
from pathlib import Path

from src.database.init_db import initialize_database
from src.database.assessment_schema import initialize_assessment_schema
from src.database.evidence_assessment import get_combined_evidence_assessment
from src.importers.handover_importer import DATASET_ROOT
from src.orchestration.controller import run_controller
from src.parsers.nmap_xml_parser import (
    parse_nmap_xml,
    import_nmap_xml_report,
)
from src.parsers.openvas_xml_parser import (
    parse_openvas_xml,
    import_openvas_xml_report,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]

NMAP_REPORT = PROJECT_ROOT / "data/sample/nmap/sample_nmap.xml"
OPENVAS_REPORT = (
    PROJECT_ROOT / "data/sample/openvas/multi_host_openvas.xml"
)

PRODUCTION_EVIDENCE_DB = (
    PROJECT_ROOT / "data/processed/evidence.db"
)
PRODUCTION_HANDOVER_DB = (
    PROJECT_ROOT / "data/processed/evidence_production.db"
)

EXPECTED_PRODUCTION_HASHES = {
    PRODUCTION_EVIDENCE_DB: (
        "cb2c5db3e164e2a48795bd9601e16caf"
        "97345b726adf9f07655b9d01f0f98da5"
    ),
    PRODUCTION_HANDOVER_DB: (
        "8dbea3dafa2589635358bee7bfa6fbb"
        "05d53435c51fc314ece4be0b016f8524e"
    ),
}


def sha256_file(path):
    digest = hashlib.sha256()

    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def database_counts(db_path):
    tables = (
        "assets",
        "evidence_sources",
        "observations",
        "services",
        "vulnerabilities",
        "monitoring_events",
    )

    with sqlite3.connect(db_path) as connection:
        return {
            table: connection.execute(
                f"SELECT COUNT(*) FROM {table}"
            ).fetchone()[0]
            for table in tables
        }


def verify_database_integrity(db_path):
    with sqlite3.connect(db_path) as connection:
        integrity = connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

        foreign_key_violations = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

    assert integrity == "ok"
    assert foreign_key_violations == []


def test_real_report_ingestion_assessment_and_controller_dry_run(
    tmp_path,
):
    # ---------------------------------------------------------
    # 1. Confirm the production databases match the recorded
    #    baseline before starting.
    # ---------------------------------------------------------

    for database, expected_hash in EXPECTED_PRODUCTION_HASHES.items():
        assert database.is_file()
        assert sha256_file(database) == expected_hash

    # ---------------------------------------------------------
    # 2. Create isolated databases.
    # ---------------------------------------------------------

    evidence_db = tmp_path / "test_evidence.db"
    handover_db = tmp_path / "test_handover.db"
    output_root = tmp_path / "controller_output"

    initialize_database(evidence_db)
    initialize_assessment_schema(handover_db)

    assert evidence_db.is_file()
    assert handover_db.is_file()

    # ---------------------------------------------------------
    # 3. Parse and import the real Nmap XML report.
    # ---------------------------------------------------------

    nmap_records = parse_nmap_xml(NMAP_REPORT)

    assert len(nmap_records) == 1
    assert len(nmap_records[0]["services"]) == 3

    nmap_first = import_nmap_xml_report(
        nmap_records,
        raw_file_path=NMAP_REPORT,
        db_path=evidence_db,
    )

    assert nmap_first["status"] == "imported"
    assert nmap_first["hosts_total"] == 1
    assert nmap_first["hosts_imported"] == 1
    assert nmap_first["hosts_duplicate"] == 0

    counts_after_nmap = database_counts(evidence_db)

    assert counts_after_nmap["observations"] == 1
    assert counts_after_nmap["services"] == 3

    # Re-import the same raw report: it must be detected as a duplicate.
    nmap_second = import_nmap_xml_report(
        nmap_records,
        raw_file_path=NMAP_REPORT,
        db_path=evidence_db,
    )

    assert nmap_second["status"] == "duplicate"
    assert nmap_second["hosts_imported"] == 0
    assert nmap_second["hosts_duplicate"] == 1
    assert database_counts(evidence_db) == counts_after_nmap

    # ---------------------------------------------------------
    # 4. Parse and import the real multi-host OpenVAS XML report.
    # ---------------------------------------------------------

    openvas_records = parse_openvas_xml(OPENVAS_REPORT)

    assert len(openvas_records) == 2
    assert {
        record["asset_ip"] for record in openvas_records
    } == {"192.248.93.5", "192.248.93.6"}

    assert sum(
        len(record["findings"]) for record in openvas_records
    ) == 4

    openvas_first = import_openvas_xml_report(
        openvas_records,
        raw_file_path=OPENVAS_REPORT,
        db_path=evidence_db,
    )

    assert openvas_first["status"] == "imported"
    assert openvas_first["hosts_total"] == 2
    assert openvas_first["hosts_imported"] == 2
    assert openvas_first["hosts_duplicate"] == 0

    counts_after_openvas = database_counts(evidence_db)

    assert counts_after_openvas["observations"] == 3
    assert counts_after_openvas["services"] == 3
    assert counts_after_openvas["vulnerabilities"] == 4

    # Re-import the same multi-host report.
    openvas_second = import_openvas_xml_report(
        openvas_records,
        raw_file_path=OPENVAS_REPORT,
        db_path=evidence_db,
    )

    assert openvas_second["status"] == "duplicate"
    assert openvas_second["hosts_total"] == 2
    assert openvas_second["hosts_imported"] == 0
    assert openvas_second["hosts_duplicate"] == 2
    assert database_counts(evidence_db) == counts_after_openvas

    # ---------------------------------------------------------
    # 5. Run combined confidence and freshness assessment.
    # ---------------------------------------------------------

    combined_results = get_combined_evidence_assessment(evidence_db)

    assert len(combined_results) == 3

    observation_ids = {
        item["observation_id"] for item in combined_results
    }

    assert len(observation_ids) == 3

    for item in combined_results:
        assert item["confidence_status"] == "assessed"
        assert item["confidence_score"] is not None
        assert item["freshness_status"] is not None
        assert "age_days" in item
        assert isinstance(item["confidence_reasons"], list)

    # Assessment must not change the evidence database.
    assert database_counts(evidence_db) == counts_after_openvas

    # ---------------------------------------------------------
    # 6. Run the actual controller with isolated databases.
    #    The handover pipeline must remain in dry-run mode.
    # ---------------------------------------------------------

    controller_result = run_controller(
        evidence_db=evidence_db,
        handover_db=handover_db,
        dataset_root=DATASET_ROOT,
        output_root=output_root,
        execute=False,
    )

    assert controller_result["status"] == "COMPLETED"
    assert controller_result["mode"] == "DRY-RUN"

    assert (
        controller_result["evidence_assessment"]["observation_count"]
        == 3
    )

    assert (
        controller_result["handover_pipeline"]["status"]
        == "DRY_RUN_COMPLETE"
    )

    assert (
        controller_result["handover_pipeline"]["database_modified"]
        is False
    )

    assert (
        controller_result["handover_pipeline"]["network_activity_performed"]
        is False
    )

    assert (
        controller_result["database_write_policy"][
            "evidence_assessment_read_only"
        ]
        is True
    )

    assert (
        controller_result["database_write_policy"][
            "handover_dry_run"
        ]
        is True
    )

    # Dry-run must not create reports, backups, or output directories.
    assert not output_root.exists()

    # The temporary handover DB must not contain an imported batch.
    with sqlite3.connect(handover_db) as connection:
        batch_count = connection.execute(
            "SELECT COUNT(*) FROM assessment_batches"
        ).fetchone()[0]

    assert batch_count == 0

    # ---------------------------------------------------------
    # 7. Verify both temporary databases.
    # ---------------------------------------------------------

    verify_database_integrity(evidence_db)
    verify_database_integrity(handover_db)

    # ---------------------------------------------------------
    # 8. Verify production databases remain byte-for-byte
    #    identical to the recorded baseline.
    # ---------------------------------------------------------

    for database, expected_hash in EXPECTED_PRODUCTION_HASHES.items():
        assert sha256_file(database) == expected_hash
PY
