
"""
Unified orchestration controller.

Coordinates:
1. Core evidence assessment (read-only).
2. Historical handover pipeline (dry-run by default).

The evidence and handover databases must remain separate.
"""

import argparse
import json
from collections import Counter
from pathlib import Path

from src.database import evidence_assessment
from src.importers import handover_importer
from src.importers import handover_pipeline


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def run_controller(
    evidence_db=None,
    handover_db=None,
    dataset_root=None,
    archive_path=None,
    output_root=None,
    execute=False,
    confirm_batch=None,
    allow_production_write=False,
    assessed_at_utc=None,
):
    """
    Coordinate the evidence and historical handover workflows.

    Default operation is read-only/dry-run.
    No database writes are performed unless execute=True
    and the handover pipeline's additional safeguards pass.
    """

    selected_evidence_db = Path(
        evidence_db or evidence_assessment.DB_PATH
    ).expanduser().resolve()

    selected_handover_db = Path(
        handover_db or handover_importer.DB_PATH
    ).expanduser().resolve()

    if selected_evidence_db == selected_handover_db:
        raise ValueError(
            "The evidence and handover databases must be separate. "
            "Select two different database paths."
        )

    selected_dataset = Path(
        dataset_root or handover_importer.DATASET_ROOT
    ).expanduser().resolve()

    selected_output = Path(
        output_root or handover_pipeline.DEFAULT_OUTPUT_ROOT
    ).expanduser().resolve()

    mode = "EXECUTE" if execute else "DRY-RUN"

    print("\n========== UNIFIED CYBER DEFENSE CONTROLLER ==========")
    print("Mode:", mode)
    print("Evidence database:", selected_evidence_db)
    print("Handover database:", selected_handover_db)
    print("Dataset:", selected_dataset)
    print("Network activity: NONE")

    # --------------------------------------------------
    # 1. Core evidence assessment (read-only)
    # --------------------------------------------------

    print("\n========== CORE EVIDENCE ASSESSMENT ==========")

    evidence_records = (
        evidence_assessment.get_combined_evidence_assessment(
            selected_evidence_db
        )
    )

    freshness_counts = Counter(
        item.get("freshness_status", "unknown")
        for item in evidence_records
    )

    confidence_scores = [
        item["confidence_score"]
        for item in evidence_records
        if isinstance(item.get("confidence_score"), (int, float))
    ]

    evidence_summary = {
        "observation_count": len(evidence_records),
        "freshness_counts": dict(freshness_counts),
        "confidence_assessed_count": len(confidence_scores),
        "confidence_unavailable_count": (
            len(evidence_records) - len(confidence_scores)
        ),
        "average_confidence": (
            round(sum(confidence_scores) / len(confidence_scores), 4)
            if confidence_scores
            else None
        ),
    }

    print("Observations:", evidence_summary["observation_count"])
    print("Freshness:", dict(freshness_counts))
    print(
        "Confidence assessed:",
        evidence_summary["confidence_assessed_count"],
    )

    # --------------------------------------------------
    # 2. Historical handover pipeline
    # --------------------------------------------------

    print("\n========== HISTORICAL HANDOVER WORKFLOW ==========")

    handover_result = handover_pipeline.run_pipeline(
        dataset_root=selected_dataset,
        db_path=selected_handover_db,
        archive_path=archive_path,
        output_root=selected_output,
        execute=execute,
        confirm_batch=confirm_batch,
        allow_production_write=allow_production_write,
        assessed_at_utc=assessed_at_utc,
    )

    # --------------------------------------------------
    # 3. Unified result
    # --------------------------------------------------

    result = {
        "controller": "unified_cyber_defense_controller",
        "status": "COMPLETED",
        "mode": mode,
        "database_paths": {
            "evidence": str(selected_evidence_db),
            "handover": str(selected_handover_db),
            "databases_separate": True,
        },
        "evidence_assessment": evidence_summary,
        "handover_pipeline": handover_result,
        "database_write_policy": {
            "evidence_assessment_read_only": True,
            "handover_dry_run": not execute,
            "network_activity_performed": False,
        },
    }

    print("\n========== UNIFIED CONTROLLER SUMMARY ==========")
    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))

    return result


def build_parser():
    parser = argparse.ArgumentParser(
        description="Unified cyber defense evidence and handover controller."
    )

    parser.add_argument(
        "--evidence-db",
        default=str(evidence_assessment.DB_PATH),
        help="Path to the core evidence database.",
    )

    parser.add_argument(
        "--handover-db",
        default=str(handover_importer.DB_PATH),
        help="Path to the historical handover database.",
    )

    parser.add_argument(
        "--dataset-root",
        default=str(handover_importer.DATASET_ROOT),
        help="Historical handover dataset directory.",
    )

    parser.add_argument(
        "--archive",
        default=None,
        help="Optional handover archive path.",
    )

    parser.add_argument(
        "--output-root",
        default=str(handover_pipeline.DEFAULT_OUTPUT_ROOT),
        help="Handover output directory.",
    )

    parser.add_argument(
        "--execute",
        action="store_true",
        help="Request handover import execution. Dry-run is the default.",
    )

    parser.add_argument(
        "--confirm-batch",
        default=None,
        help="Exact batch ID required for import execution.",
    )

    parser.add_argument(
        "--allow-production-write",
        action="store_true",
        help="Additional approval for production database writes.",
    )

    parser.add_argument(
        "--assessed-at-utc",
        default=None,
        help="Explicit timezone-aware assessment timestamp for execution.",
    )

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    run_controller(
        evidence_db=args.evidence_db,
        handover_db=args.handover_db,
        dataset_root=args.dataset_root,
        archive_path=args.archive,
        output_root=args.output_root,
        execute=args.execute,
        confirm_batch=args.confirm_batch,
        allow_production_write=args.allow_production_write,
        assessed_at_utc=args.assessed_at_utc,
    )


if __name__ == "__main__":
    main()
