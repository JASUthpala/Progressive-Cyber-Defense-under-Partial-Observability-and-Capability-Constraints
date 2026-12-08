
"""
Independent quality assessment for offline handover records.

This module does not write to the database and does not modify source
validation, freshness, confidence, or integrity fields.

It interprets the imported source metadata and returns a separate
assessment result for reporting.
"""

import json
from datetime import date, datetime
from typing import Any, Dict, List, Optional


def _clean(value: Any) -> Optional[str]:
    """Return a stripped string, or None for empty values."""
    if value is None:
        return None

    text = str(value).strip()

    if not text or text.lower() in {"none", "null", "nan"}:
        return None

    return text



def _parse_timestamp(value: Any) -> str:
    """
    Classify timestamp formatting without treating a date-only
    value as a full timestamp.
    """
    text = _clean(value)

    if text is None:
        return "Missing"

    # Check date-only format first.
    try:
        date.fromisoformat(text)
        if len(text) == 10:
            return "Valid date format"
    except ValueError:
        pass

    # Then check full ISO date-time format.
    try:
        datetime.fromisoformat(text.replace("Z", "+00:00"))
        return "Valid timestamp format"
    except ValueError:
        return "Invalid timestamp"



def assess_timestamp_quality(
    observed_at: Any,
    timestamp_precision: Any,
) -> Dict[str, Any]:
    """
    Assess timestamp quality without inventing missing information.

    A populated timestamp with NULL precision is classified as
    'Precision unspecified', not 'Exact'.
    """
    observed = _clean(observed_at)
    precision = _clean(timestamp_precision)

    if precision:
        normalized = precision.casefold()

        if normalized == "unknown":
            return {
                "timestamp_quality": "Unknown",
                "timestamp_format_status": (
                    _parse_timestamp(observed)
                    if observed else "Missing"
                ),
                "timestamp_precision_source": precision,
            }

        if normalized == "date only":
            if observed is None:
                return {
                    "timestamp_quality": "Date only - value missing",
                    "timestamp_format_status": "Missing",
                    "timestamp_precision_source": precision,
                }

            format_status = _parse_timestamp(observed)

            if format_status not in {
                "Valid date format",
                "Valid timestamp format",
            }:
                return {
                    "timestamp_quality": "Invalid timestamp",
                    "timestamp_format_status": format_status,
                    "timestamp_precision_source": precision,
                }

            return {
                "timestamp_quality": "Date only",
                "timestamp_format_status": format_status,
                "timestamp_precision_source": precision,
            }

        if normalized == "exact":
            if observed is None:
                return {
                    "timestamp_quality": "Exact - value missing",
                    "timestamp_format_status": "Missing",
                    "timestamp_precision_source": precision,
                }

            format_status = _parse_timestamp(observed)

            if format_status != "Valid timestamp format":
                return {
                    "timestamp_quality": "Invalid timestamp",
                    "timestamp_format_status": format_status,
                    "timestamp_precision_source": precision,
                }

            return {
                "timestamp_quality": "Exact",
                "timestamp_format_status": format_status,
                "timestamp_precision_source": precision,
            }

    if observed is None:
        return {
            "timestamp_quality": "Missing",
            "timestamp_format_status": "Missing",
            "timestamp_precision_source": precision,
        }

    format_status = _parse_timestamp(observed)

    if format_status == "Invalid timestamp":
        quality = "Invalid timestamp"
    else:
        quality = "Precision unspecified"

    return {
        "timestamp_quality": quality,
        "timestamp_format_status": format_status,
        "timestamp_precision_source": precision,
    }


def assess_file_integrity(file_info: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Interpret the imported file integrity metadata.

    VERIFIED means the imported hash comparison passed.
    NOT_SELF_DECLARED means the source did not declare its own hash;
    it must not be described as independently verified against a
    source-declared hash.
    """
    file_info = file_info or {}

    raw_status = _clean(file_info.get("integrity_status"))
    expected_hash = _clean(file_info.get("expected_sha256"))
    actual_hash = _clean(file_info.get("actual_sha256"))

    if raw_status == "VERIFIED":
        interpretation = "Hash verified against declared value"
    elif raw_status == "NOT_SELF_DECLARED":
        interpretation = "Source hash not self-declared"
    elif raw_status:
        interpretation = "Other integrity status"
    else:
        interpretation = "Integrity status unavailable"

    hash_match = None

    if expected_hash and actual_hash:
        hash_match = expected_hash.lower() == actual_hash.lower()

    return {
        "source_integrity_status": raw_status,
        "integrity_interpretation": interpretation,
        "expected_sha256": expected_hash,
        "actual_sha256": actual_hash,
        "hash_values_match": hash_match,
    }


def assess_provenance(
    record: Dict[str, Any],
    file_info: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Assess whether the record can be traced to its imported source."""
    file_info = file_info or {}

    relative_path = _clean(file_info.get("relative_path"))
    original_source_path = _clean(
        file_info.get("original_source_path")
    )
    file_id = record.get("file_id")

    has_file_reference = file_id is not None
    has_relative_path = relative_path is not None
    has_original_path = original_source_path is not None

    if has_file_reference and has_relative_path:
        provenance_status = "Traceable to imported file"
    elif has_file_reference:
        provenance_status = "File reference present; path unavailable"
    else:
        provenance_status = "File reference unavailable"

    return {
        "provenance_status": provenance_status,
        "file_id": file_id,
        "relative_path": relative_path,
        "original_source_path": original_source_path,
        "has_file_reference": has_file_reference,
        "has_relative_path": has_relative_path,
        "has_original_source_path": has_original_path,
    }


def interpret_source_validation(validation_status: Any) -> Dict[str, Any]:
    """
    Preserve and interpret the handover's source-reported validation.

    This function does not independently validate the underlying
    observation.
    """
    raw_status = _clean(validation_status)

    if raw_status is None:
        interpretation = "Not supplied"
    else:
        normalized = raw_status.casefold()

        if normalized == "pending":
            interpretation = "Pending"
        elif normalized == "administrator review pending":
            interpretation = "Administrator review pending"
        elif normalized == "preliminary":
            interpretation = "Preliminary"
        elif normalized == "unsuccessful observation":
            interpretation = "Unsuccessful observation"
        else:
            interpretation = "Source-reported status"

    return {
        "source_validation_status": raw_status,
        "source_validation_interpretation": interpretation,
        "independently_validated": False,
    }


def extract_raw_record(record: Dict[str, Any]) -> Dict[str, Any]:
    """Safely decode the original JSON record, if available."""
    raw_json = record.get("raw_record_json")

    if isinstance(raw_json, dict):
        return raw_json

    text = _clean(raw_json)

    if text is None:
        return {}

    try:
        decoded = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return {}

    return decoded if isinstance(decoded, dict) else {}


def assess_handover_record_quality(
    record: Dict[str, Any],
    file_info: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Return a separate quality assessment for one handover record.

    Expected record fields include:
      record_id, batch_id, record_type, record_key, file_id,
      observed_at, timestamp_precision, validation_status,
      evidence_confidence_raw, raw_record_json.

    Expected file fields include:
      relative_path, original_source_path, integrity_status,
      expected_sha256, actual_sha256.

    Input dictionaries should be created from database rows.
    No database writes are performed.
    """
    record = dict(record)
    file_info = dict(file_info or {})

    raw_record = extract_raw_record(record)

    timestamp_result = assess_timestamp_quality(
        record.get("observed_at"),
        record.get("timestamp_precision"),
    )

    integrity_result = assess_file_integrity(file_info)

    provenance_result = assess_provenance(record, file_info)

    validation_result = interpret_source_validation(
        record.get("validation_status")
    )

    notes: List[str] = []

    if timestamp_result["timestamp_quality"] == "Precision unspecified":
        notes.append(
            "Observation timestamp exists, but its precision was not specified."
        )

    if timestamp_result["timestamp_quality"] in {
        "Missing",
        "Unknown",
        "Invalid timestamp",
    }:
        notes.append(
            "Observation timestamp quality is insufficient for an exact "
            "time-based interpretation."
        )

    if timestamp_result["timestamp_quality"] == "Date only":
        notes.append(
            "Timestamp is available only at calendar-date precision."
        )

    if integrity_result["source_integrity_status"] == "NOT_SELF_DECLARED":
        notes.append(
            "The source did not self-declare a hash; do not interpret this "
            "as source-declared hash verification."
        )

    if provenance_result["provenance_status"] != "Traceable to imported file":
        notes.append(
            "Source-file traceability is incomplete."
        )

    if not validation_result["independently_validated"]:
        notes.append(
            "Validation status is source-reported and has not been "
            "independently confirmed by this module."
        )

    return {
        "batch_id": record.get("batch_id"),
        "record_id": record.get("record_id"),
        "record_type": record.get("record_type"),
        "record_key": record.get("record_key"),
        "asset_ref": record.get("asset_ref"),
        "ip_address": record.get("ip_address"),
        "port": record.get("port"),

        "timestamp_quality": timestamp_result["timestamp_quality"],
        "timestamp_format_status": (
            timestamp_result["timestamp_format_status"]
        ),
        "timestamp_precision_source": (
            timestamp_result["timestamp_precision_source"]
        ),
        "observed_at": record.get("observed_at"),

        "source_integrity_status": (
            integrity_result["source_integrity_status"]
        ),
        "integrity_interpretation": (
            integrity_result["integrity_interpretation"]
        ),
        "expected_sha256": integrity_result["expected_sha256"],
        "actual_sha256": integrity_result["actual_sha256"],
        "hash_values_match": integrity_result["hash_values_match"],

        "provenance_status": provenance_result["provenance_status"],
        "file_id": provenance_result["file_id"],
        "relative_path": provenance_result["relative_path"],
        "original_source_path": (
            provenance_result["original_source_path"]
        ),

        "source_validation_status": (
            validation_result["source_validation_status"]
        ),
        "source_validation_interpretation": (
            validation_result["source_validation_interpretation"]
        ),
        "independently_validated": False,

        # Preserve the original source value exactly; do not normalize
        # values such as "10" or "3" into a confidence score.
        "evidence_confidence_raw": record.get(
            "evidence_confidence_raw"
        ),

        "raw_timestamp_precision": raw_record.get(
            "Timestamp_Precision"
        ),
        "raw_timestamp_source": raw_record.get(
            "Timestamp_Source"
        ),
        "assessment_notes": notes,
    }
