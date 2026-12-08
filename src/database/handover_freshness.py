
"""
Independent freshness assessment for historical handover evidence.

This module:
- Reads the handover-specific experimental freshness policy.
- Does not modify the production database.
- Does not use file modification times or record update timestamps.
- Keeps source-reported freshness separate from calculated freshness.
- Preserves timestamp precision limitations.

All timestamps used for calculations must represent UTC or include
an explicit timezone offset. Date-only values are handled separately.
"""

from __future__ import annotations

import json
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping


PROJECT_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_POLICY_PATH = (
    PROJECT_ROOT
    / "Desktop"
    / "handover_review"
    / "evidence"
    / "UWU_Evidence_Handover_v2_20261207T071106725611Z"
    / "01_consolidated_datasets"
    / "metadata"
    / "freshness-policy.json"
)

# Record types with a direct, documented mapping to policy categories.
DIRECT_CATEGORY_MAP = {
    "service-inventory": "service",
    "http-observations": "http",
    "tls-assessment": "tls",
    "dns-inventory": "dns",
    "os-inventory": "system",
    "system-role-inventory": "system",
}

# These records are administrative or relationship records, not
# independently timestamped technical observations.
NON_OBSERVATION_RECORD_TYPES = {
    "evidence-gap-register",
    "evidence-action-register",
}


class HandoverFreshnessError(Exception):
    """Raised when the handover freshness policy is invalid."""


def load_freshness_policy(
    policy_path: str | Path = DEFAULT_POLICY_PATH,
) -> dict[str, Any]:
    """
    Load and validate the handover-specific freshness policy.
    """

    path = Path(policy_path).expanduser().resolve()

    if not path.is_file():
        raise FileNotFoundError(
            f"Handover freshness policy not found: {path}"
        )

    with path.open("r", encoding="utf-8") as file:
        policy = json.load(file)

    if not isinstance(policy, dict):
        raise HandoverFreshnessError(
            "Freshness policy must contain a JSON object."
        )

    required_top_level = {
        "policy_version",
        "policy_status",
        "time_standard",
        "thresholds_days",
        "unknown_timestamp_policy",
        "future_timestamp_policy",
        "use_file_modification_time",
        "use_record_creation_time",
    }

    missing = required_top_level - policy.keys()

    if missing:
        raise HandoverFreshnessError(
            f"Missing policy fields: {sorted(missing)}"
        )

    if policy["time_standard"] != "UTC":
        raise HandoverFreshnessError(
            "This implementation requires the policy time standard to be UTC."
        )

    if policy["use_file_modification_time"] is not False:
        raise HandoverFreshnessError(
            "File modification time must not be used."
        )

    if policy["use_record_creation_time"] is not False:
        raise HandoverFreshnessError(
            "Record creation time must not be used."
        )

    thresholds = policy["thresholds_days"]

    if not isinstance(thresholds, dict) or not thresholds:
        raise HandoverFreshnessError(
            "Policy thresholds_days must be a non-empty object."
        )

    for category, values in thresholds.items():
        if not isinstance(values, dict):
            raise HandoverFreshnessError(
                f"Threshold configuration for {category!r} is invalid."
            )

        if "fresh" not in values or "aging" not in values:
            raise HandoverFreshnessError(
                f"Category {category!r} must define fresh and aging thresholds."
            )

        fresh_days = values["fresh"]
        aging_days = values["aging"]

        # bool is a subclass of int, so explicitly reject booleans.
        if (
            isinstance(fresh_days, bool)
            or isinstance(aging_days, bool)
            or not isinstance(fresh_days, (int, float))
            or not isinstance(aging_days, (int, float))
        ):
            raise HandoverFreshnessError(
                f"Thresholds for {category!r} must be numeric."
            )

        if fresh_days < 0 or aging_days < fresh_days:
            raise HandoverFreshnessError(
                f"Invalid threshold order for {category!r}."
            )

    return policy


def resolve_policy_category(
    record_type: str,
    evidence_type: str | None = None,
) -> str | None:
    """
    Resolve the policy category for a record.

    Evidence-quality records and security-observation records may use
    their explicitly recorded Evidence_Type.

    No category is guessed for gap or action records.
    """

    if record_type in NON_OBSERVATION_RECORD_TYPES:
        return None

    if record_type in {
        "evidence-quality-inventory",
        "security-observations-register",
    }:
        if evidence_type:
            candidate = evidence_type.strip().lower()

            allowed = {
                "service",
                "http",
                "tls",
                "dns",
                "system",
                "patch",
                "network",
                "monitoring",
            }

            if candidate in allowed:
                return candidate

        return None

    return DIRECT_CATEGORY_MAP.get(record_type)


def _parse_assessment_time(
    assessed_at_utc: datetime | str,
) -> datetime:
    """Parse an assessment time and normalize it to UTC."""

    if isinstance(assessed_at_utc, str):
        value = assessed_at_utc.strip()

        if not value:
            raise ValueError("Assessment time cannot be empty.")

        if value.endswith("Z"):
            value = value[:-1] + "+00:00"

        assessed_at_utc = datetime.fromisoformat(value)

    if not isinstance(assessed_at_utc, datetime):
        raise TypeError(
            "assessed_at_utc must be a datetime or ISO-8601 string."
        )

    if assessed_at_utc.tzinfo is None:
        raise ValueError(
            "Assessment time must include a timezone."
        )

    return assessed_at_utc.astimezone(timezone.utc)


def _parse_observation_timestamp(
    observed_at: str | datetime | date | None,
    timestamp_precision: str | None,
) -> tuple[datetime | None, str, str | None]:
    """
    Parse the original observation timestamp.

    Returns:
        parsed_datetime
        timestamp_quality
        error_message

    A date-only value is represented at midnight UTC solely for
    calendar-date age calculation. Its precision remains date-only.
    """

    if observed_at is None:
        return None, "Missing", None

    if isinstance(observed_at, str):
        observed_at = observed_at.strip()

        if not observed_at:
            return None, "Missing", None

    precision = (
        timestamp_precision.strip().lower()
        if isinstance(timestamp_precision, str)
        else ""
    )

    try:
        if isinstance(observed_at, datetime):
            parsed = observed_at

        elif isinstance(observed_at, date):
            parsed = datetime.combine(
                observed_at,
                time.min,
                tzinfo=timezone.utc,
            )
            return parsed, "Date only", None

        else:
            value = str(observed_at).strip()

            # A date-only ISO value has no time separator.
            if len(value) == 10:
                parsed_date = date.fromisoformat(value)
                parsed = datetime.combine(
                    parsed_date,
                    time.min,
                    tzinfo=timezone.utc,
                )
                return parsed, "Date only", None

            if value.endswith("Z"):
                value = value[:-1] + "+00:00"

            parsed = datetime.fromisoformat(value)

        if parsed.tzinfo is None:
            return (
                None,
                "Invalid",
                "Observation timestamp has no timezone information.",
            )

        parsed = parsed.astimezone(timezone.utc)

        if precision == "exact":
            quality = "Exact"
        elif precision == "date only":
            # The value contains a time but the source explicitly
            # limits its precision to a date. Do not claim exactness.
            quality = "Date only"
        else:
            quality = "Precision unspecified"

        return parsed, quality, None

    except (TypeError, ValueError, OverflowError) as exc:
        return None, "Invalid", str(exc)


def assess_freshness(
    observed_at: str | datetime | date | None,
    category: str | None,
    policy: Mapping[str, Any],
    assessed_at_utc: datetime | str,
    timestamp_precision: str | None = None,
) -> dict[str, Any]:
    """
    Calculate independent freshness for one historical observation.

    Boundary rules:
        age <= fresh threshold  -> Fresh
        age <= aging threshold  -> Aging
        age > aging threshold   -> Stale

    Future observations use the policy's future timestamp status.
    Missing or invalid timestamps are not assigned an age.

    The caller must supply the observation timestamp, not a record
    update timestamp or file modification timestamp.
    """

    assessed_at = _parse_assessment_time(assessed_at_utc)

    result = {
        "calculated_freshness_status": "Not assessed",
        "timestamp_quality": "Not assessed",
        "observation_timestamp_utc": None,
        "assessment_timestamp_utc": assessed_at.isoformat(),
        "policy_category": category,
        "age_days": None,
        "fresh_threshold_days": None,
        "aging_threshold_days": None,
        "assessment_note": None,
    }

    if category is None:
        result["assessment_note"] = (
            "No freshness policy category is assigned to this record."
        )
        return result

    thresholds = policy.get("thresholds_days", {})

    if category not in thresholds:
        result["assessment_note"] = (
            f"No configured freshness thresholds for category {category!r}."
        )
        return result

    category_policy = thresholds[category]
    fresh_days = float(category_policy["fresh"])
    aging_days = float(category_policy["aging"])

    result["fresh_threshold_days"] = fresh_days
    result["aging_threshold_days"] = aging_days

    parsed, timestamp_quality, error = _parse_observation_timestamp(
        observed_at,
        timestamp_precision,
    )

    result["timestamp_quality"] = timestamp_quality

    if error:
        result["calculated_freshness_status"] = "Review required"
        result["assessment_note"] = (
            f"Observation timestamp could not be interpreted: {error}"
        )
        return result

    if parsed is None:
        result["calculated_freshness_status"] = (
            policy.get("unknown_timestamp_policy", "Unknown")
        )
        result["assessment_note"] = (
            "No original observation timestamp is available. "
            "Record update time and file modification time were not used."
        )
        return result

    result["observation_timestamp_utc"] = parsed.isoformat()

    if parsed > assessed_at:
        result["calculated_freshness_status"] = (
            policy.get("future_timestamp_policy", "Review required")
        )
        result["assessment_note"] = (
            "Observation timestamp is later than the assessment time."
        )
        return result

    if timestamp_quality == "Date only":
        # Compare calendar dates, not invented times of day.
        age_days = (
            assessed_at.date() - parsed.date()
        ).days
        result["assessment_note"] = (
            "Age calculated using UTC calendar dates because the "
            "source timestamp has date-only precision."
        )
    else:
        age_seconds = (assessed_at - parsed).total_seconds()
        age_days = age_seconds / 86400

        if timestamp_quality == "Precision unspecified":
            result["assessment_note"] = (
                "Age calculated from the explicit source timestamp, "
                "but timestamp precision metadata is missing."
            )

    result["age_days"] = round(age_days, 6)

    if age_days <= fresh_days:
        result["calculated_freshness_status"] = "Fresh"
    elif age_days <= aging_days:
        result["calculated_freshness_status"] = "Aging"
    else:
        result["calculated_freshness_status"] = "Stale"

    return result


def assess_record_freshness(
    record: Mapping[str, Any],
    policy: Mapping[str, Any],
    assessed_at_utc: datetime | str,
) -> dict[str, Any]:
    """
    Assess a record using its source fields.

    This helper deliberately does not use record_updated_at.
    """

    record_type = record.get("record_type")

    raw_json = record.get("raw_record_json")
    raw_record: dict[str, Any] = {}

    if isinstance(raw_json, str) and raw_json.strip():
        try:
            raw_record = json.loads(raw_json)
        except json.JSONDecodeError:
            raw_record = {}

    # Prefer a category explicitly supplied by the evidence-quality
    # record. Do not invent one for other record types.
    evidence_type = raw_record.get("Evidence_Type")

    category = resolve_policy_category(
        str(record_type or ""),
        evidence_type=evidence_type,
    )

    # Use the database's mapped observation time when present.
    observed_at = record.get("observed_at")

    # Service inventory has Scan_Start_UTC as its source observation
    # timestamp. Use it for assessment only; do not modify the DB.
    if observed_at is None and record_type == "service-inventory":
        observed_at = raw_record.get("Scan_Start_UTC")

    # TLS source CSV has Observation_Time_UTC.
    if observed_at is None and record_type == "tls-assessment":
        observed_at = raw_record.get("Observation_Time_UTC")

    # DNS and other record types may be extended only when their
    # source files provide a documented observation timestamp field.

    precision = record.get("timestamp_precision")

    # For evidence-quality records, the raw source carries the
    # explicit precision field.
    if precision is None:
        precision = raw_record.get("Timestamp_Precision")

    result = assess_freshness(
        observed_at=observed_at,
        category=category,
        policy=policy,
        assessed_at_utc=assessed_at_utc,
        timestamp_precision=precision,
    )

    result["record_type"] = record_type
    result["record_key"] = record.get("record_key")
    result["batch_id"] = record.get("batch_id")
    result["asset_ref"] = record.get("asset_ref")

    # Preserve the source's value without treating it as our result.
    result["source_freshness_status"] = record.get("freshness_status")

    return result
