import hashlib
import ipaddress
import sqlite3

from datetime import datetime, timezone
from pathlib import Path


def calculate_sha256(file_path):
    """Calculate SHA-256 of the original report."""
    return hashlib.sha256(Path(file_path).read_bytes()).hexdigest()


def _validate_timestamp(value, field_name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} is required")

    try:
        parsed = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except ValueError as exc:
        raise ValueError(f"Invalid {field_name}") from exc

    if parsed.tzinfo is None:
        raise ValueError(
            f"{field_name} must include a timezone"
        )


def _validate_record(record, source_name, observation_type):
    """Validate common and source-specific evidence fields."""

    try:
        ipaddress.ip_address(record["asset_ip"])
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError("Invalid or missing asset IP") from exc

    if record.get("source") != source_name:
        raise ValueError(
            "Evidence source does not match report source"
        )

    if record.get("observation_type") != observation_type:
        raise ValueError(
            "Observation type does not match report type"
        )

    _validate_timestamp(record.get("observed_at"), "observed_at")
    _validate_timestamp(record.get("collected_at"), "collected_at")

    if source_name == "Nmap":
        services = record.get("services")

        if not isinstance(services, list):
            raise ValueError("Nmap services must be a list")

        for service in services:
            port = service.get("port")

            if (
                isinstance(port, bool)
                or not isinstance(port, int)
                or not 1 <= port <= 65535
            ):
                raise ValueError("Invalid service port")

            if service.get("protocol") not in ("tcp", "udp"):
                raise ValueError("Invalid service protocol")

            if not service.get("state"):
                raise ValueError("Service state is required")

            if not service.get("service"):
                raise ValueError("Service name is required")

    elif source_name == "OpenVAS":
        findings = record.get("findings")

        if not isinstance(findings, list) or not findings:
            raise ValueError(
                "OpenVAS findings must be a non-empty list"
            )

        for finding in findings:
            if finding.get("asset_ip") != record["asset_ip"]:
                raise ValueError(
                    "Finding IP does not match its host record"
                )

            if not finding.get("vulnerability_code"):
                raise ValueError("Vulnerability code is required")

            if not finding.get("description"):
                raise ValueError(
                    "Vulnerability description is required"
                )

            if finding.get("severity") not in (
                "Critical", "High", "Medium",
                "Low", "Log", "Unknown"
            ):
                raise ValueError(
                    "Invalid vulnerability severity"
                )

            score = finding.get("cvss_score")

            if score is not None:
                if (
                    isinstance(score, bool)
                    or not isinstance(score, (int, float))
                    or not 0 <= score <= 10
                ):
                    raise ValueError("Invalid CVSS score")

            if finding.get("finding_status") != "detected":
                raise ValueError("Invalid finding status")

    else:
        raise ValueError(
            f"Unsupported evidence source: {source_name}"
        )