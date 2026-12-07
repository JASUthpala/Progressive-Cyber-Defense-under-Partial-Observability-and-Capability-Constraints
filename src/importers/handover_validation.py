
import csv
import hashlib
import json
from pathlib import Path

# ============================================================
# CONFIGURATION
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATASET_ROOT = (
    Path.home()
    / "Desktop"
    / "handover_review"
    / "evidence"
    / "UWU_Evidence_Handover_v2_20261207T071106725611Z"
    / "01_consolidated_datasets"
)

MANIFEST_PATH = DATASET_ROOT / "metadata" / "assessment-manifest.json"

EXPECTED_CSV_COUNTS = {
    "assets/system-role-inventory.csv": 8,
    "evidence-gaps/evidence-action-register.csv": 52,
    "evidence-gaps/evidence-gap-register.csv": 111,
    "evidence-quality/evidence-quality-inventory.csv": 85,
    "findings/security-observations-register.csv": 85,
    "identity/dns-inventory.csv": 8,
    "identity/os-inventory.csv": 8,
    "services/service-inventory.csv": 33,
    "services/software-component-inventory.csv": 33,
    "tls/tls-assessment.csv": 3,
    "web/http-observations.csv": 16,
}

EXPECTED_TOTAL_FILES = 27
EXPECTED_TOTAL_CSV_RECORDS = 442
EXPECTED_SUPPLEMENTARY_CHECKSUMS = 29

UNLISTED_ALLOWED_FILES = {
    "metadata/assessment-manifest.json",
    "validation/validation-report.json",
    "metadata/SHA256SUMS.txt",
}

# ============================================================
# FILE HASHING
# ============================================================

def sha256_file(path: Path) -> str:
    """
    Calculate SHA-256 hash of a file.

    Reads the file only. Does not modify it.
    """

    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()

# ============================================================
# CSV VALIDATION
# ============================================================

def count_csv_records(path: Path) -> int:
    """
    Count CSV data records, excluding the header.
    """

    with path.open(
        "r",
        encoding="utf-8-sig",
        newline=""
    ) as file:

        return sum(
            1 for _ in csv.DictReader(file)
        )

# ============================================================
# SUPPLEMENTARY CHECKSUM INVENTORY VALIDATION
# ============================================================

def verify_checksum_inventory(dataset_root: Path) -> dict:
    """
    Independently verify every entry in SHA256SUMS.txt.

    Checks:
    - Checksum file exists.
    - Every entry has a valid SHA-256 value.
    - No duplicate file paths exist.
    - No path escapes the dataset directory.
    - Every referenced file exists.
    - Every calculated hash matches its recorded hash.
    """

    checksum_path = (
        dataset_root
        / "metadata"
        / "SHA256SUMS.txt"
    )

    result = {
        "entries": 0,
        "passed": 0,
        "errors": [],
        "mismatches": [],
    }

    if not checksum_path.is_file():

        result["errors"].append(
            "SHA256SUMS.txt is missing."
        )

        return result

    try:

        with checksum_path.open(
            "r",
            encoding="utf-8"
        ) as file:

            lines = file.readlines()

    except OSError as exc:

        result["errors"].append(
            f"Cannot read checksum inventory: {exc}"
        )

        return result

    seen_paths = set()

    for line_number, line in enumerate(lines, start=1):

        line = line.rstrip("\r\n")

        if not line.strip():
            continue

        parts = line.split(maxsplit=1)

        if len(parts) != 2:

            result["errors"].append(
                f"Invalid checksum entry on line {line_number}."
            )

            continue

        expected_hash, relative_path = parts

        # Support standard sha256sum text-file formatting.
        relative_path = relative_path.lstrip("*")

        # Validate SHA-256 format.
        if (
            len(expected_hash) != 64
            or any(
                char not in "0123456789abcdefABCDEF"
                for char in expected_hash
            )
        ):

            result["errors"].append(
                f"Invalid SHA-256 value on line {line_number}."
            )

            continue

        # Prevent duplicate entries.
        if relative_path in seen_paths:

            result["errors"].append(
                f"Duplicate checksum entry: {relative_path}"
            )

            continue

        seen_paths.add(relative_path)

        result["entries"] += 1

        # Resolve file path safely.
        file_path = (
            dataset_root / relative_path
        ).resolve()

        if not file_path.is_relative_to(dataset_root):

            result["errors"].append(
                f"Unsafe path in checksum inventory: {relative_path}"
            )

            continue

        if not file_path.is_file():

            result["errors"].append(
                f"Checksum target is missing: {relative_path}"
            )

            continue

        actual_hash = sha256_file(file_path)

        if actual_hash.lower() == expected_hash.lower():

            result["passed"] += 1

        else:

            result["mismatches"].append({
                "file": relative_path,
                "expected": expected_hash,
                "actual": actual_hash,
            })

    return result

# ============================================================
# MAIN ARCHIVE VALIDATION
# ============================================================

def validate_handover_archive(
    dataset_root: Path = DATASET_ROOT
) -> dict:

    """
    Validate Hirushi's extracted handover archive.

    This function is strictly read-only.

    It does not:
    - Modify archive files.
    - Create or modify database records.
    - Import CSV or JSON data.
    - Change source hashes.
    """

    dataset_root = Path(dataset_root).resolve()

    manifest_path = (
        dataset_root
        / "metadata"
        / "assessment-manifest.json"
    )

    report = {

        "dataset_root": str(dataset_root),

        "manifest_path": str(manifest_path),

        "manifest_file_count": 0,

        "manifest_files_present": 0,

        "hash_checks_passed": 0,

        "size_checks_passed": 0,

        "checksum_inventory_entries": 0,

        "checksum_inventory_passed": 0,

        "checksum_inventory_errors": [],

        "checksum_inventory_mismatches": [],

        "csv_file_counts": {},

        "total_csv_records": 0,

        "missing_files": [],

        "hash_mismatches": [],

        "size_mismatches": [],

        "csv_count_mismatches": [],

        "unexpected_files": [],

        "allowed_unlisted_files": [],

        "errors": [],

    }

    # --------------------------------------------------------
    # 1. Check dataset directory
    # --------------------------------------------------------

    if not dataset_root.is_dir():

        report["errors"].append(
            f"Dataset directory does not exist: {dataset_root}"
        )

        report["validation_status"] = "FAIL"

        return report

    # --------------------------------------------------------
    # 2. Check manifest
    # --------------------------------------------------------

    if not manifest_path.is_file():

        report["errors"].append(
            f"Manifest does not exist: {manifest_path}"
        )

        report["validation_status"] = "FAIL"

        return report

    try:

        with manifest_path.open(
            "r",
            encoding="utf-8"
        ) as file:

            manifest = json.load(file)

    except (OSError, json.JSONDecodeError) as exc:

        report["errors"].append(
            f"Cannot read manifest: {exc}"
        )

        report["validation_status"] = "FAIL"

        return report

    manifest_files = manifest.get("files")

    if not isinstance(manifest_files, list):

        report["errors"].append(
            "Manifest does not contain a valid 'files' list."
        )

        report["validation_status"] = "FAIL"

        return report

    report["manifest_file_count"] = len(manifest_files)

    if len(manifest_files) != EXPECTED_TOTAL_FILES:

        report["errors"].append(
            f"Expected {EXPECTED_TOTAL_FILES} manifest entries; "
            f"found {len(manifest_files)}."
        )

    # --------------------------------------------------------
    # 3. Validate manifest-listed files
    # --------------------------------------------------------

    listed_paths = set()

    for entry in manifest_files:

        if not isinstance(entry, dict):

            report["errors"].append(
                "Invalid manifest entry: expected an object."
            )

            continue

        relative_path = entry.get("file")

        if not relative_path:

            report["errors"].append(
                "Manifest entry is missing its 'file' field."
            )

            continue

        relative_path = str(relative_path)

        if relative_path in listed_paths:

            report["errors"].append(
                f"Duplicate manifest path: {relative_path}"
            )

            continue

        listed_paths.add(relative_path)

        file_path = (
            dataset_root / relative_path
        ).resolve()

        # Prevent path traversal.
        if not file_path.is_relative_to(dataset_root):

            report["errors"].append(
                f"Unsafe path in manifest: {relative_path}"
            )

            continue

        if not file_path.is_file():

            report["missing_files"].append(
                relative_path
            )

            continue

        report["manifest_files_present"] += 1

        # SHA-256 verification.
        actual_hash = sha256_file(file_path)

        expected_hash = entry.get("sha256")

        if (
            expected_hash
            and actual_hash.lower()
            == str(expected_hash).lower()
        ):

            report["hash_checks_passed"] += 1

        else:

            report["hash_mismatches"].append({

                "file": relative_path,

                "expected": expected_hash,

                "actual": actual_hash,

            })

        # File-size verification.
        actual_size = file_path.stat().st_size

        expected_size = entry.get("size_bytes")

        try:

            size_matches = (
                expected_size is not None
                and actual_size == int(expected_size)
            )

        except (TypeError, ValueError):

            size_matches = False

        if size_matches:

            report["size_checks_passed"] += 1

        else:

            report["size_mismatches"].append({

                "file": relative_path,

                "expected": expected_size,

                "actual": actual_size,

            })

    # --------------------------------------------------------
    # 4. Validate supplementary checksum inventory
    # --------------------------------------------------------

    checksum_result = verify_checksum_inventory(
        dataset_root
    )

    report["checksum_inventory_entries"] = (
        checksum_result["entries"]
    )

    report["checksum_inventory_passed"] = (
        checksum_result["passed"]
    )

    report["checksum_inventory_errors"] = (
        checksum_result["errors"]
    )

    report["checksum_inventory_mismatches"] = (
        checksum_result["mismatches"]
    )

    # --------------------------------------------------------
    # 5. Validate individual CSV record counts
    # --------------------------------------------------------

    for relative_path, expected_count in (
        EXPECTED_CSV_COUNTS.items()
    ):

        csv_path = (
            dataset_root / relative_path
        ).resolve()

        if not csv_path.is_relative_to(dataset_root):

            report["errors"].append(
                f"Unsafe CSV path: {relative_path}"
            )

            continue

        if not csv_path.is_file():

            report["csv_count_mismatches"].append({

                "file": relative_path,

                "expected": expected_count,

                "actual": None,

                "reason": "File missing",

            })

            continue

        try:

            actual_count = count_csv_records(
                csv_path
            )

            report["csv_file_counts"][
                relative_path
            ] = actual_count

            report["total_csv_records"] += actual_count

            if actual_count != expected_count:

                report["csv_count_mismatches"].append({

                    "file": relative_path,

                    "expected": expected_count,

                    "actual": actual_count,

                })

        except (
            OSError,
            UnicodeError,
            csv.Error
        ) as exc:

            report["errors"].append(
                f"Cannot read CSV {relative_path}: {exc}"
            )

    # --------------------------------------------------------
    # 6. Validate total CSV record count
    # --------------------------------------------------------

    if (
        report["total_csv_records"]
        != EXPECTED_TOTAL_CSV_RECORDS
    ):

        report["errors"].append(

            f"Expected {EXPECTED_TOTAL_CSV_RECORDS} CSV records; "
            f"found {report['total_csv_records']}."

        )

    # --------------------------------------------------------
    # 7. Detect unlisted files
    # --------------------------------------------------------

    actual_files = {

        path.relative_to(
            dataset_root
        ).as_posix()

        for path in dataset_root.rglob("*")

        if path.is_file()

    }

    unlisted_files = actual_files - listed_paths

    for relative_path in sorted(unlisted_files):

        if relative_path in UNLISTED_ALLOWED_FILES:

            report["allowed_unlisted_files"].append(
                relative_path
            )

        else:

            report["unexpected_files"].append(
                relative_path
            )

    # --------------------------------------------------------
    # 8. Determine final validation status
    # --------------------------------------------------------

    passed = (

        not report["errors"]

        and not report["missing_files"]

        and not report["hash_mismatches"]

        and not report["size_mismatches"]

        and not report["csv_count_mismatches"]

        and not report["unexpected_files"]

        and report["manifest_file_count"]
        == EXPECTED_TOTAL_FILES

        and report["manifest_files_present"]
        == EXPECTED_TOTAL_FILES

        and report["hash_checks_passed"]
        == EXPECTED_TOTAL_FILES

        and report["size_checks_passed"]
        == EXPECTED_TOTAL_FILES

        and report["checksum_inventory_entries"]
        == EXPECTED_SUPPLEMENTARY_CHECKSUMS

        and report["checksum_inventory_passed"]
        == EXPECTED_SUPPLEMENTARY_CHECKSUMS

        and not report["checksum_inventory_errors"]

        and not report["checksum_inventory_mismatches"]

    )

    report["validation_status"] = (
        "PASS" if passed else "FAIL"
    )

    return report

# ============================================================
# COMMAND-LINE EXECUTION
# ============================================================

def main():

    print("=" * 65)

    print(
        "HIRUSHI HANDOVER ARCHIVE - READ-ONLY VALIDATION"
    )

    print("=" * 65)

    report = validate_handover_archive()

    print(
        f"\nDataset: {report['dataset_root']}"
    )

    print(
        f"Manifest entries: "
        f"{report['manifest_file_count']}"
    )

    print(
        f"Files present: "
        f"{report['manifest_files_present']}"
    )

    print(
        f"SHA-256 checks passed: "
        f"{report['hash_checks_passed']}"
    )

    print(
        f"File-size checks passed: "
        f"{report['size_checks_passed']}"
    )

    print("\nSUPPLEMENTARY CHECKSUM INVENTORY")

    print(
        f"Checksum entries: "
        f"{report['checksum_inventory_entries']}"
    )

    print(
        f"Checksum checks passed: "
        f"{report['checksum_inventory_passed']}"
    )

    print("\nCSV RECORD COUNTS")

    for filename, count in (
        report["csv_file_counts"].items()
    ):

        print(
            f"  {filename}: {count}"
        )

    print(
        f"\nTotal CSV records: "
        f"{report['total_csv_records']}"
    )

    print(
        "\nUNLISTED FILES ALLOWED BY VALIDATION DESIGN"
    )

    for filename in report["allowed_unlisted_files"]:

        print(
            f"  {filename}"
        )

    print("\nVALIDATION ISSUES")

    issue_keys = (

        "errors",

        "missing_files",

        "hash_mismatches",

        "size_mismatches",

        "csv_count_mismatches",

        "checksum_inventory_errors",

        "checksum_inventory_mismatches",

        "unexpected_files",

    )

    has_issues = False

    for key in issue_keys:

        if report[key]:

            has_issues = True

            print(f"\n{key}:")

            for item in report[key]:

                print(f"  {item}")

    if not has_issues:

        print("  No validation issues found.")

    print("\n" + "=" * 65)

    print(
        f"FINAL VALIDATION STATUS: "
        f"{report['validation_status']}"
    )

    print("=" * 65)

    return report

if __name__ == "__main__":

    main()