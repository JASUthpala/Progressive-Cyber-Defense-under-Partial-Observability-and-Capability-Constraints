import csv
from pathlib import Path
from collections import Counter

base = Path(".")

files = {
    "01_consolidated_datasets/services/service-inventory.csv": [
        "IP", "Port", "Port_State", "Detection_Method",
        "Detection_Confidence", "Scan_Start_UTC"
    ],
    "01_consolidated_datasets/findings/security-observations-register.csv": [
        "Finding_ID", "Asset_ID", "Evidence_Status",
        "Validation_Status", "Evidence_Confidence",
        "Observation_Time_UTC", "Freshness_Status"
    ],
    "01_consolidated_datasets/evidence-quality/evidence-quality-inventory.csv": [
        "Finding_ID", "Timestamp_Precision",
        "Timestamp_Reconciliation", "Evidence_Hash_Status",
        "Evidence_Age_Days", "Freshness_Status"
    ],
    "01_consolidated_datasets/evidence-gaps/evidence-gap-register.csv": [
        "Gap_ID", "Finding_ID", "Gap_Type",
        "Authorization_Status", "Gap_Status"
    ],
    "01_consolidated_datasets/web/http-observations.csv": [
        "IP", "HTTP_Status", "Validation_Status"
    ],
    "01_consolidated_datasets/tls/tls-assessment.csv": [
        "IP", "Observation_Time_UTC", "TLS_Version",
        "Chain_Verification_Status", "Administrator_Validation"
    ]
}

category_fields = {
    "Port_State",
    "Detection_Method",
    "Evidence_Status",
    "Validation_Status",
    "Freshness_Status",
    "Timestamp_Precision",
    "Timestamp_Reconciliation",
    "Evidence_Hash_Status",
    "Gap_Type",
    "Authorization_Status",
    "Gap_Status",
    "Chain_Verification_Status",
    "Administrator_Validation"
}

for relative_path, selected_fields in files.items():
    path = base / relative_path

    print("\n" + "=" * 65)
    print("FILE:", relative_path)

    with path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        rows = list(reader)

    print("Records:", len(rows))

    for field in selected_fields:
        values = [row.get(field, "").strip() for row in rows]
        populated = [value for value in values if value]

        print(f"\n{field}")
        print("  Populated:", len(populated))
        print("  Missing:", len(values) - len(populated))

        if field in category_fields:
            print("  Categories:", dict(Counter(populated)))

print("\nInspection completed. No files modified.")