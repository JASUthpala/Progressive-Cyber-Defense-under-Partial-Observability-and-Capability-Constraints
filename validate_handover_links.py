import csv
import re
from pathlib import Path
from collections import Counter

base = Path("01_consolidated_datasets")

def load_csv(relative_path):
    path = base / relative_path
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))

def values(rows, field):
    return [row.get(field, "").strip() for row in rows]

def check_unique(rows, field, label):
    items = values(rows, field)
    duplicates = [key for key, count in Counter(items).items()
                  if key and count > 1]
    missing = sum(not item for item in items)

    print(f"{label}:")
    print("  Unique values:", len(set(item for item in items if item)))
    print("  Duplicate values:", len(duplicates))
    print("  Missing values:", missing)

findings = load_csv("findings/security-observations-register.csv")
quality = load_csv("evidence-quality/evidence-quality-inventory.csv")
gaps = load_csv("evidence-gaps/evidence-gap-register.csv")
actions = load_csv("evidence-gaps/evidence-action-register.csv")
services = load_csv("services/service-inventory.csv")

print("\n1. ID uniqueness")
check_unique(findings, "Finding_ID", "Finding IDs")
check_unique(gaps, "Gap_ID", "Gap IDs")
check_unique(actions, "Action_ID", "Action IDs")

print("\n2. Finding ID relationships")

finding_ids = set(values(findings, "Finding_ID"))
quality_ids = set(values(quality, "Finding_ID"))
gap_finding_ids = set(values(gaps, "Finding_ID"))

print("Security observation IDs:", len(finding_ids))
print("Quality inventory IDs:", len(quality_ids))
print("IDs missing from quality inventory:",
      len(finding_ids - quality_ids))
print("IDs not present in security observations:",
      len(quality_ids - finding_ids))
print("Gap references not present in security observations:",
      len(gap_finding_ids - finding_ids))

print("\n3. Evidence hash checks")

hash_status = values(quality, "Evidence_Hash_Status")
hash_values = values(findings, "Evidence_SHA256")

print("Quality records marked Hash recorded:",
      hash_status.count("Hash recorded"))
print("Security records with populated Evidence_SHA256:",
      sum(bool(value) for value in hash_values))

valid_hashes = sum(
    bool(value) and bool(re.fullmatch(r"[0-9a-fA-F]{64}", value))
    for value in hash_values
)

print("Populated SHA-256-format values:", valid_hashes)

print("\n4. Service field checks")

ports = values(services, "Port")
confidence = values(services, "Detection_Confidence")

valid_ports = sum(
    value.isdigit() and 1 <= int(value) <= 65535
    for value in ports
)

valid_confidence = 0
for value in confidence:
    try:
        number = float(value)
        if 0 <= number <= 1:
            valid_confidence += 1
    except ValueError:
        pass

print("Valid port numbers:", valid_ports, "/", len(ports))
print("Confidence values between 0 and 1:",
      valid_confidence, "/", len(confidence))

print("\n5. Action-to-gap relationships")

related_gap_ids = set()

for row in actions:
    related_gap_ids.update(
        item.strip()
        for item in row.get("Related_Gap_IDs", "").split(",")
        if item.strip()
    )

known_gap_ids = set(values(gaps, "Gap_ID"))

print("Unique gap IDs referenced by actions:",
      len(related_gap_ids))
print("Action references not found in gap register:",
      len(related_gap_ids - known_gap_ids))

print("\nValidation completed. No files modified.")