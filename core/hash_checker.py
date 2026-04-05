"""

Purpose of this file:
This module is responsible for detecting file tampering by generating and
comparing SHA-256 hashes of files.

Functions:
1. Create a baseline of file hashes for a selected folder.
2. Recalculate hashes during a scan.
3. Compare current hashes with baseline.
4. Identify:
   - SAFE files
   - MODIFIED files
   - DELETED files
   - NEW files

This is used for digital forensic analysis to detect unauthorized
changes in critical system or user files.
"""

import hashlib
import os
import json

# ---------------- Calculate SHA-256 Hash ----------------
def calculate_hash(file_path):
    sha256 = hashlib.sha256()

    try:
        with open(file_path, "rb") as f:
            for block in iter(lambda: f.read(4096), b""):
                sha256.update(block)
        return sha256.hexdigest()
    except Exception:
        return None


# ---------------- Create Baseline ----------------
def create_baseline(folder, output_file="baseline_hashes.json"):
    hashes = {}

    for root, _, files in os.walk(folder):
        for name in files:
            path = os.path.join(root, name)
            file_hash = calculate_hash(path)

            if file_hash:
                hashes[path] = file_hash

    with open(output_file, "w") as f:
        json.dump(hashes, f, indent=4)

    return len(hashes)


# ---------------- Check for Tampering ----------------
def check_tampering(folder, baseline_file="baseline_hashes.json"):
    if not os.path.exists(baseline_file):
        return [("ERROR", "Baseline file not found")]

    with open(baseline_file, "r") as f:
        baseline = json.load(f)

    current_hashes = {}
    results = []

    # Scan current files
    for root, _, files in os.walk(folder):
        for name in files:
            path = os.path.join(root, name)
            current_hash = calculate_hash(path)
            current_hashes[path] = current_hash

            if path in baseline:
                if baseline[path] == current_hash:
                    results.append((path, "SAFE"))
                else:
                    results.append((path, "MODIFIED"))
            else:
                results.append((path, "NEW FILE"))

    # Check for deleted files
    for path in baseline:
        if path not in current_hashes:
            results.append((path, "DELETED"))

    return results
