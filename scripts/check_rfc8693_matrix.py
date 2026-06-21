#!/usr/bin/env python3
"""Validate the executable RFC 8693 token-exchange conformance matrix."""

from __future__ import annotations

import csv
import re
import sys
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
MATRIX = REPO / "docs/conformance/rfc8693-token-exchange-matrix.csv"
TEST_ROOTS = [REPO / "crates"]
REQUIRED_COLUMNS = {
    "id",
    "rfc",
    "section",
    "area",
    "requirement",
    "qumint_scope",
    "status",
    "test_command",
    "test_name",
    "notes",
}
VALID_STATUS = {"implemented", "unsupported", "out_of_scope", "external_evidence"}
TEST_FN_PATTERN = re.compile(r"(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def rust_test_names() -> set[str]:
    names: set[str] = set()
    for root in TEST_ROOTS:
        for path in root.glob("*/tests/**/*.rs"):
            text = path.read_text(encoding="utf-8")
            names.update(TEST_FN_PATTERN.findall(text))
        for path in root.glob("*/src/**/*.rs"):
            text = path.read_text(encoding="utf-8")
            names.update(TEST_FN_PATTERN.findall(text))
    return names


def validate() -> list[str]:
    errors: list[str] = []
    if not MATRIX.exists():
        return [f"matrix missing: {MATRIX.relative_to(REPO)}"]

    with MATRIX.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))

    if not rows:
        return [f"matrix has no rows: {MATRIX.relative_to(REPO)}"]

    fieldnames = set(rows[0].keys())
    missing_columns = sorted(REQUIRED_COLUMNS - fieldnames)
    if missing_columns:
        errors.append(f"matrix missing columns: {', '.join(missing_columns)}")

    tests = rust_test_names()
    ids: set[str] = set()
    for line_number, row in enumerate(rows, start=2):
        row_id = row.get("id", "").strip()
        status = row.get("status", "").strip()
        test_name = row.get("test_name", "").strip()
        test_command = row.get("test_command", "").strip()
        notes = row.get("notes", "").strip()
        scope = row.get("qumint_scope", "").strip()

        if not row_id:
            errors.append(f"line {line_number}: id is required")
        elif row_id in ids:
            errors.append(f"line {line_number}: duplicate id {row_id}")
        ids.add(row_id)

        if status not in VALID_STATUS:
            errors.append(
                f"line {line_number} {row_id}: invalid status {status!r}; "
                f"expected one of {', '.join(sorted(VALID_STATUS))}"
            )

        if not scope:
            errors.append(f"line {line_number} {row_id}: qumint_scope is required")

        if status == "implemented":
            if not test_name:
                errors.append(f"line {line_number} {row_id}: implemented row requires test_name")
            elif test_name not in tests:
                errors.append(f"line {line_number} {row_id}: test_name not found in Rust tests: {test_name}")
            if not test_command:
                errors.append(f"line {line_number} {row_id}: implemented row requires test_command")
            elif test_name and test_name not in test_command:
                errors.append(f"line {line_number} {row_id}: test_command must include test_name {test_name}")
        else:
            if test_name or test_command:
                errors.append(f"line {line_number} {row_id}: {status} row must not claim executable tests")
            if not notes:
                errors.append(f"line {line_number} {row_id}: {status} row requires notes")

    return errors


def main() -> int:
    errors = validate()
    if errors:
        print("rfc8693_matrix=fail")
        for error in errors:
            print(f"- {error}")
        return 1
    print("rfc8693_matrix=pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
