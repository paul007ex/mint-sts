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
REQUIRED_PROFILE_AREAS = {
    "act",
    "actor_token",
    "actor_token_type",
    "audience",
    "client_auth",
    "content_type",
    "dpop",
    "error",
    "grant_type",
    "impersonation",
    "may_act",
    "replay",
    "requested_token_type",
    "resource",
    "response",
    "scope",
    "subject_token",
    "subject_token_type",
    "target",
    "token_types",
    "unknown_parameters",
}
REQUIRED_BOUNDARY_AREAS = {
    "resource_server",
    "security_considerations",
}
MIN_IMPLEMENTED_BY_AREA = {
    "act": 3,
    "actor_token": 3,
    "client_auth": 3,
    "dpop": 6,
    "grant_type": 2,
    "may_act": 4,
    "response": 4,
    "subject_token": 4,
    "target": 6,
}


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
    areas_seen: set[str] = set()
    implemented_by_area: dict[str, int] = {}
    unsupported_by_area: dict[str, int] = {}
    external_by_area: dict[str, int] = {}
    out_of_scope_by_area: dict[str, int] = {}
    for line_number, row in enumerate(rows, start=2):
        row_id = row.get("id", "").strip()
        status = row.get("status", "").strip()
        area = row.get("area", "").strip()
        test_name = row.get("test_name", "").strip()
        test_command = row.get("test_command", "").strip()
        notes = row.get("notes", "").strip()
        scope = row.get("qumint_scope", "").strip()

        if not area:
            errors.append(f"line {line_number} {row_id}: area is required")
        else:
            areas_seen.add(area)
            if status == "implemented":
                implemented_by_area[area] = implemented_by_area.get(area, 0) + 1
            elif status == "unsupported":
                unsupported_by_area[area] = unsupported_by_area.get(area, 0) + 1
            elif status == "external_evidence":
                external_by_area[area] = external_by_area.get(area, 0) + 1
            elif status == "out_of_scope":
                out_of_scope_by_area[area] = out_of_scope_by_area.get(area, 0) + 1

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

    missing_profile_areas = sorted(REQUIRED_PROFILE_AREAS - areas_seen)
    if missing_profile_areas:
        errors.append(f"matrix missing required profile areas: {', '.join(missing_profile_areas)}")

    missing_boundary_areas = sorted(REQUIRED_BOUNDARY_AREAS - areas_seen)
    if missing_boundary_areas:
        errors.append(f"matrix missing required boundary/evidence areas: {', '.join(missing_boundary_areas)}")

    for area, minimum in sorted(MIN_IMPLEMENTED_BY_AREA.items()):
        actual = implemented_by_area.get(area, 0)
        if actual < minimum:
            errors.append(f"area {area}: expected at least {minimum} implemented rows, found {actual}")

    if unsupported_by_area.get("token_types", 0) < 1:
        errors.append("area token_types: expected unsupported rows for token types outside the product profile")

    if external_by_area.get("security_considerations", 0) < 1:
        errors.append("area security_considerations: expected external evidence row for release readiness")

    if out_of_scope_by_area.get("resource_server", 0) < 1:
        errors.append("area resource_server: expected out_of_scope row for downstream validation boundary")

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
