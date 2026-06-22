#!/usr/bin/env python3
"""Validate active Markdown examples without requiring live secrets."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
ACTIVE_DOC_ROOTS = [
    REPO / "README.md",
    REPO / "docs",
    REPO / "python" / "README.md",
    REPO / "examples" / "python",
    REPO / "scripts" / "README.md",
]

SKIP_DOC_PARTS = {
    ".git",
    "target",
    "__pycache__",
    "rfc-sources",
}

UNSAFE_PATTERNS = [
    ("raw subject_token command substitution", re.compile(r"subject_token=\$\(")),
    ("raw actor_token command substitution", re.compile(r"actor_token=\$\(")),
    ("raw client_assertion command substitution", re.compile(r"client_assertion=\$\(")),
    (
        "raw subject_token file expansion in curl argv",
        re.compile(r'--data-urlencode\s+["\']subject_token=\$\(<' r"[^\"']+"),
    ),
    (
        "raw actor_token file expansion in curl argv",
        re.compile(r'--data-urlencode\s+["\']actor_token=\$\(<' r"[^\"']+"),
    ),
    (
        "raw client_assertion file expansion in curl argv",
        re.compile(r'--data-urlencode\s+["\']client_assertion=\$\(<' r"[^\"']+"),
    ),
    (
        "raw bearer authorization example",
        re.compile(r"Authorization:\s*Bearer\s+(?!<|REDACTED|redacted|\$)[A-Za-z0-9._~+/=-]{20,}"),
    ),
    (
        "compact JWT literal in active docs",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
]

LINK_PATTERN = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")
FENCE_PATTERN = re.compile(r"```([A-Za-z0-9_-]*)\n(.*?)```", re.DOTALL)


def active_markdown_files() -> list[Path]:
    files: set[Path] = set()
    for root in ACTIVE_DOC_ROOTS:
        if root.is_file():
            files.add(root)
            continue
        if root.is_dir():
            for path in root.rglob("*.md"):
                if any(part in SKIP_DOC_PARTS for part in path.relative_to(REPO).parts):
                    continue
                files.add(path)
    return sorted(files)


def script_files() -> list[Path]:
    return sorted(path for path in (REPO / "scripts").glob("*.sh") if path.is_file())


def slugify(heading: str) -> str:
    slug = heading.strip().lower()
    slug = re.sub(r"<[^>]+>", "", slug)
    slug = re.sub(r"`([^`]+)`", r"\1", slug)
    slug = re.sub(r"[^\w\- ]+", "", slug)
    slug = slug.replace("_", "-")
    slug = re.sub(r"\s+", "-", slug)
    slug = re.sub(r"-+", "-", slug).strip("-")
    return slug


def heading_anchors(text: str) -> set[str]:
    anchors: set[str] = set()
    seen: dict[str, int] = {}
    for line in text.splitlines():
        match = re.match(r"^(#{1,6})\s+(.+?)\s*$", line)
        if not match:
            continue
        base = slugify(match.group(2))
        count = seen.get(base, 0)
        seen[base] = count + 1
        anchors.add(base if count == 0 else f"{base}-{count}")
    return anchors


def split_link_target(target: str) -> tuple[str, str]:
    target = target.strip()
    if " " in target:
        target = target.split(" ", 1)[0]
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1]
    if "#" in target:
        path, anchor = target.split("#", 1)
    else:
        path, anchor = target, ""
    return path, anchor


def is_external_link(path: str) -> bool:
    return (
        "://" in path
        or path.startswith("mailto:")
        or path.startswith("tel:")
        or path.startswith("#")
    )


def check_internal_links(files: list[Path]) -> list[str]:
    findings: list[str] = []
    anchor_cache: dict[Path, set[str]] = {}
    for path in files:
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(REPO)
        for match in LINK_PATTERN.finditer(text):
            raw_target = match.group(1)
            target_path, anchor = split_link_target(raw_target)
            if not target_path and anchor:
                target = path
            elif is_external_link(target_path):
                continue
            else:
                target = (path.parent / target_path).resolve()
            try:
                target.relative_to(REPO)
            except ValueError:
                findings.append(f"{rel}: link leaves repo: {raw_target}")
                continue
            if not target.exists():
                findings.append(f"{rel}: missing link target: {raw_target}")
                continue
            if anchor:
                anchors = anchor_cache.setdefault(target, heading_anchors(target.read_text(encoding="utf-8")))
                if anchor not in anchors:
                    findings.append(f"{rel}: missing anchor #{anchor} in {target.relative_to(REPO)}")
    return findings


def check_unsafe_patterns(files: list[Path]) -> list[str]:
    findings: list[str] = []
    for path in files:
        rel = path.relative_to(REPO)
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            for label, pattern in UNSAFE_PATTERNS:
                if pattern.search(line):
                    findings.append(f"{rel}:{line_number}: {label}")
    return findings


def extract_mermaid_blocks(files: list[Path]) -> list[tuple[Path, int, str]]:
    blocks: list[tuple[Path, int, str]] = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        for match in FENCE_PATTERN.finditer(text):
            language = match.group(1).strip().lower()
            if language != "mermaid":
                continue
            line_number = text[: match.start()].count("\n") + 1
            blocks.append((path, line_number, match.group(2)))
    return blocks


def check_mermaid(files: list[Path], *, strict_mermaid: bool) -> tuple[bool, list[str], str]:
    blocks = extract_mermaid_blocks(files)
    npx = shutil.which("npx")
    if not blocks:
        return True, [], "mermaid_blocks=0"
    if npx is None:
        ok = not strict_mermaid
        return ok, [] if ok else ["npx is required for strict Mermaid validation"], (
            f"mermaid_blocks={len(blocks)} status=skipped reason=npx_missing"
        )

    findings: list[str] = []
    with tempfile.TemporaryDirectory(prefix="mint-sts-doc-mermaid-") as tmp_raw:
        tmp = Path(tmp_raw)
        for index, (source, line_number, block) in enumerate(blocks, start=1):
            input_file = tmp / f"diagram-{index}.mmd"
            output_file = tmp / f"diagram-{index}.svg"
            input_file.write_text(block, encoding="utf-8")
            completed = subprocess.run(
                [npx, "-y", "@mermaid-js/mermaid-cli", "-i", str(input_file), "-o", str(output_file)],
                cwd=REPO,
                text=True,
                capture_output=True,
                check=False,
                timeout=60,
            )
            if completed.returncode != 0:
                findings.append(f"{source.relative_to(REPO)}:{line_number}: Mermaid render failed")
    return not findings, findings, f"mermaid_blocks={len(blocks)} status=checked"


def check_shell_scripts() -> list[str]:
    findings: list[str] = []
    bash = shutil.which("bash")
    if bash is None:
        return ["bash is required for shell script syntax validation"]
    for path in script_files():
        completed = subprocess.run([bash, "-n", str(path)], cwd=REPO, check=False)
        if completed.returncode != 0:
            findings.append(f"{path.relative_to(REPO)}: bash -n failed")
    return findings


def check_python_examples() -> list[str]:
    findings: list[str] = []
    for path in sorted((REPO / "examples" / "python").glob("*.py")):
        completed = subprocess.run(
            [sys.executable, "-m", "py_compile", str(path)],
            cwd=REPO,
            check=False,
        )
        if completed.returncode != 0:
            findings.append(f"{path.relative_to(REPO)}: py_compile failed")
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--strict-mermaid",
        action="store_true",
        default=os.environ.get("MINT_STS_DOCS_STRICT_MERMAID") == "true",
        help="fail if Mermaid tooling is unavailable",
    )
    args = parser.parse_args()

    files = active_markdown_files()
    findings: list[str] = []
    findings.extend(check_internal_links(files))
    findings.extend(check_unsafe_patterns(files))
    mermaid_ok, mermaid_findings, mermaid_status = check_mermaid(
        files,
        strict_mermaid=args.strict_mermaid,
    )
    findings.extend(mermaid_findings)
    findings.extend(check_shell_scripts())
    findings.extend(check_python_examples())

    print(f"docs_examples markdown_files={len(files)}")
    print(f"docs_examples {mermaid_status}")
    if findings or not mermaid_ok:
        print("docs_examples_result=fail")
        for finding in findings:
            print(f"- {finding}")
        return 1

    print("docs_examples_result=pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
