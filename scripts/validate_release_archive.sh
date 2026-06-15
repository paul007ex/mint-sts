#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "usage: $0 <archive.tar.gz> [--include-license]" >&2
  exit 2
fi

archive="$1"
include_license=false
if [[ "${2:-}" == "--include-license" ]]; then
  include_license=true
elif [[ -n "${2:-}" ]]; then
  echo "unknown option: ${2}" >&2
  exit 2
fi

if [[ ! -f "$archive" ]]; then
  echo "archive not found: $archive" >&2
  exit 1
fi

archive_base="$(basename "$archive" .tar.gz)"
expected_dir="$archive_base"

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

tar -tzf "$archive" | sed 's#/$##' | sort >"$tmp_dir/actual"

cat >"$tmp_dir/expected" <<EOF
$expected_dir
$expected_dir/INSTALL.md
$expected_dir/README.md
$expected_dir/qumint-sts-cli
EOF

if "$include_license"; then
  printf '%s\n' "$expected_dir/LICENSE" >>"$tmp_dir/expected"
fi

sort -o "$tmp_dir/expected" "$tmp_dir/expected"

if ! diff -u "$tmp_dir/expected" "$tmp_dir/actual"; then
  echo "release archive contents do not match expected layout" >&2
  exit 1
fi

extract_dir="$tmp_dir/extract"
mkdir -p "$extract_dir"
tar -xzf "$archive" -C "$extract_dir"

binary_path="$extract_dir/$expected_dir/qumint-sts-cli"
if [[ ! -x "$binary_path" ]]; then
  echo "packaged binary is missing or not executable: $binary_path" >&2
  exit 1
fi

if [[ ! -s "$extract_dir/$expected_dir/INSTALL.md" ]]; then
  echo "INSTALL.md missing or empty in archive" >&2
  exit 1
fi

if "$include_license" && [[ ! -s "$extract_dir/$expected_dir/LICENSE" ]]; then
  echo "LICENSE missing or empty in archive" >&2
  exit 1
fi
