#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

package_name="mint-sts-cli"
version="$(grep -m1 '^version = ' Cargo.toml | sed -E 's/version = "([^"]+)"/\1/')"
host_triple="$(rustc -vV | awk '/host:/ {print $2}')"
target_triple="${TARGET_TRIPLE:-$host_triple}"
archive_base="${package_name}-${version}-${target_triple}"
dist_dir="$repo_root/dist"
stage_dir="$dist_dir/$archive_base"
binary="$repo_root/target/release/$package_name"

case "$(uname -s)" in
  Darwin|Linux) ;;
  *)
    echo "unsupported host OS for local packaging: $(uname -s)" >&2
    exit 2
    ;;
esac

if [[ "$target_triple" != "$host_triple" ]]; then
  cat >&2 <<EOF
TARGET_TRIPLE=$target_triple does not match host=$host_triple.
This local archive packager only ships the host-built binary. Use a runner for
the target platform instead of relabeling the archive.
EOF
  exit 2
fi

rm -rf "$stage_dir"
mkdir -p "$stage_dir"

cargo build --locked --release -p "$package_name"
"$binary" --help >/dev/null

if "$binary" smoke >/tmp/mint-sts-cli-package-smoke.log 2>&1; then
  smoke_status="pass"
else
  if grep -q "offline smoke requires IDP_JWKS_FILE" /tmp/mint-sts-cli-package-smoke.log; then
    if [[ "${MINT_STS_PACKAGE_ALLOW_SMOKE_SKIP:-false}" == "true" ]]; then
      smoke_status="skipped: offline smoke requires runtime IDP_JWKS_FILE"
    else
      cat /tmp/mint-sts-cli-package-smoke.log >&2
      cat >&2 <<'EOF'
Package smoke failed because runtime JWKS/config was not provided.
Set IDP_JWKS_FILE and the other runtime config needed by `mint-sts-cli smoke`,
or set MINT_STS_PACKAGE_ALLOW_SMOKE_SKIP=true for a local archive-only build
that is not release smoke evidence.
EOF
      exit 1
    fi
  else
    cat /tmp/mint-sts-cli-package-smoke.log >&2
    exit 1
  fi
fi

cp "$binary" "$stage_dir/$package_name"
cp README.md "$stage_dir/README.md"
if [[ -f LICENSE ]]; then
  cp LICENSE "$stage_dir/LICENSE"
fi

cat > "$stage_dir/INSTALL.md" <<EOF
# mint-sts-cli local archive

Build source: mint-sts
Version: $version
Target: $target_triple
Smoke: $smoke_status

## Install

\`\`\`bash
install -m 0755 mint-sts-cli ~/.local/bin/mint-sts-cli
mint-sts-cli --help
\`\`\`

The server still requires runtime configuration for IdP issuer, actor JWKS,
target policy, and STS signing key before \`mint-sts-cli serve\` can start.
EOF

archive="$dist_dir/$archive_base.tar.gz"
rm -f "$archive"
tar -C "$dist_dir" -czf "$archive" "$archive_base"

if [[ -f LICENSE ]]; then
  scripts/validate_release_archive.sh "$archive" --include-license
else
  scripts/validate_release_archive.sh "$archive"
fi

sbom="$dist_dir/$archive_base.spdx.json"
python3 scripts/generate_release_sbom.py --archive "$archive" --output "$sbom" >/tmp/mint-sts-cli-package-sbom.log

(
  cd "$repo_root"
  shasum -a 256 "dist/$(basename "$archive")" "dist/$(basename "$sbom")" > "$dist_dir/SHA256SUMS"
)

echo "archive=$archive"
echo "sbom=$sbom"
echo "checksums=$dist_dir/SHA256SUMS"
echo "smoke=$smoke_status"
