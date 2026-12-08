#!/usr/bin/env bash
# Release asset-set gate used by .github/workflows/release.yml.
#
# Usage: release-assets-check.sh <assets-json-file> <dist-dir>
#
#   <assets-json-file>  file holding the JSON output of
#                       `gh release view <tag> --json assets` (an object whose
#                       "assets" field is the asset array). Pass "-" to check
#                       only the local dist set (pre-create: there is no
#                       remote release to inspect yet).
#   <dist-dir>          build output directory that must contain exactly the
#                       six artifacts plus SHA256SUMS.txt.
#
# Checks (all must pass for exit 0):
#   1. <dist-dir> contains exactly the seven expected files - run BEFORE any
#      upload so a wrong local set can never mutate the remote release.
#   2. remote asset count is 7, read via `.assets | length`. NOT top-level
#      `length`: the payload is a JSON object and `length` counts its fields
#      (always >= 1) — the top-level form is the bug the 2026-12-08 release
#      review caught, which turned "7 assets" into "1" on every real run.
#   3. the sorted remote asset-name set equals the expected seven-name set -
#      ANY extra or missing remote asset fails, so an existing release with
#      unexpected files can never be "completed" by uploading into it.
set -euo pipefail

die() {
    echo "release-assets-check.sh: ERROR: $*" >&2
    exit 1
}

usage() {
    die "usage: release-assets-check.sh <assets-json-file> <dist-dir> ('-' = local dist set only)"
}

[[ $# -eq 2 ]] || usage
json_file="$1"
dist_dir="$2"
[[ -d "$dist_dir" ]] || die "dist dir '$dist_dir' not found"

# The seven release assets. SHA256SUMS.txt checksums the six chisel_* binaries
# only (it does not list itself); the GitHub release carries all seven files.
expected=(
    chisel_darwin_amd64
    chisel_darwin_arm64
    chisel_linux_amd64
    chisel_linux_arm64
    chisel_windows_amd64.exe
    chisel_windows_arm64.exe
    SHA256SUMS.txt
)
want_set="$(printf '%s\n' "${expected[@]}" | LC_ALL=C sort)"

# --- 1. local dist set must be exactly the seven expected files --------------
have_set="$(cd "$dist_dir" && LC_ALL=C find . -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort)"
if [[ "$have_set" != "$want_set" ]]; then
    die "local $dist_dir contents do not match the expected seven-file set:
--- want ---
$want_set
--- have ---
$have_set"
fi

if [[ "$json_file" == "-" ]]; then
    echo "release-assets-check.sh: OK - local dist set is exactly the seven expected files (pre-create, no remote checked)"
    exit 0
fi

# --- 2 + 3. remote count and name set must match exactly ---------------------
[[ -f "$json_file" ]] || die "assets JSON file '$json_file' not found"
count="$(jq '.assets | length' "$json_file")" \
    || die "'$json_file' is not valid JSON"
[[ "$count" =~ ^[0-9]+$ ]] || die "cannot read asset count from '$json_file'"
if [[ "$count" -ne 7 ]]; then
    die "remote release has $count assets, want exactly 7"
fi
remote_set="$(jq -r '.assets[].name' "$json_file" | LC_ALL=C sort)"
if [[ "$remote_set" != "$want_set" ]]; then
    die "remote asset names do not match the expected seven-name set:
--- want ---
$want_set
--- have (remote) ---
$remote_set"
fi

echo "release-assets-check.sh: OK - local dist set exact; remote assets = 7 and name set matches exactly"
