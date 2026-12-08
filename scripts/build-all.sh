#!/usr/bin/env bash
# Build all six fork release artifacts plus SHA256SUMS.txt into a dist
# directory, verifying each artifact along the way.
#
# Release form (used by .github/workflows/release.yml): run from a clean
# checkout sitting exactly on a release tag. No environment needed; the
# version is taken from `git describe --exact-match --tags HEAD`.
#
# Local machinery testing: two overrides exist, and CI never sets them.
#   CHISEL_BUILD_VERSION=<ver>  stamp this version instead of requiring an
#                               exact-match tag (a leading "v" is stripped;
#                               `chisel --version` prints the bare value).
#   CHISEL_ALLOW_DIRTY=1        permit a dirty working tree. A dirty tree
#                               makes Go stamp vcs.modified=true, which the
#                               default (release) mode forbids. In this mode
#                               the assertion is inverted, not skipped: the
#                               artifacts MUST stamp vcs.modified=true and
#                               vcs.revision=<HEAD> (stamps must track
#                               reality), and the script says loudly that
#                               this is a dev build, not a release.
#
# Output: $CHISEL_DIST_DIR (default: dist/, git-ignored) containing six
# binaries and a sorted SHA256SUMS.txt (sha256sum standard format).
set -euo pipefail

cd "$(dirname "$0")/.."

DIST_DIR="${CHISEL_DIST_DIR:-dist}"
ALLOW_DIRTY="${CHISEL_ALLOW_DIRTY:-0}"

die() {
    echo "build-all.sh: ERROR: $*" >&2
    exit 1
}

# ---------------------------------------------------------------------------
# Version: bare form (no leading "v") is what gets stamped into
# share.BuildVersion and what `chisel --version` prints.
# ---------------------------------------------------------------------------
VERSION_TAG="${CHISEL_BUILD_VERSION:-}"
if [[ -z "$VERSION_TAG" ]]; then
    VERSION_TAG="$(git describe --exact-match --tags HEAD)" \
        || die "HEAD is not exactly at a tag; checkout the release tag or set CHISEL_BUILD_VERSION"
fi
case "$VERSION_TAG" in
    v*) VERSION="${VERSION_TAG#v}" ;;
    *)  VERSION="$VERSION_TAG" ;;
esac
[[ -n "$VERSION" ]] || die "resolved version is empty"

# ---------------------------------------------------------------------------
# Working tree policy (see header comment).
# ---------------------------------------------------------------------------
HEAD_REV="$(git rev-parse HEAD)"
VCS_MODIFIED_EXPECT="false"
if [[ "$ALLOW_DIRTY" == "1" ]]; then
    VCS_MODIFIED_EXPECT="true"
    echo "build-all.sh: WARNING: CHISEL_ALLOW_DIRTY=1 - dev build from a dirty tree; NOT for release" >&2
else
    [[ -z "$(git status --porcelain)" ]] \
        || die "working tree is dirty; releases must build from a clean checkout (local machinery test? rerun with CHISEL_ALLOW_DIRTY=1 and CHISEL_BUILD_VERSION set)"
fi

# ---------------------------------------------------------------------------
# Build the six artifacts. Each go build gets its own CGO_ENABLED/GOOS/GOARCH
# environment (nothing is exported globally; the CGO_ENABLED=1 test runs in
# release.yml build cross-compilation-incompatible cgo-free binaries here).
# ---------------------------------------------------------------------------
TARGETS=(
    "linux   amd64 chisel_linux_amd64"
    "linux   arm64 chisel_linux_arm64"
    "darwin  amd64 chisel_darwin_amd64"
    "darwin  arm64 chisel_darwin_arm64"
    "windows amd64 chisel_windows_amd64.exe"
    "windows arm64 chisel_windows_arm64.exe"
)

rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

LDFLAGS="-s -w -X github.com/jpillora/chisel/share.BuildVersion=${VERSION}"

for target in "${TARGETS[@]}"; do
    read -r goos goarch name <<<"$target"
    echo "==> building $name"
    (
        export CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch"
        go build -trimpath -ldflags "$LDFLAGS" -o "$DIST_DIR/$name" .
    ) || die "go build failed for $goos/$goarch"
done

# ---------------------------------------------------------------------------
# Per-artifact verification: `file` type, build settings via `go version -m`,
# Mach-O signature contract (darwin), plus a native --version smoke test for
# linux/amd64 only (the artifact matching the x86_64 Linux host this script
# supports; the other five platforms are static-checked but not executed).
# ---------------------------------------------------------------------------
go_toolchain="$(go env GOVERSION)"

verify_one() {
    local goos="$1" goarch="$2" name="$3"
    local path="$DIST_DIR/$name"

    # `file` type: each platform must show the expected format marker.
    local fileout
    fileout="$(file -b "$path")"
    case "$goos" in
        linux)
            grep -q "ELF 64-bit" <<<"$fileout" || die "$name: file says '$fileout', want ELF 64-bit"
            ;;
        darwin)
            grep -q "Mach-O 64-bit" <<<"$fileout" || die "$name: file says '$fileout', want Mach-O 64-bit"
            ;;
        windows)
            grep -q "PE32+" <<<"$fileout" || die "$name: file says '$fileout', want PE32+"
            ;;
    esac
    case "$goarch" in
        amd64)
            grep -Eq "x86-64|x86_64" <<<"$fileout" || die "$name: file says '$fileout', want x86-64/x86_64"
            ;;
        arm64)
            grep -Eqi "aarch64|arm64" <<<"$fileout" || die "$name: file says '$fileout', want AArch64/arm64"
            ;;
    esac

    # Build settings stamped into the binary.
    local settings
    settings="$(go version -m "$path")" || die "$name: go version -m failed"
    grep -q ": $go_toolchain\$" <<<"$(head -n 1 <<<"$settings")" \
        || die "$name: built by '$(head -n 1 <<<"$settings")', want toolchain $go_toolchain"
    setting() {
        awk -v key="$1" '$1 == "build" { split($2, kv, "="); if (kv[1] == key) print kv[2] }' <<<"$settings" | head -n 1
    }
    [[ "$(setting GOOS)" == "$goos" ]] || die "$name: GOOS stamped as '$(setting GOOS)', want $goos"
    [[ "$(setting GOARCH)" == "$goarch" ]] || die "$name: GOARCH stamped as '$(setting GOARCH)', want $goarch"
    [[ "$(setting CGO_ENABLED)" == "0" ]] || die "$name: CGO_ENABLED stamped as '$(setting CGO_ENABLED)', want 0"
    [[ "$(setting vcs.revision)" == "$HEAD_REV" ]] \
        || die "$name: vcs.revision stamped as '$(setting vcs.revision)', want HEAD $HEAD_REV"
    [[ "$(setting vcs.modified)" == "$VCS_MODIFIED_EXPECT" ]] \
        || die "$name: vcs.modified stamped as '$(setting vcs.modified)', want $VCS_MODIFIED_EXPECT"

    # Mach-O signature contract: darwin/arm64 must carry an ad hoc signature,
    # darwin/amd64 must be unsigned (see scripts/verify-macho.go).
    if [[ "$goos" == "darwin" ]]; then
        if [[ "$goarch" == "arm64" ]]; then
            go run scripts/verify-macho.go "$path" require-signature || die "$name: Mach-O signature verification failed"
        else
            go run scripts/verify-macho.go "$path" require-unsigned || die "$name: Mach-O unsigned verification failed"
        fi
    fi

    # Native smoke test: `chisel --version` must print exactly the bare
    # version plus a single newline, nothing else.
    if [[ "$goos" == "linux" && "$goarch" == "amd64" ]]; then
        local out bytes want_bytes
        out="$("$path" --version)" || die "$name: --version exited non-zero"
        [[ "$out" == "$VERSION" ]] || die "$name: --version printed '$out', want '$VERSION'"
        bytes="$("$path" --version | wc -c)"
        want_bytes=$(( ${#VERSION} + 1 ))
        [[ "$bytes" -eq "$want_bytes" ]] \
            || die "$name: --version emitted $bytes bytes, want $want_bytes (version + one newline)"
    fi

    echo "    OK $name ($fileout)"
}

for target in "${TARGETS[@]}"; do
    read -r goos goarch name <<<"$target"
    verify_one "$goos" "$goarch" "$name"
done

# ---------------------------------------------------------------------------
# SHA256SUMS.txt: one line per artifact, sha256sum standard format
# ("<64-char lowercase hex>  <bare name>", two spaces, LF), sorted by name.
# ---------------------------------------------------------------------------
(   cd "$DIST_DIR"
    shopt -s nullglob
    files=(chisel_*)
    [[ ${#files[@]} -eq 6 ]] || { echo "build-all.sh: ERROR: expected 6 artifacts, found ${#files[@]}" >&2; exit 1; }
    LC_ALL=C sha256sum "${files[@]}" | LC_ALL=C sort -k 2,2 > SHA256SUMS.txt
    sha256sum --quiet -c SHA256SUMS.txt
) || die "SHA256SUMS generation failed"

echo "==> $DIST_DIR/"
ls -la "$DIST_DIR"
echo "==> SHA256SUMS.txt"
cat "$DIST_DIR/SHA256SUMS.txt"
echo "==> six artifacts passed static checks (file type, build settings, Mach-O signature contract); linux/amd64 additionally passed a native --version smoke test"
