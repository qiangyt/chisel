package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The seven release assets; keep in sync with scripts/release-assets-check.sh
// and .github/workflows/release.yml.
var releaseAssets = []string{
	"chisel_darwin_amd64",
	"chisel_darwin_arm64",
	"chisel_linux_amd64",
	"chisel_linux_arm64",
	"chisel_windows_amd64.exe",
	"chisel_windows_arm64.exe",
	"SHA256SUMS.txt",
}

func runAssetsCheck(t *testing.T, jsonFile, distDir string) (string, error) {
	t.Helper()
	script := filepath.Join("..", "scripts", "release-assets-check.sh")
	cmd := exec.Command("bash", script, jsonFile, distDir)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// writeDistDir materialises a dist directory containing exactly names.
func writeDistDir(t *testing.T, names []string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("payload\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestAssetsCheckSevenExactPasses(t *testing.T) {
	// assets-seven.json carries extra top-level fields (like the real
	// `gh release view --json assets` payload), so this test also pins the C1
	// regression: a top-level `length` would count 4 fields, not 7 assets,
	// and fail here.
	dist := writeDistDir(t, releaseAssets)
	out, err := runAssetsCheck(t, filepath.Join("testdata", "release-assets", "assets-seven.json"), dist)
	if err != nil {
		t.Fatalf("seven-asset release must pass, got error: %v\noutput: %s", err, out)
	}
}

func TestAssetsCheckLocalOnlyModePasses(t *testing.T) {
	dist := writeDistDir(t, releaseAssets)
	out, err := runAssetsCheck(t, "-", dist)
	if err != nil {
		t.Fatalf("pre-create local-only check must pass, got error: %v\noutput: %s", err, out)
	}
}

func TestAssetsCheckMissingOneFails(t *testing.T) {
	dist := writeDistDir(t, releaseAssets)
	out, err := runAssetsCheck(t, filepath.Join("testdata", "release-assets", "assets-missing-one.json"), dist)
	if err == nil {
		t.Fatalf("remote missing chisel_linux_arm64 must fail; output: %s", out)
	}
}

func TestAssetsCheckExtraOneFails(t *testing.T) {
	dist := writeDistDir(t, releaseAssets)
	out, err := runAssetsCheck(t, filepath.Join("testdata", "release-assets", "assets-extra-one.json"), dist)
	if err == nil {
		t.Fatalf("remote carrying an extra asset must fail; output: %s", out)
	}
}

func TestAssetsCheckEmptyRemoteFails(t *testing.T) {
	dist := writeDistDir(t, releaseAssets)
	out, err := runAssetsCheck(t, filepath.Join("testdata", "release-assets", "assets-empty.json"), dist)
	if err == nil {
		t.Fatalf("remote with zero assets must fail; output: %s", out)
	}
}

func TestAssetsCheckLocalDistMissingFileFails(t *testing.T) {
	short := append([]string(nil), releaseAssets...)
	sort.Strings(short)
	dist := writeDistDir(t, short[1:])
	out, err := runAssetsCheck(t, "-", dist)
	if err == nil {
		t.Fatalf("local dist missing a file must fail; output: %s", out)
	}
}

func TestAssetsCheckLocalDistExtraFileFails(t *testing.T) {
	dist := writeDistDir(t, append(append([]string(nil), releaseAssets...), "stale.bin"))
	out, err := runAssetsCheck(t, "-", dist)
	if err == nil {
		t.Fatalf("local dist carrying an extra file must fail; output: %s", out)
	}
}

func TestReleaseAssetsListMatchesScript(t *testing.T) {
	// Keep the script's expected-name list in lockstep with the test list.
	data, err := os.ReadFile(filepath.Join("..", "scripts", "release-assets-check.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range releaseAssets {
		found := false
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == name {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("scripts/release-assets-check.sh does not list %q", name)
		}
	}
}
