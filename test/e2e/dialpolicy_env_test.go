package e2e_test

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// Automated assertions for the CHISEL_DIAL_ALLOW env branches and the
// flag-overrides-env precedence (the Task 3 review follow-up). Both live in
// main.go's client run path, which no library-level test reaches, so these
// cases drive the real binary. Startup success is identified by the
// "Connecting to" log line — it is printed only after NewClient accepted the
// configuration, so its presence (or the specific policy error) separates
// the five cases deterministically. With no server to reach and the default
// MaxRetryCount of a zero-value Config, a successfully started client exits
// by itself moments later ("Give up" after the refused control connection),
// so every case below waits for a natural process exit — no process is
// left running behind the test.

// chiselDialAllowEnv is the env var under test; it is scrubbed from the
// inherited environment so a developer's exported value cannot flip a case.
const chiselDialAllowEnv = "CHISEL_DIAL_ALLOW"

var (
	chiselBinaryOnce sync.Once
	chiselBinaryPath string
	chiselBinaryErr  error
)

// buildChiselBinary builds the repo's main package once and returns the
// binary path. The build needs no network: all module dependencies are
// already in the module cache of the go test process.
func buildChiselBinary(t *testing.T) string {
	t.Helper()
	chiselBinaryOnce.Do(func() {
		_, thisFile, _, ok := runtime.Caller(0)
		if !ok {
			chiselBinaryErr = fmt.Errorf("cannot locate the test file path")
			return
		}
		root := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
		dir, err := os.MkdirTemp("", "chisel-env-e2e-*")
		if err != nil {
			chiselBinaryErr = err
			return
		}
		bin := filepath.Join(dir, "chisel")
		cmd := exec.Command("go", "build", "-o", bin, ".")
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			os.RemoveAll(dir)
			chiselBinaryErr = fmt.Errorf("go build: %w\n%s", err, out)
			return
		}
		chiselBinaryPath = bin
	})
	if chiselBinaryErr != nil {
		t.Fatalf("build chisel binary: %v", chiselBinaryErr)
	}
	return chiselBinaryPath
}

// runChiselClient starts the built binary with the given env additions (on
// top of the scrubbed inherited environment) and waits for it to exit.
// Returns the combined output and the Wait error (non-nil for any non-zero
// exit). Fails the test if the process is still running after timeout.
// Every invocation passes --max-retry-count 0: the CLI defaults to unlimited
// retries, and capping at zero makes a successfully started client exit by
// itself right after the first refused control connection ("Give up"),
// keeping all cases inside a natural, quick process exit.
func runChiselClient(t *testing.T, bin string, extraEnv map[string]string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(bin, append(args, "--max-retry-count", "0")...)
	cmd.Env = scrubbedEnv(extraEnv)
	out := &lockedBuffer{}
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", bin, err)
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	select {
	case err := <-done:
		return out.String(), err
	case <-time.After(15 * time.Second):
		cmd.Process.Kill()
		<-done
		t.Fatalf("process did not exit within 15s; output:\n%s", out.String())
		return "", nil
	}
}

// scrubbedEnv builds the child environment: the inherited environment minus
// the var under test, plus the explicit additions.
func scrubbedEnv(extra map[string]string) []string {
	env := []string{}
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, chiselDialAllowEnv+"=") {
			continue
		}
		env = append(env, e)
	}
	for k, v := range extra {
		env = append(env, k+"="+v)
	}
	return env
}

// lockedBuffer is a concurrency-safe io.Writer: exec's stdout and stderr
// copy goroutines both write into it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// runNonReverseClientCase runs case ① of the review obligation: no
// CHISEL_DIAL_ALLOW and a non-reverse remote. The non-reverse remote is the
// discriminator — a wrongly enabled policy would abort NewClient with the
// reverse-only error before any startup log, so reaching the "Connecting to"
// line proves the upstream (no-policy) startup path ran.
func TestEnvDialAllowUnsetNonReverseUpstream(t *testing.T) {
	bin := buildChiselBinary(t)
	var out string
	//the remote's local listener probe races with nothing else, but the
	//port handed out by availablePort() is only momentarily reserved, so
	//a "cannot listen" exit retries with a fresh port
	for attempt := 0; attempt < 3; attempt++ {
		listenPort := availablePort()
		out, _ = runChiselClient(t, bin, nil, "client",
			"127.0.0.1:1", "127.0.0.1:"+listenPort+":127.0.0.1:9")
		if !strings.Contains(out, "Client cannot listen") {
			break
		}
	}
	if !strings.Contains(out, "Connecting to") {
		t.Fatalf("env unset: the client must run its upstream startup path (Connecting line); output:\n%s", out)
	}
	if strings.Contains(out, "dial-allow") || strings.Contains(out, "dial policy") {
		t.Fatalf("env unset: no dial policy may be enabled; output:\n%s", out)
	}
	if strings.Contains(out, "[dial-policy] enabled") {
		t.Fatalf("env unset: policy must stay disabled; output:\n%s", out)
	}
}

// ②: an explicitly empty CHISEL_DIAL_ALLOW becomes one empty entry, which
// must abort startup non-zero (fail-closed), never fall back to upstream.
func TestEnvDialAllowEmptyStringFailsClosed(t *testing.T) {
	bin := buildChiselBinary(t)
	out, err := runChiselClient(t, bin, map[string]string{chiselDialAllowEnv: ""},
		"client", "127.0.0.1:1", "R:127.0.0.1:9000:127.0.0.1:9")
	if err == nil {
		t.Fatalf("empty CHISEL_DIAL_ALLOW must abort startup non-zero; output:\n%s", out)
	}
	if strings.Contains(out, "Connecting to") {
		t.Fatalf("empty CHISEL_DIAL_ALLOW must abort before connecting; output:\n%s", out)
	}
	//the abort names the dial-allow entries it choked on ("dial-allow: no
	//valid entries after trimming whitespace...") — see the report note on
	//the brief's literal "CHISEL_DIAL_ALLOW" wording vs the reviewed
	//task-3 error text
	if !strings.Contains(out, "dial-allow") {
		t.Fatalf("empty CHISEL_DIAL_ALLOW abort must name the dial-allow failure; output:\n%s", out)
	}
}

// ③: an invalid entry must abort startup non-zero, naming that entry.
func TestEnvDialAllowInvalidEntryFailsClosed(t *testing.T) {
	bin := buildChiselBinary(t)
	out, err := runChiselClient(t, bin, map[string]string{chiselDialAllowEnv: "nonsense"},
		"client", "127.0.0.1:1", "R:127.0.0.1:9000:127.0.0.1:9")
	if err == nil {
		t.Fatalf("invalid CHISEL_DIAL_ALLOW entry must abort startup non-zero; output:\n%s", out)
	}
	if !strings.Contains(out, "nonsense") {
		t.Fatalf("abort must name the invalid entry; output:\n%s", out)
	}
}

// ④: a valid env value does NOT rescue an invalid flag — any --dial-allow
// entry makes the CLI ignore the env entirely, so the invalid flag entry is
// the one that aborts. Starting cleanly here would mean the env fell back.
func TestEnvDialAllowDoesNotFallbackPastBadFlag(t *testing.T) {
	bin := buildChiselBinary(t)
	out, err := runChiselClient(t, bin, map[string]string{chiselDialAllowEnv: "loopback"},
		"client", "--dial-allow", "nonsense", "127.0.0.1:1", "R:127.0.0.1:9000:127.0.0.1:9")
	if err == nil {
		t.Fatalf("invalid --dial-allow entry must abort even with a valid env; output:\n%s", out)
	}
	if !strings.Contains(out, "nonsense") {
		t.Fatalf("abort must name the flag's invalid entry; output:\n%s", out)
	}
	if strings.Contains(out, "[dial-policy] enabled") {
		t.Fatalf("the env value must not have been used; output:\n%s", out)
	}
}

// ⑤: a valid flag wins over any env value (nonsense and empty both tried) —
// the policy is built from the flag's entry and startup proceeds.
func TestFlagOverridesEnv(t *testing.T) {
	bin := buildChiselBinary(t)
	for _, envVal := range []string{"nonsense", ""} {
		out, _ := runChiselClient(t, bin, map[string]string{chiselDialAllowEnv: envVal},
			"client", "--dial-allow", "loopback", "127.0.0.1:1", "R:127.0.0.1:9000:127.0.0.1:9")
		if !strings.Contains(out, "Connecting to") {
			t.Fatalf("valid flag must start the client despite env %q; output:\n%s", envVal, out)
		}
		if strings.Contains(out, "dial-allow: invalid entry") {
			t.Fatalf("env %q must be ignored when a flag is given; output:\n%s", envVal, out)
		}
		if !strings.Contains(out, "[dial-policy] enabled with 1 entries") {
			t.Fatalf("flag's single entry must build the policy; output:\n%s", out)
		}
	}
}
