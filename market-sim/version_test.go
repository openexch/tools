package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// runMain runs main() in a child copy of the test binary with exactly env and args, and returns its output and exit code.
func runMain(t *testing.T, env []string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestMainChild$")
	cmd.Env = append([]string{"MARKET_SIM_TEST_CHILD=1", "MARKET_SIM_TEST_ARGS=" + strings.Join(args, "\x1f")}, env...)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return string(out), exit.ExitCode()
	}
	if err != nil {
		t.Fatalf("child: %v", err)
	}
	return string(out), 0
}

// TestMainChild is the child side of runMain; it does nothing in a normal run.
func TestMainChild(t *testing.T) {
	if os.Getenv("MARKET_SIM_TEST_CHILD") != "1" {
		return
	}
	os.Args = []string{"market-sim"}
	if a := os.Getenv("MARKET_SIM_TEST_ARGS"); a != "" {
		os.Args = append(os.Args, strings.Split(a, "\x1f")...)
	}
	main()
	os.Exit(0)
}

func TestInstalledCatalogFeatureAndScope(t *testing.T) {
	if out, code := runMain(t, nil, "-features"); code != 0 || strings.TrimSpace(out) != "market-sim-catalog-v1" {
		t.Fatalf("feature announcement: exit %d, output %q", code, out)
	}
	for _, flag := range []string{"-dev-auth", "-bot-base=1", "-bots-per-market=11", "-canary-bot=4"} {
		out, code := runMain(t, nil, "-mode=seed", "-markets=catalog:1:BTC-USD:0:1", "-faucet-max=0:5,1:1000000", flag)
		if code != exitConfig || !strings.Contains(out, "API keys and the default bot identities") {
			t.Fatalf("%s: exit %d, output %q", flag, code, out)
		}
	}
}

func TestVersionPrintsTheSourceCommit(t *testing.T) {
	out, code := runMain(t, nil, "-version")
	if code != 0 || !strings.Contains(out, "market-sim source unknown\n") {
		t.Fatalf("-version: exit %d, output %q", code, out)
	}
	out, code = runMain(t, nil, "--version")
	if code != 0 || !strings.Contains(out, "market-sim source unknown\n") {
		t.Fatalf("--version: exit %d, output %q", code, out)
	}
}

// An empty environment is a configuration the simulator cannot run with: refused with 78, naming the key, before
// anything is sent to a gateway.
func TestEmptyEnvironmentRefusesWith78NamingTheKey(t *testing.T) {
	out, code := runMain(t, nil)
	if code != exitConfig {
		t.Fatalf("exit %d, want %d; output %q", code, exitConfig, out)
	}
	if !strings.Contains(out, "market-sim config: SIM_STREAM_URL: ") {
		t.Fatalf("the refusal does not name SIM_STREAM_URL: %q", out)
	}
}

func TestBadFaucetCapRefusesWith78(t *testing.T) {
	out, code := runMain(t, nil, "-user-stream=false", "-cors-origin=https://trade.example.com", "-faucet-max=nonsense")
	if code != exitConfig || !strings.Contains(out, "market-sim config: SIM_FAUCET_MAX: ") {
		t.Fatalf("exit %d, output %q", code, out)
	}
}

// The CORS canary's origin has no default host: run mode without -cors-origin is refused with 78, naming the key.
func TestRunWithoutCORSOriginRefusesWith78(t *testing.T) {
	out, code := runMain(t, nil, "-stream-url=ws://127.0.0.1:1/ws/v2")
	if code != exitConfig || !strings.Contains(out, "market-sim config: SIM_CORS_ORIGIN: ") {
		t.Fatalf("exit %d, output %q", code, out)
	}
	// seed and once do not run the canary: the origin is not asked for there (refused later for a missing key file)
	out, code = runMain(t, nil, "-mode=once")
	if strings.Contains(out, "SIM_CORS_ORIGIN") {
		t.Fatalf("-mode=once asked for the CORS origin: exit %d, output %q", code, out)
	}
}
