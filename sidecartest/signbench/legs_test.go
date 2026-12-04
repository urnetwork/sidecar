//go:build sidecar_signbench_driver && !js && !ios && !android && !wasip1

// Runs only the signing benchmark through the repository's test-leg runner.
package signbench

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/legs"
)

const signBenchGoEnv = "SIDECAR_SIGNBENCH_GO"

// The runtime support files and compiler must come from the same installed Go as this test driver.
func signBenchGoRoot(t *testing.T, ctx context.Context, goCommand string) string {
	t.Helper()
	command := exec.CommandContext(ctx, goCommand, "env", "GOVERSION", "GOROOT")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("reading the compiler's version and GOROOT: %v\n%s", err, output)
	}
	settings := strings.Split(strings.TrimSpace(string(output)), "\n")
	if len(settings) != 2 || settings[0] != runtime.Version() {
		t.Fatalf("compiler/version mismatch with the %s test driver: %q", runtime.Version(), output)
	}
	return settings[1]
}

// The two complete round records from a verbose test binary's output.
func decodeSignBenchOutput(output string) ([]measurementReport, error) {
	var reports []measurementReport
	for line := range strings.SplitSeq(output, "\n") {
		if _, payload, found := strings.Cut(line, signBenchReportPrefix); found {
			var report measurementReport
			if err := json.Unmarshal([]byte(payload), &report); err != nil {
				return nil, err
			}
			reports = append(reports, report)
		}
	}
	return reports, nil
}

// A successful transport must return two rounds measured on the requested target.
func logSignBenchReports(t *testing.T, leg, goos, goarch string, tags []string, reports []measurementReport) {
	t.Helper()
	if len(reports) != 2 {
		t.Errorf("%s: expected two measurement rounds, got %d", leg, len(reports))
		return
	}
	for index, report := range reports {
		target := report.Target
		if report.Round != index+1 || target.Goos != goos || target.Goarch != goarch || target.Leg != leg || len(report.Operations) == 0 {
			t.Errorf("%s: unexpected report target or round: %+v, round %d, %d operations", leg, target, report.Round, len(report.Operations))
			continue
		}
		for _, tag := range tags {
			if !slices.Contains(target.BuildTags, tag) {
				t.Errorf("%s: round %d did not compile with %s", leg, report.Round, tag)
			}
		}
		data, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s%s", signBenchReportPrefix, data)
	}
}

// Does not fetch runner images. An unmeasured leg records the runner's reason.
func TestSignBenchLegs(t *testing.T) {
	goCommand := os.Getenv(signBenchGoEnv)
	if goCommand == "" {
		t.Skip("set SIDECAR_SIGNBENCH_GO to the pinned lowgo wrapper")
	}
	top, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	settings := legs.DefaultRunSettings(top)
	settings.Go = goCommand
	if image := os.Getenv("SIDECAR_LEGS_IMAGE"); image != "" {
		settings.ContainerImage = image
	}
	settings.RunPattern = "^TestSignBench$"
	settings.Environment = []string{signBenchEnabled + "=1"}
	settings.TestTimeout = sidecartest.Scaled(settings.TestTimeout)
	all := legs.DefaultLegs()
	native := legs.Leg{
		Name:   "native " + runtime.GOOS + "/" + runtime.GOARCH,
		Module: ".",
		Goos:   runtime.GOOS, Goarch: runtime.GOARCH,
		Runner: legs.RunnerNative,
	}
	targets := []*legs.Leg{}
	for _, group := range [][]string{
		{"tests js/wasm", "sidecar_http js/wasm"},
		{"gomobile iossimulator/arm64 extension", "gomobile ios/arm64 extension"},
		{"tests linux/amd64", "engines linux/arm64", "tests windows/amd64"},
	} {
		for _, name := range group {
			matches := legs.LegsNamed(all, name)
			if len(matches) != 1 {
				t.Fatalf("no unique repository leg %q", name)
			}
			targets = append(targets, matches[0])
		}
	}
	targets = append(targets, &native)
	for _, target := range targets {
		target.Packages = []string{"./sidecartest/signbench"}
		ctx, cancel := context.WithTimeout(t.Context(), settings.TestTimeout)
		results := legs.Run(ctx, settings, []*legs.Leg{target})
		cancel()
		if len(results) != 1 {
			t.Fatalf("%s: expected one runner result, got %d", target.Name, len(results))
		}
		result := results[0]
		switch result.Outcome {
		case legs.OutcomePass:
			if len(result.Packages) != 1 {
				t.Fatalf("%s: expected benchmark package only, got %d packages", target.Name, len(result.Packages))
			}
			reports, err := decodeSignBenchOutput(result.Packages[0].Output)
			if err != nil {
				t.Fatalf("%s: %v", target.Name, err)
			}
			logSignBenchReports(t, target.Name, target.Goos, target.Goarch, target.Tags, reports)
		case legs.OutcomeNotRun, legs.OutcomeCompiled:
			if result.Why == "" {
				t.Errorf("%s: %s without a reason", target.Name, result.Outcome)
			}
			t.Log(result)
		default:
			outputs := make([]string, 0, len(result.Packages))
			for _, result := range result.Packages {
				outputs = append(outputs, fmt.Sprintf("%s: %s", result.ImportPath, result.Output))
			}
			t.Errorf("%s\n%s", result, strings.Join(outputs, "\n"))
		}
	}
	t.Log("Headless Chrome: run TestSignBenchBrowser for a loopback measurement.")
	t.Log("iOS simulator extension-tag binary: run TestSignBenchIosSimulator with an isolated booted simulator.")
	t.Log("Apple forwarding surrogate: run TestSignBenchForwardCell with sidecar_signbench_forwardcell.")
	t.Log("Physical iOS extension: external to the surrogate, simulator and browser binaries.")
	t.Log("iPhone browser: open the standalone measurement page on a real phone.")
	t.Log("Safari: open the standalone measurement page in Safari.")
	t.Log("Firefox: open the standalone measurement page in Firefox.")
}
