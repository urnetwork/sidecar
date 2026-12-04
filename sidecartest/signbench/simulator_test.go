//go:build sidecar_signbench_driver && darwin && !ios

// Runs the benchmark binary built with extension tags on a caller-selected local simulator.
package signbench

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/sidecartest"
)

const (
	signBenchIosSimulatorLeg = "iOS simulator arm64 ios_extension"
	iosMinimumVersion        = "16.0" // The repository's iOS minimum in check/settings_test.go.
)

// Compile using the installed simulator SDK, and measure if a booted test simulator was supplied.
func TestSignBenchIosSimulator(t *testing.T) {
	goCommand := os.Getenv(signBenchGoEnv)
	if goCommand == "" {
		t.Skip("set SIDECAR_SIGNBENCH_GO to the pinned lowgo wrapper")
	}
	if runtime.GOARCH != "arm64" {
		t.Skip("this run targets the arm64 iOS simulator")
	}
	xcrun, err := exec.LookPath("xcrun")
	if err != nil {
		t.Skipf("iOS simulator SDK lookup unavailable: %v", err)
	}
	watchdog := sidecartest.Scaled(15 * time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), watchdog)
	defer cancel()
	sdk := exec.CommandContext(ctx, xcrun, "--sdk", "iphonesimulator", "--show-sdk-path")
	sdkOutput, err := sdk.CombinedOutput()
	if err != nil {
		t.Skipf("iOS simulator SDK unavailable: %v\n%s", err, sdkOutput)
	}
	clang := exec.CommandContext(ctx, xcrun, "--sdk", "iphonesimulator", "--find", "clang")
	clangOutput, err := clang.CombinedOutput()
	if err != nil {
		t.Skipf("iOS simulator clang unavailable: %v\n%s", err, clangOutput)
	}
	signBenchGoRoot(t, ctx, goCommand)
	sdkPath := strings.TrimSpace(string(sdkOutput))
	flags := "-isysroot " + sdkPath + " -arch arm64 -mios-simulator-version-min=" + iosMinimumVersion
	t.Logf("iOS simulator compiler %s, SDK %s, target arm64 at iOS %s", strings.TrimSpace(string(clangOutput)), sdkPath, iosMinimumVersion)
	binary := filepath.Join(t.TempDir(), "signbench-ios")
	command := exec.CommandContext(ctx, goCommand, "test", "-c", "-tags", "sdk_mobile_bind,ios_extension", "-o", binary, ".")
	command.Env = append(os.Environ(), "GOOS=ios", "GOARCH=arm64", "CGO_ENABLED=1",
		"CC="+strings.TrimSpace(string(clangOutput)), "CGO_CFLAGS="+flags, "CGO_LDFLAGS="+flags)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("compile benchmark for the iOS simulator: %v\n%s", err, output)
	}
	simulator := os.Getenv("SIDECAR_SIGNBENCH_SIMULATOR")
	if simulator == "" {
		t.Log("iOS simulator compiled only. SIDECAR_SIGNBENCH_SIMULATOR did not name a booted test device.")
		return
	}
	if simulator == "booted" {
		t.Fatal("supply the identifier of the isolated test simulator")
	}
	command = exec.CommandContext(ctx, xcrun, "simctl", "spawn", simulator, binary,
		"-test.run=^TestSignBench$", "-test.v", "-test.timeout="+watchdog.String())
	command.Env = append(os.Environ(),
		"SIMCTL_CHILD_"+signBenchEnabled+"=1",
		"SIMCTL_CHILD_SIDECAR_LEG="+signBenchIosSimulatorLeg,
	)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("execute benchmark on the selected iOS simulator: %v\n%s", err, output)
	}
	reports, err := decodeSignBenchOutput(string(output))
	if err != nil {
		t.Fatal(err)
	}
	logSignBenchReports(t, signBenchIosSimulatorLeg, "ios", "arm64", []string{"ios_extension"}, reports)
}
