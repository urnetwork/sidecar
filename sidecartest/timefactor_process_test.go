//go:build !js && !wasip1 && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Fresh test binaries exercise the process settings on legs that can start them.

package sidecartest

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Names the test a time factor process runs, in the process's environment.
const timeFactorProcessVariable = "SIDECARTEST_TIME_FACTOR_PROCESS"

// Runs the test binary again for test name alone and answers what it printed. Its environment is this process's with the
// factor's variable taken out and extra added. A process reads its factor once, so another factor takes another process.
func runTimeFactorProcess(t *testing.T, name string, extra ...string) (output string, err error) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), binary, "-test.run=^"+name+"$", "-test.count=1", "-test.v=true")
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, TimeFactorVariable+"=") {
			command.Env = append(command.Env, entry)
		}
	}
	command.Env = append(command.Env, timeFactorProcessVariable+"="+name)
	command.Env = append(command.Env, extra...)
	outputBytes, err := command.CombinedOutput()
	return string(outputBytes), err
}

// Whether this process is the one runTimeFactorProcess started for t.
func inTimeFactorProcess(t *testing.T) bool {
	return os.Getenv(timeFactorProcessVariable) == t.Name()
}

// A process's bounds are as its environment says, and a factor it cannot read stops it with the variable's name.
func TestAProcessScalesByItsEnvironmentsFactor(t *testing.T) {
	if inTimeFactorProcess(t) {
		fmt.Printf("scaled 10s to %s by %v\n", Scaled(10*time.Second), TimeFactor())
		return
	}
	for _, c := range []struct {
		// none leaves the variable unset
		environment []string
		want        string
	}{
		{environment: nil, want: "scaled 10s to 10s by 1\n"},
		{environment: []string{TimeFactorVariable + "="}, want: "scaled 10s to 10s by 1\n"},
		{environment: []string{TimeFactorVariable + "=1"}, want: "scaled 10s to 10s by 1\n"},
		{environment: []string{TimeFactorVariable + "=3"}, want: "scaled 10s to 30s by 3\n"},
		{environment: []string{TimeFactorVariable + "=2.5"}, want: "scaled 10s to 25s by 2.5\n"},
	} {
		output, err := runTimeFactorProcess(t, t.Name(), c.environment...)
		if err != nil || !strings.Contains(output, c.want) {
			t.Errorf("want %q, and the process ended with %v:\n%s", c.want, err, output)
		}
	}
	for _, factor := range []string{"0.5", "three"} {
		output, err := runTimeFactorProcess(t, t.Name(), TimeFactorVariable+"="+factor)
		if err == nil || strings.Contains(output, "scaled 10s") || !strings.Contains(output, TimeFactorVariable+" is ") {
			t.Errorf("the factor %q let the process end with %v:\n%s", factor, err, output)
		}
	}
}

// The bounds this package's own defaults set, each as written for an idle machine: in a process with a factor of 3,
// every one is three times as long, so a default written past Scaled shows here.
func TestThisPackagesDefaultBoundsAreScaled(t *testing.T) {
	if !inTimeFactorProcess(t) {
		output, err := runTimeFactorProcess(t, t.Name(), TimeFactorVariable+"=3")
		if err != nil || !strings.Contains(output, "--- PASS: "+t.Name()) {
			t.Errorf("the process ended with %v:\n%s", err, output)
		}
		return
	}
	if factor := TimeFactor(); factor != 3 {
		t.Fatalf("a factor of %v", factor)
	}
	for _, c := range []struct {
		name  string
		bound time.Duration
		want  time.Duration
	}{
		{name: "BarrierDriverSettings.AwaitTimeout", bound: DefaultBarrierDriverSettings().AwaitTimeout, want: 3 * time.Minute},
		{name: "BarrierDriverSettings.StallTimeout", bound: DefaultBarrierDriverSettings().StallTimeout, want: 6 * time.Second},
		{name: "NetSettings.SendTimeout", bound: DefaultNetSettings().SendTimeout, want: 90 * time.Second},
		{name: "NetSettings.SubprotocolAttachTimeout", bound: DefaultNetSettings().SubprotocolAttachTimeout, want: 90 * time.Second},
		{name: "NetSettings.SidecarOnlineTimeout", bound: DefaultNetSettings().SidecarOnlineTimeout, want: 90 * time.Second},
		{name: "NetSettings.ClientCloseTimeout", bound: DefaultNetSettings().ClientCloseTimeout, want: 90 * time.Second},
		{name: "BridgeNetSettings.WaitTimeout", bound: DefaultBridgeNetSettings().WaitTimeout, want: 90 * time.Second},
		{name: "AdmissionSuiteSettings.RowTimeout", bound: DefaultAdmissionSuiteSettings().RowTimeout, want: 6 * time.Minute},
		{name: "RecordStreamsSuiteSettings.CaseTimeout", bound: DefaultRecordStreamsSuiteSettings().CaseTimeout, want: 90 * time.Second},
		{name: "PebbleSettings.StartTimeout", bound: DefaultPebbleSettings().StartTimeout, want: 90 * time.Second},
		{name: "PebbleSettings.ValidationWaitTimeout", bound: DefaultPebbleSettings().ValidationWaitTimeout, want: 90 * time.Second},
		{name: "PebbleSettings.CloseTimeout", bound: DefaultPebbleSettings().CloseTimeout, want: 30 * time.Second},
	} {
		if c.bound != c.want {
			t.Errorf("%s is %s under a factor of 3, want %s", c.name, c.bound, c.want)
		}
	}
}
