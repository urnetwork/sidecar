// `ur status` names a skewed clock (DESIGN-MCP.md §51.27; D-AG-36): the daemon's reply carries the measure only where it
// has the clock wrong, and the line says the apps' approved words, the dual-boot fix after them on Linux and Windows.

package main

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

func TestUrStatusNamesASkewedClock(t *testing.T) {
	stdout := &bytes.Buffer{}
	skew := sidecar.DeviceClockSkew{Known: true, Wrong: true, DeviceAheadMillis: (8 * time.Hour).Milliseconds()}
	printUrStatus(&urCli{stdout: stdout}, &urStatusReply{Instance: "default", State: "running", ClockSkew: &skew})
	text := stdout.String()
	if !strings.Contains(text, "clock:      This device's clock is 8 hours ahead. Turn on setting the date and time automatically, then connect again.\n") {
		t.Fatalf("the status: %q", text)
	}
	dualBoot := strings.Contains(text, sidecar.DeviceClockDualBootText)
	if wantDualBoot := runtime.GOOS == "linux" || runtime.GOOS == "windows"; dualBoot != wantDualBoot {
		t.Errorf("the dual-boot fix on %s: %t", runtime.GOOS, dualBoot)
	}

	stdout.Reset()
	printUrStatus(&urCli{stdout: stdout}, &urStatusReply{Instance: "default", State: "running"})
	if strings.Contains(stdout.String(), "clock:") {
		t.Errorf("a right clock is named: %q", stdout.String())
	}
}
