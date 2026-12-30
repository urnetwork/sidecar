//go:build sidecar_alone_days && linux && (amd64 || arm64)

package passeddays

import (
	"testing"
	"time"
)

// By hand, on linux/amd64 or linux/arm64 itself: the package takes the place of the kernel's clock_gettime, which no emulation
// of a processor gives, so it ends at once in a container for another one than the machine's.
//
//	go test -count=1 -tags sidecar_alone_days -ldflags=-checklinkname=0 ./sidecartest/passeddays
func TestDaysPassForTheWallClockAlone(t *testing.T) {
	before := time.Now()
	Pass(96 * time.Hour)
	after := time.Now()
	if ahead := after.Round(0).Sub(before.Round(0)); ahead < 96*time.Hour || 96*time.Hour+time.Minute < ahead {
		t.Errorf("the wall clock is ahead by %s", ahead)
	}
	if ahead := after.Sub(before); time.Minute < ahead {
		t.Errorf("the timers' clock is ahead by %s", ahead)
	}
	if Passed() != 96*time.Hour {
		t.Errorf("%s passed", Passed())
	}
}
