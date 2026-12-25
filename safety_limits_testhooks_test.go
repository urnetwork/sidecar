//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

// A test's own clock for the safety limits (safety_limits_testhooks.go).

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A minute of the given clock ends the limit's wait, and the device's own clock stands where it was.
func TestSafetyLimitsClockForTestPassesAMinuteAlone(t *testing.T) {
	env := newTestSafetyLimits(t, testSafetyLimitsSettings(100, 1, 100))
	device := env.clock.Now()
	counted := newRecordTestClock()
	UseSafetyLimitsClockForTest(t, &SafetyComponent{limits: env.limits}, counted)
	runId := createTestRun(t, env.runs)
	if _, err := env.limits.Take(context.Background(), runId); err != nil {
		t.Fatal(err)
	}
	if _, err := env.limits.Take(context.Background(), runId); !errors.Is(err, ErrSafetyLimit) {
		t.Fatalf("a second take in the minute: %v", err)
	}
	counted.advance(time.Minute)
	if counts, err := env.limits.Take(context.Background(), runId); err != nil || counts.MinuteCount != 1 || counts.DayCount != 2 {
		t.Fatalf("a take in the next minute: %+v, %v", counts, err)
	}
	if now := env.clock.Now(); !now.Equal(device) {
		t.Fatalf("the device's clock moved from %s to %s", device, now)
	}
}
