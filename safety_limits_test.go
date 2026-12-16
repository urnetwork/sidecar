//go:build !ios_extension && !sidecar_http && !js

package sidecar

// §27.8's limits (safety_limits.go; SAFE-M13-06): the run's count in its run file and the device's minute and day in its
// sealed state, each surviving a restart; the minute on a fake clock across runs; the UTC day's rollover; run_flagged
// after an ask and after a decline, for good, carried to a fork created flagged, and a run whose file does not read
// reading flagged.

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Limits over a run store and the instance's sealed state, as a Sidecar's; a restart builds both again over the same
// instance.
type testSafetyLimits struct {
	instance *SidecarInstance
	runs     *RunStore
	clock    *recordTestClock
	settings *SafetySettings
	limits   *SafetyLimits
}

func newTestSafetyLimits(t *testing.T, settings *SafetySettings) *testSafetyLimits {
	t.Helper()
	instance, runs, clock := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	env := &testSafetyLimits{instance: instance, runs: runs, clock: clock, settings: settings}
	env.limits = env.open(t, runs)
	return env
}

// Limits over runs and the instance's state.
func (self *testSafetyLimits) open(t *testing.T, runs *RunStore) *SafetyLimits {
	t.Helper()
	limits, err := NewSafetyLimits(&SafetyLimitsArgs{
		Runs:     func() (*RunStore, error) { return runs, nil },
		Store:    func() (SidecarStore, error) { return self.instance.Store(&testNetworkId), nil },
		Settings: self.settings,
		Clock:    self.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return limits
}

// What a restarted daemon reads: a new run store and new limits over the same instance.
func (self *testSafetyLimits) restart(t *testing.T) {
	t.Helper()
	self.runs = reopenTestRunStore(t, self.instance, self.clock)
	self.limits = self.open(t, self.runs)
}

// Settings whose other limits leave room for the one a test holds.
func testSafetyLimitsSettings(run int, minute int, day int) *SafetySettings {
	settings := DefaultSafetySettings()
	settings.RunAutoMaxCount = run
	settings.MinuteAutoMaxCount = minute
	settings.DayAutoMaxCount = day
	return settings
}

// RunAutoMaxCount a run, its count in the run file: a restart reads it again and still refuses, while another run takes.
func TestSafetyLimitsRunCountSurvivesARestart(t *testing.T) {
	env := newTestSafetyLimits(t, testSafetyLimitsSettings(2, 100, 100))
	runId := createTestRun(t, env.runs)
	for want := 1; want <= 2; want += 1 {
		counts, err := env.limits.Take(context.Background(), runId)
		if err != nil || counts.RunCount != want || counts.DayCount != want {
			t.Fatalf("take %d: %+v, %v", want, counts, err)
		}
	}
	if _, err := env.limits.Take(context.Background(), runId); !errors.Is(err, ErrSafetyLimit) {
		t.Fatalf("a third take: %v", err)
	}
	env.restart(t)
	if counts, err := env.limits.Check(runId); !errors.Is(err, ErrSafetyLimit) || counts.RunCount != 2 || counts.DayCount != 2 {
		t.Errorf("after a restart: %+v, %v", counts, err)
	}
	if _, err := env.limits.Take(context.Background(), runId); !errors.Is(err, ErrSafetyLimit) {
		t.Errorf("a take after a restart: %v", err)
	}
	other := createTestRun(t, env.runs)
	if counts, err := env.limits.Take(context.Background(), other); err != nil || counts.RunCount != 1 || counts.DayCount != 3 {
		t.Errorf("another run's take: %+v, %v", counts, err)
	}
	if count, err := env.runs.AutoApprovalCount(runId); err != nil || count != 2 {
		t.Errorf("the run file's count %d, %v", count, err)
	}
	// a run with no file takes nothing
	if _, err := env.limits.Take(context.Background(), NewId()); err == nil {
		t.Error("a run with no file took one")
	}
}

// MinuteAutoMaxCount a minute across the device's runs, on the clock: refused within the minute of the oldest, taken
// again once it passes, and a restart reads the minute's times again.
func TestSafetyLimitsMinuteWindow(t *testing.T) {
	env := newTestSafetyLimits(t, testSafetyLimitsSettings(100, 3, 100))
	runIds := []Id{createTestRun(t, env.runs), createTestRun(t, env.runs), createTestRun(t, env.runs), createTestRun(t, env.runs)}
	for i := range 3 {
		if _, err := env.limits.Take(context.Background(), runIds[i]); err != nil {
			t.Fatal(err)
		}
		env.clock.advance(10 * time.Second)
	}
	if _, err := env.limits.Take(context.Background(), runIds[3]); !errors.Is(err, ErrSafetyLimit) {
		t.Fatalf("a fourth take in the minute: %v", err)
	}
	env.restart(t)
	// 30 s after the first: still within its minute
	if counts, err := env.limits.Check(runIds[3]); !errors.Is(err, ErrSafetyLimit) || counts.MinuteCount != 3 {
		t.Errorf("after a restart: %+v, %v", counts, err)
	}
	env.clock.advance(29 * time.Second)
	if _, err := env.limits.Take(context.Background(), runIds[3]); !errors.Is(err, ErrSafetyLimit) {
		t.Fatalf("a take a second before the first's minute ends: %v", err)
	}
	env.clock.advance(time.Second)
	if counts, err := env.limits.Take(context.Background(), runIds[3]); err != nil || counts.MinuteCount != 3 || counts.DayCount != 4 {
		t.Errorf("a take once the first's minute ended: %+v, %v", counts, err)
	}
}

// DayAutoMaxCount a UTC day: refused at the bound, a restart reads it again, and the next UTC day starts at none.
func TestSafetyLimitsUtcDayRollover(t *testing.T) {
	env := newTestSafetyLimits(t, testSafetyLimitsSettings(100, 100, 2))
	runId := createTestRun(t, env.runs)
	for range 2 {
		if _, err := env.limits.Take(context.Background(), runId); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := env.limits.Take(context.Background(), runId); !errors.Is(err, ErrSafetyLimit) {
		t.Fatalf("past the day's bound: %v", err)
	}
	env.restart(t)
	now := env.clock.Now().UTC()
	untilMidnight := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC).Sub(now)
	env.clock.advance(untilMidnight - time.Second)
	if _, err := env.limits.Take(context.Background(), runId); !errors.Is(err, ErrSafetyLimit) {
		t.Fatalf("a second before midnight UTC: %v", err)
	}
	env.clock.advance(time.Second)
	if counts, err := env.limits.Take(context.Background(), runId); err != nil || counts.DayCount != 1 || counts.RunCount != 3 {
		t.Errorf("the next UTC day: %+v, %v", counts, err)
	}
}

// One ask or one decline flags the run for good, across a restart; a fork created flagged starts flagged, one created
// without does not; a run whose file does not read reads flagged.
func TestSafetyLimitsRunFlagged(t *testing.T) {
	env := newTestSafetyLimits(t, DefaultSafetySettings())
	asked, declined := createTestRun(t, env.runs), createTestRun(t, env.runs)
	for _, runId := range []Id{asked, declined} {
		if flagged, err := env.limits.Flagged(runId); err != nil || flagged {
			t.Fatalf("a fresh run flagged %v, %v", flagged, err)
		}
		if err := env.limits.Flag(context.Background(), runId); err != nil {
			t.Fatal(err)
		}
	}
	env.restart(t)
	for _, runId := range []Id{asked, declined} {
		if flagged, err := env.limits.Flagged(runId); err != nil || !flagged {
			t.Errorf("after a restart flagged %v, %v", flagged, err)
		}
	}
	// the flag survives the run's other rewrites
	if err := env.runs.Taint(context.Background(), asked, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if run, err := env.runs.Get(asked); err != nil || !run.AutoFlagged || !run.Tainted {
		t.Errorf("after a taint the file reads %+v, %v", run, err)
	}
	fork := NewId()
	if err := env.runs.Create(context.Background(), &RunFile{RunId: fork, Harness: HarnessRunHarnessName, AutoFlagged: true}); err != nil {
		t.Fatal(err)
	}
	if flagged, err := env.limits.Flagged(fork); err != nil || !flagged {
		t.Errorf("a fork created flagged: %v, %v", flagged, err)
	}
	if flagged, err := env.limits.Flagged(NewId()); err == nil || !flagged {
		t.Errorf("a run with no file: %v, %v", flagged, err)
	}
	if err := env.limits.Flag(context.Background(), NewId()); !errors.Is(err, ErrRunUnknown) {
		t.Errorf("flagging a run with no file: %v", err)
	}
}

// Today's count, which the approvals settings show, is the device's UTC day's, across a restart and back to 0 at the
// next UTC day.
func TestSafetyLimitsTodayCount(t *testing.T) {
	env := newTestSafetyLimits(t, testSafetyLimitsSettings(100, 100, 100))
	if count, err := env.limits.TodayCount(); err != nil || count != 0 {
		t.Fatalf("before any: %d, %v", count, err)
	}
	runId := createTestRun(t, env.runs)
	for range 2 {
		if _, err := env.limits.Take(context.Background(), runId); err != nil {
			t.Fatal(err)
		}
	}
	env.restart(t)
	if count, err := env.limits.TodayCount(); err != nil || count != 2 {
		t.Fatalf("after two and a restart: %d, %v", count, err)
	}
	now := env.clock.Now().UTC()
	env.clock.advance(time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC).Sub(now))
	if count, err := env.limits.TodayCount(); err != nil || count != 0 {
		t.Fatalf("the next UTC day: %d, %v", count, err)
	}
}
