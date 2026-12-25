//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// The log of how long runs, reviews and steps took (harness_duration_log.go).

import (
	"fmt"
	"testing"
	"time"
)

// DUE-15. A device that restarts keeps the runs, reviews and steps it has
// measured, each counted once.
func TestHarnessDurationLogSurvivesRestart(t *testing.T) {
	backend, _ := newTestOsBackend(t)
	instance, _, _ := newTestRunStoreOn(t, backend)
	runs := &harnessStoreOpenRuns{store: func() (SidecarStore, error) {
		return instance.Store(&testNetworkId).Directory(harnessComponentName, harnessComponentName)
	}}
	settings := DefaultHarnessSettings().Deadline
	start := func() *harnessDurationHistory {
		return &harnessDurationHistory{log: newHarnessDurationLog(runs, settings.HistoryByteCount, NewNoopLogger())}
	}
	base := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	key := harnessDurationKey{Model: "synthetic", Host: "local", Kind: "write"}
	step := func(i int) (string, harnessDurationSample) {
		at := base.Add(time.Duration(i) * time.Hour)
		return fmt.Sprintf("entry-%d", i), harnessDurationSample{Key: key, Step: "write", Estimate: 10, Start: at, End: at.Add(15 * time.Minute)}
	}
	history := start()
	for i := range 19 {
		id, sample := step(i)
		history.add(id, sample, settings.HistoryCount)
		history.addRun(160, settings.HistoryCount)
		history.addReview(3*time.Minute, settings.HistoryCount)
	}

	history = start()
	// a run that reopens replays the steps its record holds
	for i := range 19 {
		id, sample := step(i)
		history.add(id, sample, settings.HistoryCount)
	}
	if review, reserve := history.allowances(settings, 100*time.Minute); review != 10*time.Minute || reserve != 40 {
		t.Fatalf("19 runs hold back %s and %d%%", review, reserve)
	}
	if percent := history.correction(key, settings.HistoryCount, 120); percent != 120 {
		t.Fatalf("19 steps correct by %d%%", percent)
	}
	id, sample := step(19)
	history.add(id, sample, settings.HistoryCount)
	history.addRun(160, settings.HistoryCount)
	history.addReview(3*time.Minute, settings.HistoryCount)

	history = start()
	if review, reserve := history.allowances(settings, 100*time.Minute); review != 3*time.Minute || reserve != 38 {
		t.Fatalf("20 runs hold back %s and %d%%", review, reserve)
	}
	if percent := history.correction(key, settings.HistoryCount, 120); percent != 150 {
		t.Fatalf("20 steps correct by %d%%", percent)
	}
	// runs that keep to their estimates still leave a quarter of the time
	for range 20 {
		history.addRun(100, settings.HistoryCount)
	}
	if _, reserve := start().allowances(settings, 100*time.Minute); reserve != 25 {
		t.Fatalf("runs on time hold back %d%%", reserve)
	}
}

// A log over its size lets go of the kinds of step unused for longest.
func TestHarnessDurationLogSize(t *testing.T) {
	backend, _ := newTestOsBackend(t)
	instance, _, _ := newTestRunStoreOn(t, backend)
	runs := &harnessStoreOpenRuns{store: func() (SidecarStore, error) {
		return instance.Store(&testNetworkId).Directory(harnessComponentName, harnessComponentName)
	}}
	start := func() *harnessDurationHistory {
		return &harnessDurationHistory{log: newHarnessDurationLog(runs, 400, NewNoopLogger())}
	}
	base := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	key := func(i int) harnessDurationKey {
		return harnessDurationKey{Model: fmt.Sprintf("synthetic-%d", i), Host: "local", Kind: "write"}
	}
	history := start()
	for i := range 8 {
		at := base.Add(time.Duration(i) * time.Hour)
		history.add(fmt.Sprint(i), harnessDurationSample{Key: key(i), Step: "write", Estimate: 10, Start: at, End: at.Add(15 * time.Minute)}, 1)
	}
	history = start()
	if oldest, newest := history.correction(key(0), 1, 120), history.correction(key(7), 1, 120); oldest != 120 || newest != 150 {
		t.Fatalf("the oldest kind corrects by %d%% and the newest by %d%%", oldest, newest)
	}
}
