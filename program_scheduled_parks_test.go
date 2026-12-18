//go:build !ios_extension && !sidecar_http

// Scheduled approvals share their first park across the agent tree.
package sidecar

import (
	"errors"
	"testing"
	"time"
)

// The first parked action is a child's, and its own approval expires
// early. The parent's longer-lived action still shares the original limit.
func TestScheduledPauseStopsAtLimit(t *testing.T) {
	start, origin, clock := testScheduledExecution(t)
	if err := origin.begin(start, DefaultProgramSettings()); err != nil {
		t.Fatal(err)
	}
	parent := &HarnessRun{schedule: origin, runId: start.RunId}
	child := &HarnessRun{schedule: origin, runId: NewId()}
	if err := parent.ParkUnderFor("K-86", origin.pauseLimit); err != nil {
		t.Fatal(err)
	}
	if err := child.inheritScheduledParks(parent); err != nil {
		t.Fatal(err)
	}
	foreign := &HarnessRun{schedule: testScheduledOrigin().origin()}
	if err := foreign.inheritScheduledParks(parent); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatal(err)
	}
	clock.Advance(time.Minute)
	first := clock.Now()
	if err := origin.enter(); err != nil {
		t.Fatal(err)
	}
	if err := origin.enter(); err != nil {
		t.Fatal(err)
	}
	short := &HarnessParkedCall{Row: "K-86", RunId: child.Id(), Outcome: HarnessParkedExpired,
		Expires: child.parkPolicy.Load().expiresAt(first, first.Add(time.Minute))}
	clock.Advance(time.Minute)
	if !short.Expires.Equal(clock.Now()) || child.scheduledPauseExpired(short, clock.Now()) {
		t.Fatal("an earlier request used the full pause limit")
	}
	origin.leave(nil)
	long := &HarnessParkedCall{Row: "K-86", RunId: parent.Id(), Outcome: HarnessParkedExpired,
		Expires: parent.parkPolicy.Load().expiresAt(clock.Now(), clock.Now().Add(2*time.Hour))}
	if !long.Expires.Equal(first.Add(origin.pauseLimit)) || parent.scheduledPauseExpired(long, clock.Now()) {
		t.Fatal("a later call moved or exhausted the shared deadline")
	}
	clock.Advance(origin.pauseLimit - time.Minute)
	long.Outcome = HarnessParkedChanged
	if parent.scheduledPauseExpired(long, clock.Now()) {
		t.Fatal("a changed target ended the occurrence")
	}
	long.Outcome = HarnessParkedExpired
	if !parent.scheduledPauseExpired(long, clock.Now()) {
		t.Fatal("the pause limit did not take effect")
	}
	origin.leave(nil)
	if err := origin.wait(t.Context()); !errors.Is(err, ErrProgramSchedulePausedTimeout) {
		t.Fatal(err)
	}
}
