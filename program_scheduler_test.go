//go:build !ios_extension && !sidecar_http

// Apply the daily run limit and preserve the configured calendar zone.
package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Count actual starts across two schedules in one UTC day. A copied
// running outcome or a later completion never charges a second start.
func TestRunnerRefuses25thRunInADay(t *testing.T) {
	day := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	program := NewId()
	catalog := &programScheduleCatalog{complete: true}
	for range 2 {
		schedule := NewId()
		var previous []byte
		for i := range 12 {
			run := NewId()
			for _, outcome := range []string{ProgramScheduleRunning, ProgramScheduleRunning, ProgramScheduleCompleted} {
				entry := NewId()
				instant := day.Add(time.Duration(i) * time.Hour).UnixMilli()
				catalog.versions = append(catalog.versions, &programScheduleVersion{
					entryId: entry, writtenMillis: instant,
					body: &protocol.ProgramScheduleBody{
						ScheduleId: schedule.Bytes(), ProgramId: program.Bytes(), State: programScheduleStateActive, Replaces: previous,
						LastRunId: run.Bytes(), LastOutcome: outcome, LastTimeMillis: instant,
					},
				})
				previous = entry.Bytes()
			}
		}
	}
	history, err := catalog.history()
	if err != nil {
		t.Fatal(err)
	}
	limit := DefaultProgramSettings().ScheduleRunDayMaxCount
	if got, err := history.permitted(program, day.Add(23*time.Hour).In(time.FixedZone("east", 8*60*60)), limit, nil); err != nil || got != ProgramScheduleSkippedLimit {
		t.Fatal(got, err)
	}
	if got, err := history.permitted(program, day.Add(24*time.Hour), limit, nil); err != nil || got != ProgramScheduleRunning {
		t.Fatal(got, err)
	}
	if got, err := history.permitted(NewId(), day, limit, nil); err != nil || got != ProgramScheduleRunning {
		t.Fatal(got, err)
	}
}

// Calendar triggers run once through a fold and keep the first valid time
// following a spring gap. A one-time activation cannot replay.
func TestSchedulerCalendarKeepsZone(t *testing.T) {
	for _, test := range []struct {
		trigger        string
		after, timeDue time.Time
	}{
		{trigger: "daily 02:30", after: time.Date(2026, 3, 8, 0, 0, 0, 0, time.UTC), timeDue: time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC)},
		{trigger: "daily 01:30", after: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), timeDue: time.Date(2026, 11, 1, 5, 30, 0, 0, time.UTC)},
		{trigger: "once 2026-11-01 01:30", after: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), timeDue: time.Date(2026, 11, 1, 5, 30, 0, 0, time.UTC)},
	} {
		trigger, err := ParseProgramTrigger(test.trigger, "America/New_York", nil)
		if err != nil {
			t.Fatal(err)
		}
		now := test.timeDue.Add(time.Hour)
		result := trigger.occurrences(test.after, time.Time{}, now)
		if !result.due.Equal(test.timeDue) || !trigger.occurrences(test.after, result.due, now).due.IsZero() {
			t.Fatal(test.trigger, result)
		}
	}
}
