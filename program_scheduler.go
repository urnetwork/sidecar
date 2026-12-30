//go:build !ios_extension && !sidecar_http

// Local scheduled run timing and durable claims (§29.10 and QD-1977).
// The signed schedule history supplies both the activation time and the
// last considered due time. A restart never reanchors an interval.
package sidecar

import (
	"bytes"
	"errors"
	"time"
)

// Outcome values in the existing kind 59 last_outcome field. A claimed
// run stays active until its terminal record, which the runner's next look
// writes for a run that ended with its process (program_schedule_settle.go).
const (
	ProgramScheduleRunning   = "running"
	ProgramScheduleCompleted = "completed"
	ProgramScheduleStopped   = "stopped"
	// Stopped by the personal plan its model runs on: the plan at its limit, or its login or model gone (§30.11, §46.13).
	ProgramScheduleStoppedPlanLimit = "stopped_plan_limit"
	ProgramScheduleStoppedPlanEnded = "stopped_plan_ended"
	// The run ended with its process and is not repeated. No failure of the program's.
	ProgramScheduleInterrupted   = "interrupted"
	ProgramSchedulePausedTimeout = "paused_timeout"
	ProgramScheduleSkippedLate   = "skipped_late"
	ProgramScheduleSkippedBusy   = "skipped_running"
	ProgramScheduleSkippedLimit  = "skipped_daily_limit"
)

// The outcomes of a run that ended short of its own end.
func programScheduleCutShort(outcome string) bool {
	switch outcome {
	case ProgramScheduleStopped, ProgramScheduleStoppedPlanLimit, ProgramScheduleStoppedPlanEnded, ProgramScheduleInterrupted, ProgramSchedulePausedTimeout:
		return true
	}
	return false
}

// The outcome of a run that ended with err, which the person reads long after the runner's notice of it is gone.
func programScheduleOutcome(err error) string {
	switch {
	case err == nil:
		return ProgramScheduleCompleted
	case errors.Is(err, ErrProgramSchedulePausedTimeout):
		return ProgramSchedulePausedTimeout
	case errors.Is(err, ErrScheduledPlanLimit):
		return ProgramScheduleStoppedPlanLimit
	case errors.Is(err, ErrScheduledPlanEnded):
		return ProgramScheduleStoppedPlanEnded
	}
	return ProgramScheduleStopped
}

// The next timer, the latest occurrence eligible for consideration and
// whether earlier occurrences were skipped on this wake. Zero means absent.
type programScheduleTimes struct {
	due    time.Time
	next   time.Time
	missed bool
}

// Get the latest due occurrence without replaying every interval since
// activation. Calendar schedules keep the parser's DST gap and fold rules.
func (self *ProgramTrigger) occurrences(activated, last, now time.Time) programScheduleTimes {
	lower := activated
	if last.After(lower) {
		lower = last
	}
	if self.interval > 0 {
		interval := self.interval.Milliseconds()
		first := lower.UnixMilli() - ((lower.UnixMilli() - activated.UnixMilli()) % interval) + interval
		if first > now.UnixMilli() {
			return programScheduleTimes{next: time.UnixMilli(first)}
		}
		latest := now.UnixMilli() - (now.UnixMilli()-first)%interval
		return programScheduleTimes{due: time.UnixMilli(latest), next: time.UnixMilli(latest + interval), missed: first < latest}
	}
	first, ok := self.Next(lower)
	if !ok {
		return programScheduleTimes{}
	}
	if first.After(now) {
		return programScheduleTimes{next: first}
	}
	if self.date != nil {
		return programScheduleTimes{due: first}
	}
	// A recurring calendar schedule fires at least weekly. Include the
	// preceding week for a skipped local date on a zone transition.
	after := now.In(self.location).AddDate(0, 0, -14)
	if lower.After(after) {
		after = lower
	}
	times := programScheduleTimes{due: first}
	for {
		occurrence, ok := self.Next(after)
		if !ok {
			break
		}
		if occurrence.After(now) {
			times.next = occurrence
			break
		}
		times.due = occurrence
		after = occurrence
	}
	times.missed = times.due.After(first)
	return times
}

// A complete, single-line history, inspected before consuming any work.
// Activation stays at the first record of this approval even if the
// member narrowed the scope or the runner committed a later outcome.
type programScheduleHistory struct {
	heads   map[Id]*programScheduleVersion
	entries map[Id]*programScheduleVersion
	// what the runners wrote after versions that others overtook, in no line
	overtaken []*programScheduleVersion
}

// Keep the activation's signed timestamp, including for a journal entry
// which has not finished pushing to the store.
func (self *programScheduleCatalog) history() (*programScheduleHistory, error) {
	if !self.complete {
		return nil, ErrProgramStandingHistoryUnproved
	}
	heads, err := self.heads()
	if err != nil {
		return nil, err
	}
	history := &programScheduleHistory{heads: heads, entries: map[Id]*programScheduleVersion{}}
	// a version that can only stop its schedule is evidence of nothing
	line, _, overtaken := self.lines()
	for _, v := range line {
		if v.writtenMillis <= 0 || v.body.GetLastTimeMillis() < 0 {
			return nil, ErrProgramStandingHistoryUnproved
		}
		history.entries[v.entryId] = v
	}
	for _, v := range line {
		previous := history.entries[recordIdOf(v.body.GetReplaces())]
		if previous != nil && v.body.GetLastTimeMillis() < previous.body.GetLastTimeMillis() {
			return nil, ErrProgramStandingHistoryUnproved
		}
	}
	for _, v := range overtaken {
		if at := v.body.GetLastTimeMillis(); 0 < v.writtenMillis && at <= v.writtenMillis && recordIdOf(v.body.GetRunnerSidecarId()) == v.writer {
			history.overtaken = append(history.overtaken, v)
		}
	}
	return history, nil
}

// The time up to which head's schedule has had its runs. One that another change overtook had its run too.
func (self *programScheduleHistory) lastTime(head *programScheduleVersion) time.Time {
	last := head.body.GetLastTimeMillis()
	for _, v := range self.overtaken {
		if bytes.Equal(v.body.GetScheduleId(), head.body.GetScheduleId()) {
			last = max(last, v.body.GetLastTimeMillis())
		}
	}
	return time.UnixMilli(last)
}

// Check the exact approval lineage. A changed trigger or runner requires
// another approved activation, never an outcome or a narrowing.
func (self *programScheduleHistory) activation(head *programScheduleVersion) (*programScheduleVersion, error) {
	version := head
	for {
		previous := self.entries[recordIdOf(version.body.GetReplaces())]
		if previous == nil || !bytes.Equal(previous.body.GetApprovalId(), head.body.GetApprovalId()) {
			return version, nil
		}
		if previous.body.GetTrigger() != head.body.GetTrigger() || previous.body.GetZone() != head.body.GetZone() ||
			!bytes.Equal(previous.body.GetRunnerSidecarId(), head.body.GetRunnerSidecarId()) ||
			!bytes.Equal(previous.body.GetManifestSha256(), head.body.GetManifestSha256()) {
			return nil, ErrProgramStandingHistoryUnproved
		}
		version = previous
	}
}

// Account for the program across all of this member's schedules, and
// keep the UTC date independent of the display or trigger time zone.
func (self *programScheduleHistory) permitted(program Id, now time.Time, dailyLimit int, ended func(*programScheduleVersion) bool) (string, error) {
	count, busy, err := self.usage(program, now, ended)
	if err != nil {
		return "", err
	}
	if busy {
		return ProgramScheduleSkippedBusy, nil
	}
	if count >= dailyLimit {
		return ProgramScheduleSkippedLimit, nil
	}
	return ProgramScheduleRunning, nil
}

// Count each unique claim at its signed start time, across all schedules
// for one program. A skip while a run is busy leaves that run active. A
// schedule that is off, or that has another runner now, refuses each further
// step of an earlier run, whose claim then holds back no later one. A claim
// that ended says so of its run counts as a start, and keeps nothing busy.
// Nil says it of none.
func (self *programScheduleHistory) usage(program Id, now time.Time, ended func(*programScheduleVersion) bool) (int, bool, error) {
	counts := map[Id]bool{}
	active := false
	day := now.UTC()
	for _, head := range self.heads {
		if recordIdOf(head.body.GetProgramId()) != program {
			continue
		}
		finished := map[Id]bool{}
		on := head.body.GetState() == programScheduleStateActive
		for v := head; v != nil; v = self.entries[recordIdOf(v.body.GetReplaces())] {
			id := recordIdOf(v.body.GetLastRunId())
			switch v.body.GetLastOutcome() {
			case ProgramScheduleCompleted, ProgramScheduleStopped, ProgramScheduleStoppedPlanLimit, ProgramScheduleStoppedPlanEnded, ProgramScheduleInterrupted, ProgramSchedulePausedTimeout:
				if id == (Id{}) {
					return 0, false, ErrProgramStandingHistoryUnproved
				}
				finished[id] = true
			case ProgramScheduleRunning:
				if id == (Id{}) {
					return 0, false, ErrProgramStandingHistoryUnproved
				}
				previous := self.entries[recordIdOf(v.body.GetReplaces())]
				claimed := previous == nil || !bytes.Equal(previous.body.GetLastRunId(), v.body.GetLastRunId())
				active = active || on && claimed && !finished[id] && bytes.Equal(v.body.GetRunnerSidecarId(), head.body.GetRunnerSidecarId()) &&
					(ended == nil || !ended(v))
				written := time.UnixMilli(v.writtenMillis).UTC()
				// Walk newest to oldest. A later approval may have copied the
				// running row, so the earliest claim determines its UTC day.
				counts[id] = day.Year() == written.Year() && day.YearDay() == written.YearDay()
			}
		}
	}
	for _, v := range self.overtaken {
		id := recordIdOf(v.body.GetLastRunId())
		if _, held := counts[id]; !held && recordIdOf(v.body.GetProgramId()) == program && v.body.GetLastOutcome() == ProgramScheduleRunning {
			written := time.UnixMilli(v.writtenMillis).UTC()
			counts[id] = day.Year() == written.Year() && day.YearDay() == written.YearDay()
		}
	}
	count := 0
	for _, today := range counts {
		if today {
			count++
		}
	}
	return count, active, nil
}
