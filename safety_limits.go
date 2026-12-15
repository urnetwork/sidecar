//go:build !ios_extension && !sidecar_http

// §27.8's limits (DESIGN-COMPUTE §27.8; SAFE-M13-06, Q-SAFE-8 option (b), QD-1349): at most RunAutoMaxCount automatic
// approvals a run, MinuteAutoMaxCount a minute and DayAutoMaxCount a UTC day on a device, past which the verdict asks,
// reason limit; and once the classifier asks in a run, or the person declines one of its actions, every later
// taint-driven approval in that run and its continuations and forks goes to the person, run_flagged.
//
//   - The run's count and flag sit in its run file beside its taint (RunStore.TakeAutoApproval, RunStore.FlagAuto),
//     the device's minute and day in its sealed state, <network>/safety/limits, each fsynced before a take answers, so
//     a restart resets neither.
//   - The minute is the device's, across its runs (question compute-plan-safe-minute-limit, QD-1372): the times of the
//     approvals in the last minute are kept, and a take is refused while MinuteAutoMaxCount of them are within a minute
//     of now. The day is the UTC date of the device's clock.
//   - A device here is this Sidecar, one member's device in one network, whose sealed state is its network's.
//   - A published flag takes priority over an exhausted limit. Take checks the flag before updating the device's
//     counts, then checks again with the run's file under its lock. The device is written first, so a late flag or
//     failed run write can count more, never less. One take at a time on a device.
//   - A state that does not read is no limit's room: every take is refused until it reads again.
//
// No server counts: the limits are the device's, and none of it leaves the device (§27.8).
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// Past one of §27.8's limits: the verdict asks, reason limit.
var ErrSafetyLimit = errors.New("automatic approval limit reached")

// The device's state's directory, file class and file, in the network's sealed store; format values of its own state.
const (
	safetyLimitsDirectoryName = "safety"
	safetyLimitsClass         = "safety"
	safetyLimitsFileName      = "limits"
)

// The UTC date a day's count is kept under.
const safetyLimitsDayLayout = "2006-01-02"

// The device's counts as its sealed state keeps them.
type safetyLimitsState struct {
	// The UTC date DayCount counts.
	Day      string `json:"day"`
	DayCount int    `json:"day_count"`
	// The approvals within the last minute, Unix milliseconds, oldest first.
	MinuteMillis []int64 `json:"minute_millis"`
}

// A run's and its device's counts.
type SafetyLimitCounts struct {
	RunCount    int
	MinuteCount int
	DayCount    int
}

// What NewSafetyLimits builds on.
type SafetyLimitsArgs struct {
	// The run store whose files keep each run's count and flag.
	Runs func() (*RunStore, error)
	// The network's sealed store, whose safety directory keeps the device's counts (Sidecar.LocalStore).
	Store func() (SidecarStore, error)
	// Nil for the defaults.
	Settings *SafetySettings
	// Nil for real time.
	Clock Clock
}

// §27.8's limits on a device (see the file comment).
type SafetyLimits struct {
	runs     func() (*RunStore, error)
	store    func() (SidecarStore, error)
	settings *SafetySettings
	clock    Clock

	// one take at a time
	takeLock sync.Mutex
}

// The limits over args.
func NewSafetyLimits(args *SafetyLimitsArgs) (*SafetyLimits, error) {
	if args == nil || args.Runs == nil || args.Store == nil {
		return nil, errors.New("safety limits with no run store or state")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSafetySettings()
	}
	return &SafetyLimits{runs: args.Runs, store: args.Store, settings: settings, clock: clockOrReal(args.Clock)}, nil
}

// The device's state directory.
func (self *SafetyLimits) stateStore() (SidecarStore, error) {
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	return store.Directory(safetyLimitsDirectoryName, safetyLimitsClass)
}

// The device's counts as stored, a missing file none.
func (self *SafetyLimits) readState() (*safetyLimitsState, error) {
	store, err := self.stateStore()
	if err != nil {
		return nil, err
	}
	reader, err := store.Open(safetyLimitsFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return &safetyLimitsState{MinuteMillis: []int64{}}, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	// sealed and written only here, a day, two counts and at most a minute's times
	encoded, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	state := &safetyLimitsState{}
	if err := json.Unmarshal(encoded, state); err != nil || state.DayCount < 0 {
		return nil, fmt.Errorf("%w: the safety limits' state does not decode", ErrSidecarStoreFailed)
	}
	return state, nil
}

// Writes the device's counts, durable when this returns.
func (self *SafetyLimits) writeState(state *safetyLimitsState) error {
	store, err := self.stateStore()
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		return err
	}
	writer, err := store.Create(safetyLimitsFileName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(encoded); err != nil {
		return err
	}
	return writer.Commit()
}

// state's counts at now: the day's under today's date, and the minute's within a minute of now, those older dropped.
func (self *SafetyLimits) countsAt(state *safetyLimitsState, now time.Time) (day string, dayCount int, minute []int64) {
	day = now.UTC().Format(safetyLimitsDayLayout)
	if state.Day == day {
		dayCount = state.DayCount
	}
	minute = []int64{}
	for _, millis := range state.MinuteMillis {
		if now.Sub(time.UnixMilli(millis)) < time.Minute {
			minute = append(minute, millis)
		}
	}
	return day, dayCount, minute
}

// The run's and the device's counts now; ErrSafetyLimit, with them, where a limit stands at them. An error that is no
// limit's where the counts do not read, which a decision takes as no room.
func (self *SafetyLimits) Check(runId Id) (*SafetyLimitCounts, error) {
	runs, err := self.runs()
	if err != nil {
		return nil, err
	}
	runCount, err := runs.AutoApprovalCount(runId)
	if err != nil {
		return nil, err
	}
	state, err := self.readState()
	if err != nil {
		return nil, err
	}
	_, dayCount, minute := self.countsAt(state, self.clock.Now())
	counts := &SafetyLimitCounts{RunCount: runCount, MinuteCount: len(minute), DayCount: dayCount}
	return counts, self.limitOf(counts)
}

// This device's automatic approvals in the current UTC day, the count §27.8's day limit holds: what the person's
// approvals settings show as today's (§27.10).
func (self *SafetyLimits) TodayCount() (int, error) {
	state, err := self.readState()
	if err != nil {
		return 0, err
	}
	_, dayCount, _ := self.countsAt(state, self.clock.Now())
	return dayCount, nil
}

// A published stop takes priority when the counts leave no room. A caller with room still has to check the
// flag before counting an approval.
func (self *SafetyLimits) checkAdmission(runId Id) (*SafetyLimitCounts, error) {
	counts, err := self.Check(runId)
	if errors.Is(err, ErrSafetyLimit) {
		if flagged, flagErr := self.Flagged(runId); flagErr == nil && flagged {
			return counts, errRunAutoFlagged
		}
	}
	return counts, err
}

// ErrSafetyLimit, saying which, where counts leave no room for one more.
func (self *SafetyLimits) limitOf(counts *SafetyLimitCounts) error {
	switch {
	case self.settings.RunAutoMaxCount <= counts.RunCount:
		return fmt.Errorf("%w: %d in the run", ErrSafetyLimit, counts.RunCount)
	case self.settings.MinuteAutoMaxCount <= counts.MinuteCount:
		return fmt.Errorf("%w: %d in a minute", ErrSafetyLimit, counts.MinuteCount)
	case self.settings.DayAutoMaxCount <= counts.DayCount:
		return fmt.Errorf("%w: %d today", ErrSafetyLimit, counts.DayCount)
	}
	return nil
}

// Counts one automatic approval of runId if every limit leaves room and the run is not flagged. Counts are
// durable before a successful answer. ErrSafetyLimit where a limit leaves no room.
func (self *SafetyLimits) Take(ctx context.Context, runId Id) (*SafetyLimitCounts, error) {
	self.takeLock.Lock()
	defer self.takeLock.Unlock()
	counts, err := self.checkAdmission(runId)
	if err != nil {
		return counts, err
	}
	runs, err := self.runs()
	if err != nil {
		return nil, err
	}
	state, err := self.readState()
	if err != nil {
		return nil, err
	}
	now := self.clock.Now()
	day, dayCount, minute := self.countsAt(state, now)
	key := runId.String()
	testHookBarrier("safety.limits.take.before", key)
	defer testHookBarrier("safety.limits.take.after", key)
	if flagged, err := runs.AutoFlagged(runId); err != nil {
		return nil, err
	} else if flagged {
		return counts, errRunAutoFlagged
	}
	taken := &safetyLimitsState{Day: day, DayCount: dayCount + 1, MinuteMillis: append(minute, now.UnixMilli())}
	if err := self.writeState(taken); err != nil {
		return nil, err
	}
	runCount, err := runs.TakeAutoApproval(ctx, runId, self.settings.RunAutoMaxCount)
	if errors.Is(err, ErrRunAutoLimit) {
		return nil, fmt.Errorf("%w: %d in the run", ErrSafetyLimit, runCount)
	}
	if err != nil {
		return nil, err
	}
	return &SafetyLimitCounts{RunCount: runCount, MinuteCount: len(taken.MinuteMillis), DayCount: taken.DayCount}, nil
}

// Ends automatic approvals in runId for good, write-ahead: what an ask in the run, or the person's decline of one of
// its actions, calls (run_flagged).
func (self *SafetyLimits) Flag(ctx context.Context, runId Id) error {
	runs, err := self.runs()
	if err != nil {
		return err
	}
	return runs.FlagAuto(ctx, runId)
}

// Whether runId is flagged: true, with the error, where the run store or the run's file does not read.
func (self *SafetyLimits) Flagged(runId Id) (bool, error) {
	runs, err := self.runs()
	if err != nil {
		return true, err
	}
	return runs.AutoFlagged(runId)
}
