// The daily check (DESIGN-COMPUTE §45.10, §45.11; D-UPD-11, D-UPD-12; UPD-8, UPD-9): each person's daemons check once a
// day, at a random minute, and never install anything.
//
//	daily     every daemon of the person's steps the schedule (daemon_update.go); the one that takes the person's update
//	          lock, update.lock beside their update state in $XDG_STATE_HOME/ur, reads the state and checks when the
//	          drawn time has come, and the others read its result, so one check runs for all their instances; a check
//	          that passes draws the next at a random minute of the next period (CheckPeriod, a day)
//	first     a person who never checked, whose last check is more than StaleCheckAfter old, or whose schedule was kept
//	          under a clock that ran ahead and has been set right since, checks at a minute drawn within
//	          StaleCheckWithin, an hour; `--daily on` draws within the period
//	retry     a failed check is tried again after each of CheckRetryDelays, 1 h and 3 h, then at the next period's
//	          drawn minute
//	clock     the state keeps its times by the computer's clock, which every daemon and every ur of the person's reads
//	          alike; a daemon's own schedule runs on from its start by the monotonic clock (§45.7), so it is as far off
//	          as the computer's clock was then. Each time is put on the schedule once, as the daemon first reads it, so
//	          two daemons agree on it whatever the clock showed as each started, and a clock set right since moves none
//	off       `ur update --daily off` keeps "daily": "off" in the person's state; /etc/ur/update.json's
//	          {"daily": "off"}, an administrator's, stops everyone's checks and wins, and `--daily on` is refused while
//	          it does, naming it; a file there that cannot be read as on or off is read as off. `ur update` itself still
//	          checks when a person runs it
//	restart   `ur update --restart now` keeps its time in the state, and each daemon of the person's started before it
//	          restarts at once (daemon_update.go)
//
// A check is cmd_update_check.go's: one GET of the statement, ur-release.json, with the sums and their signatures where a release needs
// verifying, User-Agent ur and nothing else, over the computer's own routes and HTTPS_PROXY. The lock is held from
// reading the state to writing it, by the daily check and by `ur update` alike, so no two checks can lower the floor
// between them.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// The lock file's name beside the person's update state.
const urUpdateLockName = "update.lock"

// The daily setting's two values, in `--daily` and in the state and /etc/ur/update.json's "daily".
const (
	urUpdateDailyOn  = "on"
	urUpdateDailyOff = "off"
)

// Takes the person's update lock, or with wait not set, answers false at once while another holds it. With wait, it
// says on stderr that it waits for the check holding it. The release function lets the lock go.
func (self *urUpdater) lockState(wait bool) (func(), bool, error) {
	directory, err := self.host.stateDirectory(self.cli)
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, false, err
	}
	file, err := os.OpenFile(filepath.Join(directory, urUpdateLockName), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, false, err
	}
	locked, err := urUpdateLockFile(file, false)
	if err == nil && !locked && wait {
		fmt.Fprintf(self.cli.stderr, "Another update check of yours is running; ur waits for it to end.\n")
		locked, err = urUpdateLockFile(file, true)
	}
	if err != nil || !locked {
		file.Close()
		if err != nil {
			return nil, false, fmt.Errorf("the update lock in %s cannot be taken: %w", directory, err)
		}
		return nil, false, nil
	}
	return func() { file.Close() }, true, nil
}

// Changes the person's update state under the lock, waiting for it: change edits the state read, which is written
// whole after it.
func (self *urUpdater) changeState(change func(state *urUpdateState) error) error {
	unlock, _, err := self.lockState(true)
	if err != nil {
		return err
	}
	defer unlock()
	state, err := self.readState()
	if err != nil {
		return err
	}
	if err := change(state); err != nil {
		return err
	}
	if err := self.writeState(state); err != nil {
		return fmt.Errorf("the update state could not be kept: %w", err)
	}
	return nil
}

// The administrator's /etc/ur/update.json.
type urUpdateSystemConfig struct {
	Daily string `json:"daily"`
}

// Whether the administrator's file turns the daily checks off for everyone, and the line that names it. A file that is
// there but cannot be read, is past its cap, does not parse or names neither on nor off reads as off: the
// administrator meant something, and checking anyway would be the wrong guess.
func (self *urUpdater) systemDailyOff() (bool, string) {
	path := self.settings.SystemConfigPath
	if path == "" {
		return false, ""
	}
	data, err := urReleaseReadBounded(path, self.settings.SystemConfigByteCount)
	if errors.Is(err, os.ErrNotExist) {
		return false, ""
	}
	unreadable := fmt.Sprintf("%s, which an administrator writes, cannot be read as on or off, so ur reads it as off for everyone on this computer", path)
	if err != nil {
		return true, unreadable
	}
	config := &urUpdateSystemConfig{}
	if err := json.Unmarshal(data, config); err != nil {
		return true, unreadable
	}
	switch config.Daily {
	case urUpdateDailyOff:
		return true, fmt.Sprintf("%s, which an administrator writes, turns daily checks off for everyone on this computer", path)
	case urUpdateDailyOn:
		return false, ""
	}
	return true, unreadable
}

// Whether the daily checks are off for this person, and why: the administrator's file first, since it wins, then the
// person's own setting.
func (self *urUpdater) dailyOff(state *urUpdateState) (bool, string) {
	if off, why := self.systemDailyOff(); off {
		return true, why
	}
	if state.Daily == urUpdateDailyOff {
		return true, "you turned them off with ur update --daily off"
	}
	return false, ""
}

// `ur update --daily on|off` (§45.12): this person's daily checks, kept in their state.
func (self *urUpdater) setDaily(setting string) error {
	switch setting {
	case urUpdateDailyOff:
		if err := self.changeState(func(state *urUpdateState) error {
			state.Daily = urUpdateDailyOff
			state.NextCheckAt = time.Time{}
			state.FailedCount = 0
			return nil
		}); err != nil {
			return err
		}
		self.cli.printf("ur no longer checks for updates by itself. ur update still checks when you run it.\n")
		return nil
	case urUpdateDailyOn:
		if off, why := self.systemDailyOff(); off {
			return fmt.Errorf("refused: daily checks stay off: %s, and it wins", why)
		}
		if err := self.changeState(func(state *urUpdateState) error {
			state.Daily = ""
			// drawn again by the next daemon step, within the period, or within the hour where the last check is old
			state.NextCheckAt = time.Time{}
			state.FailedCount = 0
			return nil
		}); err != nil {
			return err
		}
		self.cli.printf("ur checks for updates once a day: the next check comes within the day.\n")
		return nil
	}
	return fmt.Errorf("--daily takes %s or %s", urUpdateDailyOn, urUpdateDailyOff)
}

// `ur update --restart now`: every daemon of the person's started before now restarts at once, whatever is open, at its
// next look at the state (WatchInterval). Only a Linux release's daemons watch for it.
func (self *urUpdater) requestRestart() error {
	if self.host.goos != "linux" || self.host.version == "" {
		self.cli.printf("ur restarts no daemon itself here: its unit or the next ur that needs one starts it again.\n")
		return nil
	}
	now := self.host.now()
	if err := self.changeState(func(state *urUpdateState) error {
		state.RestartAt = now
		return nil
	}); err != nil {
		return err
	}
	self.cli.printf("Each of your daemons restarts within %s, whatever is open.\n", urUpdateDistance(self.settings.WatchInterval))
	return nil
}

// A time drawn at random within window after from, to the minute: from itself where window is under a minute.
func (self *urUpdater) drawWithin(from time.Time, window time.Duration) time.Time {
	minuteCount := int64(window / time.Minute)
	if minuteCount <= 0 {
		return from
	}
	return from.Add(time.Duration(self.host.random(minuteCount)) * time.Minute)
}

// The next period's drawn minute after now: a random minute of the CheckPeriod after the one now is in.
func (self *urUpdater) nextPeriodCheck(now time.Time) time.Time {
	period := self.settings.CheckPeriod
	return self.drawWithin(now.Truncate(period).Add(period), period)
}

// What one step of the daily check did.
type urUpdateDailyStep struct {
	// When the schedule needs a step again: zero while the checks are off or another daemon holds the lock, when the
	// next look at the state (WatchInterval) is soon enough.
	next time.Time
	// A check ran, and its error.
	checked bool
	err     error
}

// One time of the person's update state as this daemon's schedule has it (the file header's clock row).
type urUpdateScheduleTime struct {
	// What the state holds, by the computer's clock, and the same time on the schedule. Both zero for none.
	kept time.Time
	at   time.Time
}

// Takes what the state holds now, put on the schedule where another daemon or a command changed it since: the schedule is
// at now as the computer's clock shows wall.
func (self *urUpdateScheduleTime) read(kept time.Time, now time.Time, wall time.Time) {
	if kept.Equal(self.kept) {
		return
	}
	self.kept, self.at = kept, kept
	if !kept.IsZero() {
		self.at = now.Add(kept.Sub(wall))
	}
}

// One step of the person's daily check, which each of their daemons runs at the time the last step answered and at
// each look at the state. Under the lock, taken at once or not at all, it draws the next check's time where none is
// drawn, or where the last check is old and the drawn time is past or beyond StaleCheckWithin; checks when that time
// has come; and keeps the schedule, in memory alone where the state cannot be written, as on a full disk: a check is not
// made again at every look for that. A step whose lock another daemon holds does nothing: that daemon checks for both.
func (self *urUpdater) dailyStep(ctx context.Context) *urUpdateDailyStep {
	now := self.host.now()
	return self.dailyStepAt(ctx, now, now)
}

// Uses the daemon's monotonic schedule clock, at now, for due times. Signature and expiry checks use real wall time. The
// computer's clock showed wall at now: the caller reads the two together, since what passes between them is what the
// schedule and the times kept are apart by.
func (self *urUpdater) dailyStepAt(ctx context.Context, now time.Time, wall time.Time) *urUpdateDailyStep {
	running, err := parseUrUpdateVersion(self.host.version)
	if err != nil {
		// a build from source compares no release, so it never checks by itself
		return &urUpdateDailyStep{}
	}
	unlock, locked, err := self.lockState(false)
	if err != nil || !locked {
		return &urUpdateDailyStep{err: err}
	}
	defer unlock()
	state, err := self.readState()
	if err != nil {
		return &urUpdateDailyStep{err: err}
	}
	if off, _ := self.dailyOff(state); off {
		return &urUpdateDailyStep{}
	}
	if !state.CheckedAt.Equal(self.checkedAt.kept) || !state.NextCheckAt.Equal(self.nextCheckAt.kept) {
		// another daemon or a command wrote since
		self.unkept = false
	}
	if self.unkept {
		// what the state still says is from before the checks this daemon could not write down
		state.FailedCount = self.failedCount
	}
	self.checkedAt.read(state.CheckedAt, now, wall)
	self.nextCheckAt.read(state.NextCheckAt, now, wall)
	checkedAt, due := self.checkedAt.at, self.nextCheckAt.at
	// a last check still to come, and a next one past any draw's reach, were kept while the computer's clock ran ahead,
	// and say nothing once it has been set right: no wrong clock holds the checks off (§45.7's schedule)
	ahead := now.Before(checkedAt) && now.Add(2*self.settings.CheckPeriod).Before(due)
	stale := ahead || checkedAt.IsZero() || self.settings.StaleCheckAfter < now.Sub(checkedAt)
	switch {
	// A timer normally wakes slightly after its deadline. Redrawing at every late wake could
	// leave a first check waiting forever.
	case stale && (due.IsZero() || now.Sub(due) > self.settings.StaleCheckWithin || now.Add(self.settings.StaleCheckWithin).Before(due)):
		due = self.drawWithin(now, self.settings.StaleCheckWithin)
	case due.IsZero():
		due = self.drawWithin(now, self.settings.CheckPeriod)
	}
	if now.Before(due) {
		if !due.Equal(self.nextCheckAt.at) {
			err = self.keepSchedule(state, checkedAt, due, now, wall)
		}
		return &urUpdateDailyStep{next: due, err: err}
	}
	_, checkErr := self.checkState(ctx, running, state, true)
	next := self.nextPeriodCheck(now)
	if checkErr == nil || len(self.settings.CheckRetryDelays) <= state.FailedCount {
		state.FailedCount = 0
	} else {
		next = now.Add(self.settings.CheckRetryDelays[state.FailedCount])
		state.FailedCount += 1
	}
	if err := self.keepSchedule(state, now, next, now, wall); err != nil && checkErr == nil {
		checkErr = err
	}
	return &urUpdateDailyStep{next: next, checked: true, err: checkErr}
}

// Writes state with next as its next check, a time of the schedule that is at now as the computer's clock shows wall, and
// goes by it and by checkedAt, the last check's, from then on. A state that could not be written holds what it held, which
// then says nothing new: the schedule goes on in memory, the failed checks counted with it, and the next check writes
// again.
func (self *urUpdater) keepSchedule(state *urUpdateState, checkedAt time.Time, next time.Time, now time.Time, wall time.Time) error {
	state.NextCheckAt = wall.Add(next.Sub(now))
	self.checkedAt.at, self.nextCheckAt.at = checkedAt, next
	self.failedCount, self.unkept = state.FailedCount, true
	if err := self.writeState(state); err != nil {
		return fmt.Errorf("the update state could not be kept: %w", err)
	}
	self.checkedAt.kept, self.nextCheckAt.kept = state.CheckedAt, state.NextCheckAt
	self.unkept = false
	return nil
}
