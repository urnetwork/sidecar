//go:build !ios_extension && !sidecar_http

// The person's opt-in weekly reminder (§36.15). No titles or paths leave the device. A wake tells
// the listener only to reread its review. The review supplies the words for changed items still open.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"
	"time"
)

const threadDigestFile = "thread-weekly.json"

// The chosen weekday and local clock time on this device. A nil schedule disables reminders.
type ThreadWeekly struct {
	Day    time.Weekday `json:"day"`
	Hour   int          `json:"hour"`
	Minute int          `json:"minute"`
}

// The changed ids in a single local notice. An acknowledgement consumes just that notice.
type ThreadDigest struct {
	Id    string   `json:"id"`
	New   []string `json:"new,omitempty"`
	Amber []string `json:"amber,omitempty"`
}

// The last successful check advances even on a quiet week.
type threadDigestState struct {
	Weekly        *ThreadWeekly
	CheckedMillis int64
	Pending       *ThreadDigest
}

// Settings, acknowledgement and scheduled evaluation share the same authenticated local receipt.
type threadReminders struct {
	stateLock sync.Mutex
	local     threadFoldersLocal
	changed   chan struct{}
	wake      func()
	// the checks that failed one after another, which only the monitor counts
	failedCount int
}

// Decode only after consuming all authenticated bytes. A missing setting is off.
func (self *threadReminders) load() (*threadDigestState, error) {
	state := &threadDigestState{}
	if self.local == nil {
		return state, nil
	}
	store, err := self.local.threadFoldersStore()
	if err != nil {
		return nil, err
	}
	file, err := store.Open(threadDigestFile)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return state, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(file)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, state); err != nil {
		return nil, err
	}
	if state.Weekly != nil && !state.Weekly.valid() {
		return nil, ErrThreadInvalid
	}
	return state, nil
}

// Persist the check before waking any view. A failed save delivers no notice.
func (self *threadReminders) save(state *threadDigestState) error {
	if self.local == nil {
		return ErrHarnessThreadsUnavailable
	}
	store, err := self.local.threadFoldersStore()
	if err != nil {
		return err
	}
	file, err := store.Create(threadDigestFile)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := json.NewEncoder(file).Encode(state); err != nil {
		return err
	}
	return file.Commit()
}

// The weekly wall-clock choice carries no timestamp the client can backdate.
func (self *ThreadWeekly) valid() bool {
	return self.Day >= time.Sunday && self.Day <= time.Saturday && self.Hour >= 0 && self.Hour < 24 && self.Minute >= 0 && self.Minute < 60
}

// Calendar arithmetic preserves local time across a change of offset. A missed week yields one catch-up.
func (self *ThreadWeekly) next(after time.Time) time.Time {
	day := after.AddDate(0, 0, (int(self.Day)-int(after.Weekday())+7)%7)
	due := time.Date(day.Year(), day.Month(), day.Day(), self.Hour, self.Minute, 0, 0, after.Location())
	if !due.After(after) {
		due = due.AddDate(0, 0, 7)
	}
	return due
}

// Enabling a digest starts with the current time so old backlog does not become new. Replaying the
// very same setting leaves both the previous successful check and any unacknowledged change intact.
func (self *Harness) SetThreadWeekly(weekly *ThreadWeekly, act SidecarActOrigin) error {
	if act != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	if self.threads == nil {
		return ErrHarnessThreadsUnavailable
	}
	if weekly != nil && !weekly.valid() {
		return ErrThreadInvalid
	}
	r := &self.threads.reminders
	r.stateLock.Lock()
	defer r.stateLock.Unlock()
	current, err := r.load()
	if err != nil {
		return err
	}
	if current.Weekly != nil && weekly != nil && *current.Weekly == *weekly {
		return nil
	}
	if err := r.save(&threadDigestState{Weekly: weekly, CheckedMillis: self.clock.Now().UnixMilli()}); err != nil {
		return err
	}
	select {
	case r.changed <- struct{}{}:
	default:
	}
	self.threads.notifyReview()
	return nil
}

// A late acknowledgement cannot consume the following week's notice.
func (self *Harness) AcknowledgeThreadDigest(id string) error {
	if self.threads == nil || id == "" {
		return ErrThreadInvalid
	}
	r := &self.threads.reminders
	r.stateLock.Lock()
	defer r.stateLock.Unlock()
	state, err := r.load()
	if err != nil {
		return err
	}
	if state.Pending == nil || id != state.Pending.Id {
		return ErrThreadReviewChanged
	}
	state.Pending = nil
	if err := r.save(state); err != nil {
		return err
	}
	self.threads.notifyReview()
	return nil
}

// A new thread too young for the previous digest becomes eligible after DigestAfter.
// A thread waiting for someone else never contributes. The first amber transition takes precedence.
func threadDigestChanges(versions []*ThreadVersion, settings *ThreadSettings, previous, now time.Time) *ThreadDigest {
	digest := &ThreadDigest{}
	for _, v := range versions {
		t := v.Thread
		if t == nil || v.Forked || !t.State.Counted() || t.WaitsOn != ThreadWaitsOnPerson || t.OpenedMillis <= 0 {
			continue
		}
		eligible := time.UnixMilli(t.OpenedMillis).Add(settings.DigestAfter)
		if now.Before(eligible) {
			continue
		}
		amber := time.UnixMilli(t.ActivityMillis).Add(settings.AmberAfter)
		switch {
		case t.Amber(now, settings) && !amber.Before(previous):
			digest.Amber = append(digest.Amber, threadReviewId(t.Id))
		case eligible.After(previous):
			digest.New = append(digest.New, threadReviewId(t.Id))
		}
	}
	if len(digest.New)+len(digest.Amber) == 0 {
		return nil
	}
	digest.Id = threadReviewId(NewId())
	return digest
}

// When a check that failed at now is tried again.
func (self *threadReminders) retry(now time.Time, settings *ThreadSettings) time.Time {
	delay := settings.DigestRetryDelay
	for i := 0; i < self.failedCount && 0 < delay && delay < settings.FolderInterval; i++ {
		delay *= 2
	}
	self.failedCount++
	if delay <= 0 {
		delay = settings.FolderInterval
	}
	return now.Add(min(delay, settings.FolderInterval))
}

// A disabled schedule has no timer or vault read. Never advance a failed or partial reading.
func (self *threadReminders) poll(ctx context.Context, store HarnessThreads) time.Time {
	next, ok := self.check(ctx, store)
	if !ok {
		return self.retry(store.Now(), store.Settings())
	}
	self.failedCount = 0
	return next
}

// One check, and when the next is due: zero for none. ok is false where it could not be made.
func (self *threadReminders) check(ctx context.Context, store HarnessThreads) (next time.Time, ok bool) {
	self.stateLock.Lock()
	state, err := self.load()
	self.stateLock.Unlock()
	now := store.Now()
	if err != nil {
		return time.Time{}, false
	}
	if state.Weekly == nil {
		return time.Time{}, true
	}
	previous := time.UnixMilli(state.CheckedMillis).In(now.Location())
	due := state.Weekly.next(previous)
	if now.Before(due) {
		return due, true
	}
	versions, err := store.List(ctx)
	if err != nil {
		return time.Time{}, false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	current, err := self.load()
	if err != nil || current.Weekly == nil || *current.Weekly != *state.Weekly || current.CheckedMillis != state.CheckedMillis {
		return time.Time{}, false
	}
	current.Pending = threadDigestChanges(versions, store.Settings(), previous, now)
	current.CheckedMillis = now.UnixMilli()
	if err := self.save(current); err != nil {
		return time.Time{}, false
	}
	if current.Pending != nil && self.wake != nil {
		self.wake()
	}
	return current.Weekly.next(now), true
}

// Resolve notice ids against this member's live review. Ignore resolved work and changed waiting states.
func (self *threadReminders) decorate(review *ThreadReview) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state, err := self.load()
	if err != nil {
		return err
	}
	review.Weekly = state.Weekly
	if state.Pending == nil {
		return nil
	}
	allowed := map[string]bool{}
	for _, group := range review.Groups {
		if group.Kind == "others" || group.Kind == "dropped" || group.Kind == "closed" {
			continue
		}
		for _, row := range group.Rows {
			allowed[row.Id] = true
		}
	}
	remove := func(id string) bool { return !allowed[id] }
	pending := state.Pending
	pending.New = slices.DeleteFunc(pending.New, remove)
	pending.Amber = slices.DeleteFunc(pending.Amber, remove)
	if len(pending.New)+len(pending.Amber) != 0 {
		review.Digest = pending
		review.Cursor += "." + pending.Id
	}
	return nil
}
