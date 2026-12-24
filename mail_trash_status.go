//go:build !ios_extension

// What this device says of its trash where it is not emptied as promised (§15.7; DESIGN-UI B4), for the person who looks
// into Trash, for `ur mail status` and for the log. The component's looks (mail_component_trash.go) note it.
//
//	left     why messages past their 30 days still stand: a MailTrashLeft* value. A device's clock that is ahead is told
//	         at the first look that meets it, since only the person can set it. Anything else may be over in a moment, so
//	         it is told once the looks have left the trash for mailTrashStillIntervalCount days
//	since    the last look that emptied the trash, else the first that did not, which the component's sealed store keeps,
//	         so an app that is open for a minute a day tells it too
//	unerased messages whose erasure the last look could not finish or prove, or that nothing can destroy. The trash goes
//	         on beside them, each look tries them again, and they are told from the first look on. Kept with since
//	log      each reason once, and again once a TrashShredInterval while it lasts. Names no message (I-13)

package sidecar

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"
)

// Why a trash is not emptied (MailTrashStatus.Left).
const (
	// this device's clock is ahead of our server's: the person can set it
	MailTrashLeftClock = "clock"
	// this device has not heard from our server since the app started
	MailTrashLeftOffline = "offline"
	// an erasure waits for the network's daily allowance, or for another device that began it
	MailTrashLeftBusy = "busy"
	// a change of a message waits on this device for the network's storage to take it
	MailTrashLeftQueued = "queued"
	// a part of the mailbox does not read on this device
	MailTrashLeftUnreadable = "unreadable"
	// anything else, which the log names
	MailTrashLeftFailed = "failed"
)

const (
	// How many TrashShredIntervals the looks may leave a trash before it is told that it stands still.
	mailTrashStillIntervalCount = 3
	// What the looks left, by repo, in the mail component's store.
	mailTrashLeftFileName = "trash-left.json"
)

// Where this device's trash is not emptied as promised (MailClientStatus.Trash).
type MailTrashStatus struct {
	// A MailTrashLeft* value, "" where every look empties what is due. The member's mailbox goes before an inbox.
	Left string
	// Since when, zero where Left is "".
	SinceTime time.Time
	// The deleted messages that could not be erased whole.
	UnerasedCount int
}

// What the looks left of one repo's trash, and what the log said of it.
type mailTrashNote struct {
	left string
	// the last look that emptied it, the first that did not since, and the first of this run that did not, each zero for
	// none
	shredTime     time.Time
	leftTime      time.Time
	leftRunTime   time.Time
	unerasedCount int

	saidReason string
	saidTime   time.Time
}

// Since when the trash is not emptied, at now. A time ahead of the clock counts as none.
func (self *mailTrashNote) sinceTime(now time.Time) time.Time {
	if !self.shredTime.IsZero() && !now.Before(self.shredTime) {
		return self.shredTime
	}
	if !self.leftTime.IsZero() && !now.Before(self.leftTime) {
		return self.leftTime
	}
	return now
}

// Whether the looks have left the trash for so long, at now, that it stands still: not where the device was only away
// since its last whole shred.
func (self *mailTrashNote) still(now time.Time, settings *MailSettings) bool {
	return !self.leftTime.IsZero() && mailTrashStillIntervalCount*settings.TrashShredInterval <= now.Sub(self.leftTime)
}

// Whether the trash is told as not emptied, at now.
func (self *mailTrashNote) told(now time.Time, settings *MailSettings) bool {
	switch self.left {
	case "":
		return false
	case MailTrashLeftClock:
		return true
	case MailTrashLeftOffline:
		// an app that has just started has not heard from our server yet
		return self.still(now, settings) && settings.TrashRetryInterval <= now.Sub(self.leftRunTime)
	}
	return self.still(now, settings)
}

// Each repo's note as its file holds it.
type mailTrashLeftFile struct {
	LeftTimeMillis map[string]int64 `json:"left_time_ms"`
	UnerasedCount  map[string]int   `json:"unerased_count"`
}

// Why err, or the erasure that waits, left a trash that was looked at.
func mailTrashLeftOf(waiting *MailErasure, err error) string {
	switch {
	case errors.Is(err, errMailTrashClockAhead):
		return MailTrashLeftClock
	case errors.Is(err, ErrMailTrashClockUnsure), errors.Is(err, ErrMailTrashStorageUnsure):
		return MailTrashLeftOffline
	case errors.Is(err, ErrMailStoreQueued):
		return MailTrashLeftQueued
	case mailTrashMonthUnread(err):
		return MailTrashLeftUnreadable
	case err != nil:
		return MailTrashLeftFailed
	case waiting != nil:
		return MailTrashLeftBusy
	}
	return ""
}

// The trash's part of Status, nil where there is nothing to say.
func (self *MailClient) trashStatus() *MailTrashStatus {
	mailboxId, _ := self.mailboxId()
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	status := &MailTrashStatus{}
	for _, repoId := range slices.SortedFunc(maps.Keys(self.trashNotes), Id.Cmp) {
		note := self.trashNotes[repoId]
		status.UnerasedCount += note.unerasedCount
		if note.told(now, self.settings) && (status.Left == "" || repoId == mailboxId) {
			status.Left, status.SinceTime = note.left, note.sinceTime(now)
		}
	}
	if status.Left == "" && status.UnerasedCount == 0 {
		return nil
	}
	return status
}

// Changes repoId's note, where a look follows the repo, and keeps what its file holds of it, durably, where that changed.
func (self *MailClient) changeTrashNote(repoId Id, change func(note *mailTrashNote)) {
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		note := self.trashNotes[repoId]
		if note == nil {
			return false
		}
		leftTime, unerasedCount := note.leftTime, note.unerasedCount
		change(note)
		return !note.leftTime.Equal(leftTime) || note.unerasedCount != unerasedCount
	}()
	if !changed {
		return
	}
	file := &mailTrashLeftFile{LeftTimeMillis: map[string]int64{}, UnerasedCount: map[string]int{}}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for repoId, note := range self.trashNotes {
			if !note.leftTime.IsZero() {
				file.LeftTimeMillis[repoId.String()] = note.leftTime.UnixMilli()
			}
			if 0 < note.unerasedCount {
				file.UnerasedCount[repoId.String()] = note.unerasedCount
			}
		}
	}()
	if err := mailTrashWriteFile(self.store, mailTrashLeftFileName, file); err != nil {
		self.log.Warningf("[mail]trash: what a look left was not kept: %v", err)
	}
}

// Takes the repos this device may erase in, with their kept shred times, before a look: a repo that no look followed yet
// takes what an earlier run kept of it, and the notes of any other repo are dropped. One look runs at a time.
func (self *MailClient) followTrashNotes(repoIds []Id, shredTimes map[Id]mailTrashShredTime) {
	file := &mailTrashLeftFile{}
	fresh := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.ContainsFunc(repoIds, func(repoId Id) bool { return self.trashNotes[repoId] == nil })
	}()
	if fresh {
		mailTrashReadFile(self.store, mailTrashLeftFileName, mailTrashFileMaxByteCount, file)
	}
	notes := map[Id]*mailTrashNote{}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, repoId := range repoIds {
		note := self.trashNotes[repoId]
		if note == nil {
			note = &mailTrashNote{unerasedCount: max(file.UnerasedCount[repoId.String()], 0)}
			if millis, ok := file.LeftTimeMillis[repoId.String()]; ok {
				note.leftTime = time.UnixMilli(millis)
			}
		}
		note.shredTime = shredTimes[repoId].deviceTime
		notes[repoId] = note
	}
	self.trashNotes = notes
}

// Notes a look at shredTime that emptied repoId's trash but for unerasedCount messages.
func (self *MailClient) noteTrashEmptied(repoId Id, shredTime time.Time, unerasedCount int) {
	before := 0
	self.changeTrashNote(repoId, func(note *mailTrashNote) {
		before = note.unerasedCount
		*note = mailTrashNote{shredTime: shredTime, unerasedCount: unerasedCount}
	})
	if 0 < unerasedCount && before != unerasedCount {
		self.log.Warningf("[mail]trash %s: %d messages could not be erased whole, and are tried again at each look", repoId, unerasedCount)
	}
}

// Notes a look that did not empty repoId's trash: err, or the erasure that waits, says why. What is over in a moment,
// the storage's holder not known yet or an erasure waiting its turn, is logged once the trash stands still.
func (self *MailClient) noteTrashLeft(repoId Id, waiting *MailErasure, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	now := self.clock.Now()
	left := mailTrashLeftOf(waiting, err)
	reason := "an erasure waits"
	if left == MailTrashLeftClock {
		// how far ahead it is changes at each look
		reason = errMailTrashClockAhead.Error()
	} else if err != nil {
		reason = err.Error()
	}
	said, still, sinceTime := false, false, time.Time{}
	self.changeTrashNote(repoId, func(note *mailTrashNote) {
		note.left = left
		if note.leftTime.IsZero() || now.Before(note.leftTime) {
			note.leftTime = now
		}
		if note.leftRunTime.IsZero() || now.Before(note.leftRunTime) {
			note.leftRunTime = now
		}
		still, sinceTime = note.still(now, self.settings), note.sinceTime(now)
		if !still && (left == MailTrashLeftBusy || errors.Is(err, ErrMailTrashStorageUnsure)) ||
			note.saidReason == reason && !now.Before(note.saidTime) && now.Before(note.saidTime.Add(self.settings.TrashShredInterval)) {
			return
		}
		said, note.saidReason, note.saidTime = true, reason, now
	})
	switch {
	case !said:
	case still:
		self.log.Warningf("[mail]trash %s: not emptied since %s: %s", repoId, sinceTime.UTC().Format("2006-01-02 15:04 UTC"), reason)
	case errors.Is(err, ErrMailTrashClockUnsure):
		self.log.Infof("[mail]trash %s: nothing erased: %v", repoId, err)
	default:
		self.log.Warningf("[mail]trash %s: not all erased yet: %v", repoId, err)
	}
}
