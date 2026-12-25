//go:build !ios_extension

// §15.7's trash shred (D-MAIL-5; MAIL-M7-16): an admin's device erases each message that has stood in trash for
// TrashRetention, 30 days, by the erasure of mail_erase.go, which preservation holds never block (owner decision
// 133).
//
// A trash is dated by its winning op's wall time (MAIL-FORMAT.md), which is the trashing device's own clock, so a
// device whose clock runs slow would date a trash in the past and have it shredded early, and a shred cannot be
// taken back. The guard taken here (plan-MAIL-format-readings item 9): a trash is never dated before the newest push
// of any f/ segment of its month, a time evs holds within its own bound of its clock (§11.6) and after which no op
// of that month was written. That can only make a shred later: by as long as the month's flags kept changing after
// the trash, and not at all once they rest. The shredding device's own clock is trusted for now.
//
// Each device that administers a mailbox or a group repo calls it from its ingest, at its first pass and once a day
// after (MailIngestSettings.TrashInterval), so a message leaves its trash whichever of them is on. Two that meet are
// safe: each reads the erasure ref first, and an ERASE of keys gone already counts as done.
//
// A trash outlives no fault of another message's. Only a message this repo's own i/ lists is erased: a group message a
// member trashed is flagged in the member's mailbox while its body is the group repo's, so it goes when the group's
// admins erase it there, and holds back nothing here. A message no ERASE can destroy is passed over alone, and a month
// whose segments do not read is left for the next shred: past a segment's fault may stand the op that took a message
// back out of trash, and an erasure cannot be taken back.
//
// On every leg but the extension's.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"
)

// What one ShredTrash did.
type MailTrashShred struct {
	// The erasures it began, a month's messages each, with where each stands.
	Erasures []*MailErasure
	// Messages in trash whose retention has not run out, or whose month's flags changed too lately to date them.
	Waiting int
	// Messages past their retention that this repo does not hold: a member's trashed group messages.
	Elsewhere int
	// Messages past their retention that no ERASE can destroy.
	Refused int
}

// Erases every message of the repo that has stood in trash for TrashRetention: see the file header. An erasure that
// waits or fails ends the call, since the next would meet the same allowance; a month that does not read is passed over
// and its error returned once the others are done.
func (self *MailEraser) ShredTrash(ctx context.Context) (*MailTrashShred, error) {
	if !self.allowed() {
		return nil, ErrMailNotEraser
	}
	if _, err := self.Refresh(ctx); err != nil {
		return nil, err
	}
	shred := &MailTrashShred{}
	monthNames, err := self.store.List(ctx, mailFlagFamily)
	if errors.Is(err, ErrEvsPathAbsent) {
		return shred, nil
	}
	if err != nil {
		return shred, err
	}
	months := []MailYearMonth{}
	for _, name := range monthNames {
		if month, ok := ParseMailYearMonth(name); ok {
			months = append(months, month)
		}
	}
	slices.Sort(months)
	now := self.trashClock.Now()
	var unread error
	for _, month := range months {
		ended, err := self.shredMonth(ctx, month, now, shred)
		if err != nil && mailTrashMonthUnread(err) {
			self.log.Warningf("[mail]trash %s: a month is left for the next shred: %v", self.repoId, err)
			unread = errors.Join(unread, err)
			continue
		}
		if err != nil || ended {
			return shred, errors.Join(unread, err)
		}
	}
	return shred, unread
}

// Whether err says a month cannot be judged for now: its own segments do not read. Another try at once would not change
// it, and it says nothing of the other months.
func mailTrashMonthUnread(err error) bool {
	return errors.Is(err, ErrMailSegmentInvalid) || errors.Is(err, ErrMailStoreTooLarge) || errors.Is(err, ErrMailStoreQueued) ||
		errors.Is(err, ErrEvsEntryRefused) || errors.Is(err, ErrEvsObjectMissing)
}

// Whether err refuses an erasure for one of its messages, before anything of it is destroyed: one with no slot of its
// own, one that is gone, or, in a format-2 mailbox, more documents than one CUT lists.
func mailTrashBatchRefused(err error) bool {
	return errors.Is(err, ErrMailNotShreddable) || errors.Is(err, ErrMailMessageAbsent) || errors.Is(err, ErrMailEraseBatchTooLarge)
}

// Erases a month's due messages, a batch an erasure. A refused batch is tried again as its halves, so what refuses it is
// found and passed over alone. True where an erasure that is not done ends the shred.
func (self *MailEraser) shredMonth(ctx context.Context, month MailYearMonth, now time.Time, shred *MailTrashShred) (bool, error) {
	trashed, waiting, err := self.trashDue(ctx, month, now)
	shred.Waiting += waiting
	if err != nil || len(trashed) == 0 {
		return false, err
	}
	listedIds, err := self.listedOf(ctx, month, trashed)
	if err != nil {
		return false, err
	}
	due := slices.DeleteFunc(trashed, func(messageId Id) bool { return !listedIds[messageId] })
	shred.Elsewhere += len(trashed) - len(due)
	if len(due) == 0 {
		return false, nil
	}
	batches := self.shredBatches(ctx, due)
	for 0 < len(batches) {
		batch := batches[0]
		batches = batches[1:]
		erasure, err := self.Erase(ctx, month, batch)
		if erasure == nil && mailTrashBatchRefused(err) {
			if len(batch) == 1 {
				self.log.Warningf("[mail]trash %s: a message past its retention cannot be erased: %v", self.repoId, err)
				shred.Refused += 1
				continue
			}
			half := len(batch) / 2
			batches = slices.Insert(batches, 0, batch[:half], batch[half:])
			continue
		}
		if erasure != nil {
			shred.Erasures = append(shred.Erasures, erasure)
		}
		if err != nil {
			return false, err
		}
		if erasure != nil && erasure.State != MailErasureDone {
			return true, nil
		}
	}
	return false, nil
}

// Which of messageIds the repo's own i/ lists under month: the messages whose bodies it holds.
func (self *MailEraser) listedOf(ctx context.Context, month MailYearMonth, messageIds []Id) (map[Id]bool, error) {
	numbers, err := mailListSegments(ctx, self.store, MailIndexDirectory(month))
	if err != nil {
		return nil, err
	}
	wantedIds, listedIds := map[Id]bool{}, map[Id]bool{}
	for _, messageId := range messageIds {
		wantedIds[messageId] = true
	}
	for _, n := range numbers {
		if len(listedIds) == len(wantedIds) {
			break
		}
		segment, _, err := self.store.Read(ctx, MailIndexPath(month, n), mailIndexSegmentReadMaxByteCount)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := mailSegmentRecords(segment, func(index int, record []byte) error {
			if messageId, _, ok := mailIndexRecordKey(record); ok && wantedIds[messageId] {
				listedIds[messageId] = true
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return listedIds, nil
}

// A month's due messages as the erasures that take them: all in one in a format-1 mailbox, and in a format-2 mailbox
// ShredBatchMessageCount an erasure, since each erasure's one CUT lists its messages' documents in the erasure set's
// bounded room (mail_erase_index.go). A batch whose documents pass one CUT's bound refuses before it destroys
// anything, and is halved (shredMonth).
func (self *MailEraser) shredBatches(ctx context.Context, due []Id) [][]Id {
	format2 := func() bool {
		self.eraseLock.Lock()
		defer self.eraseLock.Unlock()
		index, err := self.indexOf(ctx)
		return err != nil || index != nil
	}()
	if !format2 {
		return [][]Id{due}
	}
	batches := [][]Id{}
	for batch := range slices.Chunk(due, max(self.settings.ShredBatchMessageCount, 1)) {
		batches = append(batches, batch)
	}
	return batches
}

// The messages of month whose trash has run its retention at now, and how many in trash have not.
func (self *MailEraser) trashDue(ctx context.Context, month MailYearMonth, now time.Time) (due []Id, waiting int, err error) {
	directory := MailFlagDirectory(month)
	numbers, err := mailListSegments(ctx, self.store, directory)
	if err != nil {
		return nil, 0, err
	}
	merger := newMailFlagMerger(func(messageId Id) bool {
		_, erased := self.erased.erased(messageId)
		return !erased
	})
	// the newest push of the month's flags: no op of the month was written after it
	lastPush := time.Time{}
	for _, n := range numbers {
		path := MailFlagPath(month, n)
		segment, _, err := self.store.Read(ctx, path, mailFlagSegmentReadMaxByteCount)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		if err := merger.addSegment(segment); err != nil {
			return nil, 0, err
		}
		pushed, err := self.store.NewestPushTime(ctx, path)
		if err != nil {
			return nil, 0, err
		}
		if lastPush.Before(pushed) {
			lastPush = pushed
		}
	}
	for _, op := range merger.winners() {
		messageId, err := IdFromBytes(op.GetMessageId())
		if err != nil {
			continue
		}
		flags := merger.flags(messageId)
		if !flags.Trash || slices.Contains(due, messageId) {
			continue
		}
		trashed := time.UnixMilli(int64(min(flags.TrashTimeMillis, mailLastMillis))).UTC()
		if trashed.Before(lastPush) {
			trashed = lastPush
		}
		if now.Before(trashed.Add(self.settings.TrashRetention)) {
			waiting += 1
			continue
		}
		due = append(due, messageId)
	}
	return due, waiting, nil
}

// Reads the signed time of the newest flag update. Only destructive slot discovery needs proof about earlier lives.
func (self *mailEraseEvsStore) NewestPushTime(ctx context.Context, path string) (time.Time, error) {
	history, err := self.repo.History(ctx, &EvsReadArgs{RefName: self.refName, Path: path, Fresh: true, NewestLife: true})
	if err != nil {
		return time.Time{}, err
	}
	if len(history.Versions) == 0 {
		return time.Time{}, ErrEvsReplyInvalid
	}
	return history.Versions[0].Time, nil
}
