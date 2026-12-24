//go:build !ios_extension

// §15.7's trash shred (D-MAIL-5; MAIL-M7-16): an admin's device erases each message that has stood in trash for
// TrashRetention, 30 days, by the erasure of mail_erase.go. The mail component runs it (mail_component_trash.go).
//
//	due      a trash op is due once both its own wall time (MAIL-FORMAT.md) and the push that wrote it are
//	         TrashRetention old. The wall time is the trashing device's clock alone, so a slow one would date a trash
//	         in the past, and a shred cannot be taken back. evs holds each push's time within 10 minutes of its own
//	         clock (evsservice's checkTime), so an op that f/ already held at a push that old has stood there that
//	         long whatever its device's clock said. Where the network keeps its own storage the holder's clock is that
//	         bound. A fast clock only makes the shred later. Other flags of the month changing after the trash move
//	         nothing
//	fresh    f/ is read from the holder's newest head, no cache and no waiting change of this device, and read again
//	         before each erasure, so a message put back in time stays. f/ and the erasure ref are two refs with no CAS
//	         between them: one put back in the seconds between that read and the ERASE goes
//	whose    only a message this repo's i/ lists. A group message a member trashed is flagged in the member's own
//	         mailbox (mail_flags.go) and its body is the group repo's: it goes when the group's admins erase it there,
//	         and until then it stands in that member's Trash, holding back nothing
//	one bad  a message no ERASE of slot keys can destroy is passed over, and a month whose segments do not read is left,
//	         each for the next shred, and neither holds back another message or month
//	holds    a preservation hold blocks none of it (owner decision 133): the keys go as ever, evs keeping only the
//	         ciphertext the hold covers, and nothing here can tell one stands (owner decision 184)
//	clock    the shredding device's own clock says what is 30 days old, and only while it is at most TrashClockMaxAhead,
//	         10 minutes, ahead of our server's (trashNow), judged again before each erasure. Where the network keeps
//	         its own storage evs is the device itself, so evs's bound on an ERASE's time (TIME_AHEAD) holds back
//	         nothing there. The server's time is its newest answer's since the app started and the time since by the
//	         monotonic clock, so setting the device's clock, ahead by a minute or by a year, does not move it. Before
//	         the first answer, or with the clock ahead, ShredTrash erases nothing and refuses with
//	         ErrMailTrashClockUnsure, for a later look to go on. This device's clock behind only makes the shred later
//
// On every leg but the extension's.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// This device's clock is ahead of our server's, or our server has not told the time since the app started, so nothing in
// trash can be said to have stood its days.
var ErrMailTrashClockUnsure = errors.New("this device's clock is not confirmed by the server")

// What one ShredTrash did.
type MailTrashShred struct {
	// The erasures it began, a month's messages each, with where each stands.
	Erasures []*MailErasure
	// The months they took messages from, for whoever keeps a list of one.
	Months []MailYearMonth
	// Messages in trash whose retention has not run out.
	Waiting int
	// Messages past their retention that this repo does not hold: a member's trashed group messages.
	Elsewhere int
	// Messages past their retention that no ERASE of slot keys can destroy.
	Refused int
}

// Erases every message of the repo that has stood in trash for TrashRetention: see the file header. An erasure that
// waits or fails ends the call, since the next would meet the same allowance; a month that does not read is passed over
// and its error returned once the others are done. ErrMailTrashClockUnsure where this device's clock cannot be erased by.
func (self *MailEraser) ShredTrash(ctx context.Context) (*MailTrashShred, error) {
	if !self.allowed() {
		return nil, ErrMailNotEraser
	}
	if _, err := self.trashNow(); err != nil {
		return nil, err
	}
	if _, err := self.Refresh(ctx); err != nil {
		return nil, err
	}
	shred := &MailTrashShred{}
	flags := &mailStoreListedAtHolder{mailStore: self.store}
	monthNames, err := flags.List(ctx, mailFlagFamily)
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
	batchCount, err := self.shredBatchCount(ctx)
	if err != nil {
		return shred, err
	}
	var unread error
	for _, month := range months {
		ended, err := self.shredMonth(ctx, flags, month, batchCount, shred)
		if err != nil && mailTrashMonthUnread(err) {
			self.log.Warningf("[mail]trash %s: a month is left for the next shred: %v", self.repoId, err)
			unread = errors.Join(unread, err)
			continue
		}
		if err != nil || ended {
			return shred, err
		}
	}
	return shred, unread
}

// The time to judge trash by, this device's: the file header's clock row.
func (self *MailEraser) trashNow() (time.Time, error) {
	if self.serverTime == nil {
		return time.Time{}, ErrMailTrashClockUnsure
	}
	serverTime, ok := self.serverTime()
	if !ok {
		return time.Time{}, ErrMailTrashClockUnsure
	}
	// the wall reading alone, which is what setting the clock moves
	now := self.clock.Now().Round(0)
	if ahead := now.Sub(serverTime.Round(0)); self.settings.TrashClockMaxAhead < ahead {
		return time.Time{}, fmt.Errorf("%w: it is %s ahead", ErrMailTrashClockUnsure, ahead.Round(time.Second))
	}
	return now, nil
}

// Whether err says a month's own segments do not read, which another try at once would not change and which says
// nothing of the other months.
func mailTrashMonthUnread(err error) bool {
	return errors.Is(err, ErrMailSegmentInvalid) || errors.Is(err, ErrMailStoreTooLarge) || errors.Is(err, ErrEvsEntryRefused) ||
		errors.Is(err, ErrEvsObjectMissing)
}

// Whether err refuses an erasure for one of its messages, before anything of it is destroyed: one with no slot of its
// own, one that is gone, or, in a format-2 mailbox, more documents than one CUT lists.
func mailTrashBatchRefused(err error) bool {
	return errors.Is(err, ErrMailNotShreddable) || errors.Is(err, ErrMailMessageAbsent) || errors.Is(err, ErrMailEraseBatchTooLarge)
}

// Erases a month's due messages, batchCount an erasure, the clock judged and f/ read again before each. A refused
// erasure is tried again with half its messages, so what refuses it is found and passed over alone. True where an
// erasure waits, which ends the shred.
func (self *MailEraser) shredMonth(ctx context.Context, flags mailStore, month MailYearMonth, batchCount int, shred *MailTrashShred) (bool, error) {
	refused := map[Id]bool{}
	size := batchCount
	for {
		now, err := self.trashNow()
		if err != nil {
			return false, err
		}
		trash, err := self.trashOf(ctx, flags, month, now)
		if err != nil {
			return false, err
		}
		due := slices.DeleteFunc(trash.due, func(messageId Id) bool { return refused[messageId] })
		if len(due) == 0 {
			shred.Waiting += trash.waiting
			shred.Elsewhere += trash.elsewhere
			shred.Refused += len(refused)
			return false, nil
		}
		batch := due[:min(len(due), size)]
		testHookBarrier("mail.trash.erase.before", "")
		erasure, err := self.Erase(ctx, month, batch)
		if erasure == nil && mailTrashBatchRefused(err) {
			if len(batch) == 1 {
				self.log.Warningf("[mail]trash %s: a message past its retention cannot be erased: %v", self.repoId, err)
				refused[batch[0]] = true
				size = batchCount
			} else {
				size = max(len(batch)/2, 1)
			}
			continue
		}
		size = batchCount
		if erasure != nil && 0 < len(erasure.MessageIds) {
			shred.Erasures = append(shred.Erasures, erasure)
			if !slices.Contains(shred.Months, month) {
				shred.Months = append(shred.Months, month)
			}
		}
		if err != nil {
			return false, err
		}
		if erasure.State != MailErasureDone {
			return true, nil
		}
	}
}

// The most messages one of the shred's erasures takes: in a format-2 mailbox ShredBatchMessageCount, since each
// erasure's one CUT lists its messages' documents in the erasure set's bounded room (mail_erase_index.go), else
// ShredMessageMaxCount, which keeps a month's i/ segments to few rewrites and an erasure cut off to little lost.
func (self *MailEraser) shredBatchCount(ctx context.Context) (int, error) {
	self.eraseLock.Lock()
	defer self.eraseLock.Unlock()
	index, err := self.indexOf(ctx)
	if err != nil {
		return 0, err
	}
	if index != nil {
		return max(self.settings.ShredBatchMessageCount, 1), nil
	}
	return max(self.settings.ShredMessageMaxCount, 1), nil
}

// One month's trash: the messages of this repo due now, by id, and how many wait or stand elsewhere.
type mailMonthTrash struct {
	due       []Id
	waiting   int
	elsewhere int
}

// A trash op as it is told apart from any other: a message's flag set by one device at one clock.
type mailTrashOp struct {
	messageId Id
	writerId  Id
	hlc       uint64
}

// Each op of segment that puts a message in trash. ErrMailSegmentInvalid for a segment that does not parse, after the
// ops before the fault.
func mailTrashOps(segment []byte, each func(op mailTrashOp)) error {
	return mailSegmentRecords(segment, func(index int, record []byte) error {
		op := &protocol.MailFlagOp{}
		if proto.Unmarshal(record, op) == nil && mailFlagOpValid(op) && op.GetOp() == protocol.MailFlagKind_MAIL_FLAG_TRASH && op.GetSet() {
			each(mailTrashOp{messageId: Id(op.GetMessageId()), writerId: Id(op.GetSidecarId()), hlc: op.GetHlc()})
		}
		return nil
	})
}

// month's trash at now, trashNow's: the file header's due, fresh and whose rows. A segment that does not parse whole may
// hold a message's way out of trash past its fault, so the month is not judged.
func (self *MailEraser) trashOf(ctx context.Context, flags mailStore, month MailYearMonth, now time.Time) (*mailMonthTrash, error) {
	numbers, err := mailListSegments(ctx, flags, MailFlagDirectory(month))
	if err != nil {
		return nil, err
	}
	merger := newMailFlagMerger(func(messageId Id) bool {
		_, erased := self.erased.erased(messageId)
		return !erased
	})
	// where each trash op sits
	opSegments := map[mailTrashOp]uint64{}
	for _, n := range numbers {
		segment, _, err := flags.Read(ctx, MailFlagPath(month, n), mailFlagSegmentReadMaxByteCount)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := merger.addSegment(segment); err != nil {
			return nil, err
		}
		if err := mailTrashOps(segment, func(op mailTrashOp) { opSegments[op] = n }); err != nil {
			return nil, err
		}
	}
	trash := &mailMonthTrash{}
	pushedBy := now.Add(-self.settings.TrashRetention)
	// the winning trash ops whose own time is past the retention, by segment, and the messages among them
	aged := map[uint64][]mailTrashOp{}
	agedIds := map[Id]bool{}
	for _, winner := range merger.winners() {
		if winner.GetOp() != protocol.MailFlagKind_MAIL_FLAG_TRASH || !winner.GetSet() {
			continue
		}
		op := mailTrashOp{messageId: Id(winner.GetMessageId()), writerId: Id(winner.GetSidecarId()), hlc: winner.GetHlc()}
		if pushedBy.Before(time.UnixMilli(int64(min(MailHlcWallMillis(op.hlc), mailLastMillis)))) {
			trash.waiting += 1
			continue
		}
		aged[opSegments[op]] = append(aged[opSegments[op]], op)
		agedIds[op.messageId] = true
	}
	if len(agedIds) == 0 {
		return trash, nil
	}
	listedIds, err := self.listedOf(ctx, month, agedIds)
	if err != nil {
		return nil, err
	}
	for n, ops := range aged {
		ops = slices.DeleteFunc(ops, func(op mailTrashOp) bool { return !listedIds[op.messageId] })
		trash.elsewhere += len(aged[n]) - len(ops)
		if len(ops) == 0 {
			continue
		}
		stood := map[mailTrashOp]bool{}
		segment, err := self.store.ReadPushedBy(ctx, MailFlagPath(month, n), pushedBy, mailFlagSegmentReadMaxByteCount)
		if err != nil && !errors.Is(err, ErrEvsPathAbsent) {
			return nil, err
		}
		// an op of it before a fault was pushed with it all the same
		if err := mailTrashOps(segment, func(op mailTrashOp) { stood[op] = true }); err != nil && !errors.Is(err, ErrMailSegmentInvalid) {
			return nil, err
		}
		for _, op := range ops {
			if stood[op] {
				trash.due = append(trash.due, op.messageId)
			} else {
				trash.waiting += 1
			}
		}
	}
	slices.SortFunc(trash.due, mailIdCompare)
	return trash, nil
}

// Which of messageIds the repo's own i/ lists under month: the messages whose bodies it holds.
func (self *MailEraser) listedOf(ctx context.Context, month MailYearMonth, messageIds map[Id]bool) (map[Id]bool, error) {
	numbers, err := mailListSegments(ctx, self.store, MailIndexDirectory(month))
	if err != nil {
		return nil, err
	}
	listedIds := map[Id]bool{}
	for _, n := range numbers {
		if len(listedIds) == len(messageIds) {
			break
		}
		content, _, err := self.store.Read(ctx, MailIndexPath(month, n), mailIndexSegmentReadMaxByteCount)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := mailSegmentRecords(content, func(index int, record []byte) error {
			if messageId, _, ok := mailIndexRecordKey(record); ok && messageIds[messageId] {
				listedIds[messageId] = true
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return listedIds, nil
}

// See mailEraseStore: the newest version, or the newest of the older ones by a search over their numbers, which run
// without a gap in a path never removed, as an f/ segment is. A version evs serves no more, a dropped history's, is
// older than any it serves.
func (self *mailEraseEvsStore) ReadPushedBy(ctx context.Context, path string, by time.Time, maxByteCount int) ([]byte, error) {
	read := func(version uint64) ([]byte, *EvsFileInfo, error) {
		out := &mailBoundedBuffer{maxByteCount: maxByteCount}
		args := &EvsReadArgs{RefName: self.refName, Path: path, Version: version, Fresh: version == 0, NoWait: true}
		if version == 0 {
			info, err := self.repo.ReadHead(ctx, args, out)
			return out.buffer.Bytes(), info, err
		}
		info, err := self.repo.ReadVersion(ctx, args, out)
		return out.buffer.Bytes(), info, err
	}
	content, info, err := read(0)
	if err != nil {
		return nil, err
	}
	if !by.Before(info.Time) {
		return content, nil
	}
	stood := false
	older, newer := uint64(0), info.Version
	for older+1 < newer {
		version := older + (newer-older)/2
		olderContent, olderInfo, err := read(version)
		switch {
		case errors.Is(err, ErrEvsPathAbsent), errors.Is(err, ErrEvsCollected), errors.Is(err, ErrEvsDropped):
			older = version
		case err != nil:
			return nil, err
		case by.Before(olderInfo.Time):
			newer = version
		default:
			older, content, stood = version, olderContent, true
		}
	}
	if !stood {
		return nil, ErrEvsPathAbsent
	}
	return content, nil
}
