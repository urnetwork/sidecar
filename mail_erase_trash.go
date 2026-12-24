//go:build !ios_extension

// §15.7's trash shred (D-MAIL-5; MAIL-M7-16): an admin's device erases each message that has stood in trash for
// TrashRetention, 30 days, by the erasure of mail_erase.go. The mail component runs it (mail_component_trash.go).
//
//	due      a trash op is due once both its own wall time (MAIL-FORMAT.md) and the push that wrote it are
//	         TrashRetention old. The wall time is what the trashing device knew the time to be (mail_trash_dates.go):
//	         our server's time, or the latest time it had cause to believe. evs holds each push's time within 10
//	         minutes of its own clock (evsservice's checkTime), so an op that f/ already held at a push that old has
//	         stood there that long whatever its device knew. Other flags of the month changing after the trash move
//	         nothing
//	own      where the network's own devices hold its storage, their clocks date the pushes too, and nothing written says
//	         how long a message has stood in trash. Every trash op's 30 days count there from the first look that meets
//	         it, kept in TrashDates, so a message goes up to a day later than its 30th, or later still where no device
//	         of the person's looked meanwhile, and never earlier. Until it is known who holds the storage, ShredTrash
//	         dates and erases nothing and refuses with ErrMailTrashStorageUnsure
//	ahead    in our own storage, an op or a push dated later than now, past TrashClockMaxAhead, was dated by a clock that
//	         ran ahead and says nothing. Its 30 days count from the first look that meets it, kept in TrashDates
//	fresh    f/ is read from the holder's newest head, no cache and no waiting change of this device, and read again
//	         before each erasure, so a message put back in time stays. While a change of the month's flags waits in this
//	         device's queue, in a segment the holder has or in a new one, nothing of the month goes. f/ and the erasure
//	         ref are two refs with no CAS between them: one put back in the seconds between that read and the ERASE goes
//	whose    only a message this repo's i/ lists. A group message a member trashed is flagged in the member's own
//	         mailbox (mail_flags.go) and its body is the group repo's: it goes when the group's admins erase it there,
//	         and until then it stands in that member's Trash, holding back nothing
//	one bad  a message no ERASE of slot keys can destroy is passed over, and a month whose segments do not read, or with
//	         a change in this device's queue, is left, each for the next shred, and neither holds back another message or
//	         month. Nor does an erasure that ends short with no time to try again (MailErasure.holdsUp), which stays open
//	         for the next Resume
//	holds    a preservation hold blocks none of it (owner decision 133): the keys go as ever, evs keeping only the
//	         ciphertext the hold covers, and nothing here can tell one stands (owner decision 184)
//	clock    our server's time says what is 30 days old, and an ERASE, which this device's clock dates, goes only while
//	         that clock is at most TrashClockMaxAhead, 10 minutes, ahead of it (trashNow), judged again before each.
//	         Where the network keeps its own storage evs is the device itself, so evs's bound on an ERASE's time
//	         (TIME_AHEAD) holds back nothing there. The server's time is its newest answer's since the app started and
//	         the time since by the monotonic clock, so setting the device's clock, ahead by a minute or by a year, does
//	         not move it. Before the first answer, or with the clock ahead, ShredTrash erases nothing and refuses with
//	         ErrMailTrashClockUnsure, for a later look to go on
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

// ErrMailTrashClockUnsure where our server was heard and this device's clock is ahead of it.
var errMailTrashClockAhead = fmt.Errorf("%w: it is ahead", ErrMailTrashClockUnsure)

// This device has not heard since the app started whether our servers hold the network's storage or its own devices do,
// so it is not known whose clock dated what is in trash.
var ErrMailTrashStorageUnsure = errors.New("who holds the network's storage is not known yet")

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
// and its error returned once the others are done. ErrMailTrashClockUnsure where this device's clock cannot be erased by,
// ErrMailTrashStorageUnsure where whose clock dated the trash is not known.
func (self *MailEraser) ShredTrash(ctx context.Context) (*MailTrashShred, error) {
	if !self.allowed() {
		return nil, ErrMailNotEraser
	}
	if _, err := self.trashNow(); err != nil {
		return nil, err
	}
	if _, err := self.trashHosted(); err != nil {
		return nil, err
	}
	if _, err := self.Refresh(ctx); err != nil {
		return nil, err
	}
	shred := &MailTrashShred{}
	dates := openMailTrashDates(self.trashDates)
	defer func() {
		if err := dates.keep(); err != nil {
			self.log.Warningf("[mail]trash %s: a date was not kept: %v", self.repoId, err)
		}
	}()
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
		ended, err := self.shredMonth(ctx, flags, month, dates, batchCount, shred)
		if err != nil && mailTrashMonthUnread(err) {
			self.log.Warningf("[mail]trash %s: a month is left for the next shred: %v", self.repoId, err)
			unread = errors.Join(unread, err)
			continue
		}
		if err != nil || ended {
			return shred, err
		}
	}
	if unread == nil {
		dates.forgetUnmet()
	}
	return shred, unread
}

// The time to judge trash by, our server's: the file header's clock row.
func (self *MailEraser) trashNow() (time.Time, error) {
	if self.serverTime == nil {
		return time.Time{}, ErrMailTrashClockUnsure
	}
	serverTime, ok := self.serverTime()
	if !ok {
		return time.Time{}, ErrMailTrashClockUnsure
	}
	// the wall readings alone, which are what setting the clock moves
	serverTime = serverTime.Round(0)
	if ahead := self.clock.Now().Round(0).Sub(serverTime); self.settings.TrashClockMaxAhead < ahead {
		return time.Time{}, fmt.Errorf("%w by %s", errMailTrashClockAhead, ahead.Round(time.Second))
	}
	return serverTime, nil
}

// Whether our servers hold the network's storage, and so date its pushes: the file header's own row.
func (self *MailEraser) trashHosted() (bool, error) {
	if self.hostedStorage != nil {
		if hosted, known := self.hostedStorage(); known {
			return hosted, nil
		}
	}
	return false, ErrMailTrashStorageUnsure
}

// Whether err says a month can't be judged for now: its own segments do not read, or a change of them waits in this
// device's queue, for a holder that may never answer again. Another try at once would not change it, and it says nothing
// of the other months.
func mailTrashMonthUnread(err error) bool {
	return errors.Is(err, ErrMailStoreQueued) || errors.Is(err, ErrMailSegmentInvalid) || errors.Is(err, ErrMailStoreTooLarge) || errors.Is(err, ErrEvsEntryRefused) ||
		errors.Is(err, ErrEvsObjectMissing)
}

// Whether err refuses an erasure for one of its messages, before anything of it is destroyed: one with no slot of its
// own, one that is gone, or, in a format-2 mailbox, more documents than one CUT lists.
func mailTrashBatchRefused(err error) bool {
	return errors.Is(err, ErrMailNotShreddable) || errors.Is(err, ErrMailMessageAbsent) || errors.Is(err, ErrMailEraseBatchTooLarge)
}

// Erases a month's due messages, batchCount an erasure, the clock judged and f/ read again before each. A refused
// erasure is tried again with half its messages, so what refuses it is found and passed over alone. True where an
// erasure holds up the next (MailErasure.holdsUp), which ends the shred.
func (self *MailEraser) shredMonth(ctx context.Context, flags mailStore, month MailYearMonth, dates *mailTrashDates, batchCount int, shred *MailTrashShred) (bool, error) {
	refused := map[Id]bool{}
	size := batchCount
	for {
		now, err := self.trashNow()
		if err != nil {
			return false, err
		}
		hosted, err := self.trashHosted()
		if err != nil {
			return false, err
		}
		trash, err := self.trashOf(ctx, flags, month, now, hosted, dates)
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
		if erasure.holdsUp() {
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

// The op's own time, its writer's.
func (self mailTrashOp) time() time.Time {
	return time.UnixMilli(int64(min(MailHlcWallMillis(self.hlc), mailLastMillis)))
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

// month's trash at now, trashNow's, hosted as trashHosted answers: the file header's due, own, ahead, fresh and whose
// rows. A segment that does not parse whole may hold a message's way out of trash past its fault, so the month is not
// judged.
func (self *MailEraser) trashOf(ctx context.Context, flags mailStore, month MailYearMonth, now time.Time, hosted bool, dates *mailTrashDates) (*mailMonthTrash, error) {
	// a waiting change can be of a segment the holder does not list yet, where no read of the listed ones meets it
	queued, err := mailStoreHolderOf(self.store).queuedPaths(ctx, MailFlagDirectory(month))
	if err != nil {
		return nil, err
	}
	if 0 < len(queued) {
		return nil, ErrMailStoreQueued
	}
	numbers, err := mailListSegments(ctx, flags, MailFlagDirectory(month))
	if err != nil {
		return nil, err
	}
	merger := newMailFlagMerger(func(messageId Id) bool {
		_, erased := self.erased.erased(messageId)
		return !erased
	})
	// where each trash op sits, and the segments whose newest push a clock that ran ahead dated
	opSegments := map[mailTrashOp]uint64{}
	aheadSegments := map[uint64]bool{}
	present := now.Add(self.settings.TrashClockMaxAhead)
	for _, n := range numbers {
		segment, pushTime, err := self.store.ReadNewest(ctx, MailFlagPath(month, n), mailFlagSegmentReadMaxByteCount)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		aheadSegments[n] = present.Before(pushTime)
		if err := merger.addSegment(segment); err != nil {
			return nil, err
		}
		if err := mailTrashOps(segment, func(op mailTrashOp) { opSegments[op] = n }); err != nil {
			return nil, err
		}
	}
	trash := &mailMonthTrash{}
	pushedBy := now.Add(-self.settings.TrashRetention)
	// the winning trash ops with more to judge than a date or an own time still within the retention, by segment, and
	// their messages
	judged := map[uint64][]mailTrashOp{}
	judgedIds := map[Id]bool{}
	for _, winner := range merger.winners() {
		if winner.GetOp() != protocol.MailFlagKind_MAIL_FLAG_TRASH || !winner.GetSet() {
			continue
		}
		op := mailTrashOp{messageId: Id(winner.GetMessageId()), writerId: Id(winner.GetSidecarId()), hlc: winner.GetHlc()}
		n, opTime := opSegments[op], op.time()
		date, kept := dates.kept(op)
		if kept && pushedBy.Before(date) || !kept && hosted && !aheadSegments[n] && pushedBy.Before(opTime) && !present.Before(opTime) {
			trash.waiting += 1
			continue
		}
		judged[n] = append(judged[n], op)
		judgedIds[op.messageId] = true
	}
	if len(judgedIds) == 0 {
		return trash, nil
	}
	listedIds, err := self.listedOf(ctx, month, judgedIds)
	if err != nil {
		return nil, err
	}
	// the trash ops f/ held in segment n at a push dated by or earlier
	pushedOps := func(n uint64, by time.Time) (map[mailTrashOp]bool, bool, error) {
		pushed, err := self.store.ReadPushedBy(ctx, MailFlagPath(month, n), by, present, mailFlagSegmentReadMaxByteCount)
		if err != nil {
			return nil, false, err
		}
		held := map[mailTrashOp]bool{}
		// an op of it before a fault was pushed with it all the same
		if err := mailTrashOps(pushed.Content, func(op mailTrashOp) { held[op] = true }); err != nil && !errors.Is(err, ErrMailSegmentInvalid) {
			return nil, false, err
		}
		return held, pushed.Cut, nil
	}
	for n, ops := range judged {
		// what neither a kept date nor the op's own time decides
		undecided := []mailTrashOp{}
		for _, op := range ops {
			_, kept := dates.kept(op)
			switch {
			case !listedIds[op.messageId]:
				trash.elsewhere += 1
			case kept:
				trash.due = append(trash.due, op.messageId)
			case !hosted || present.Before(op.time()):
				dates.start(op, now)
				trash.waiting += 1
			default:
				undecided = append(undecided, op)
			}
		}
		if aheadSegments[n] && 0 < len(undecided) {
			// an op that no push dated by now holds came with a push that a clock ahead dated
			held, _, err := pushedOps(n, present)
			if err != nil {
				return nil, err
			}
			undecided = slices.DeleteFunc(undecided, func(op mailTrashOp) bool {
				if held[op] {
					return false
				}
				dates.start(op, now)
				trash.waiting += 1
				return true
			})
		}
		aged := slices.DeleteFunc(undecided, func(op mailTrashOp) bool { return pushedBy.Before(op.time()) })
		trash.waiting += len(undecided) - len(aged)
		if len(aged) == 0 {
			continue
		}
		held, cut, err := pushedOps(n, pushedBy)
		if err != nil {
			return nil, err
		}
		for _, op := range aged {
			if held[op] {
				trash.due = append(trash.due, op.messageId)
				continue
			}
			trash.waiting += 1
			if cut {
				dates.start(op, now)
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

// See mailEraseStore.
func (self *mailEraseEvsStore) ReadNewest(ctx context.Context, path string, maxByteCount int) ([]byte, time.Time, error) {
	content, info, err := self.readInfoAtHolder(ctx, path, maxByteCount)
	if err != nil {
		return nil, time.Time{}, err
	}
	return content, info.Time, nil
}

// The most versions in a row, each dated by a clock that ran ahead, that ReadPushedBy passes over to go on.
const mailPushedAheadMaxCount = 16

// See mailEraseStore: the newest version, or the newest of the older ones by a search over their numbers, which run
// without a gap in a path never removed, as an f/ segment is. A version evs serves no more, a dropped history's, is
// older than any it serves. The search takes the times to rise with the versions, but for those a clock that ran ahead
// dated, which it passes over.
func (self *mailEraseEvsStore) ReadPushedBy(ctx context.Context, path string, by time.Time, present time.Time, maxByteCount int) (*mailPushedContent, error) {
	pushed := &mailPushedContent{}
	// one version, kept where it stood by then: its number, and whether a clock ahead dated it
	read := func(version uint64) (number uint64, stood bool, ahead bool, returnErr error) {
		out := &mailBoundedBuffer{maxByteCount: maxByteCount}
		args := &EvsReadArgs{RefName: self.refName, Path: path, Version: version, Fresh: version == 0, NoWait: true}
		readVersion := self.repo.ReadVersion
		if version == 0 {
			readVersion = self.repo.ReadHead
		}
		info, err := readVersion(ctx, args, out)
		if version != 0 && (errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrEvsCollected) || errors.Is(err, ErrEvsDropped)) {
			return version, true, false, nil
		}
		if err != nil {
			return 0, false, false, err
		}
		if stood = !by.Before(info.Time); stood {
			pushed.Stood, pushed.Content = true, out.buffer.Bytes()
		}
		return info.Version, stood, present.Before(info.Time), nil
	}
	newer, stood, _, err := read(0)
	if err != nil {
		return nil, err
	}
	if stood {
		return pushed, nil
	}
	older := uint64(0)
	for older+1 < newer {
		middle := older + (newer-older)/2
		version, stood, ahead, err := read(middle)
		for count := 1; err == nil && ahead && version+1 < newer; count += 1 {
			if mailPushedAheadMaxCount <= count {
				pushed.Cut = true
				break
			}
			version, stood, ahead, err = read(version + 1)
		}
		switch {
		case err != nil:
			return nil, err
		case stood:
			older = version
		default:
			newer = middle
		}
	}
	return pushed, nil
}
