//go:build !ios_extension

// An erasure's parts (§15.7, §11.12's closure and rekey rows; MAIL-M7-16): for each whole i/ segment that lists a
// message of the erasure, one CLOSURE writes the segment again without those rows, a whole checkpoint under a fresh
// key, and one ERASE then destroys the replaced chain's keys, the slot of every version the path retained before it.
//
//	older    a busy segment has more versions than one ERASE takes keys of. The older ones' go first, a portion an
//	         ERASE (evs_erase_versions.go), so the CLOSURE and the ERASE after it name the standing chain's and at
//	         most a portion more
//	rows     a part takes out only its own erasure's rows, so each erasure completes by its own last part whatever
//	         other erasures of the repo do, and a segment two erasures list is re-keyed by each
//	conflict another writer's append lands under a part: the CLOSURE meets 409 on the segment, and the part reads it
//	         again and goes again. The writer that loses to a CLOSURE reads the segment again in the same way and
//	         appends to what the CLOSURE left, which holds no erased row (MailIndexWriter.Append), so no device
//	         writes an erased row back
//	wait     a CLOSURE evs refuses 429 ends the erasure's call as waiting, with the segments and bytes still to
//	         re-key and the time to try again; the parts before it stand
//	crash    between a CLOSURE and its ERASE the replaced chain's keys still stand: Resume finds the CLOSURE with
//	         its erasure's id and sends the ERASE its keys ask for
//
// The record lengths of the segment written again sum to less than the replaced chain's, so §11.12's closure bound
// holds. On every leg but the extension's.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"time"
)

// One i/ segment listing a message of an erasure, and its bytes as read.
type mailEraseSegment struct {
	segment   mailErasedSegment
	byteCount int64
}

// The i/ segments that list any of messages, in month and number order.
func (self *MailEraser) segmentsListing(ctx context.Context, messages []mailErasedMessage) ([]*mailEraseSegment, error) {
	months := []MailYearMonth{}
	for _, message := range messages {
		if !slices.Contains(months, message.Month) {
			months = append(months, message.Month)
		}
	}
	slices.Sort(months)
	listing := []*mailEraseSegment{}
	for _, month := range months {
		numbers, err := mailListSegments(ctx, self.store, MailIndexDirectory(month))
		if err != nil {
			return nil, err
		}
		for _, n := range numbers {
			content, _, err := self.store.Read(ctx, MailIndexPath(month, n), mailIndexSegmentReadMaxByteCount)
			if errors.Is(err, ErrEvsPathAbsent) {
				continue
			}
			if err != nil {
				return nil, err
			}
			_, removedCount, err := mailSegmentWithout(content, month, messages)
			if err != nil {
				return nil, err
			}
			if 0 < removedCount {
				listing = append(listing, &mailEraseSegment{segment: mailErasedSegment{Month: month, N: n}, byteCount: int64(len(content))})
			}
		}
	}
	return listing, nil
}

// A segment's bytes without the rows of messages under month, and how many rows that took out. A partial parse
// cannot establish which rows remain or supply a replacement for the segment.
func mailSegmentWithout(segment []byte, month MailYearMonth, messages []mailErasedMessage) ([]byte, int, error) {
	kept := []byte{}
	removedCount := 0
	err := mailSegmentRecords(segment, func(index int, record []byte) error {
		messageId, _, ok := mailIndexRecordKey(record)
		if ok && slices.ContainsFunc(messages, func(message mailErasedMessage) bool {
			return message.MessageId == messageId && message.Month == month
		}) {
			removedCount += 1
			return nil
		}
		kept = mailSegmentAppend(kept, record)
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return kept, removedCount, nil
}

// The erasure's i/ parts over segments, the segments listing its messages, one at a time, the last one's ERASE
// completing it where mayComplete says nothing else of it is left unproven. Fills erasure with where it stands: done
// once every part ran, but rewriting where no ERASE may say complete.
func (self *MailEraser) rewrite(ctx context.Context, erasure *MailErasure, segments []*mailEraseSegment, messages []mailErasedMessage, mayComplete bool) error {
	// the ones whose older versions evs doesn't show
	skipped := []*mailEraseSegment{}
	left := func(from int) {
		standing := slices.Concat(skipped, segments[from:])
		erasure.SegmentsLeft, erasure.BytesLeft = len(standing), 0
		for _, segment := range standing {
			erasure.BytesLeft += segment.byteCount
		}
	}
	for index, segment := range segments {
		left(index)
		paired, err := self.part(ctx, erasure.ErasureId, segment.segment, messages, mayComplete && index == len(segments)-1)
		if wait, refused := mailEraseRefusedForNow(err); refused {
			erasure.State = MailErasureWaiting
			erasure.NextTry = self.clock.Now().Add(wait)
			erasure.Finish = mailEraseFinish(erasure.NextTry, erasure.BytesLeft, self.settings.ClosureFloorByteCountPerDay)
			return nil
		}
		if errors.Is(err, ErrEvsSlotKeysIncomplete) {
			// its rows stay until evs shows the versions below them; the other segments go
			self.noteUnreached(erasure)
			skipped = append(skipped, segment)
			mayComplete = false
			continue
		}
		if errors.Is(err, ErrEvsEraseOutrun) {
			// the next call takes what was written meanwhile
			erasure.State = MailErasureRewriting
			return nil
		}
		if err != nil {
			erasure.State = MailErasureRewriting
			return err
		}
		if !paired {
			// Another writer took the listed row. Its CLOSURE may still need an ERASE. A fresh Resume can
			// recover those keys before any later segment or format-2 completion ends the erasure.
			erasure.State = MailErasureRewriting
			return self.complete(ctx, erasure, false)
		}
	}
	left(len(segments))
	erasure.NextTry, erasure.Finish = time.Time{}, time.Time{}
	if !mayComplete {
		// every key found is destroyed, and none of its ERASEs said complete (mail_erase_index.go)
		erasure.State = MailErasureRewriting
		return nil
	}
	erasure.State = MailErasureDone
	return nil
}

// Pairs a segment's CLOSURE with the ERASE of its replaced chain. False means the listed row disappeared first.
func (self *MailEraser) part(ctx context.Context, erasureId Id, segment mailErasedSegment, messages []mailErasedMessage, complete bool) (bool, error) {
	path := MailIndexPath(segment.Month, segment.N)
	end := &evsEraseEnd{}
	for attempt := 0; ; attempt += 1 {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		content, version, err := self.store.Read(ctx, path, mailIndexSegmentReadMaxByteCount)
		if errors.Is(err, ErrEvsPathAbsent) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		without, removedCount, err := mailSegmentWithout(content, segment.Month, messages)
		if err != nil {
			return false, err
		}
		if removedCount == 0 {
			// re-checkpointed already: a CLOSURE whose ERASE did not follow is Resume's
			return false, nil
		}
		keys, err := self.olderKeys(ctx, erasureId, segment, end)
		if err != nil {
			return false, err
		}
		if len(keys) == 0 {
			return false, ErrMailNotShreddable
		}
		testHookBarrier("mail.erase.closure.before", "")
		err = self.store.Closure(ctx, erasureId, path, without, version, keys)
		testHookBarrier("mail.erase.closure.after", "")
		if mailStoreConflictOn(err, path) && attempt < self.settings.SegmentRetryCount {
			// an append landed under the part: read the segment again
			continue
		}
		if err != nil {
			return false, err
		}
		testHookBarrier("mail.erase.keys.before", "")
		err = self.store.Erase(ctx, &EvsEraseArgs{
			ErasureId: erasureId, Keys: keys, Complete: complete, Note: mailErasureNote(nil, []mailErasedSegment{segment}),
		})
		testHookBarrier("mail.erase.keys.after", "")
		return err == nil, err
	}
}

// Destroys the keys of segment's older versions down to a portion, and answers those left: the standing version's, and
// the ones the ERASE after its CLOSURE takes with them. end is where the part's erasure ends.
func (self *MailEraser) olderKeys(ctx context.Context, erasureId Id, segment mailErasedSegment, end *evsEraseEnd) ([]*EvsErasedKey, error) {
	walk := self.pathWalk(MailIndexPath(segment.Month, segment.N), newEvsErasedStretches(erasureId, self.sidecarId, self.store.Erasures))
	walk.end = end
	portions := newMailErasePortions(self.store, func(keys []*EvsErasedKey, stretch *evsErasedStretch) error {
		testHookBarrier("mail.erase.older.before", "")
		err := self.store.Erase(ctx, &EvsEraseArgs{
			ErasureId: erasureId, Keys: keys, Note: mailErasureNote(nil, []mailErasedSegment{segment}), stretch: stretch,
		})
		testHookBarrier("mail.erase.older.after", "")
		return err
	})
	return portions.older(ctx, []*evsEraseWalk{walk})
}

// mailEraseStore over EvsRepo. Safe for concurrent use.
type mailEraseEvsStore struct {
	*mailVaultEvsStore
}

// EvsRepo.Closure of one path, a conflict as the store's.
func (self *mailEraseEvsStore) Closure(ctx context.Context, erasureId Id, path string, content []byte, ifVersion uint64, erased []*EvsErasedKey) error {
	_, err := self.repo.Closure(ctx, &EvsClosureArgs{
		ErasureId: erasureId, RefName: self.refName,
		Writes: []*EvsPathWrite{{Path: path, Content: bytes.NewReader(content), IfVersion: &ifVersion}},
		Erased: erased,
	})
	var conflict *EvsPathConflictError
	evsError, refused := EvsErrorOf(err)
	if errors.As(err, &conflict) || (refused && evsError.Status == http.StatusConflict) {
		// the path moved under the plan, or evs holds the CLOSURE to a version that is no longer the path's, a
		// duplicate CLOSURE's answer among them: the part reads the segment again and sees which
		return &MailStoreConflictError{Paths: []string{path}}
	}
	return err
}

// EvsRepo.ReadClosures of the main ref.
func (self *mailEraseEvsStore) Closures(ctx context.Context) ([]*EvsClosure, error) {
	return self.repo.ReadClosures(ctx, self.refName, 0)
}
