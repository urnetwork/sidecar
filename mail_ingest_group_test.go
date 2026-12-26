//go:build !ios_extension

// Reconciliation of a member's existing group references across a rewrite and a retry.

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// A CLOSURE and an append between syncs can leave the same number of rows with a different last message.
func TestMailGroupRefsCatchAnAppendAfterAClosure(t *testing.T) {
	ctx := t.Context()
	group := newMailTestStore()
	mailbox := &mailTestRemoveStore{mailTestStore: newMailTestStore()}
	erased := newMailIngestTestRepo()
	refs := newMailGroupRefs(NewId(), group, mailbox, erased.Erasures, nil)
	month := MailYearMonth(202611)
	first := testMailIndexEntry(1, testMailDayMillis(month, 1))
	kept := testMailIndexEntry(2, testMailDayMillis(month, 2))
	added := testMailIndexEntry(3, testMailDayMillis(month, 3))
	testMailAppend(t, group, first, kept)
	if result, err := refs.Sync(ctx); err != nil || result.Added != 2 {
		t.Fatalf("initial references: %+v, %v", result, err)
	}
	erased.erase(NewId(), mailErasureNote([]mailErasedMessage{{Month: month, MessageId: mailEntryId(first)}}, nil))
	group.put(MailIndexPath(month, 0), mailSegmentAppend(nil, testMailRecord(t, kept)))
	testMailAppend(t, group, added)
	if result, err := refs.Sync(ctx); err != nil || result.Dropped != 1 || result.Added != 1 {
		t.Fatalf("references after rewrite and append: %+v, %v", result, err)
	}
	if mailbox.file(MailGroupRefPath(month, mailEntryId(added))) == nil || mailbox.file(MailGroupRefPath(month, mailEntryId(first))) != nil {
		t.Fatal("the member's references do not match the rewritten group index")
	}
}

// A group segment past the 1 MiB every reader takes, which no writer makes, is passed over unread, as the view and the
// index build pass it (owner decision 815): the segment after it is still referenced.
func TestMailGroupRefsPassOverAnOversizedSegment(t *testing.T) {
	group := newMailTestStore()
	mailbox := &mailTestRemoveStore{mailTestStore: newMailTestStore()}
	refs := newMailGroupRefs(NewId(), group, mailbox, newMailIngestTestRepo().Erasures, nil)
	month := MailYearMonth(202611)
	entry := testMailIndexEntry(1, testMailDayMillis(month, 1))
	group.put(MailIndexPath(month, 0), make([]byte, MailIndexSegmentMaxByteCount+1))
	group.put(MailIndexPath(month, 1), mailSegmentAppend(nil, testMailRecord(t, entry)))
	result, err := refs.Sync(t.Context())
	if err != nil || result.Added != 1 || mailbox.file(MailGroupRefPath(month, mailEntryId(entry))) == nil {
		t.Fatalf("a sync past an oversized segment: %+v, %v", result, err)
	}
}

// A segment that does not open is passed over as an oversized one is, by a member's references and by the index build's
// list of messages: what the segments after it hold is referenced and listed. A read that fails still ends both.
func TestMailSegmentReadersPassOverOneThatDoesNotOpen(t *testing.T) {
	month := MailYearMonth(202611)
	away := errors.New("the store is away")
	entry := testMailIndexEntry(2, testMailDayMillis(month, 2))
	store := newMailTestStore()
	store.put(MailIndexPath(month, 0), mailSegmentAppend(nil, testMailRecord(t, testMailIndexEntry(1, testMailDayMillis(month, 1)))))
	store.put(MailIndexPath(month, 1), mailSegmentAppend(nil, testMailRecord(t, entry)))
	for _, readErr := range []error{ErrEvsSealInvalid, ErrEvsErased, ErrEvsObjectMissing, ErrEvsEntryRefused, away} {
		group := &mailUnopenedTestStore{mailStore: store, unopened: []string{MailIndexPath(month, 0)}, err: readErr}
		mailbox := &mailTestRemoveStore{mailTestStore: newMailTestStore()}
		result, err := newMailGroupRefs(NewId(), group, mailbox, newMailIngestTestRepo().Erasures, nil).Sync(t.Context())
		listed, listErr := (&mailIndexContent{store: group}).listMessages(t.Context())
		if readErr == away {
			if !errors.Is(err, away) || !errors.Is(listErr, away) {
				t.Errorf("a read that fails: %v, %v", err, listErr)
			}
			continue
		}
		if err != nil || result.Added != 1 || mailbox.file(MailGroupRefPath(month, mailEntryId(entry))) == nil {
			t.Errorf("%v: the references: %+v, %v", readErr, result, err)
		}
		if listErr != nil || len(listed) != 1 || listed[MailMessagePath(month, mailEntryId(entry))] == nil {
			t.Errorf("%v: the index build lists %d messages, %v", readErr, len(listed), listErr)
		}
	}
}

// A store whose cached head still names a segment's version that an erasure's CLOSURE replaced and its ERASE took the key
// of. A fresh read answers the version standing now, or freshErr where one is set.
type mailReplacedSegmentTestStore struct {
	*mailUnopenedTestStore
	freshErr error
}

func (self *mailReplacedSegmentTestStore) readFresh(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	if self.freshErr != nil {
		return nil, 0, self.freshErr
	}
	return self.mailStore.Read(ctx, path, maxByteCount)
}

// The index build reads a segment again, fresh, where an erasure destroyed the key of the version its first read met: the
// segment's other messages are listed. One erased when read fresh too is passed over, and a fresh read that fails ends the
// list.
func TestMailIndexBuildReadsASegmentAnErasureReplacedAgain(t *testing.T) {
	month := MailYearMonth(202611)
	away := errors.New("the store is away")
	store := newMailTestStore()
	for n := range uint64(2) {
		entry := testMailIndexEntry(n+1, testMailDayMillis(month, int(n)+1))
		store.put(MailIndexPath(month, n), mailSegmentAppend(nil, testMailRecord(t, entry)))
	}
	for _, c := range []struct {
		freshErr error
		listed   []Id
		err      error
	}{
		{listed: []Id{testMailId(1), testMailId(2)}},
		{freshErr: ErrEvsErased, listed: []Id{testMailId(2)}},
		{freshErr: away, err: away},
	} {
		replaced := &mailReplacedSegmentTestStore{
			mailUnopenedTestStore: &mailUnopenedTestStore{mailStore: store, unopened: []string{MailIndexPath(month, 0)}, err: ErrEvsErased},
			freshErr:              c.freshErr,
		}
		listed, err := (&mailIndexContent{store: replaced}).listMessages(t.Context())
		if !errors.Is(err, c.err) || len(listed) != len(c.listed) {
			t.Errorf("read fresh with %v: %d messages, %v", c.freshErr, len(listed), err)
		}
		for _, id := range c.listed {
			if listed[MailMessagePath(month, id)] == nil {
				t.Errorf("read fresh with %v: a message is missing", c.freshErr)
			}
		}
	}
}

// A mailbox that temporarily cannot commit one reference removal.
type mailGroupRefRemoveTestStore struct {
	*mailTestRemoveStore
	fail error
}

// Consumes the one injected failure, then uses the mailbox's version-checked removal.
func (self *mailGroupRefRemoveTestStore) Remove(ctx context.Context, path string, ifVersion uint64) error {
	if err := self.fail; err != nil {
		self.fail = nil
		return err
	}
	return self.mailTestRemoveStore.Remove(ctx, path, ifVersion)
}

// The erasure cursor advances only after the member's reference removal commits.
func TestMailGroupRefsRetryAFailedRemoval(t *testing.T) {
	ctx := t.Context()
	group := newMailTestStore()
	mailbox := &mailGroupRefRemoveTestStore{mailTestRemoveStore: &mailTestRemoveStore{mailTestStore: newMailTestStore()}}
	erased := newMailIngestTestRepo()
	refs := newMailGroupRefs(NewId(), group, mailbox, erased.Erasures, nil)
	month := MailYearMonth(202611)
	entry := testMailIndexEntry(1, testMailDayMillis(month, 1))
	id := mailEntryId(entry)
	testMailAppend(t, group, entry)
	if _, err := refs.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	erased.erase(NewId(), mailErasureNote([]mailErasedMessage{{Month: month, MessageId: id}}, nil))
	fail := errors.New("mailbox temporarily unavailable")
	mailbox.fail = fail
	if _, err := refs.Sync(ctx); !errors.Is(err, fail) {
		t.Fatalf("first removal: %v", err)
	}
	if result, err := refs.Sync(ctx); err != nil || result.Dropped != 1 || mailbox.file(MailGroupRefPath(month, id)) != nil {
		t.Fatalf("retried removal: %+v, %v", result, err)
	}
}
