//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The device an IMAP store test writes flags as.
var testMailImapSidecarId = testMailId(0xd1)

// A store over mailbox, on state, clocked at now.
func testMailImapStore(t *testing.T, mailbox mailStore, state SidecarStore, clock *mailTestClock) *MailImapStore {
	t.Helper()
	store, err := NewMailImapStore(&MailImapStoreArgs{
		MailboxId: testMailMailboxId,
		Mailbox:   mailbox,
		Hlc:       NewMailHlc(clock),
		SidecarId: testMailImapSidecarId,
		State:     state,
		Clock:     clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// The numbers and UIDs of a snapshot's messages, in UID order.
func testMailImapUids(snapshot *MailImapSnapshot) ([]uint64, []uint32) {
	numbers := []uint64{}
	uids := []uint32{}
	for _, message := range snapshot.Messages {
		id := message.Key.Id
		numbers = append(numbers, uint64(id[14])<<8|uint64(id[15]))
		uids = append(uids, message.Uid)
	}
	return numbers, uids
}

// Appends a message's entry and its m/ file, as ingest leaves them.
func testMailImapDeliver(t *testing.T, mailbox *mailTestStore, n uint64, timeMillis uint64) {
	t.Helper()
	entry := testMailIndexEntry(n, timeMillis)
	testMailAppend(t, mailbox, entry)
	mailbox.put(MailMessagePath(MailYearMonthOf(timeMillis), testMailId(n)), []byte("Subject: message\r\n\r\nbody\r\n"))
}

// UIDs are local, strictly rising in arrival order, and stable across a restart: a store made again over the same
// sealed state gives each message the UID it had and a new message the next.
func TestMailImapUidsRiseAndSurviveARestart(t *testing.T) {
	ctx := context.Background()
	mailbox := newMailTestStore()
	state := newTestMemoryStore()
	clock := &mailTestClock{now: time.UnixMilli(1793923200000)}
	base := uint64(1793923200000)
	testMailImapDeliver(t, mailbox, 2, base+2000)
	testMailImapDeliver(t, mailbox, 1, base+1000)
	store := testMailImapStore(t, mailbox, state, clock)
	snapshot, err := store.Select(ctx, "inbox")
	if err != nil {
		t.Fatal(err)
	}
	numbers, uids := testMailImapUids(snapshot)
	if !slices.Equal(numbers, []uint64{1, 2}) || !slices.Equal(uids, []uint32{1, 2}) || snapshot.Next != 3 || snapshot.Folder != MailImapFolderInbox {
		t.Fatalf("first select: %v %v next %d", numbers, uids, snapshot.Next)
	}
	validity := snapshot.Validity

	testMailImapDeliver(t, mailbox, 3, base+3000)
	restarted := testMailImapStore(t, mailbox, state, clock)
	snapshot, err = restarted.Select(ctx, MailImapFolderInbox)
	if err != nil {
		t.Fatal(err)
	}
	numbers, uids = testMailImapUids(snapshot)
	if !slices.Equal(numbers, []uint64{1, 2, 3}) || !slices.Equal(uids, []uint32{1, 2, 3}) || snapshot.Validity != validity {
		t.Fatalf("after a restart: %v %v validity %d, was %d", numbers, uids, snapshot.Validity, validity)
	}

	// a message that leaves the folder gives its UID up, and comes back under a new one
	testMailFlag(t, mailbox, 9, &MailFlagChange{Month: MailYearMonthOf(base + 1000), MessageId: testMailId(1), Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: true})
	snapshot, _ = restarted.Select(ctx, MailImapFolderInbox)
	if numbers, uids = testMailImapUids(snapshot); !slices.Equal(numbers, []uint64{2, 3}) || !slices.Equal(uids, []uint32{2, 3}) {
		t.Fatalf("after a trash: %v %v", numbers, uids)
	}
	testMailFlag(t, mailbox, 9, &MailFlagChange{Month: MailYearMonthOf(base + 1000), MessageId: testMailId(1), Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: false})
	snapshot, _ = restarted.Select(ctx, MailImapFolderInbox)
	if numbers, uids = testMailImapUids(snapshot); !slices.Equal(numbers, []uint64{2, 3, 1}) || !slices.Equal(uids, []uint32{2, 3, 4}) {
		t.Fatalf("after a restore: %v %v", numbers, uids)
	}
}

// A mailbox that counts the reads of its erasure notes, each of which a store on evs asks its server for.
type testMailImapErasureStore struct {
	*mailTestStore
	erasureReadCount int
}

// Counts the read; nothing was erased.
func (self *testMailImapErasureStore) Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) {
	self.erasureReadCount += 1
	return nil, nil
}

// A folder of several of a person's pages is listed whole on one read of the erasure notes, however many it holds.
func TestMailImapALongFolderReadsTheErasureNotesOnce(t *testing.T) {
	mailbox := &testMailImapErasureStore{mailTestStore: newMailTestStore()}
	clock := &mailTestClock{now: time.UnixMilli(1793923200000)}
	count := 3*DefaultMailStoreSettings().PageEntryCount + 1
	for n := range uint64(count) {
		testMailImapDeliver(t, mailbox.mailTestStore, n+1, 1793923200000+n)
	}
	snapshot, err := testMailImapStore(t, mailbox, newTestMemoryStore(), clock).Select(context.Background(), MailImapFolderInbox)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Messages) != count || mailbox.erasureReadCount != 1 {
		t.Fatalf("the folder lists %d of %d messages on %d reads of the erasure notes", len(snapshot.Messages), count, mailbox.erasureReadCount)
	}
}

// A lost UID store raises UIDVALIDITY: a folder's file gone, or the whole store gone with the clock moved on.
func TestMailImapLostUidsRaiseValidity(t *testing.T) {
	ctx := context.Background()
	mailbox := newMailTestStore()
	testMailImapDeliver(t, mailbox, 1, 1793923200000)
	state := newTestMemoryStore()
	clock := &mailTestClock{now: time.UnixMilli(1793923200000)}
	first, err := testMailImapStore(t, mailbox, state, clock).Select(ctx, MailImapFolderInbox)
	if err != nil {
		t.Fatal(err)
	}
	// the folder's file alone is lost: the issued validity still stands, so the new one is past it
	state.Remove("imap/" + mailImapUidFileName(MailImapFolderInbox))
	second, err := testMailImapStore(t, mailbox, state, clock).Select(ctx, MailImapFolderInbox)
	if err != nil {
		t.Fatal(err)
	}
	if second.Validity <= first.Validity {
		t.Errorf("a lost folder file kept validity %d, was %d", second.Validity, first.Validity)
	}
	// a file that does not decode is a lost one
	writer, _ := state.Create("imap/" + mailImapUidFileName(MailImapFolderInbox))
	writer.Write([]byte("{not json"))
	writer.Commit()
	third, err := testMailImapStore(t, mailbox, state, clock).Select(ctx, MailImapFolderInbox)
	if err != nil || third.Validity <= second.Validity {
		t.Errorf("a corrupt file: validity %d after %d, %v", third.Validity, second.Validity, err)
	}
	// the whole store lost, a minute on
	clock.now = clock.now.Add(time.Minute)
	fourth, err := testMailImapStore(t, mailbox, newTestMemoryStore(), clock).Select(ctx, MailImapFolderInbox)
	if err != nil || fourth.Validity <= third.Validity {
		t.Errorf("a lost store: validity %d after %d, %v", fourth.Validity, third.Validity, err)
	}
	// and a store that keeps its state keeps its validity
	fifth, _ := testMailImapStore(t, mailbox, state, clock).Select(ctx, MailImapFolderInbox)
	if fifth.Validity != third.Validity {
		t.Errorf("a kept store's validity moved: %d, was %d", fifth.Validity, third.Validity)
	}
}

// Flags round-trip through f/: a client's \Seen and \Flagged reach the mailbox's f/ as ops another device's view
// reads, \Deleted moves a message to Trash and clearing it there restores it, and a flag the store does not keep
// refuses, writing nothing.
func TestMailImapFlagsRoundTripThroughFlagOps(t *testing.T) {
	ctx := context.Background()
	mailbox := newMailTestStore()
	base := uint64(1793923200000)
	testMailImapDeliver(t, mailbox, 1, base+1000)
	testMailImapDeliver(t, mailbox, 2, base+2000)
	clock := &mailTestClock{now: time.UnixMilli(int64(base) + 5000)}
	store := testMailImapStore(t, mailbox, newTestMemoryStore(), clock)
	snapshot, err := store.Select(ctx, MailImapFolderInbox)
	if err != nil {
		t.Fatal(err)
	}
	revision, changed := store.Revision()
	if err := store.SetFlags(ctx, MailImapFolderInbox, snapshot.Messages[:1], []*MailImapFlagChange{{Flag: MailImapFlagSeen, Set: true}, {Flag: MailImapFlagFlagged, Set: true}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
	default:
		t.Error("a flag write woke no session")
	}
	if next, _ := store.Revision(); next != revision+1 {
		t.Errorf("revision %d after %d", next, revision)
	}
	// another device's view of the same mailbox
	other := testMailView(mailbox, nil, nil)
	flags, err := other.Flags(ctx, MailYearMonthOf(base+1000), testMailId(1))
	if err != nil || !flags.Seen || !flags.Flagged {
		t.Fatalf("another view read %+v, %v", flags, err)
	}
	snapshot, _ = store.Select(ctx, MailImapFolderInbox)
	if got := snapshot.Messages[0].ImapFlags(); !slices.Equal(got, []string{`\Flagged`, `\Seen`}) {
		t.Errorf("flags %v", got)
	}

	if err := store.SetFlags(ctx, MailImapFolderInbox, snapshot.Messages[1:], []*MailImapFlagChange{{Flag: MailImapFlagDeleted, Set: true}}); err != nil {
		t.Fatal(err)
	}
	trash, _ := store.Select(ctx, MailImapFolderTrash)
	if numbers, _ := testMailImapUids(trash); !slices.Equal(numbers, []uint64{2}) || !slices.Equal(trash.Messages[0].ImapFlags(), []string{`\Deleted`}) {
		t.Fatalf("trash %v", numbers)
	}
	if err := store.SetFlags(ctx, MailImapFolderTrash, trash.Messages, []*MailImapFlagChange{{Flag: MailImapFlagDeleted, Set: true}}); !errors.Is(err, ErrMailImapFlagRefused) {
		t.Errorf("\\Deleted in Trash: %v", err)
	}
	if err := store.SetFlags(ctx, MailImapFolderTrash, trash.Messages, []*MailImapFlagChange{{Flag: MailImapFlagDeleted, Set: false}}); err != nil {
		t.Fatal(err)
	}
	inbox, _ := store.Select(ctx, MailImapFolderInbox)
	if numbers, _ := testMailImapUids(inbox); !slices.Equal(numbers, []uint64{1, 2}) {
		t.Errorf("restored inbox %v", numbers)
	}
	before := len(mailbox.paths())
	if err := store.SetFlags(ctx, MailImapFolderInbox, inbox.Messages, []*MailImapFlagChange{{Flag: `\Answered`, Set: true}}); !errors.Is(err, ErrMailImapFlagRefused) {
		t.Errorf("\\Answered: %v", err)
	}
	if len(mailbox.paths()) != before {
		t.Error("a refused flag wrote")
	}
}

// An erasure expunges from a selected folder: PurgeMail wakes the session, the next select no longer lists the
// message, its UID is never given again, its bytes refuse, and a stale list that still shows it does not bring it
// back.
func TestMailImapErasureExpungesFromASelectedFolder(t *testing.T) {
	ctx := context.Background()
	mailbox := newMailTestStore()
	base := uint64(1793923200000)
	testMailImapDeliver(t, mailbox, 1, base+1000)
	testMailImapDeliver(t, mailbox, 2, base+2000)
	clock := &mailTestClock{now: time.UnixMilli(int64(base) + 5000)}
	store := testMailImapStore(t, mailbox, newTestMemoryStore(), clock)
	snapshot, err := store.Select(ctx, MailImapFolderInbox)
	if err != nil {
		t.Fatal(err)
	}
	body, err := store.Body(ctx, snapshot.Messages[0])
	if err != nil || body.Size() == 0 {
		t.Fatalf("body of %v: %v", body, err)
	}
	body.Close()
	_, changed := store.Revision()
	// the erasure's hint, while i/ still lists the message, as it does until the erasure's rewrite lands
	if err := store.PurgeMail(ctx, testMailMailboxId, []Id{testMailId(1)}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
	default:
		t.Error("a purge woke no selected session")
	}
	after, err := store.Select(ctx, MailImapFolderInbox)
	if err != nil {
		t.Fatal(err)
	}
	if numbers, uids := testMailImapUids(after); !slices.Equal(numbers, []uint64{2}) || !slices.Equal(uids, []uint32{2}) {
		t.Fatalf("after the purge %v %v", numbers, uids)
	}
	if _, err := store.Body(ctx, snapshot.Messages[0]); !errors.Is(err, ErrMailImapMessagePurged) {
		t.Errorf("a purged message's bytes: %v", err)
	}
	// purging again is nothing new, and a store made again remembers the purge
	if err := store.PurgeMail(ctx, testMailMailboxId, []Id{testMailId(1)}); err != nil {
		t.Fatal(err)
	}
	testMailImapDeliver(t, mailbox, 3, base+3000)
	again, _ := store.Select(ctx, MailImapFolderInbox)
	if numbers, uids := testMailImapUids(again); !slices.Equal(numbers, []uint64{2, 3}) || !slices.Equal(uids, []uint32{2, 3}) {
		t.Errorf("a purged message's UID came back: %v %v", numbers, uids)
	}
}

// Every one of the person's own labels a message carries is a folder beside the five, Archive \Archive among them
// (QD-1477); one that would read as one of the five is not, and nor is a label with a meaning of its own, which its
// folder shows.
func TestMailImapFoldersListTheLabels(t *testing.T) {
	ctx := context.Background()
	mailbox := newMailTestStore()
	base := uint64(1793923200000)
	testMailImapDeliver(t, mailbox, 1, base+1000)
	month := MailYearMonthOf(base + 1000)
	for _, label := range []string{"receipts", "inbox", "a/b", "Archive", MailLabelSent, MailLabelSpam, MailLabelNotSpam, MailLabelArchive} {
		testMailFlag(t, mailbox, 9, &MailFlagChange{Month: month, MessageId: testMailId(1), Kind: protocol.MailFlagKind_MAIL_FLAG_LABEL, Set: true, Label: label})
	}
	store := testMailImapStore(t, mailbox, newTestMemoryStore(), &mailTestClock{now: time.UnixMilli(int64(base))})
	folders, err := store.Folders(ctx)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	uses := map[string]string{}
	for _, folder := range folders {
		names = append(names, folder.Name)
		uses[folder.Name] = folder.SpecialUse
	}
	if !slices.Equal(names, []string{"INBOX", "Sent", "Trash", "Spam", "Archive", "receipts"}) {
		t.Errorf("folders %v", names)
	}
	if uses["Archive"] != `\Archive` || uses["Sent"] != `\Sent` || uses["Trash"] != `\Trash` || uses["Spam"] != `\Junk` || uses["INBOX"] != "" || uses["receipts"] != "" {
		t.Errorf("special uses %v", uses)
	}
	snapshot, err := store.Select(ctx, "receipts")
	if err != nil || len(snapshot.Messages) != 1 {
		t.Errorf("the label folder %v %v", snapshot, err)
	}
	for _, name := range []string{"a/b", MailLabelSent, MailLabelSpam, MailLabelNotSpam, MailLabelArchive} {
		if _, err := store.Select(ctx, name); !errors.Is(err, ErrMailImapFolderAbsent) {
			t.Errorf("a label folder %q: %v", name, err)
		}
	}
}

// The archive label and the flags a move reads off another device's view of the mailbox.
func testMailImapArchived(t *testing.T, mailbox mailStore, n uint64, timeMillis uint64) (bool, bool) {
	t.Helper()
	flags, err := testMailView(mailbox, nil, nil).Flags(context.Background(), MailYearMonthOf(timeMillis), testMailId(n))
	if err != nil {
		t.Fatal(err)
	}
	return flags.HasLabel(MailLabelArchive), flags.Trash
}

// MOVE into Archive sets the archive label, which another device reads, and takes the message out of INBOX; MOVE back
// clears it; COPY into Archive archives as well; MOVE from Archive into Trash keeps the label, so a restore from Trash
// returns the message to Archive, and MOVE from Trash into Archive clears trash. Each answers the destination's
// snapshot, where the message holds its UID, and rises the store's revision.
func TestMailImapTransferArchivesAndRestores(t *testing.T) {
	ctx := context.Background()
	mailbox := newMailTestStore()
	base := uint64(1793923200000)
	testMailImapDeliver(t, mailbox, 1, base+1000)
	testMailImapDeliver(t, mailbox, 2, base+2000)
	clock := &mailTestClock{now: time.UnixMilli(int64(base) + 5000)}
	store := testMailImapStore(t, mailbox, newTestMemoryStore(), clock)
	inbox, err := store.Select(ctx, MailImapFolderInbox)
	if err != nil {
		t.Fatal(err)
	}
	revision, changed := store.Revision()
	archive, err := store.Transfer(ctx, MailImapFolderInbox, MailImapFolderArchive, inbox.Messages[:1], true)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
	default:
		t.Error("a move woke no session")
	}
	if next, _ := store.Revision(); next != revision+1 {
		t.Errorf("revision %d after %d", next, revision)
	}
	if numbers, uids := testMailImapUids(archive); archive.Folder != MailImapFolderArchive || !slices.Equal(numbers, []uint64{1}) || uids[0] == 0 {
		t.Fatalf("archive after the move %v %v", numbers, uids)
	}
	if archived, trash := testMailImapArchived(t, mailbox, 1, base+1000); !archived || trash {
		t.Errorf("another device reads archived %t, trash %t", archived, trash)
	}
	if after, _ := store.Select(ctx, MailImapFolderInbox); !slices.Equal(testMailImapNumbers(after), []uint64{2}) {
		t.Errorf("inbox after the move %v", testMailImapNumbers(after))
	}

	// back to INBOX: the label cleared
	inboxAgain, err := store.Transfer(ctx, MailImapFolderArchive, "inbox", archive.Messages, true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(testMailImapNumbers(inboxAgain), []uint64{2, 1}) {
		t.Errorf("inbox after the move back %v", testMailImapNumbers(inboxAgain))
	}
	if archived, _ := testMailImapArchived(t, mailbox, 1, base+1000); archived {
		t.Error("the move back left the label")
	}

	// COPY into Archive archives too
	inbox, _ = store.Select(ctx, MailImapFolderInbox)
	archive, err = store.Transfer(ctx, MailImapFolderInbox, MailImapFolderArchive, inbox.Messages, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(testMailImapNumbers(archive), []uint64{1, 2}) {
		t.Errorf("archive after the copy %v", testMailImapNumbers(archive))
	}
	if after, _ := store.Select(ctx, MailImapFolderInbox); len(after.Messages) != 0 {
		t.Errorf("a copy into Archive left %v in INBOX", testMailImapNumbers(after))
	}

	// into Trash the label stays, so out of Trash it is archived again; MOVE from Trash into Archive clears trash
	trash, err := store.Transfer(ctx, MailImapFolderArchive, MailImapFolderTrash, archive.Messages[:1], true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(testMailImapNumbers(trash), []uint64{1}) {
		t.Fatalf("trash after the move %v", testMailImapNumbers(trash))
	}
	if archived, inTrash := testMailImapArchived(t, mailbox, 1, base+1000); !archived || !inTrash {
		t.Errorf("into Trash: archived %t, trash %t", archived, inTrash)
	}
	if err := store.SetFlags(ctx, MailImapFolderTrash, trash.Messages, []*MailImapFlagChange{{Flag: MailImapFlagDeleted, Set: false}}); err != nil {
		t.Fatal(err)
	}
	if restored, _ := store.Select(ctx, MailImapFolderArchive); !slices.Equal(testMailImapNumbers(restored), []uint64{1, 2}) {
		t.Errorf("a restore from Trash: archive %v", testMailImapNumbers(restored))
	}
	archive, _ = store.Select(ctx, MailImapFolderArchive)
	trash, err = store.Transfer(ctx, MailImapFolderArchive, MailImapFolderTrash, archive.Messages[1:], true)
	if err != nil || !slices.Equal(testMailImapNumbers(trash), []uint64{2}) {
		t.Fatalf("message 2 into Trash %v %v", testMailImapNumbers(trash), err)
	}
	archive, err = store.Transfer(ctx, MailImapFolderTrash, MailImapFolderArchive, trash.Messages, true)
	if err != nil || !slices.Equal(testMailImapNumbers(archive), []uint64{1, 2}) {
		t.Fatalf("message 2 back into Archive %v %v", testMailImapNumbers(archive), err)
	}
	if archived, inTrash := testMailImapArchived(t, mailbox, 2, base+2000); !archived || inTrash {
		t.Errorf("out of Trash into Archive: archived %t, trash %t", archived, inTrash)
	}
}

// The numbers of a snapshot's messages, in UID order.
func testMailImapNumbers(snapshot *MailImapSnapshot) []uint64 {
	numbers, _ := testMailImapUids(snapshot)
	return numbers
}

// The moves the store does not make refuse and write nothing: into Sent, Spam or a label's folder; a COPY anywhere but
// Archive; a folder into itself; a spam message into Archive or INBOX, since spam keeps its precedence; a MOVE out of
// Sent or a label's folder but into Trash; and a COPY out of Trash, which leaves the message in trash. A name no folder
// has is ErrMailImapFolderAbsent, and a message no longer where the client saw it is passed over while the rest move.
func TestMailImapTransferRefusals(t *testing.T) {
	ctx := context.Background()
	mailbox := newMailTestStore()
	base := uint64(1793923200000)
	for n := uint64(1); n <= 5; n += 1 {
		testMailImapDeliver(t, mailbox, n, base+n*1000)
	}
	month := MailYearMonthOf(base + 1000)
	label := func(n uint64, name string) *MailFlagChange {
		return &MailFlagChange{Month: month, MessageId: testMailId(n), Kind: protocol.MailFlagKind_MAIL_FLAG_LABEL, Set: true, Label: name}
	}
	testMailFlag(t, mailbox, 9, label(2, MailLabelSpam), label(3, MailLabelSent), label(4, "receipts"))
	clock := &mailTestClock{now: time.UnixMilli(int64(base) + 9000)}
	store := testMailImapStore(t, mailbox, newTestMemoryStore(), clock)
	snapshot := func(folder string) *MailImapSnapshot {
		t.Helper()
		selected, err := store.Select(ctx, folder)
		if err != nil {
			t.Fatal(err)
		}
		return selected
	}
	inbox, spam, sent, receipts := snapshot(MailImapFolderInbox), snapshot(MailImapFolderSpam), snapshot(MailImapFolderSent), snapshot("receipts")
	if !slices.Equal(testMailImapNumbers(inbox), []uint64{1, 4, 5}) || !slices.Equal(testMailImapNumbers(spam), []uint64{2}) ||
		!slices.Equal(testMailImapNumbers(sent), []uint64{3}) || !slices.Equal(testMailImapNumbers(receipts), []uint64{4}) {
		t.Fatalf("inbox %v, spam %v, sent %v, receipts %v", testMailImapNumbers(inbox), testMailImapNumbers(spam), testMailImapNumbers(sent), testMailImapNumbers(receipts))
	}
	before := mailbox.paths()
	beforeOps, _, err := mailbox.Read(ctx, MailFlagPath(month, 0), mailFlagSegmentReadMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		from     string
		to       string
		messages []*MailImapMessage
		move     bool
	}{
		{from: MailImapFolderInbox, to: MailImapFolderSent, messages: inbox.Messages, move: true},
		{from: MailImapFolderInbox, to: MailImapFolderSpam, messages: inbox.Messages, move: true},
		{from: MailImapFolderInbox, to: "receipts", messages: inbox.Messages, move: true},
		{from: MailImapFolderInbox, to: "receipts", messages: inbox.Messages, move: false},
		{from: MailImapFolderInbox, to: MailImapFolderTrash, messages: inbox.Messages, move: false},
		{from: MailImapFolderInbox, to: MailImapFolderInbox, messages: inbox.Messages, move: true},
		{from: MailImapFolderInbox, to: "inbox", messages: inbox.Messages, move: true},
		{from: MailImapFolderSpam, to: MailImapFolderArchive, messages: spam.Messages, move: true},
		{from: MailImapFolderSpam, to: MailImapFolderArchive, messages: spam.Messages, move: false},
		{from: MailImapFolderSpam, to: MailImapFolderInbox, messages: spam.Messages, move: true},
		{from: MailImapFolderSent, to: MailImapFolderArchive, messages: sent.Messages, move: true},
		{from: MailImapFolderSent, to: MailImapFolderInbox, messages: sent.Messages, move: true},
		{from: "receipts", to: MailImapFolderArchive, messages: receipts.Messages, move: true},
		{from: "receipts", to: MailImapFolderInbox, messages: receipts.Messages, move: true},
	} {
		if _, err := store.Transfer(ctx, c.from, c.to, c.messages, c.move); !errors.Is(err, ErrMailImapMoveRefused) {
			t.Errorf("%s into %s, move %t: %v", c.from, c.to, c.move, err)
		}
	}
	for _, c := range [][2]string{{"a/b", MailImapFolderArchive}, {MailImapFolderInbox, "a/b"}, {MailImapFolderInbox, MailLabelArchive}} {
		if _, err := store.Transfer(ctx, c[0], c[1], inbox.Messages, true); !errors.Is(err, ErrMailImapFolderAbsent) {
			t.Errorf("%s into %s: %v", c[0], c[1], err)
		}
	}
	afterOps, _, err := mailbox.Read(ctx, MailFlagPath(month, 0), mailFlagSegmentReadMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(mailbox.paths(), before) || !bytes.Equal(afterOps, beforeOps) {
		t.Error("a refused move wrote")
	}

	// a labeled message and a sent copy still go to Trash, and a COPY out of Trash into Archive refuses
	if _, err := store.Transfer(ctx, "receipts", MailImapFolderTrash, receipts.Messages, true); err != nil {
		t.Errorf("a labeled message into Trash: %v", err)
	}
	if _, err := store.Transfer(ctx, MailImapFolderSent, MailImapFolderTrash, sent.Messages, true); err != nil {
		t.Errorf("a sent copy into Trash: %v", err)
	}
	if _, err := store.Transfer(ctx, MailImapFolderTrash, MailImapFolderArchive, snapshot(MailImapFolderTrash).Messages, false); !errors.Is(err, ErrMailImapMoveRefused) {
		t.Errorf("a copy out of Trash: %v", err)
	}

	// another device archived 1 and this one trashed 4 since the client's INBOX: both are passed over, and 5 moves
	testMailFlag(t, mailbox, 9, label(1, MailLabelArchive))
	trash, err := store.Transfer(ctx, MailImapFolderInbox, MailImapFolderTrash, inbox.Messages, true)
	if err != nil {
		t.Fatal(err)
	}
	// in UID order, which is the order they reached Trash in
	if !slices.Equal(testMailImapNumbers(trash), []uint64{4, 3, 5}) {
		t.Errorf("trash after a stale move %v", testMailImapNumbers(trash))
	}
	if archived, inTrash := testMailImapArchived(t, mailbox, 1, base+1000); !archived || inTrash {
		t.Errorf("the message archived elsewhere: archived %t, trash %t", archived, inTrash)
	}
}
