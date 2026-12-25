//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

package sidecar

// What a rebuilt call says of the mail it read (DESIGN-COMPUTE §24.9; D-MAILCAL-8): the mail tools' own reading of the
// mailbox is asked, so a group's message a listing named stands, one that waits in a read-only mailbox stands, a device
// paired with a receiver asks the receiver, and erased is said of no message this device merely cannot read. Synthetic
// values only.

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A mailbox whose erasure ref names messages of month.
type testMailErasedStore struct {
	*mailTestStore
	month  MailYearMonth
	erased []Id
}

// See mailEvsStore.
func (self *testMailErasedStore) Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) {
	messages := []mailErasedMessage{}
	for _, id := range self.erased {
		messages = append(messages, mailErasedMessage{Month: self.month, MessageId: id})
	}
	return []*EvsErasure{{Version: 1, ErasureId: testMailId(0xee), Note: mailErasureNote(messages, nil)}}, nil
}

// A listing names the mailbox, whichever repo its messages are in. Where a part of the month does not read, a group's this
// device lost its key to say, a message this device misses is unknown and not erased, but for one whose tombstone it reads.
func TestHarnessMailPresenceOfAGroupsMessages(t *testing.T) {
	mail := newTestHarnessMail(t, nil)
	month := MailYearMonth(202611)
	mailbox, group := &testMailErasedStore{mailTestStore: newMailTestStore(), month: month, erased: []Id{testMailId(4)}}, newMailTestStore()
	testMailAppend(t, mailbox, testMailIndexEntry(1, testMailDayMillis(month, 1)))
	testMailAppend(t, group, testMailIndexEntry(2, testMailDayMillis(month, 2)))
	refer := func(messageNumber uint64, repoId Id) {
		content, err := proto.Marshal(&protocol.MailGroupRef{RepoId: repoId.Bytes(), MessageId: testMailId(messageNumber).Bytes()})
		if err != nil {
			t.Fatal(err)
		}
		mailbox.put(MailGroupRefPath(month, testMailId(messageNumber)), content)
	}
	refer(2, testMailGroupId)
	lost := testMailId(0xdd)
	stands := func(repoId Id, messageNumber uint64) error {
		view := NewMailView(&MailViewArgs{
			MailboxId: mail.mailboxId, Mailbox: mailbox, Settings: DefaultMailStoreSettings(),
			Groups: func(ctx context.Context, repoId Id) (mailStore, error) {
				if repoId == testMailGroupId {
					return group, nil
				}
				return nil, ErrEvsPathAbsent
			},
		})
		client := mail.world.client
		client.stateLock.Lock()
		client.views[mail.mailboxId] = view
		client.stateLock.Unlock()
		reference := &SessionMailReference{RepoId: repoId, MessageIds: []string{MailMessageRefText(month, testMailId(messageNumber))}}
		return NewHarnessMailPresence(mail.tools).Stands(t.Context(), reference)
	}
	for _, c := range []struct {
		name          string
		repoId        Id
		messageNumber uint64
		want          error
	}{
		{name: "a listing of the mailbox's own", repoId: mail.mailboxId, messageNumber: 1},
		{name: "a listing of a group's", repoId: mail.mailboxId, messageNumber: 2},
		{name: "a read of a group's", repoId: testMailGroupId, messageNumber: 2},
		{name: "a listing whose mailbox had no id here", messageNumber: 2},
		{name: "a read of another repo's", repoId: testMailId(0xaa), messageNumber: 2, want: errHarnessMailNotTheMessage},
		{name: "one no month holds", repoId: mail.mailboxId, messageNumber: 9, want: ErrSessionMailErased},
	} {
		if err := stands(c.repoId, c.messageNumber); !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	// the group of message 3 is one this device no longer reads
	refer(3, lost)
	for _, repoId := range []Id{mail.mailboxId, lost} {
		if err := stands(repoId, 3); err == nil || errors.Is(err, ErrSessionMailErased) {
			t.Errorf("a message this device cannot read, named in %s: %v", repoId, err)
		}
	}
	if err := stands(mail.mailboxId, 4); !errors.Is(err, ErrSessionMailErased) {
		t.Errorf("a message whose tombstone stands in the mailbox: %v", err)
	}
	if err := stands(mail.mailboxId, 1); err != nil {
		t.Errorf("a message beside one this device cannot read: %v", err)
	}
}

// A message that waits in a read-only mailbox, which the mail tools list and read, stands.
func TestHarnessMailPresenceOfAWaitingMessage(t *testing.T) {
	mail := newTestHarnessMail(t, nil)
	received := mail.world.ingest.depositMessage(testMailIngestMessage("Rehearsal", "at seven, bring the score"))
	end := time.UnixMilli(1796601600000).UTC()
	run := &mailComponentRun{ctx: t.Context(), cancel: func() {}, ingestor: mail.world.ingest.ingestor(func(args *MailIngestArgs) {
		args.Waits = func() bool { return true }
	})}
	client := mail.world.client
	client.stateLock.Lock()
	client.componentRun = run
	client.binding.Grace = func() *MailGrace { return &MailGrace{Kind: StorageGraceKindLapse, End: end, Hosted: true} }
	client.stateLock.Unlock()
	month := MailYearMonthOf(testMailIngestReceiveMillis)
	if _, err := client.Read(t.Context(), &MailReadArgs{Month: month, Id: received.id}); err != nil {
		t.Fatalf("the waiting message does not read: %v", err)
	}
	presence := NewHarnessMailPresence(mail.tools)
	reference := func(id Id) *SessionMailReference {
		return &SessionMailReference{RepoId: mail.mailboxId, MessageIds: []string{MailMessageRefText(month, id)}}
	}
	if err := presence.Stands(t.Context(), reference(received.id)); err != nil {
		t.Errorf("a message that waits: %v", err)
	}
	if err := presence.Stands(t.Context(), reference(NewId())); !errors.Is(err, ErrSessionMailErased) {
		t.Errorf("a message that neither stands nor waits: %v", err)
	}
}

// A message missing from a month the receiver reads in part is unknown to the device paired with it too, as it is to the
// receiver, and no message for its screens as before.
func TestHarnessMailPresenceOfAMonthTheReceiverReadsInPart(t *testing.T) {
	pair := newMailRemoteTestPair(t)
	device, receiver := pair.paired.client, pair.receiver.client
	tools, err := NewHarnessMailTools(&HarnessMailToolsArgs{
		Mail: func() (*MailClient, error) { return device, nil }, MailboxId: device.readMailboxId,
	})
	if err != nil {
		t.Fatal(err)
	}
	month := MailYearMonth(202611)
	mailbox := newMailTestStore()
	testMailAppend(t, mailbox, testMailIndexEntry(1, testMailDayMillis(month, 1)))
	bind := func() {
		view := NewMailView(&MailViewArgs{
			MailboxId: pair.mailboxId, Mailbox: mailbox, Settings: DefaultMailStoreSettings(),
			Groups: func(ctx context.Context, repoId Id) (mailStore, error) { return nil, ErrEvsPathAbsent },
		})
		receiver.stateLock.Lock()
		defer receiver.stateLock.Unlock()
		receiver.views[pair.mailboxId] = view
	}
	missing := &MailReadArgs{Month: month, Id: testMailId(3)}
	stands := func() error {
		return NewHarnessMailPresence(tools).Stands(t.Context(), &SessionMailReference{MessageIds: []string{MailMessageRefText(month, missing.Id)}})
	}
	bind()
	if err := stands(); !errors.Is(err, ErrSessionMailErased) {
		t.Errorf("a message missing from a month the receiver reads whole: %v", err)
	}
	// its group is one the receiver no longer reads
	content, err := proto.Marshal(&protocol.MailGroupRef{RepoId: testMailId(0xdd).Bytes(), MessageId: missing.Id.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	mailbox.put(MailGroupRefPath(month, missing.Id), content)
	bind()
	if err := stands(); err == nil || errors.Is(err, ErrSessionMailErased) {
		t.Errorf("a message the receiver cannot read: %v", err)
	}
	if _, err := device.Read(t.Context(), missing); !errors.Is(err, ErrMailViewEntryAbsent) {
		t.Errorf("a read of it: %v", err)
	}
}

// A device paired with a receiver holds none of its mail: the receiver says whether a message stands. While it is away the
// device's own kept copy proves nothing, and one rebuild waits on it once however many of its calls read mail.
func TestHarnessMailPresenceThroughThePairedReceiver(t *testing.T) {
	pair := newMailRemoteTestPair(t)
	device := pair.paired.client
	tools, err := NewHarnessMailTools(&HarnessMailToolsArgs{
		Mail: func() (*MailClient, error) { return device, nil }, MailboxId: device.readMailboxId,
	})
	if err != nil {
		t.Fatal(err)
	}
	// a copy this device keeps
	read, err := device.Read(t.Context(), pair.message)
	if err != nil {
		t.Fatal(err)
	}
	stood := &SessionMailReference{RepoId: read.RepoId, MessageIds: []string{MailMessageRefText(pair.message.Month, pair.message.Id)}}
	gone := &SessionMailReference{RepoId: read.RepoId, MessageIds: []string{MailMessageRefText(pair.message.Month, NewId())}}
	presence := NewHarnessMailPresence(tools)
	if err := presence.Stands(t.Context(), stood); err != nil {
		t.Errorf("a message the receiver holds: %v", err)
	}
	if err := presence.Stands(t.Context(), &SessionMailReference{MessageIds: stood.MessageIds}); err != nil {
		t.Errorf("a listing's, which names no mailbox here: %v", err)
	}
	if err := presence.Stands(t.Context(), gone); !errors.Is(err, ErrSessionMailErased) {
		t.Errorf("a message the receiver holds no longer: %v", err)
	}
	pair.link.set(false, true)
	callCount := len(pair.link.calls)
	for range 3 {
		if err := presence.Stands(t.Context(), stood); !errors.Is(err, ErrEvsHolderOffline) || errors.Is(err, ErrSessionMailErased) {
			t.Errorf("with the receiver away: %v", err)
		}
	}
	if asked := len(pair.link.calls) - callCount; asked != 1 {
		t.Errorf("one rebuild asked the receiver that is away %d times", asked)
	}
	pair.link.set(true, true)
	if err := NewHarnessMailPresence(tools).Stands(t.Context(), stood); err != nil {
		t.Errorf("the next rebuild, with the receiver back: %v", err)
	}
}
