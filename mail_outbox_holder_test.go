//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// D-SMTP-24's outbox in the current store on Community (STORAGE-814 T76; owner decision 816), MAIL's mailbox over the
// outbox's store (mail_store.go) on evs_queue_test.go's writer D, whose store the holder serves and leaves as a test
// says:
//
//	away     o/ queued while the holder is away sends nothing to evs, reads back from the cache's sealed copy and
//	         verifies, a second queue under the key finds it, o/ lists the holder's absence and ListQueuedOutbox names
//	         the entry; or/ written then reads back from the queue, a record of an entry only the queue holds reading
//	         as none until then; no write at the holder goes, so no hand-off is judged from the cache; each or/ write
//	         joins the entry's o/ change (QD-1885), one change waiting
//	back     the queue delivers the entry and its record in one push: o/ lists, or/ names its send, ListQueuedOutbox
//	         is empty, and a write at the holder sees the holder's record, take refusing it writing nothing and take
//	         accepting it holding the write to it, which reopens no sent domain
//	round    an or/ record whose o/ change a delivery round holds joins nothing and queues nothing until the round lets
//	         the change go, then joins it
//	push     a push of several paths away from the holder is one queued change, read back path by path, a path read at
//	         the holder's version while its change waits a conflict at once, and delivered whole
//	list     away from the holder the outbox's store lists from the cache, a queued change over it, but o/ as
//	         ListOutbox lists it and the sent copy's listings answer the holder's absence
//	approved an approved recipient's record is read, written and removed with no wait for the holder: a send whose holder
//	         leaves as it goes answers, its record in the queue beside its mail, and a removal goes behind the record
//
// Every wait of the test clock answers at once, so nothing sleeps.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The mailbox, its outbox for signer and the outbox's store over writer's repo, whose o/ and or/ paths of effectKey
// the stand-in evs knows.
func newTestMailHolderOutbox(t *testing.T, writer *evsQueueTestWriter, signer *testMailOutboxSigner, effectKeys ...[]byte) (*MailOutbox, *mailSmtpMailbox) {
	t.Helper()
	store := mailOutboxStore(newMailEvsStore(writer.repo, nil, nil))
	for _, effectKey := range effectKeys {
		outboxPath, _ := MailOutboxPath(effectKey)
		outcomePath, _ := MailOutcomePath(effectKey)
		writer.server.know(outboxPath, outcomePath)
	}
	outbox := newTestMailOutbox(t, store, signer, testMailOutboxStanding(AbuseStandingStandard, true))
	return outbox, newMailSmtpMailbox(store, nil, nil, nil, nil)
}

// The desktop's own send while the holder is away (the file header's away and back rows).
func TestMailDesktopSendsWhileHolderAway(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	ctx := context.Background()
	writer.commit(t, "notes/seed.txt", []byte("seed"))
	signer := newTestMailOutboxSigner(testMailId(0xd1))
	effectKey := testMailOutboxEffectKey()
	outbox, mailbox := newTestMailHolderOutbox(t, writer, signer, effectKey)
	sendId := newMailOutboxSendId()

	writer.holder.goAway()
	posted := writer.postedStatementCount()
	queued, err := outbox.Queue(ctx, testMailOutboxQueueArgs(effectKey, testMailOutboxMessage(sendId)))
	if err != nil || !queued.Created || queued.SendId != sendId {
		t.Fatalf("a queue away from the holder %+v: %v", queued, err)
	}
	// the read-back compares against the cache's sealed copy, and the entry verifies as a runner holds it
	file, err := mailbox.ReadOutbox(ctx, effectKey)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifySmtpOutboxEntry(file, func(sidecarId Id) []byte {
		if sidecarId == signer.sidecarId {
			return signer.publicKey()
		}
		return nil
	})
	file.Close()
	if err != nil || verified.SignerId != signer.sidecarId || verified.Message.SendId != sendId {
		t.Fatalf("the queued entry: %+v, %v", verified, err)
	}
	// one effect, one object: a second queue under the key finds the queued entry
	again, err := outbox.Queue(ctx, testMailOutboxQueueArgs(effectKey, testMailOutboxMessage(newMailOutboxSendId())))
	if err != nil || again.Created || again.SendId != sendId {
		t.Fatalf("a second queue under the key %+v: %v", again, err)
	}
	if _, err := mailbox.ListOutbox(ctx); !SmtpMailboxHolderAway(err) {
		t.Fatalf("o/ listed away from the holder: %v", err)
	}
	if listed, err := mailbox.ListQueuedOutbox(ctx); err != nil || len(listed) != 1 || !bytes.Equal(listed[0], effectKey) {
		t.Fatalf("the queued entries %x: %v", listed, err)
	}
	// no record stands for an entry only the queue holds, though the holder cannot be asked
	if _, err := mailbox.ReadOutcomes(ctx, effectKey); !errors.Is(err, ErrSmtpMailboxNotFound) {
		t.Fatalf("or/ of a queued entry: %v", err)
	}

	// the desktop's own send: its or/ queued, read back from the queue
	updateTime := time.UnixMilli(testMailIngestPushMillis)
	started := []*SmtpDomainOutcome{{Domain: "outside.example", Outcome: SmtpOutcomeQueued, UpdateTime: updateTime}}
	sent := []*SmtpDomainOutcome{{Domain: "outside.example", Mode: SmtpModeBdat, Outcome: SmtpOutcomeSent, UpdateTime: updateTime, TlsLevel: SmtpTlsLevelDane}}
	for _, outcomes := range [][]*SmtpDomainOutcome{started, sent} {
		if err := mailbox.WriteOutcomes(ctx, effectKey, outcomes); err != nil {
			t.Fatal(err)
		}
		named, read, err := mailbox.ReadSendOutcomes(ctx, effectKey)
		if err != nil || named != sendId || len(read) != 1 || *read[0] != *outcomes[0] {
			t.Fatalf("or/ queued: %s %+v, %v", named, read, err)
		}
	}
	// no hand-off from the cache: a write at the holder waits for it
	if err := mailbox.WriteOutcomesAtHolder(ctx, effectKey, started, nil); !errors.Is(err, ErrSmtpMailboxHolderAway) {
		t.Fatalf("a write at the holder while it is away: %v", err)
	}
	if writer.postedStatementCount() != posted {
		t.Fatal("a write away from the holder reached evs")
	}
	// the join row (QD-1885): both or/ writes went into the entry's o/ change, one change of both paths
	status, err := client.QueueStatus()
	if err != nil || status.Count != 1 {
		t.Fatalf("the queue's status %+v: %v", status, err)
	}
	outboxPath, _ := MailOutboxPath(effectKey)
	outcomePath, _ := MailOutcomePath(effectKey)
	waiting, err := client.QueueWaiting(false)
	if err != nil || len(waiting) != 1 || !slices.Equal(waiting[0].Paths, []string{outboxPath, outcomePath}) {
		t.Fatalf("the waiting changes %+v: %v", waiting, err)
	}

	// back: the entry and its record reach the holder in one push, so no host lists the entry without the record
	writer.holder.comeBack()
	pushes := writer.holder.pushCount()
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	if delivered := writer.holder.pushCount() - pushes; delivered != 1 {
		t.Fatalf("the away-send reached the holder in %d pushes", delivered)
	}
	writer.requireCommittedOnceInOrder(t, waiting[0].QueueId)
	if listed, err := mailbox.ListOutbox(ctx); err != nil || !slices.ContainsFunc(listed, func(key []byte) bool { return bytes.Equal(key, effectKey) }) {
		t.Fatalf("o/ at the holder %x: %v", listed, err)
	}
	if listed, err := mailbox.ListQueuedOutbox(ctx); err != nil || len(listed) != 0 {
		t.Fatalf("still queued %x: %v", listed, err)
	}
	named, read, err := mailbox.ReadSendOutcomes(ctx, effectKey)
	if err != nil || named != sendId || len(read) != 1 || *read[0] != *sent[0] {
		t.Fatalf("or/ at the holder: %s %+v, %v", named, read, err)
	}
	// the hand-off at the holder sees its record: refused, nothing written; accepted, written over it
	var seen []*SmtpDomainOutcome
	refuse := func(standing []*SmtpDomainOutcome) bool {
		seen = standing
		return false
	}
	if err := mailbox.WriteOutcomesAtHolder(ctx, effectKey, started, refuse); !errors.Is(err, ErrSmtpMailboxNotTaken) {
		t.Fatalf("a refused take: %v", err)
	}
	if len(seen) != 1 || *seen[0] != *sent[0] {
		t.Fatalf("take saw %+v", seen)
	}
	// accepted, written at the holder over that record, whose sent domain no later write reopens
	if err := mailbox.WriteOutcomesAtHolder(ctx, effectKey, started, func([]*SmtpDomainOutcome) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if named, read, err := mailbox.ReadSendOutcomes(ctx, effectKey); err != nil || named != sendId || len(read) != 1 || *read[0] != *sent[0] {
		t.Fatalf("or/ after the hand-off: %s %+v, %v", named, read, err)
	}
}

// The store moves whole to another holder while an away-send waits: its record still joins the entry's change there, and
// still goes in place of the record that joined it before, so both reach the next holder in one push.
func TestMailRecordJoinsItsEntryAcrossAWholeMove(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	ctx := t.Context()
	writer.commit(t, "notes/seed.txt", []byte("seed"))
	effectKey := testMailOutboxEffectKey()
	outbox, mailbox := newTestMailHolderOutbox(t, writer, newTestMailOutboxSigner(testMailId(0xd4)), effectKey)
	writer.holder.goAway()
	sendId := newMailOutboxSendId()
	if queued, err := outbox.Queue(ctx, testMailOutboxQueueArgs(effectKey, testMailOutboxMessage(sendId))); err != nil || !queued.Created {
		t.Fatalf("a queue away from the holder %+v: %v", queued, err)
	}
	updateTime := time.UnixMilli(testMailIngestPushMillis)
	started := []*SmtpDomainOutcome{{Domain: "outside.example", Outcome: SmtpOutcomeQueued, UpdateTime: updateTime}}
	sent := []*SmtpDomainOutcome{{Domain: "outside.example", Mode: SmtpModeBdat, Outcome: SmtpOutcomeSent, UpdateTime: updateTime, TlsLevel: SmtpTlsLevelDane}}
	outboxPath, _ := MailOutboxPath(effectKey)
	outcomePath, _ := MailOutcomePath(effectKey)

	writer.holder.holderId = evsTestId("the next holder")
	writer.hold(t)
	for _, outcomes := range [][]*SmtpDomainOutcome{started, sent} {
		if err := mailbox.WriteOutcomes(ctx, effectKey, outcomes); err != nil {
			t.Fatalf("the record's write after the move: %v", err)
		}
		waiting, err := client.QueueWaiting(false)
		if err != nil || len(waiting) != 1 || !slices.Equal(waiting[0].Paths, []string{outboxPath, outcomePath}) {
			t.Fatalf("the waiting changes after the move %+v: %v", waiting, err)
		}
	}
	writer.holder.comeBack()
	pushes := writer.holder.pushCount()
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	if delivered := writer.holder.pushCount() - pushes; delivered != 1 {
		t.Fatalf("the away-send reached the next holder in %d pushes", delivered)
	}
	if named, read, err := mailbox.ReadSendOutcomes(ctx, effectKey); err != nil || named != sendId || len(read) != 1 || *read[0] != *sent[0] {
		t.Fatalf("or/ at the next holder: %s %+v, %v", named, read, err)
	}
}

// The round row (see the file header): the join waits out a delivery round's hold on the entry's change.
func TestMailOutboxRecordWaitsOutARoundHoldingItsEntry(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	ctx := context.Background()
	writer.commit(t, "notes/seed.txt", []byte("seed"))
	signer := newTestMailOutboxSigner(testMailId(0xd3))
	effectKey := testMailOutboxEffectKey()
	outbox, mailbox := newTestMailHolderOutbox(t, writer, signer, effectKey)
	writer.holder.goAway()
	if queued, err := outbox.Queue(ctx, testMailOutboxQueueArgs(effectKey, testMailOutboxMessage(newMailOutboxSendId()))); err != nil || !queued.Created {
		t.Fatalf("a queue away from the holder %+v: %v", queued, err)
	}
	store, ok := mailbox.store.(*mailEvsStore)
	if !ok {
		t.Fatalf("the mailbox's store is a %T", mailbox.store)
	}
	queue := client.writeQueue()
	source, err := client.queueSource(client.http.currentEndpoint())
	if err != nil {
		t.Fatal(err)
	}
	picked, err := queue.pick(&source)
	if err != nil || picked == nil {
		t.Fatalf("the round's pick %+v: %v", picked, err)
	}
	outboxPath, _ := MailOutboxPath(effectKey)
	outcomePath, _ := MailOutcomePath(effectKey)
	writes := []*mailStoreWrite{{Path: outcomePath, Content: []byte("record"), Joins: outboxPath}}
	versions, queued, wait, err := store.enqueue(writes, source, nil, true)
	if err != nil || queued || versions != nil || wait == nil || client.QueueCount() != 1 {
		t.Fatalf("a record while the round holds its entry: %v %v %v, %d waiting, %v", versions, queued, wait, client.QueueCount(), err)
	}
	queue.release()
	select {
	case <-wait:
	default:
		t.Fatal("the round let the change go and the record still waits")
	}
	versions, err = store.Write(ctx, writes)
	if err != nil || len(versions) != 1 || versions[0] != mailQueuedVersion(picked.QueueId) {
		t.Fatalf("the record once the round let go: %v, %v", versions, err)
	}
	waiting, err := client.QueueWaiting(false)
	if err != nil || len(waiting) != 1 || !slices.Equal(waiting[0].Paths, []string{outboxPath, outcomePath}) {
		t.Fatalf("the waiting changes %+v: %v", waiting, err)
	}
}

// The record approving a recipient stays with the device that wrote it while the holder is away, so its next message to
// them asks nobody; one it never read is no record, answered without waiting for the holder (HOME-9).
func TestMailApprovedRecipientStandsWhileTheHolderIsAway(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	ctx := context.Background()
	writer.commit(t, "notes/seed.txt", []byte("seed"))
	store := newMailEvsStore(writer.repo, nil, nil)
	alias, approved, other := "sam@acme.root.example", "orders@outside.example", "other@outside.example"
	settings := DefaultMailOutboxSettings()
	for _, recipient := range []string{approved, other} {
		writer.server.know(MailRecipientApprovalPath(alias, recipient))
		record := &protocol.MailRecipientApproval{Alias: alias, Recipient: recipient}
		content, err := proto.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if recipient == other {
			// another device's: this one never read it
			if _, err := store.Write(ctx, []*mailStoreWrite{{Path: MailRecipientApprovalPath(alias, recipient), Content: content}}); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := mailRecipientApprovalWrite(ctx, store, alias, recipient, content, 0, settings); err != nil {
			t.Fatal(err)
		}
	}

	writer.holder.goAway()
	away := mailOutboxStore(store)
	if record, _, err := mailRecipientApprovalRead(ctx, away, alias, approved, settings); err != nil || record.GetRecipient() != approved {
		t.Errorf("the record this device wrote, away from the holder: %+v, %v", record, err)
	}
	if _, _, err := mailRecipientApprovalRead(ctx, away, alias, other, settings); err == nil {
		t.Error("a record this device never read stands away from the holder")
	} else if _, away := EvsHolderOfflineOf(err); !away {
		t.Errorf("a record this device never read, away from the holder: %v", err)
	}
}

// A push of several paths away from the holder (the file header's push row): the sent copy's shape, a body created
// once beside two records.
func TestMailOutboxStoreQueuesAPushAwayFromTheHolder(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	ctx := context.Background()
	writer.commit(t, "notes/seed.txt", []byte("seed"))
	store := mailOutboxStore(newMailEvsStore(writer.repo, nil, nil)).(*mailEvsStore)
	body, index, flags := "mailtest/body", "mailtest/index", "mailtest/flags"
	writer.server.know(body, index, flags)
	indexVersions, err := store.Write(ctx, []*mailStoreWrite{{Path: index, Content: []byte("index 1")}})
	if err != nil || mailQueuedVersionBit&indexVersions[0] != 0 {
		t.Fatalf("an online write: %v, %v", indexVersions, err)
	}

	writer.holder.goAway()
	posted := writer.postedStatementCount()
	versions, err := store.Write(ctx, []*mailStoreWrite{
		{Path: body, Source: bytes.NewReader([]byte("the message")), CreateOnce: true},
		{Path: index, Content: []byte("index 1, 2"), IfVersion: indexVersions[0]},
		{Path: flags, Content: []byte("sent")},
	})
	if err != nil || len(versions) != 3 || versions[0] != versions[1] || versions[0]&mailQueuedVersionBit == 0 {
		t.Fatalf("a push away from the holder: %v, %v", versions, err)
	}
	if writer.postedStatementCount() != posted {
		t.Fatal("a queued push reached evs")
	}
	for path, want := range map[string]string{body: "the message", index: "index 1, 2", flags: "sent"} {
		content, version, err := store.Read(ctx, path, 1024)
		if err != nil || string(content) != want || version != versions[0] {
			t.Fatalf("%s reads %q at %x, %v", path, content, version, err)
		}
	}
	if blob, version, err := store.ReadBlob(ctx, body, 1024); err != nil || version != versions[0] {
		t.Fatalf("the body as a blob: %v", err)
	} else {
		blob.Close()
	}
	// read at the holder's version while this device's own change waits: a conflict at once
	if _, err := store.Write(ctx, []*mailStoreWrite{{Path: index, Content: []byte("stale"), IfVersion: indexVersions[0]}}); !mailStoreConflictOn(err, index) {
		t.Fatalf("a write over a stale read: %v", err)
	}
	// on the queued change: behind it
	next, err := store.Write(ctx, []*mailStoreWrite{{Path: index, Content: []byte("index 1, 2, 3"), IfVersion: versions[1]}})
	if err != nil || next[0] == versions[1] || next[0]&mailQueuedVersionBit == 0 {
		t.Fatalf("a write on the queued change: %v, %v", next, err)
	}
	// nothing goes at the holder while a change of the path waits
	if _, _, err := store.readAtHolder(ctx, index, 1024); !errors.Is(err, ErrMailStoreQueued) {
		t.Fatalf("a read at the holder of a queued path: %v", err)
	}
	if _, err := store.writeAtHolder(ctx, []*mailStoreWrite{{Path: index, Content: []byte("x"), IfVersion: indexVersions[0]}}); !errors.Is(err, ErrMailStoreQueued) {
		t.Fatalf("a write at the holder of a queued path: %v", err)
	}

	writer.holder.comeBack()
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	writer.requireRead(t, body, []byte("the message"))
	writer.requireRead(t, index, []byte("index 1, 2, 3"))
	writer.requireRead(t, flags, []byte("sent"))
	if status, err := client.QueueStatus(); err != nil || status.Count != 0 || status.Conflicts != 0 {
		t.Fatalf("after delivery %+v: %v", status, err)
	}
	if content, version, err := store.readAtHolder(ctx, index, 1024); err != nil || string(content) != "index 1, 2, 3" || version&mailQueuedVersionBit != 0 {
		t.Fatalf("a read at the holder after delivery: %q at %x, %v", content, version, err)
	}
}

// The list row and the holder row's listAtHolder (mail_store.go): away from the holder the outbox's store lists from
// the cache (QD-1886), the queue's change over it, but o/ as ListOutbox lists it, and the sent copy's listings
// (mailStoreListedAtHolder), answer the holder's absence, so no take-over and no copy is planned from the cache.
func TestMailOutboxListsAtTheHolderWhileTheCacheLists(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	ctx := context.Background()
	writer.commit(t, "notes/seed.txt", []byte("seed"))
	signer := newTestMailOutboxSigner(testMailId(0xd2))
	effectKey := testMailOutboxEffectKey()
	outbox, mailbox := newTestMailHolderOutbox(t, writer, signer, effectKey)
	if queued, err := outbox.Queue(ctx, testMailOutboxQueueArgs(effectKey, testMailOutboxMessage(newMailOutboxSendId()))); err != nil || !queued.Created {
		t.Fatalf("a queue with the holder there %+v: %v", queued, err)
	}
	outboxPath, _ := MailOutboxPath(effectKey)
	shard := strings.Split(outboxPath, "/")[1]
	if listed, err := mailbox.ListOutbox(ctx); err != nil || len(listed) != 1 || !bytes.Equal(listed[0], effectKey) {
		t.Fatalf("o/ at the holder %x: %v", listed, err)
	}
	store := mailOutboxStore(newMailEvsStore(writer.repo, nil, nil))
	if names, err := store.List(ctx, mailOutboxFamily); err != nil || !slices.Equal(names, []string{shard}) {
		t.Fatalf("o/'s shards online %v: %v", names, err)
	}

	writer.holder.goAway()
	if names, err := store.List(ctx, mailOutboxFamily); err != nil || !slices.Equal(names, []string{shard}) {
		t.Fatalf("o/'s shards from the cache %v: %v", names, err)
	}
	if _, err := mailbox.ListOutbox(ctx); !SmtpMailboxHolderAway(err) {
		t.Fatalf("o/ listed away from the holder: %v", err)
	}
	copyStore := &mailStoreListedAtHolder{mailStore: store}
	if _, err := copyStore.List(ctx, mailOutboxFamily); !SmtpMailboxHolderAway(err) {
		t.Fatalf("the copy's listing away from the holder: %v", err)
	}
	// a change queued under o/ lies over the cache's listing, and the holder's listing still answers its absence
	other := testMailOutboxEffectKey()
	for bytes.Equal(other, effectKey) || MailShard(mailBinaryName(other)) == shard {
		other = testMailOutboxEffectKey()
	}
	otherPath, _ := MailOutboxPath(other)
	writer.server.know(otherPath)
	if _, err := store.Write(ctx, []*mailStoreWrite{{Path: otherPath, Content: []byte("queued"), CreateOnce: true}}); err != nil {
		t.Fatal(err)
	}
	otherShard := strings.Split(otherPath, "/")[1]
	if names, err := store.List(ctx, mailOutboxFamily); err != nil || !slices.Contains(names, shard) || !slices.Contains(names, otherShard) {
		t.Fatalf("o/'s shards with a change queued %v: %v", names, err)
	}
	if _, err := mailStoreHolderOf(store).listAtHolder(ctx, mailOutboxFamily); !SmtpMailboxHolderAway(err) {
		t.Fatalf("o/ at the holder with a change queued: %v", err)
	}
}

// The send's parts, with the member's mailbox in the store of a holder that can be away.
type testMailHeldMailboxParts struct {
	*mailSendTestParts
	mailboxId Id
	mailbox   mailStore
}

// The held store for the mailbox, and the world's own for any other repo.
func (self *testMailHeldMailboxParts) store(repoId Id) mailStore {
	if repoId == self.mailboxId {
		return self.mailbox
	}
	return self.mailSendTestParts.store(repoId)
}

// A clock on which nobody waits for the holder: a read that would is given up, and whoever asked for it with it, as a
// person who closes the window does.
type testMailGivenUpClock struct {
	Clock
	holderWait time.Duration
	giveUp     context.CancelFunc
}

// See Clock.
func (self *testMailGivenUpClock) After(timeout time.Duration) <-chan time.Time {
	if timeout == self.holderWait {
		self.giveUp()
	}
	return self.Clock.After(timeout)
}

// Runs do over writer's client, and says whether it waited for the holder.
func testMailWaitsForTheHolder(ctx context.Context, writer *evsQueueTestWriter, do func(ctx context.Context)) bool {
	asked, giveUp := context.WithCancel(ctx)
	defer giveUp()
	client := writer.test.client
	clock := client.clock
	defer func() { client.clock = clock }()
	client.clock = &testMailGivenUpClock{Clock: clock, holderWait: client.settings.OfflineReadRetryInterval, giveUp: giveUp}
	do(asked)
	return asked.Err() != nil
}

// The send world with the member's mailbox in writer's held store and a person's device decisions taken, the paths of
// recipients' records known to the stand-in evs; and what approves a recipient as a done use does.
func newTestMailHeldApprovals(t *testing.T, recipients ...string) (*evsQueueTestWriter, *MailApprovedRecipients, func(ctx context.Context, recipient string)) {
	t.Helper()
	world, parts, mailboxId := newMailSendTestWorld(t)
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "notes/seed.txt", []byte("seed"))
	world.client.stateLock.Lock()
	world.client.partsOverride = &testMailHeldMailboxParts{mailSendTestParts: parts, mailboxId: mailboxId, mailbox: newMailEvsStore(writer.repo, nil, nil)}
	world.client.stateLock.Unlock()
	accepting := &testMailApprovedState{}
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	copied := *binding
	copied.SpendState = func() (SpendState, error) { return accepting, nil }
	world.client.Bind(&copied)
	for _, recipient := range recipients {
		writer.server.know(MailRecipientApprovalPath(testMailSendFrom, recipient))
	}
	approved := world.client.ApprovedRecipients()
	return writer, approved, func(ctx context.Context, recipient string) {
		action := testMailApprovedAction(t, testMailSendFrom, recipient)
		approved.Record(ctx, testMailSendFrom, []string{recipient}, [][]byte{accepting.decision(t, action)}, action.Bytes)
	}
}

// A send asks for its recipients' standing approvals through the outbox's store. Away from the mailbox's holder the
// recipient this device's person approved before needs no second question, and one that nobody approved here is asked
// about at once: such a send waited for the holder to come back.
func TestMailApprovedRecipientIsReadAwayFromTheHolderWithoutAWait(t *testing.T) {
	const before, stranger = "before@outside.example", "stranger@outside.example"
	writer, approved, approve := newTestMailHeldApprovals(t, before, stranger)
	ctx := t.Context()
	approve(ctx, before)
	if !approved.ApprovedAll(ctx, testMailSendFrom, []string{before}) {
		t.Fatal("beside its holder the record does not approve its pair")
	}
	writer.holder.goAway()
	for _, row := range []struct {
		recipient string
		approved  bool
	}{{recipient: before, approved: true}, {recipient: stranger}} {
		if testMailWaitsForTheHolder(ctx, writer, func(ctx context.Context) {
			if answer := approved.ApprovedAll(ctx, testMailSendFrom, []string{row.recipient}); answer != row.approved {
				t.Errorf("away from the holder %s is approved %t", row.recipient, answer)
			}
		}) {
			t.Errorf("a send to %s waits for the holder", row.recipient)
		}
	}
}

// A gate that passes a send on a person's decision, whose store's holder leaves as the effect starts: the spend found
// the holder there (record_gate_spend.go), and nothing after it asks again.
type testMailHolderLeavingGate struct {
	testMailApprovedGate
	leave func()
}

// See SidecarGate.
func (self *testMailHolderLeavingGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	self.leave()
	return self.testMailApprovedGate.Authorize(ctx, action, decision)
}

// A person approves a send and the store's holder leaves as it goes. The mail waits in this device's queue and the
// record of whom they approved beside it, so the send answers at once, the next one to that recipient asks nobody, and
// the holder takes both when it is back. The record was read at the holder, and the send's answer waited for that.
func TestMailApprovedSendAnswersThoughTheHolderLeavesAsItGoes(t *testing.T) {
	const recipient = "friend@outside.example"
	world := newMailSentHolderWorld(t)
	ctx, writer := t.Context(), world.writer
	path := MailRecipientApprovalPath(testMailSendFrom, recipient)
	writer.server.know(path)
	draft := &MailSendArgs{From: testMailSendFrom, To: []string{recipient}, Subject: "Dinner", Text: "Eight works."}
	plan, err := world.client.planSend(ctx, draft)
	if err != nil {
		t.Fatal(err)
	}
	action, err := mailSendAction(draft, plan, world.client.sendSettings())
	if err != nil {
		t.Fatal(err)
	}
	accepting := &testMailApprovedState{}
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	copied := *binding
	copied.Gate = &testMailHolderLeavingGate{testMailApprovedGate: testMailApprovedGate{decision: accepting.decision(t, action)}, leave: writer.holder.goAway}
	copied.SpendState = func() (SpendState, error) { return accepting, nil }
	world.client.Bind(&copied)

	var result *MailSendResult
	if testMailWaitsForTheHolder(ctx, writer, func(ctx context.Context) {
		result, err = world.client.Send(ctx, draft)
	}) {
		t.Error("the approved send waits for the holder before it answers")
	}
	if err != nil || len(result.Recipients) != 1 || result.Recipients[0].Outcome != MailSendQueued {
		t.Fatalf("the approved send as the holder leaves: %+v, %v", result, err)
	}
	approved := world.client.ApprovedRecipients()
	if testMailWaitsForTheHolder(ctx, writer, func(ctx context.Context) {
		if !approved.ApprovedAll(ctx, testMailSendFrom, []string{recipient}) {
			t.Error("the next send asks again about the recipient the person approved")
		}
	}) {
		t.Error("the next send waits for the holder")
	}
	changes, err := writer.test.client.QueueWaiting(false)
	if err != nil || len(changes) != 2 || !slices.Equal(changes[1].Paths, []string{path}) {
		t.Fatalf("the mail and then the record do not wait: %+v, %v", changes, err)
	}
	writer.server.know(changes[0].Paths...)
	writer.holder.comeBack()
	writer.deliverAll(t, 1, false)
	for _, change := range changes {
		writer.requireCommitted(t, change.QueueId)
	}
	record, _, err := mailRecipientApprovalRead(ctx, world.holderParts.store(world.mailboxId), testMailSendFrom, recipient, approved.settings())
	if err != nil || record.GetRecipient() != recipient {
		t.Fatalf("the record at the holder: %+v, %v", record, err)
	}
}

// A person takes back a recipient whose record still waits for the holder: the removal goes behind it, so the pair is
// approved no more, here at once and at the holder once it is back.
func TestMailApprovedRecipientTakenBackBeforeItsRecordReachesTheHolder(t *testing.T) {
	const recipient = "meanwhile@outside.example"
	writer, approved, approve := newTestMailHeldApprovals(t, recipient)
	ctx := t.Context()
	writer.holder.goAway()
	if testMailWaitsForTheHolder(ctx, writer, func(ctx context.Context) { approve(ctx, recipient) }) {
		t.Error("the record waits for the holder")
	}
	if !approved.ApprovedAll(ctx, testMailSendFrom, []string{recipient}) {
		t.Fatal("the record that waits does not approve its pair")
	}
	if testMailWaitsForTheHolder(ctx, writer, func(ctx context.Context) {
		if removed, err := approved.Remove(ctx, testMailSendFrom, recipient); err != nil || !removed {
			t.Errorf("the person's removal: %t, %v", removed, err)
		}
	}) {
		t.Error("the removal waits for the holder")
	}
	if approved.ApprovedAll(ctx, testMailSendFrom, []string{recipient}) {
		t.Error("a removed record that waits approves")
	}
	writer.holder.comeBack()
	writer.deliverAll(t, 1, false)
	if approved.ApprovedAll(ctx, testMailSendFrom, []string{recipient}) {
		t.Error("the record landed after its removal")
	}
}
