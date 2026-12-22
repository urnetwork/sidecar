//go:build !sidecar_http && !js && !ios_extension

// Mail in a downgrade's grace (STORAGE-814 T59; D-MAIL-20, D-MAIL-21, D-SMTP-24; FS-136's mail clauses): the grace
// read from the limits, ingest waiting with nothing written, consumed or alarmed while its deposits are shown as ingest
// would write them, then taken in order once the repo is writable; a send's internet recipients waiting with no sent
// copy and no o/ entry, its members delivered; the outbox refusing; and a chosen downgrade's receiver answering full
// from storage_full while a Community store's cap answers alone once the mail repos are its.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The grace QuotaLimits names, and whether it holds the mail repos read-only.
func TestMailGraceReadsTheLimitsGrace(t *testing.T) {
	end := time.UnixMilli(1796601600000).UTC()
	if grace := MailGraceOf(nil, true); grace != nil || grace.ReadOnly() {
		t.Fatalf("no limits: %+v", grace)
	}
	if grace := MailGraceOf(&QuotaLimits{}, true); grace != nil {
		t.Fatalf("no grace: %+v", grace)
	}
	lapse := MailGraceOf(&QuotaLimits{GraceEndTime: &end}, true)
	if lapse == nil || lapse.Kind != StorageGraceKindLapse || !lapse.End.Equal(end) || !lapse.ReadOnly() || lapse.Chosen() {
		t.Fatalf("a grace of no kind yet reads as a lapse: %+v", lapse)
	}
	chosen := MailGraceOf(&QuotaLimits{GraceKind: StorageGraceKindChosen, GraceEndTime: &end}, true)
	if !chosen.ReadOnly() || !chosen.Chosen() {
		t.Fatalf("a chosen downgrade's: %+v", chosen)
	}
	change := MailGraceOf(&QuotaLimits{Tier: "pro", GraceKind: StorageGraceKindChange, GraceEndTime: &end}, true)
	if change == nil || !change.ReadOnly() || change.Chosen() || !change.End.Equal(end) {
		t.Fatalf("Pro migration: %+v", change)
	}
	// mail repos already moved to a local store are no longer the grace's
	moved := MailGraceOf(&QuotaLimits{GraceKind: StorageGraceKindChosen, GraceEndTime: &end}, false)
	if moved.ReadOnly() || moved.Chosen() {
		t.Fatalf("moved mail repos: %+v", moved)
	}
	if grace := MailGraceOf(&QuotaLimits{GraceKind: "other", GraceEndTime: &end}, true); grace != nil {
		t.Fatalf("an unknown grace kind: %+v", grace)
	}
}

// While the repo is read-only a pass writes, consumes and alarms nothing, and Waiting shows the deposits that would be
// written, built as ingest builds them, a bad one left out; once writable, ingest takes them, each row the one shown.
func TestMailGraceShowsWaitingDeposits(t *testing.T) {
	ctx := context.Background()
	world := newMailIngestTestWorld(t)
	received := world.depositMessage(testMailIngestMessage("Waiting", "for the network to pay"))
	member := world.depositSameNetwork(NewId(), testMailIngestMessage("Member", "waiting too"))
	world.repo.deposit(world.receiverId, world.receiverId, []byte("no trailer"))
	waits := true
	ingestor := world.ingestor(func(args *MailIngestArgs) { args.Waits = func() bool { return waits } })

	pass := world.ingest(ingestor)
	if !pass.Waiting || pass.Ingested != 0 || pass.Consumed != 0 || pass.Refused != 0 || len(world.repo.consumes) != 0 ||
		len(world.alarms) != 0 || len(world.messagePaths()) != 0 || len(world.store.paths()) != 0 {
		t.Fatalf("a read-only pass: %+v, alarms %v, paths %v", pass, world.alarmKinds(), world.store.paths())
	}
	list, err := ingestor.Waiting(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Waiting) != 2 || list.More || len(world.alarms) != 0 || len(world.repo.consumes) != 0 || len(world.store.paths()) != 0 {
		t.Fatalf("waiting %+v, alarms %v, paths %v", list, world.alarmKinds(), world.store.paths())
	}
	shown := map[Id]*MailWaiting{}
	for _, waiting := range list.Waiting {
		id, _ := IdFromBytes(waiting.Entry.GetId())
		shown[id] = waiting
	}
	if shown[received.id] == nil || shown[member.id] == nil || !shown[received.id].Untrusted || shown[member.id].Untrusted ||
		shown[member.id].Entry.GetTlsLabel() != protocol.MailTlsLabel_MAIL_TLS_MEMBER_SIGNED {
		t.Fatalf("shown %+v", shown)
	}
	entries := MailWaitingViewEntries(list)
	if len(entries) != 2 || !entries[0].Waiting || !entries[1].Waiting || entries[1].Entry.GetTime() > entries[0].Entry.GetTime() {
		t.Fatalf("view entries %+v", entries)
	}
	// a bound on what one read shows
	bounded := world.ingestor(func(args *MailIngestArgs) {
		args.Waits = func() bool { return true }
		args.Settings = DefaultMailIngestSettings()
		args.Settings.WaitingMaxCount = 1
	})
	if list, err := bounded.Waiting(ctx); err != nil || len(list.Waiting) != 1 || !list.More {
		t.Fatalf("a bounded read: %+v, %v", list, err)
	}

	// the network paid, or the repos moved: the waiting deposits are taken in order, the bad one refused now
	waits = false
	pass = world.ingest(ingestor)
	if pass.Waiting || pass.Ingested != 2 || pass.Refused != 1 || pass.Consumed != 3 ||
		!slices.Equal(world.alarmKinds(), []MailIngestAlarmKind{MailIngestAlarmBadDeposit}) {
		t.Fatalf("a writable pass: %+v, alarms %v", pass, world.alarmKinds())
	}
	written := mailMergeTestRows(t, world)
	if len(written) != 2 {
		t.Fatalf("rows written %v", written)
	}
	for id, entry := range written {
		if !proto.Equal(entry, shown[id].Entry) {
			t.Fatalf("%s: the row written is not the row shown:\n%v\n%v", id, entry, shown[id].Entry)
		}
	}
}

// In a lapse the member's lists hold the waiting messages among the mailbox's own, newest first, each page taking up
// where the last ended, and a read opens one from its deposit. Nothing is written for it. Outside the grace the lists
// hold the mailbox's own alone.
func TestMailGraceListsAndReadsWaitingMail(t *testing.T) {
	ctx := context.Background()
	older, newer := testMailInboxEntry(1, testMailIngestRecipient, 0), testMailInboxEntry(2, testMailIngestRecipient, 0)
	older.Time, newer.Time = testMailIngestReceiveMillis-1000, testMailIngestReceiveMillis+1000
	world, _ := newTestMailInboxWorld(t, older, newer)
	received := world.ingest.depositMessage(testMailIngestMessage("Rehearsal", "at seven, bring the score"))
	receivedId := MailMessageRef{Month: MailYearMonthOf(testMailIngestReceiveMillis), Id: received.id}.String()
	lapse := &MailGrace{Kind: StorageGraceKindLapse, End: time.UnixMilli(1796601600000).UTC(), Hosted: true}
	grace := lapse
	run := &mailComponentRun{ctx: ctx, cancel: func() {}, ingestor: world.ingest.ingestor(func(args *MailIngestArgs) { args.Waits = func() bool { return true } })}
	world.client.stateLock.Lock()
	world.client.componentRun = run
	world.client.binding.Grace = func() *MailGrace { return grace }
	world.client.stateLock.Unlock()
	pathCount := len(world.ingest.store.paths())

	want := []string{testMailInboxIdOf(2), receivedId, testMailInboxIdOf(1)}
	for _, limit := range []int{1, 2, 3, 10} {
		ids := []string{}
		args := &MailListArgs{Folder: MailFolderInbox, Limit: limit}
		for {
			page, err := world.client.ListSelected(ctx, &MailInboxSelect{Inboxes: true}, args)
			if err != nil {
				t.Fatal(err)
			}
			for _, message := range page.Messages {
				if message.Waiting != (message.Id == receivedId) {
					t.Fatalf("message %+v", message)
				}
			}
			ids = append(ids, testMailInboxIds(page.Messages)...)
			if page.NextCursor == "" || len(want) < len(ids) {
				break
			}
			after, err := ParseMailListCursor(page.NextCursor)
			if err != nil {
				t.Fatal(err)
			}
			args.After = after
		}
		if !slices.Equal(ids, want) {
			t.Fatalf("pages of %d list %v, want %v", limit, ids, want)
		}
	}
	for folder, count := range map[MailFolder]int{MailFolderAll: 3, MailFolderSpam: 0, MailFolderTrash: 0, MailFolderSent: 0} {
		page, err := world.client.List(ctx, &MailListArgs{Folder: folder})
		if err != nil || len(page.Entries) != count {
			t.Fatalf("folder %v: %+v, %v", folder, page, err)
		}
	}
	byAddress, err := world.client.ListAddress(ctx, testMailIngestRecipient, nil)
	if err != nil || len(byAddress.Entries) != 3 {
		t.Fatalf("the address's mail: %+v, %v", byAddress, err)
	}

	ref, err := ParseMailMessageRef(receivedId)
	if err != nil {
		t.Fatal(err)
	}
	read, err := world.client.ReadMessage(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if read.Subject != "Rehearsal" || !strings.Contains(read.Text, "at seven, bring the score") || read.Trust != string(MailTrustUntrusted) || !read.Waiting {
		t.Fatalf("the waiting message reads %+v", read)
	}
	if _, err := world.client.ReadMessage(ctx, MailMessageRef{Month: ref.Month, Id: testMailId(9)}); !errors.Is(err, ErrMailViewEntryAbsent) {
		t.Fatalf("a message no one sent: %v", err)
	}
	if paths := world.ingest.store.paths(); len(paths) != pathCount || len(world.ingest.repo.consumes) != 0 {
		t.Fatalf("a read of waiting mail wrote: %v, consumed %v", paths, world.ingest.repo.consumes)
	}

	grace = nil
	page, err := world.client.List(ctx, &MailListArgs{Folder: MailFolderInbox})
	if err != nil || len(page.Entries) != 2 {
		t.Fatalf("outside the grace: %+v, %v", page, err)
	}
}

// A send while the grace holds the member's mail repos read-only: its internet recipients answer internet_waits with
// no gate, no o/ entry and no sent copy, and its member is delivered; once the grace lifts, the same send queues.
func TestMailGraceHoldsInternetSends(t *testing.T) {
	ctx := context.Background()
	world, parts, _ := newMailSendTestWorld(t)
	end := time.UnixMilli(1796601600000).UTC()
	grace := &MailGrace{Kind: StorageGraceKindChosen, End: end, Hosted: true}
	world.client.stateLock.Lock()
	world.client.binding.Grace = func() *MailGrace { return grace }
	world.client.stateLock.Unlock()

	result, err := world.client.Send(ctx, &MailSendArgs{
		From: testMailSendFrom, To: []string{"someone@outside.example", testMailIngestRecipient}, Text: "x",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Recipients) != 2 || result.Recipients[0].Address != "someone@outside.example" ||
		result.Recipients[0].Outcome != MailSendInternetWaits || result.Recipients[1].Outcome != MailSendDelivered ||
		result.SentCopy || len(result.EffectKey) != 0 {
		t.Fatalf("a mixed send: %+v", result)
	}
	if len(parts.snapshot()) != 1 || len(testMailSendOutbox(t, world)) != 0 {
		t.Fatalf("%d deposits, %d outbox entries", len(parts.snapshot()), len(testMailSendOutbox(t, world)))
	}
	// an outside-only send: nothing at all
	result, err = world.client.Send(ctx, &MailSendArgs{From: testMailSendFrom, To: []string{"a@outside.example"}, Text: "x"})
	if err != nil || len(result.Recipients) != 1 || result.Recipients[0].Outcome != MailSendInternetWaits || result.SentCopy {
		t.Fatalf("an outside-only send: %+v, %v", result, err)
	}
	if len(parts.snapshot()) != 1 || len(testMailSendOutbox(t, world)) != 0 {
		t.Fatal("an outside-only send wrote")
	}
	// moved: the outbox takes the send
	grace.Hosted = false
	result, err = world.client.Send(ctx, &MailSendArgs{From: testMailSendFrom, To: []string{"a@outside.example"}, Text: "x"})
	if err != nil || result.Recipients[0].Outcome != MailSendQueued || !result.SentCopy || len(testMailSendOutbox(t, world)) != 1 {
		t.Fatalf("after the move: %+v, %v", result, err)
	}
}

// The outbox itself writes nothing while its mailbox is read-only.
func TestMailGraceOutboxWaits(t *testing.T) {
	store := newMailTestStore()
	outbox, err := NewMailOutbox(&MailOutboxArgs{
		Store: store, Sign: newTestMailOutboxSigner(NewId()).sign, Standing: testMailOutboxStanding(AbuseStandingStandard, true),
		Waits: func() bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = outbox.Queue(context.Background(), &MailOutboxQueueArgs{
		EffectKey: make([]byte, mailEffectKeyByteCount), Sender: "bounce@b.acme.root.example",
		Recipients: []string{"a@outside.example"}, Message: []byte("Subject: x\r\n\r\nx\r\n"),
	})
	if !errors.Is(err, ErrMailOutboxWaits) || len(store.paths()) != 0 {
		t.Fatalf("a queue in a grace: %v, paths %v", err, store.paths())
	}
}

// A chosen downgrade's receiver answers full from storage_full, as RCPT's 452 4.2.2 reads it; once the mail repos are
// a Community store's, that store's cap answers alone.
func TestMailGraceReceiverAnswersFullFromStorageFull(t *testing.T) {
	ctx := context.Background()
	communityStore, holderFull := false, false
	world := newMailSessionTestWorld(t, func(args *MailSessionArgs) {
		args.StoreFull = func() bool { return holderFull }
		args.StoreOwnsFull = func() bool { return communityStore }
	})
	world.stateLock.Lock()
	world.status = &MailNetworkStatus{Enabled: true, StorageFull: true}
	world.stateLock.Unlock()
	if !world.server.storageFull(ctx) {
		t.Fatal("the hosted mail repos in a chosen downgrade's grace read not full")
	}
	communityStore = true
	if world.server.storageFull(ctx) {
		t.Fatal("a Community store under its cap read api's storage_full")
	}
	holderFull = true
	if !world.server.storageFull(ctx) {
		t.Fatal("a Community store at its cap read not full")
	}
}
