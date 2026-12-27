//go:build !sidecar_http && !js && !ios_extension

// Mail in a downgrade's grace (STORAGE-814 T59; D-MAIL-20, D-MAIL-21, D-SMTP-24; FS-136's mail clauses): the grace
// read from the limits, ingest waiting with nothing written, consumed or alarmed while its deposits are shown as ingest
// would write them, then taken in order once the repo is writable; a send's internet recipients waiting with no sent
// copy and no o/ entry, its members delivered; the outbox refusing; and a chosen downgrade's receiver answering full
// from storage_full while a Community store's cap answers alone once the mail repos are its.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync/atomic"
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
	// no grace, and nothing pays for what is with us: the mail there waits as in a chosen downgrade's
	with, own := true, false
	unpaid := &QuotaLimits{Tier: storageTierCommunity, StorageHosted: &with, StoredByteCount: 1}
	if grace := MailGraceOf(unpaid, true); !grace.ReadOnly() || !grace.Chosen() || !grace.End.IsZero() {
		t.Fatalf("nothing pays: %+v", grace)
	}
	if grace := MailGraceOf(unpaid, false); grace.ReadOnly() {
		t.Fatalf("nothing pays, the mail at home: %+v", grace)
	}
	for _, paid := range []*QuotaLimits{
		{Tier: storageTierCommunity, StorageHosted: &with, StoredByteCount: 1, StorageIncluded: 256 << 20},
		{Tier: storageTierCommunity, StorageHosted: &with, StoredByteCount: 1, StorageIncluded: -1},
		{Tier: storageTierCommunity, StorageHosted: &own, StoredByteCount: 1},
		{Tier: storageTierPro, StorageHosted: &with, StoredByteCount: 1},
	} {
		if grace := MailGraceOf(paid, true); grace != nil {
			t.Fatalf("%+v: %+v", paid, grace)
		}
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

// A blocked sender's deposit would go to the trash, so it isn't shown among the mail that waits.
func TestMailGraceShowsNoBlockedSendersDeposit(t *testing.T) {
	world := newMailIngestTestWorld(t)
	blocked := testMailIngestMessage("Blocked", "from a sender the member blocked")
	world.depositMessage(blocked)
	wanted := world.depositMessage(testMailIngestMessage("Wanted", "from anyone else"))
	ingestor := world.ingestor(func(args *MailIngestArgs) {
		args.Waits = func() bool { return true }
		args.blockDelivery = func(_ context.Context, _ Id, _ *protocol.MailDeposit, message BlobSource) (mailBlockDelivery, error) {
			return mailBlockDelivery{blocked: message.Size() == int64(len(blocked))}, nil
		}
	})
	list, err := ingestor.Waiting(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Waiting) != 1 || !bytes.Equal(list.Waiting[0].Entry.GetId(), wanted.id.Bytes()) {
		t.Fatalf("waiting %+v", list.Waiting)
	}
}

// The inbox that the apps and ur list shows, in a grace, what has arrived beside its messages, from the ingest that a
// host's component runs: on its first page, in the folder it will be in, marked, and at most the page's limit. Once the
// network paid it is the mailbox's own message.
func TestMailListShowsWhatWaitsInAGrace(t *testing.T) {
	world := newMailClientTestWorld(t)
	world.client.settings.Ingest.RetryInterval = 10 * time.Millisecond
	world.client.settings.Ingest.MinPassInterval = 10 * time.Millisecond
	world.enable()
	openTestMailVault(world)
	world.client.setNetworkRow(testMailIngestNetwork())
	var paid atomic.Bool
	grace := &MailGrace{Kind: StorageGraceKindLapse, End: time.UnixMilli(1796601600000).UTC(), Hosted: true}
	world.client.stateLock.Lock()
	world.client.binding.Grace = func() *MailGrace {
		if paid.Load() {
			return nil
		}
		return grace
	}
	world.client.stateLock.Unlock()
	first := world.ingest.depositMessage(testMailIngestMessage("First", "for the network to pay"))
	world.ingest.depositMessage(testMailIngestMessage("Second", "your sign-in code is 482913"))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := world.client.Attach(&SidecarEnv{Ctx: ctx, Identity: &SidecarIdentity{NetworkId: world.client.networkId}}); err != nil {
		t.Fatal(err)
	}
	list := func(args *MailListArgs) *MailInboxPage {
		t.Helper()
		page, err := world.client.ListSelected(t.Context(), nil, args)
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
	page := &MailInboxPage{}
	awaitTestMailNote(t, "mail that waits in the list", func() bool {
		page = list(&MailListArgs{Folder: MailFolderInbox})
		return 0 < len(page.Waiting)
	})
	if len(page.Waiting) != 2 || page.WaitingMore || len(page.Messages) != 0 || !page.Waiting[0].Waiting ||
		page.Waiting[0].Trust != string(MailTrustUntrusted) || len(world.ingest.messagePaths()) != 0 {
		t.Fatalf("the first page %+v, paths %v", page, world.ingest.messagePaths())
	}
	for _, message := range page.Waiting {
		if message.Subject == "" || message.From == "" || message.Snippet != "" || message.Code != "" {
			t.Errorf("a message that waits says %+v", message)
		}
	}
	if page := list(&MailListArgs{Folder: MailFolderInbox, Limit: 1}); len(page.Waiting) != 1 || !page.WaitingMore {
		t.Errorf("a page of one: %+v", page)
	}
	for _, args := range []*MailListArgs{
		{Folder: MailFolderSpam}, {Folder: MailFolderTrash},
		{Folder: MailFolderInbox, After: &MailListCursor{Time: testMailIngestReceiveMillis + 1, Id: first.id}},
	} {
		if page := list(args); len(page.Waiting) != 0 || page.WaitingMore {
			t.Errorf("%+v shows %+v", args, page)
		}
	}
	paid.Store(true)
	awaitTestMailNote(t, "message of the mailbox", func() bool { return len(world.ingest.messagePaths()) == 2 })
	if page := list(&MailListArgs{Folder: MailFolderInbox}); len(page.Waiting) != 0 || page.WaitingMore {
		t.Errorf("after the grace: %+v", page)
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
