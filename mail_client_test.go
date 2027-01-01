//go:build !sidecar_http && !js && !ios_extension

// MAIL-M7-17's MailClient on the access log's, mailcfg's and the mailbox's in-memory stand-ins (MAIL-M7-04, -05,
// -06 and -15's): enable, an alias, a deposit ingested, then the list and the read; the untrusted mark on outside
// mail and the member's on a same-network deposit; the daemon kept up while mail is on, across a restart; the
// address list behind ur://mail/{alias}; Status's indexer prompt; the component starting the receiver only where mail
// is on and policy grants the listen; the read surface on the page Worker's leg; and no alias in a log.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func (self *mailClientTestApi) Limits(ctx context.Context) (*QuotaLimits, error) {
	return &QuotaLimits{Tier: "pro", Limits: map[string]int64{
		mailLimitInboundMessageBytes: 50 * 1024 * 1024, mailLimitInboundRecipients: 100, mailLimitInboundReposPerMessage: 8,
	}, Enforced: true}, nil
}

// The native client uses the in-memory RPC test store.
func newMailClientFixtureStore(t *testing.T) SidecarStore { return newTestMemoryStore() }

// A store that creates no file: a word it can't keep doesn't stand.
type mailClientTestFullStore struct {
	SidecarStore
}

func (self *mailClientTestFullStore) Create(name string) (SidecarStoreWriter, error) {
	return nil, ErrSidecarStoreFailed
}

// Mail turned off here stays off across a restart, this device's alone, and an off that the store doesn't keep leaves it
// on. The network's off, an Owner's or Admin's own act (`ur admin mail disable`), stops a device that enabled mail itself
// at its next status read, but not by a read that began before its own enable; that enable stands for when mail is on
// again.
func TestMailClientTurnsMailOff(t *testing.T) {
	ctx := t.Context()
	world := newMailClientTestWorld(t)
	mailboxId := world.enable()
	kept := world.client.store
	world.client.store = &mailClientTestFullStore{SidecarStore: kept}
	if err := world.client.Disable(ctx); !errors.Is(err, ErrSidecarStoreFailed) || !world.client.Enabled() || !world.newClient().Enabled() {
		t.Fatalf("an off that was not kept: %v, mail on %t", err, world.client.Enabled())
	}
	world.client.store = kept
	if err := world.client.Disable(ctx); err != nil {
		t.Fatal(err)
	}
	if world.client.Enabled() || world.newClient().Enabled() {
		t.Fatal("mail is on after the disable, or after a restart")
	}
	if status, err := world.client.Status(ctx); err != nil || !status.Enabled || !status.DisabledHere || status.Prompt != "" || world.client.Enabled() {
		t.Fatalf("the status with mail off on this device alone %+v: %v", status, err)
	}

	// on again: the mailbox is the one it had
	if again := world.enable(); again != mailboxId {
		t.Fatalf("a second mailbox %s, want %s", again, mailboxId)
	}
	before := world.client.currentEnableSequence()
	if _, err := world.client.Enable(ctx); err != nil {
		t.Fatal(err)
	}
	world.client.takeNetworkStatus(before, &MailNetworkStatus{})
	if !world.client.Enabled() {
		t.Fatal("a status asked for before the enable turned mail off")
	}
	world.api.stateLock.Lock()
	world.api.status = &MailNetworkStatus{}
	world.api.stateLock.Unlock()
	if status, err := world.client.Status(ctx); err != nil || status.Enabled || status.DisabledHere || world.client.Enabled() {
		t.Fatalf("the network's off left mail on here: %+v, %v", status, err)
	}
	restarted := world.newClient()
	if !restarted.Enabled() {
		t.Fatal("the network's off ended this device's own enable")
	}
	if _, err := restarted.networkStatus(ctx, world.api); err != nil || restarted.Enabled() {
		t.Fatalf("a restarted device passes over the network's off: %v", err)
	}
}

// The ordinary component pass ingests a group's deposit once. Membership adds a reference only,
// and the member's next pass removes it after a group administrator erases the message.
func TestMailComponentIngestsSharedMailAndReconcilesMemberReferences(t *testing.T) {
	ctx := t.Context()
	world := newMailClientTestWorld(t)
	world.enable()
	repo, err := world.client.CreateGroup(ctx, &MailCreateGroupArgs{LocalPart: "team", Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	groupId := repo.RepoId()
	group := newMailIngestTestWorld(t)
	world.groups = map[Id]*mailIngestTestWorld{groupId: group}
	world.configAuthority.own(groupId, world.device)
	group.depositMessage(testMailIngestMessage("Team", "Shared message"))
	reconcile := func() {
		t.Helper()
		// Start from the current signed group and membership rows on each restart.
		client := world.newClient()
		client.setNetworkRow(testMailIngestNetwork())
		// mailcfg read on the real clock, so its follower arms nothing on the test's
		if _, err := client.syncedConfig(ctx); err != nil {
			t.Fatal(err)
		}
		clock := newTestConfigClock()
		client.clock = clock
		binding, _, err := client.bound()
		if err != nil {
			t.Fatal(err)
		}
		// the look starts the group's goroutine, whose first pass comes at its start; the generation's end joins it
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		run := &mailComponentRun{ctx: runCtx, cancel: cancel}
		client.passGroupInboxes(run, binding)
		testAwaitMailGroupPass(t, client, clock)
		client.stopRun(run)
	}
	reconcile()
	month := MailYearMonthOf(testMailIngestReceiveMillis)
	entries := group.entries(month)
	if len(entries) != 1 || group.repo.standingCount(group.receiverId) != 0 {
		t.Fatalf("ingested group entries %d, standing deposits %d, log %v", len(entries), group.repo.standingCount(group.receiverId), world.log.snapshot())
	}
	id := mailEntryId(entries[0])
	ref := MailGroupRefPath(month, id)
	if world.ingest.store.file(ref) != nil {
		t.Fatal("a group admin with no group membership received a reference")
	}
	if err := world.client.AddGroupMember(ctx, "team", world.member); err != nil {
		t.Fatal(err)
	}
	reconcile()
	if group.store.file(MailMessagePath(month, id)) == nil || world.ingest.store.file(ref) == nil || world.ingest.store.file(MailMessagePath(month, id)) != nil {
		t.Fatalf("the member did not receive just a reference, log %v", world.log.snapshot())
	}
	group.repo.erase(NewId(), mailErasureNote([]mailErasedMessage{{Month: month, MessageId: id}}, nil))
	reconcile()
	if world.ingest.store.file(ref) != nil || len(group.entries(month)) != 1 {
		t.Fatal("restart kept the erased reference or ingested the message twice")
	}
}

// Enable, an alias, a deposit for it, then the list and the read: the message as received, its label and stated
// basis, and the untrusted mark on outside mail.
func TestMailClientEnablesListsAndReads(t *testing.T) {
	world := newMailClientTestWorld(t)
	ctx := context.Background()
	if _, err := world.client.List(ctx, &MailListArgs{}); !errors.Is(err, ErrMailNoMailbox) {
		t.Fatalf("a list before the mailbox: %v", err)
	}
	mailboxId := world.enable()
	if world.api.enableCount != 1 || !world.client.Enabled() {
		t.Fatal("POST /mail/enable did not run, or mail is not on")
	}
	alias, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bo"})
	if err != nil {
		t.Fatal(err)
	}
	if alias.Address != testMailIngestRecipient || alias.MailboxRepoId != mailboxId || !alias.Known {
		t.Fatalf("the alias %+v", alias)
	}
	aliases, err := world.client.Aliases(ctx)
	if err != nil || len(aliases) != 1 || aliases[0].Address != testMailIngestRecipient {
		t.Fatalf("aliases %v: %v", aliases, err)
	}

	message := testMailIngestMessage("Welcome", "Your code is 482913.")
	world.ingest.depositMessage(message)
	world.ingestAll(mailboxId)
	page, err := world.client.List(ctx, &MailListArgs{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) != 1 || page.Entries[0].Entry.GetSubject() != "Welcome" {
		t.Fatalf("the list: %+v", page.Entries)
	}
	entry := page.Entries[0].Entry
	read, err := world.client.Read(ctx, &MailReadArgs{Month: MailYearMonthOf(testMailIngestReceiveMillis), Id: mailEntryId(entry)})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read.Text, "482913") || read.Trust != MailTrustUntrusted || read.RepoId != mailboxId {
		t.Fatalf("the read: %+v", read)
	}
	if read.Label != "opportunistic" || read.LabelStatement == "" || strings.Contains(read.LabelStatement, "end-to-end") {
		t.Fatalf("label %q: %q", read.Label, read.LabelStatement)
	}
	subjects := []string{}
	for _, header := range read.Headers {
		if header.Name == "Subject" {
			subjects = append(subjects, header.Value)
		}
	}
	if !slices.Equal(subjects, []string{"Welcome"}) {
		t.Fatalf("headers %+v", read.Headers)
	}
}

// Mail that an Owner or Admin turned off for the whole network (owner decision 1257): this device's enable is refused, by
// the status it read or by the enable itself where it had read none, makes nothing where the status says so, and goes
// through once an Owner or Admin turned mail on again.
func TestMailClientEnableIsRefusedWhileTheNetworksOffStands(t *testing.T) {
	world := newMailClientTestWorld(t)
	turnOff := func(off bool) {
		world.api.stateLock.Lock()
		defer world.api.stateLock.Unlock()
		world.api.status, world.api.enableErr = &MailNetworkStatus{Enabled: !off}, nil
		if off {
			world.api.status.TurnedOffTime = time.UnixMilli(testMailIngestPushMillis)
			world.api.enableErr = fmt.Errorf("%w: a synthetic refusal", ErrMailTurnedOff)
		}
	}
	turnOff(true)
	if _, err := world.client.networkStatus(t.Context(), world.api); err != nil {
		t.Fatal(err)
	}
	if _, err := world.client.Enable(t.Context()); !errors.Is(err, ErrMailTurnedOff) || world.client.Enabled() || world.api.enableCount != 0 {
		t.Fatalf("the enable: %v, on %t, %d calls", err, world.client.Enabled(), world.api.enableCount)
	}
	if repos, _, err := world.client.mailRepos(); err != nil {
		t.Fatal(err)
	} else if repo, ok := repos.MailConfigRepo(); ok {
		t.Errorf("a refused enable made mailcfg %v", repo)
	}
	if status, err := world.client.Status(t.Context()); err != nil || status.Enabled || status.Network == nil || status.Network.TurnedOffTime.IsZero() {
		t.Errorf("the status: %+v, %v", status, err)
	}

	// a device that has read no status yet learns it of the enable
	if _, err := world.newClient().Enable(t.Context()); !errors.Is(err, ErrMailTurnedOff) || world.api.enableCount != 1 {
		t.Errorf("with no status read: %v, %d calls", err, world.api.enableCount)
	}

	turnOff(false)
	if _, err := world.client.Enable(t.Context()); err != nil || !world.client.Enabled() {
		t.Errorf("once mail is on again: %v", err)
	}
}

// A turning on that broke off after the network's mailcfg was filed and before it had a key: mail stays off, the
// members are told, so an app knows who may turn it on, and the next one finishes that mailcfg and files no other.
func TestMailClientEnableFinishesOneThatBrokeOff(t *testing.T) {
	world := newMailClientTestWorld(t)
	ctx := t.Context()
	broken := errors.New("the connection broke")
	world.repos.failCreation = broken
	world.configRepo.failReads = fmt.Errorf("%w: %w", ErrGkmUnavailable, ErrGkmKeyMissing)
	if _, err := world.client.Enable(ctx); !errors.Is(err, broken) || world.client.Enabled() || world.api.enableCount != 0 {
		t.Fatalf("the first: %v, on %t", err, world.client.Enabled())
	}

	// as the app started again finds it
	world.client.Close()
	client := world.newClient()
	people, err := client.People(ctx)
	if err != nil || len(people) != 1 || !people[0].Me || people[0].MemberId != world.member || len(people[0].Addresses) != 0 {
		t.Fatalf("the people: %+v, %v", people, err)
	}
	if _, err := client.Aliases(ctx); !errors.Is(err, ErrGkmKeyMissing) {
		t.Errorf("the addresses: %v", err)
	}
	world.configRepo.failReads = nil
	if _, err := client.Enable(ctx); err != nil || !client.Enabled() || world.api.enableCount != 1 {
		t.Fatalf("the second: %v, on %t", err, client.Enabled())
	}
	repos, _, err := client.mailRepos()
	if err != nil {
		t.Fatal(err)
	}
	configRepoId, _ := repos.MailConfigRepo()
	world.repos.stateLock.Lock()
	creations := slices.Clone(world.repos.creations)
	world.repos.stateLock.Unlock()
	if len(creations) != 3 || creations[1].Kind != protocol.RepoKind_REPO_KIND_MAILCFG || creations[1].ResumeRepoId == nil ||
		*creations[1].ResumeRepoId != configRepoId || creations[2].Kind != protocol.RepoKind_REPO_KIND_MAILBOX {
		t.Errorf("%d creations were asked for: %+v", len(creations), creations)
	}
	if keyed, err := repos.holdsKey(ctx, configRepoId); err != nil || !keyed {
		t.Errorf("the mailcfg has a key: %t, %v", keyed, err)
	}
	// once more is no other
	if _, err := client.Enable(ctx); err != nil {
		t.Errorf("the third: %v", err)
	}
	world.repos.stateLock.Lock()
	defer world.repos.stateLock.Unlock()
	if len(world.repos.creations) != 3 {
		t.Errorf("a third turning on asked for %d creations", len(world.repos.creations)-3)
	}
}

// Over a mailcfg that another device filed and this one has no key of, mail that is off stays off: that device may have
// broken off before it made one. Where mail is on already this device only waits for its key.
func TestMailClientEnableWaitsForAnothersMailConfig(t *testing.T) {
	world := newMailClientTestWorld(t)
	ctx := t.Context()
	_, other := world.repos.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.repos.rebuild()
	if err := world.repos.file(other, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{RepoId: NewEvsRepoId().Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILCFG}); err != nil {
		t.Fatal(err)
	}
	client := world.newClient()
	if _, err := client.Enable(ctx); !errors.Is(err, ErrMailConfigUnseated) || client.Enabled() || world.api.enableCount != 0 {
		t.Errorf("while mail is off: %v, on %t", err, client.Enabled())
	}
	// a gkm that can't be reached is not another device that has to finish
	world.repos.failKey = ErrGkmUnavailable
	if _, err := client.Enable(ctx); !errors.Is(err, ErrGkmUnavailable) || errors.Is(err, ErrMailConfigUnseated) || client.Enabled() {
		t.Errorf("while the key can't be asked for: %v, on %t", err, client.Enabled())
	}
	world.repos.failKey = nil
	world.api.status = &MailNetworkStatus{Enabled: true}
	if _, err := client.Enable(ctx); err != nil || !client.Enabled() {
		t.Errorf("while mail is on: %v, on %t", err, client.Enabled())
	}
}

// A same-network deposit whose signer may send as its From reads as a member's, outside mail as untrusted.
func TestMailClientMarksOutsideMailUntrustedAndAMembersMailNot(t *testing.T) {
	world := newMailClientTestWorld(t)
	ctx := context.Background()
	mailboxId := world.enable()
	member := world.repos.fixture.device(world.member)
	from := "bo@acme.root.example"
	world.ingest.authority.maySend[member.String()+" "+from] = true
	sameNetwork := []byte("From: Bo <" + from + ">\r\nTo: " + testMailIngestRecipient + "\r\nSubject: From a member\r\n" +
		"Message-ID: <member@acme.root.example>\r\n\r\nA member's note.\r\n")
	world.ingest.repo.deposit(member, member, testMailIngestPlaintext(t, sameNetwork, &protocol.MailDeposit{
		Version: mailFormatVersion, MailFrom: []byte(from), Recipients: []string{testMailIngestRecipient},
	}))
	world.ingest.depositMessage(testMailIngestMessage("From outside", "An outside note."))
	world.ingestAll(mailboxId)
	trusts := map[string]MailTrust{}
	page, err := world.client.List(ctx, &MailListArgs{})
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range page.Entries {
		read, err := world.client.Read(ctx, &MailReadArgs{Month: MailYearMonthOf(entry.Entry.GetTime()), Id: mailEntryId(entry.Entry)})
		if err != nil {
			t.Fatal(err)
		}
		trusts[entry.Entry.GetSubject()] = read.Trust
	}
	if trusts["From a member"] != MailTrustMember || trusts["From outside"] != MailTrustUntrusted {
		t.Fatalf("trust marks %v", trusts)
	}
}

// A daemon with mail on does not idle out: Active turns true at enable, and a restart reads it back from the store.
func TestMailClientKeepsTheDaemonUpWhileMailIsOn(t *testing.T) {
	world := newMailClientTestWorld(t)
	var component SidecarActiveComponent = world.client
	if component.Active() {
		t.Fatal("active before mail is on")
	}
	world.enable()
	if !component.Active() {
		t.Fatal("not active with mail on")
	}
	if restarted := world.newClient(); !restarted.Active() {
		t.Fatal("a restart forgot mail is on")
	}
	// mail turned on from another device reaches this one through GET /mail/status
	other := newMailClientTestWorld(t)
	other.api.status = &MailNetworkStatus{Enabled: true}
	if _, err := other.client.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !other.client.Active() {
		t.Fatal("not active though the network's status says mail is on")
	}
}

// Status prompts for a mail indexer while mail is on and none is known to stand, and stops once one does.
func TestMailClientStatusPromptsForAnIndexerUntilOneStands(t *testing.T) {
	world := newMailClientTestWorld(t)
	ctx := context.Background()
	status, err := world.client.Status(ctx)
	if err != nil || status.Enabled || status.Prompt != "" {
		t.Fatalf("status with mail off %+v: %v", status, err)
	}
	world.enable()
	status, err = world.client.Status(ctx)
	if err != nil || !status.Enabled || status.Prompt != "" || status.MailIndexerKnown {
		t.Fatalf("status where no one can tell %+v: %v", status, err)
	}
	binding, _, _ := world.client.bound()
	noIndexer := *binding
	noIndexer.MailIndexer = func() (bool, error) { return false, nil }
	world.client.Bind(&noIndexer)
	status, err = world.client.Status(ctx)
	if err != nil || status.Prompt != MailIndexerPrompt || !status.MailIndexerKnown {
		t.Fatalf("status with no indexer %+v: %v", status, err)
	}
	withIndexer := *binding
	withIndexer.MailIndexer = func() (bool, error) { return true, nil }
	world.client.Bind(&withIndexer)
	status, err = world.client.Status(ctx)
	if err != nil || status.Prompt != "" || !status.MailIndexer || !status.MailIndexerKnown {
		t.Fatalf("status with an indexer %+v: %v", status, err)
	}
	if strings.Contains(MailIndexerPrompt, "send") {
		t.Fatal("the coverage copy speaks of sending (FS-123)")
	}
}

// ur://mail/{alias}'s data: one address's entries, the others' passed over.
func TestMailClientListsOneAddress(t *testing.T) {
	world := newMailClientTestWorld(t)
	ctx := context.Background()
	mailboxId := world.enable()
	world.ingest.depositMessage(testMailIngestMessage("First", "one"))
	other := testMailIngestMessage("Second", "two")
	trailer := testMailIngestTrailer(world.ingest.receiverId, other)
	trailer.Recipients = []string{"ann@acme.root.example"}
	world.ingest.repo.deposit(world.ingest.receiverId, world.ingest.receiverId, testMailIngestPlaintext(t, other, trailer))
	world.ingestAll(mailboxId)
	page, err := world.client.ListAddress(ctx, testMailIngestRecipient, &MailListArgs{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) != 1 || page.Entries[0].Entry.GetSubject() != "First" {
		t.Fatalf("entries %v", page.Entries)
	}
	if _, err := world.client.ListAddress(ctx, "", nil); !errors.Is(err, ErrMailClientInvalid) {
		t.Fatalf("no address: %v", err)
	}
}

// A send outside the network counts from its hold to its release, however often that is called, and holds the prover
// host as long.
func TestMailClientSaysWhileItSendsOutside(t *testing.T) {
	client, err := NewMailClient(&MailClientArgs{NetworkId: testNetworkId, SidecarId: NewId(), Store: newTestMemoryStore()})
	if err != nil {
		t.Fatal(err)
	}
	held := 0
	hold := client.holdOutsideSend(func() func() {
		held += 1
		return func() { held -= 1 }
	})
	sending, changed := client.OutsideSending()
	if sending {
		t.Fatal("it sends before anything was sent")
	}
	first, second := hold(), hold()
	select {
	case <-changed:
	default:
		t.Fatal("nothing told of the first send")
	}
	first()
	first()
	if sending, changed = client.OutsideSending(); !sending || held != 1 {
		t.Fatalf("sending %t with one of two sends left, %d held", sending, held)
	}
	second()
	select {
	case <-changed:
	default:
		t.Fatal("nothing told of the last send's end")
	}
	if sending, _ = client.OutsideSending(); sending || held != 0 {
		t.Fatalf("sending %t after both ended, %d held", sending, held)
	}
}

// Nothing works on an unbound client: every call answers ErrMailUnbound, never a guess.
func TestMailClientAnswersUnboundBeforeItIsBound(t *testing.T) {
	client, err := NewMailClient(&MailClientArgs{NetworkId: testNetworkId, SidecarId: NewId(), Store: newTestMemoryStore()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := client.Enable(ctx); !errors.Is(err, ErrMailUnbound) {
		t.Errorf("Enable: %v", err)
	}
	if _, err := client.List(ctx, &MailListArgs{}); !errors.Is(err, ErrMailUnbound) {
		t.Errorf("List: %v", err)
	}
	if _, err := client.Aliases(ctx); !errors.Is(err, ErrMailUnbound) {
		t.Errorf("Aliases: %v", err)
	}
	if _, err := client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bo"}); !errors.Is(err, ErrMailUnbound) {
		t.Errorf("CreateAlias: %v", err)
	}
	if client.Active() {
		t.Error("an unbound client is active")
	}
}

// The component starts the receiver only once mail is on, receive is set and policy grants the listen, and ends it
// when the grant goes.
func TestMailComponentStartsTheReceiverOnlyWhereGranted(t *testing.T) {
	world := newMailClientTestWorld(t)
	receivers := newMailReceiverTestWorld(t, nil)
	var granted sync.Mutex
	grant := false
	started := 0
	directStarted, directStopped := make(chan struct{}), make(chan struct{})
	world.client.componentSeams = &mailComponentSeams{
		mayReceive: func() bool {
			granted.Lock()
			defer granted.Unlock()
			return grant
		},
		factory: func(args *mailReceiverFactoryArgs) (*MailReceiver, func(), error) {
			started += 1
			receiver := receivers.newReceiver(nil)
			receiver.runDirect = func(ctx context.Context) {
				close(directStarted)
				<-ctx.Done()
				close(directStopped)
			}
			return receiver, func() {}, nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	run := &mailComponentRun{ctx: ctx, cancel: cancel}
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	world.client.passReceive(run, binding)
	if status := world.client.receiverStatus; status.Running || status.Problem != "mail is off" {
		t.Fatalf("with mail off %+v", status)
	}
	world.enable()
	world.client.passReceive(run, binding)
	if status := world.client.receiverStatus; status.Running || !strings.Contains(status.Problem, "no listen") {
		t.Fatalf("with no grant %+v", status)
	}
	granted.Lock()
	grant = true
	granted.Unlock()
	world.client.passReceive(run, binding)
	receivers.publisher.awaitCount(1)
	<-directStarted
	if status := world.client.receiverStatus; !status.Running || started != 1 {
		t.Fatalf("granted %+v, %d started", status, started)
	}
	world.client.passReceive(run, binding)
	if started != 1 {
		t.Fatal("a second pass started a second receiver")
	}
	granted.Lock()
	grant = false
	granted.Unlock()
	world.client.passReceive(run, binding)
	select {
	case <-directStopped:
	default:
		t.Fatal("the direct listener outlived its grant")
	}
	if run.receiver != nil || world.client.receiverStatus.Running {
		t.Fatal("the receiver outlived its grant")
	}
}

// A receiver has the network's block sets before its first listen, so a device that starts again refuses a blocked
// sender from its first session on.
func TestMailComponentLoadsTheBlocksBeforeItListens(t *testing.T) {
	world := newMailClientTestWorld(t)
	receivers := newMailReceiverTestWorld(t, nil)
	loads := 0
	world.client.componentSeams = &mailComponentSeams{
		mayReceive: func() bool { return true },
		factory: func(args *mailReceiverFactoryArgs) (*MailReceiver, func(), error) {
			return receivers.newReceiver(nil), func() {}, nil
		},
		loadBlocks: func(ctx context.Context) {
			loads += 1
			if _, bounded := ctx.Deadline(); !bounded {
				t.Error("a store that does not answer holds the receiver up for good")
			}
			if published := receivers.publisher.publishes(); len(published) != 0 {
				t.Errorf("the receiver published its key %d times before it had the block sets", len(published))
			}
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	run := &mailComponentRun{ctx: ctx, cancel: cancel}
	world.enable()
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	world.client.passReceive(run, binding)
	receivers.publisher.awaitCount(1)
	world.client.passReceive(run, binding)
	if loads != 1 {
		t.Errorf("one receiver's start read the block sets %d times", loads)
	}
}

// The read surface builds on the page Worker's leg, and the component and the receiver do not.
func TestMailReadSurfaceBuildsOnTheHttpLeg(t *testing.T) {
	buildContext := sidecarHttpBuildContext()
	for file, want := range map[string]bool{
		"mail_client.go": true, "mail_read.go": true, "mail_settings.go": true, "mail_settings_receive_http.go": true,
		"mail_component.go": false, "mail_component_receive.go": false, "mail_settings_receive.go": false,
		"mail_receiver.go": false, "mail_session.go": false,
	} {
		matched, err := buildContext.MatchFile(".", file)
		if err != nil {
			t.Fatal(err)
		}
		if matched != want {
			t.Errorf("%s on the sidecar_http leg: %t", file, matched)
		}
	}
}

// Enabling, creating an alias, ingesting, listing and reading log no address and no alias (I-13).
func TestMailClientLogsNoAlias(t *testing.T) {
	world := newMailClientTestWorld(t)
	ctx := context.Background()
	mailboxId := world.enable()
	if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bo"}); err != nil {
		t.Fatal(err)
	}
	world.ingest.depositMessage(testMailIngestMessage("Logged", "nothing"))
	world.ingestAll(mailboxId)
	if _, err := world.client.List(ctx, &MailListArgs{}); err != nil {
		t.Fatal(err)
	}
	for _, line := range world.log.snapshot() {
		if strings.Contains(line, "bo@") || strings.Contains(line, "acme") {
			t.Errorf("a line names an address: %q", line)
		}
	}
}

// A device that joined once the member's mail stood files its own RepoAdmin of the mailbox in its component's pass, with
// nobody turning mail on there, as soon as another device seated it, and once (§15.7).
func TestMailClientLateDeviceAdministersItsMailbox(t *testing.T) {
	world := newMailClientTestWorld(t)
	mailboxId := world.enable()
	first := world.device
	world.device = world.repos.fixture.device(world.member, first.Bytes())
	late := world.device
	world.repos.rebuild()
	world.client = world.newClient()
	run := &mailComponentRun{ctx: t.Context()}

	administers := func() bool {
		return slices.ContainsFunc(world.repos.state().Repo(mailboxId).GetAdmins(), func(admin *protocol.AclRepoAdminRow) bool {
			return bytes.Equal(admin.GetSidecarId(), late.Bytes()) && AclRepoAdminStands(admin)
		})
	}
	before := world.repos.filedCount(bridge.SignedType_SIGNED_REPO_ADMIN)
	settings := world.client.settings
	for _, wait := range []time.Duration{settings.UnboundCheckInterval, 2 * settings.UnboundCheckInterval} {
		world.client.passRepoAdmin(run)
		if administers() || world.repos.filedCount(bridge.SignedType_SIGNED_REPO_ADMIN) != before {
			t.Fatal("a device not seated yet filed itself as an admin")
		}
		if run.adminWait != wait {
			t.Fatalf("an unseated device looks again after %s, not %s", run.adminWait, wait)
		}
	}
	world.repos.setKeyed(late, mailboxId, true)
	for range 2 {
		world.client.passRepoAdmin(run)
		if count := world.repos.filedCount(bridge.SignedType_SIGNED_REPO_ADMIN) - before; !administers() || count != 1 {
			t.Fatalf("the seated device administers its mailbox: %t, after %d statements", administers(), count)
		}
		if run.adminWait != 0 {
			t.Fatalf("a device with nothing to wait for looks again after %s", run.adminWait)
		}
	}

	// the member took it away again: no pass files it back, on this process or the next
	if err := world.repos.file(first, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		RepoId: mailboxId.Bytes(), SidecarId: late.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE,
	}); err != nil {
		t.Fatal(err)
	}
	world.client = world.newClient()
	world.client.passRepoAdmin(run)
	if count := world.repos.filedCount(bridge.SignedType_SIGNED_REPO_ADMIN) - before; administers() || count != 2 {
		t.Fatalf("a removed admin filed itself again: %t, after %d statements", administers(), count)
	}
}

// The component does that by itself: a pass asks for the device's RepoAdmin, and while the device waits for its seat the
// next pass comes as soon as the wait for it says, not a check interval later.
func TestMailComponentFilesALateDevicesRepoAdminOnItsNextPass(t *testing.T) {
	world := newMailClientTestWorld(t)
	mailboxId := world.enable()
	world.device = world.repos.fixture.device(world.member, world.device.Bytes())
	late := world.device
	world.repos.rebuild()
	world.client = world.newClient()
	clock, settings := newTestConfigClock(), world.client.settings
	world.client.clock = clock
	settings.UnboundCheckInterval, settings.CheckInterval = 7*time.Second+123*time.Millisecond, 7*time.Minute+123*time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	// the network's status as the client knows it already, so a pass's read of it changes nothing and wakes no other
	status, err := world.api.MailStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	world.client.takeNetworkStatus(world.client.currentEnableSequence(), status)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		world.client.runGeneration(&mailComponentRun{ctx: ctx, cancel: cancel})
	}()
	defer func() {
		cancel()
		<-ended
	}()
	// the wait the generation arms after a pass: the ingestor beside it arms others
	passed := func() time.Duration {
		for {
			if wait := <-clock.armed; wait == settings.UnboundCheckInterval || wait == settings.CheckInterval {
				return wait
			}
		}
	}
	filed := func() int { return world.repos.filedCount(bridge.SignedType_SIGNED_REPO_ADMIN) }
	before := filed()
	if wait := passed(); wait != settings.UnboundCheckInterval || filed() != before {
		t.Fatalf("a device with no seat passes again after %s, %d statements filed", wait, filed()-before)
	}
	world.repos.setKeyed(late, mailboxId, true)
	clock.Advance(settings.UnboundCheckInterval)
	if wait := passed(); wait != settings.CheckInterval || filed() != before+1 {
		t.Fatalf("a device just seated passes again after %s, %d statements filed", wait, filed()-before)
	}
}

// What the component's ingestor erases goes from the device's own copies too: its ingest arguments carry their purge.
func TestMailComponentsIngestorErasesTheDevicesOwnCopies(t *testing.T) {
	world := newMailClientTestWorld(t)
	mailboxId := world.enable()
	received := world.ingest.depositMessage(testMailIngestMessage("Old trash", "stood in Trash for 30 days"))
	world.ingestAll(mailboxId)
	if list, err := world.client.List(t.Context(), &MailListArgs{}); err != nil || len(list.Entries) != 1 {
		t.Fatalf("the mailbox before the erasure: %+v, %v", list, err)
	}
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	args := world.client.ingestArgs(&mailComponentRun{ctx: t.Context()}, binding, mailboxId)
	if args.Purge == nil {
		t.Fatal("an erasure leaves the device's own copies")
	}
	before, _ := world.client.imapHints.Get()
	if err := args.Purge.PurgeMail(t.Context(), mailboxId, []Id{received.id}); err != nil {
		t.Fatal(err)
	}
	view, err := world.client.view()
	if err != nil {
		t.Fatal(err)
	}
	if after, _ := world.client.imapHints.Get(); after == before || view.months != nil {
		t.Errorf("after an erasure the mail apps are told nothing or %d months stay in memory", len(view.months))
	}
}

// The mail component takes a colleague's mail in by the detail of the policy in force, so it waits for one on its way.
func TestMailComponentsIngestWaitsForThePolicyDetail(t *testing.T) {
	net := newTestConfigNet(t)
	unavailable := fmt.Errorf("%w: the store does not answer yet", ErrConfigHeadUnavailable)
	reader := &aclTestHeadReader{read: make(chan struct{}, 8)}
	reader.fail.Store(&unavailable)
	settings := DefaultAclSettings()
	settings.Clock, settings.Log = newTestConfigClock(), NewNoopLogger()
	engine := NewAclEngine(net.owner.sidecarId, nil, nil, nil)
	follower, err := NewAclFollower(context.Background(), &AclFollowerArgs{
		Source: &aclTestFollowSource{state: net.log.State()}, Engine: engine, Heads: reader, Settings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(follower.Close)
	device := &Sidecar{}
	device.configFollower.Store(&SidecarConfigFollower{
		state: NewMonitorValue(SidecarConfigFollowerStanding), aclEngine: engine, aclFollower: follower,
	})
	client := &MailClient{sidecar: device, settings: DefaultMailSettings(), clock: newTestConfigClock(), log: NewNoopLogger()}
	args := client.ingestArgs(&mailComponentRun{ctx: t.Context()}, &MailBinding{Engine: engine}, NewId())
	authority, ok := args.Authority.(*MailIngestAclAuthority)
	if !ok || authority.Detail == nil {
		t.Fatalf("the component's ingestor judges senders by %T, which waits for no detail", args.Authority)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := authority.Detail(ended); !errors.Is(err, context.Canceled) {
		t.Fatalf("with the policy's detail on its way the ingestor does not wait: %v", err)
	}
}

// The world's view once the network's log has turned enclaves on.
type mailClientTestEnclaveView struct {
	*aclTestView
}

// Whether feature is the one this log turned on.
func (self *mailClientTestEnclaveView) AuthFeatureOn(feature AuthFeature) bool {
	return feature == AuthFeatureEnclaves
}

// An agents' enclave reads its sponsor's mail as one of their devices (DESIGN-COMPUTE 11.4), and that is all its component
// does: it holds no mailbox of its own, so a pass binds the reads and ends, and it receives and sends nothing.
func TestMailClientOnAnAgentsEnclaveReadsItsSponsorsMail(t *testing.T) {
	ctx := t.Context()
	world := newMailClientTestWorld(t)
	mailboxId := world.enable()
	if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "sales"}); err != nil {
		t.Fatal(err)
	}
	world.ingest.depositMessage(testMailIngestMessage("Welcome", "Your code is 482913."))
	world.ingestAll(mailboxId)

	incarnationId, fixture := NewId(), world.repos.fixture
	tagIds := []Id{EnclaveTagAtom(), EnclaveIdTagAtom(NewId())}
	row := &bridge.SidecarRow{
		SidecarId: incarnationId.Bytes(), MemberId: world.member.Bytes(), Sponsor: world.member.Bytes(), AdmittedAt: fixture.next(),
		AdmittedTimeMs: 1, NotAfter: time.Now().Add(time.Hour).UnixMilli(),
		Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE),
	}
	for _, tagId := range tagIds {
		row.TagIds = append(row.TagIds, tagId.Bytes())
	}
	fixture.view.sidecars[incarnationId] = &AclSidecar{Row: row, MemberId: world.member, TagIds: tagIds}
	fixture.view.sponsors[incarnationId] = world.member
	state, err := NewAclState(fixture.rows, &mailClientTestEnclaveView{aclTestView: fixture.view})
	if err != nil {
		t.Fatal(err)
	}
	world.device = incarnationId
	client := world.newClient()
	binding, _, err := client.bound()
	if err != nil {
		t.Fatal(err)
	}
	if err := binding.Engine.Install(state, nil); err != nil {
		t.Fatal(err)
	}

	page, err := client.List(ctx, &MailListArgs{})
	if err != nil || len(page.Entries) != 1 {
		t.Fatalf("the sponsor's mail lists %+v: %v", page, err)
	}
	entry := page.Entries[0].Entry
	if byAddress, err := client.ListAddress(ctx, entry.GetAddress(), &MailListArgs{}); err != nil || len(byAddress.Entries) != 1 {
		t.Errorf("the sponsor's mail of one address lists %+v: %v", byAddress, err)
	}
	read, err := client.Read(ctx, &MailReadArgs{Month: MailYearMonthOf(testMailIngestReceiveMillis), Id: mailEntryId(entry)})
	if err != nil || !strings.Contains(read.Text, "482913") {
		t.Errorf("the sponsor's message reads %+v: %v", read, err)
	}
	if own, err := client.mailboxId(); !errors.Is(err, ErrMailNoMailbox) {
		t.Errorf("the enclave has a mailbox of its own, %s: %v", own, err)
	}
	if !client.pass(&mailComponentRun{ctx: ctx}) {
		t.Error("a pass on the enclave had nothing bound")
	}
	client.stateLock.Lock()
	defer client.stateLock.Unlock()
	if client.receiverStatus.Problem != "an agents' enclave receives no mail" || client.senderStatus.Problem != "an agents' enclave sends no mail" {
		t.Errorf("after a pass the receiver is %+v and the sender %+v", client.receiverStatus, client.senderStatus)
	}
}
