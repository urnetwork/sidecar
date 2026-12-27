//go:build !sidecar_http && !js && !ios_extension

// What the mail component's own ingest notes of a message from the internet, with the arguments it makes for itself: its
// line in the record, and a burner's Used at in the owner's vault.

package sidecar

import (
	"bytes"
	"context"
	"runtime"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Asks again until done or the test's time has run out.
func awaitTestMailNote(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.After(sidecarTestTimeout)
	for !done() {
		select {
		case <-deadline:
			t.Fatalf("no %s", what)
		default:
			runtime.Gosched()
		}
	}
}

// Gives the world's client the member's vault, which the component's ingest reads the blocked senders from.
func openTestMailVault(world *mailClientTestWorld) {
	parts := &mailBurnerTestParts{
		mailClientTestParts: &mailClientTestParts{world: world},
		vaultStore:          &mailBurnerTestVaultStore{mailVaultTestStore: newMailVaultTestStore()},
		authority:           newMailVaultTestAuthority(world.device, world.member),
		clock:               &mailTestClock{now: time.UnixMilli(testMailIngestPushMillis).UTC()},
	}
	world.client.stateLock.Lock()
	defer world.client.stateLock.Unlock()
	world.client.partsOverride = parts
}

// The receives in a host's record, once this mail world's client writes there.
type mailReachTestRecord struct {
	record *SidecarRecord
	now    time.Time
}

// Gives the world's client a host with a record, on a clock that stands inside one window of the receipts.
func openTestMailRecord(t *testing.T, world *mailClientTestWorld) *mailReachTestRecord {
	t.Helper()
	host, _, _ := testPinSession(t, NewId())
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(testMailIngestPushMillis).UTC()
	record.writer.clock = &mailTestClock{now: now}
	world.client.sidecar = host
	world.client.storageStateOverride = func() *SidecarStorageState { return nil }
	world.client.setNetworkRow(testMailIngestNetwork())
	return &mailReachTestRecord{record: record, now: now}
}

func (self *mailReachTestRecord) receipts() []*protocol.ReachReceipt {
	reach := self.record.Reach()
	reach.stateLock.Lock()
	defer reach.stateLock.Unlock()
	receipts := []*protocol.ReachReceipt{}
	for _, receipt := range reach.keyReceipts {
		receipts = append(receipts, proto.Clone(receipt.receipt).(*protocol.ReachReceipt))
	}
	return receipts
}

// Fails unless the record holds the one line of message: the grant its receiver listens under, that receiver, the
// network's own mail host, the count and the size, and nothing of the sender, the address or the content.
func (self *mailReachTestRecord) checkOne(t *testing.T, ruleId []byte, policyVersion uint64, receiverId Id, message []byte) {
	t.Helper()
	receipts := self.receipts()
	if len(receipts) != 1 {
		t.Fatalf("%d receipts in the record", len(receipts))
	}
	windowMillis := self.record.writer.settings.ReachReceiptCoalesce.Milliseconds()
	want := &protocol.ReachReceipt{
		GrantId: ruleId, PolicyVersion: policyVersion, Kind: uint32(RecordReachKindReceive),
		WindowStartMillis: self.now.UnixMilli() - self.now.UnixMilli()%windowMillis,
		Peers:             [][]byte{receiverId.Bytes()}, Relays: []string{"mx.acme.root.example - -"},
		StreamCount: 1, ByteCount: uint64(len(message)),
	}
	if !proto.Equal(receipts[0], want) {
		t.Errorf("the receipt\n%v\nwant\n%v", receipts[0], want)
	}
}

// Lets the world's device listen for the network's mail: under a grant a person filed, or under a rule of the policy.
func allowTestMailReceive(world *mailClientTestWorld, filed bool) *protocol.AclRule {
	fixture := world.repos.fixture
	rule := fixture.rule([]Id{fixture.sidecarAtom(world.device)}, []*protocol.AclTarget{{PublicName: aclMailReceiverName}},
		protocol.AclAction_ACL_ACTION_LISTEN)
	if filed {
		rule.RuleId = bytes.Repeat([]byte{7}, 32)
	}
	return rule
}

// A message from the internet into a member's own mailbox leaves one receive in the record of a personal network. A
// receiver that a rule of the policy lets listen, with no grant filed, leaves none, and in a Team no receiver does: when
// one person gets mail is not for the team record (owner decision 1470).
func TestReceivedInternetMailLeavesItsLineInTheRecord(t *testing.T) {
	for _, test := range []struct {
		name        string
		filed, team bool
		want        bool
	}{
		{name: "personal, under a filed grant", filed: true, want: true},
		{name: "personal, under a policy rule"},
		{name: "a Team member's own mailbox", filed: true, team: true},
	} {
		t.Log(test.name)
		testReceivedInternetMail(t, test.filed, test.team, test.want)
	}
}

// One message from the internet into a member's own mailbox, in a world of its own.
func testReceivedInternetMail(t *testing.T, filed bool, team bool, want bool) {
	t.Helper()
	world := newMailClientTestWorld(t)
	world.enable()
	rule := allowTestMailReceive(world, filed)
	if team {
		world.repos.fixture.repo(protocol.RepoKind_REPO_KIND_TEAM_RECORD, Id{})
	}
	world.repos.rebuild()
	world.client = world.newClient()
	openTestMailVault(world)
	record := openTestMailRecord(t, world)

	message := testMailIngestMessage("Hello", "body")
	world.ingest.repo.deposit(world.device, world.device, testMailIngestPlaintext(t, message, testMailIngestTrailer(world.device, message)))
	binding, _, state, err := world.client.state()
	if err != nil {
		t.Fatal(err)
	}
	if state.teamNetwork() != team {
		t.Fatalf("a Team: %t", !team)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	world.client.passIngest(&mailComponentRun{ctx: ctx, cancel: cancel}, binding)
	awaitTestMailNote(t, "ingest of the message", func() bool { return world.ingest.repo.standingCount(world.device) == 0 })

	if want {
		record.checkOne(t, rule.RuleId, state.Pin().GetVersion(), world.device, message)
	} else if receipts := record.receipts(); len(receipts) != 0 {
		t.Errorf("in the record: %v", receipts)
	}
}

// Mail from the internet into a Team's group inbox leaves its line, which goes to the team record: the inbox is the
// group's, no one person's.
func TestReceivedMailOfATeamsGroupLeavesItsLineInTheRecord(t *testing.T) {
	world := newMailGroupHintTestWorld(t, "team")
	rule := allowTestMailReceive(world.mailClientTestWorld, true)
	world.repos.fixture.repo(protocol.RepoKind_REPO_KIND_TEAM_RECORD, Id{})
	world.repos.rebuild()
	world.client = world.newClient()
	record := openTestMailRecord(t, world.mailClientTestWorld)
	if _, err := world.client.syncedConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.client.clock = world.clock
	_, _, state, err := world.client.state()
	if err != nil {
		t.Fatal(err)
	}
	if !state.teamNetwork() {
		t.Fatal("no Team")
	}

	group := world.group()
	message := testMailIngestMessage("Team", "body")
	group.repo.deposit(world.device, world.device, testMailIngestPlaintext(t, message, testMailIngestTrailer(world.device, message)))
	world.look()
	awaitTestMailNote(t, "ingest of the group's message", func() bool { return group.repo.standingCount(world.device) == 0 })
	record.checkOne(t, rule.RuleId, state.Pin().GetVersion(), world.device, message)
}

// Mail for a burner shows in its vault entry which site used the address and when, once the component that a host attaches
// took the mail in.
func TestReceivedMailIsNotedAtItsBurnersVaultEntry(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	world.client.clock = clockOrReal(nil)
	world.client.setNetworkRow(testMailIngestNetwork())
	const burner = "shop@otter-4821.acme.root.example"
	entry, err := world.client.PutVaultEntry(t.Context(), &protocol.VaultEntry{Title: "shop.example", Address: burner})
	if err != nil {
		t.Fatal(err)
	}
	entryId, err := IdFromBytes(entry.GetEntryId())
	if err != nil {
		t.Fatal(err)
	}
	receiverId := world.ingest.receiverId
	message := testMailIngestMessage("Welcome", "body")
	trailer := testMailIngestTrailer(receiverId, message)
	trailer.Recipients = []string{burner}
	world.ingest.repo.deposit(receiverId, receiverId, testMailIngestPlaintext(t, message, trailer))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := world.client.Attach(&SidecarEnv{Ctx: ctx, Identity: &SidecarIdentity{NetworkId: world.client.networkId}}); err != nil {
		t.Fatal(err)
	}
	var uses []*protocol.VaultUsedAt
	awaitTestMailNote(t, "use of the burner", func() bool {
		if uses, err = world.client.UsedAt(t.Context(), entryId); err != nil {
			t.Fatal(err)
		}
		return 0 < len(uses)
	})
	if len(uses) != 1 || uses[0].GetRegistrableDomain() != "sender.example" || uses[0].GetLast() != testMailIngestReceiveMillis {
		t.Errorf("used at %v", uses)
	}
}
