//go:build !sidecar_http && !js && !ios_extension

// What the mail component's own ingest notes of a message from the internet, with the arguments it makes for itself: its
// line in the record, and a burner's Used at in the owner's vault.

package sidecar

import (
	"bytes"
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Asks again until done or the test's time has run out.
func awaitTestMailNote(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(sidecarTestTimeout)
	for !done() {
		if deadline.Before(time.Now()) {
			t.Fatalf("no %s", what)
		}
		time.Sleep(5 * time.Millisecond)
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

// A message from the internet leaves one receive in the record: the grant its receiver listens under, that receiver, the
// network's own mail host, the count and the size. It says nothing of the sender, the address or the content. A
// receiver that a rule of the policy lets listen, with no grant filed, leaves none.
func TestReceivedInternetMailLeavesItsLineInTheRecord(t *testing.T) {
	for _, filed := range []bool{true, false} {
		world := newMailClientTestWorld(t)
		fixture := world.repos.fixture
		rule := fixture.rule([]Id{fixture.sidecarAtom(world.device)}, []*protocol.AclTarget{{PublicName: aclMailReceiverName}},
			protocol.AclAction_ACL_ACTION_LISTEN)
		if filed {
			rule.RuleId = bytes.Repeat([]byte{7}, 32)
		}
		world.repos.rebuild()
		world.client = world.newClient()
		world.enable()
		openTestMailVault(world)
		host, _, _ := testPinSession(t, NewId())
		record, err := host.Record()
		if err != nil {
			t.Fatal(err)
		}
		// inside one window of the receipts, which a clock that stands never ends
		now := time.UnixMilli(testMailIngestPushMillis).UTC()
		record.writer.clock = &mailTestClock{now: now}
		world.client.sidecar = host
		world.client.storageStateOverride = func() *SidecarStorageState { return nil }
		world.client.setNetworkRow(testMailIngestNetwork())

		message := testMailIngestMessage("Hello", "body")
		world.ingest.repo.deposit(world.device, world.device, testMailIngestPlaintext(t, message, testMailIngestTrailer(world.device, message)))
		binding, _, state, err := world.client.state()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		run := &mailComponentRun{ctx: ctx, cancel: cancel}
		world.client.passIngest(run, binding)
		awaitTestMailNote(t, "ingest of the message", func() bool { return world.ingest.repo.standingCount(world.device) == 0 })
		cancel()

		receipts := func() []*protocol.ReachReceipt {
			reach := record.Reach()
			reach.stateLock.Lock()
			defer reach.stateLock.Unlock()
			receipts := []*protocol.ReachReceipt{}
			for _, receipt := range reach.keyReceipts {
				receipts = append(receipts, proto.Clone(receipt.receipt).(*protocol.ReachReceipt))
			}
			return receipts
		}()
		if !filed {
			if len(receipts) != 0 {
				t.Errorf("under a policy rule: %v", receipts)
			}
			continue
		}
		if len(receipts) != 1 {
			t.Fatalf("%d receipts in the record", len(receipts))
		}
		windowMillis := record.writer.settings.ReachReceiptCoalesce.Milliseconds()
		want := &protocol.ReachReceipt{
			GrantId: rule.RuleId, PolicyVersion: state.Pin().GetVersion(), Kind: uint32(RecordReachKindReceive),
			WindowStartMillis: now.UnixMilli() - now.UnixMilli()%windowMillis,
			Peers:             [][]byte{world.device.Bytes()}, Relays: []string{"mx.acme.root.example - -"},
			StreamCount: 1, ByteCount: uint64(len(message)),
		}
		if !proto.Equal(receipts[0], want) {
			t.Errorf("the receipt\n%v\nwant\n%v", receipts[0], want)
		}
	}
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
