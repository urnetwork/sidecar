//go:build !sidecar_http && !ios_extension && !js

// The bridge ledger at the readers and writers a product follower makes (DESIGN-DETAILS 12.2.3, "Where the fold runs"):
// a client given its device's held keys and a spend check checks each head's ledger and forks on a wrong one, while one
// with no spend check takes the rows; a follower's writer reads gkm for a plan only where a body could be void as
// unformed, and voids it by a whole read alone; and a poisoned generation's key reads what others sealed under it, though
// nothing seals to it.

package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A client of a device that holds generation 1's key, with a spend check where spends says.
func testBridgeFoldClient(world *testConfigClientWorld, spends bool) *ConfigClient {
	world.t.Helper()
	keys := &testConfigHeldKeys{keys: []*EvsRepoKey{testConfigSealKey(1)}, taken: make(chan struct{})}
	return world.clientWith(nil, func(args *ConfigClientArgs) {
		args.HeldRepoKey = keys.held
		args.Store = newTestConfigClientStore()
		// the default settings have one of their own
		args.Settings.LogSettings.AclSpendCheck = nil
		if spends {
			args.Settings.LogSettings.AclSpendCheck = NewSpendCheck(nil)
		}
	})
}

// Whether a client's own judge checks each head's bridge ledger, and so a follower's writer folds one: with the keys and
// a spend check it does; without the spend check, which every approval needs, it takes the heads' rows.
func TestAClientsOwnJudgeChecksTheBridgeLedgerWithASpendCheck(t *testing.T) {
	world := newTestConfigClientWorld(t)
	world.publish()
	follower := &SidecarConfigFollower{}
	for _, spends := range []bool{true, false} {
		client := testBridgeFoldClient(world, spends)
		world.caughtUp(client)
		judge := client.logSettings.BridgeBodyJudge
		if judge == nil || judge.RepoKeyAt == nil {
			t.Fatal("the client has no judge of its own")
		}
		if checks, folds := judge.ReadHead != nil, follower.bridgeFoldFor(client) != nil; checks != spends || folds != spends {
			t.Errorf("spend check %t: the client checks the ledger %t, its writer folds %t", spends, checks, folds)
		}
	}
}

// The previous base's head as the check reads it: the head the client holds, another version from the heads' reader, and
// a version neither has fails as a head that cannot be read, which withholds the base and forks nothing.
func TestAClientReadsThePreviousHeadForTheLedgerCheck(t *testing.T) {
	world := newTestConfigClientWorld(t)
	world.net.fold(world.net.owner, world.net.n, 2)
	world.publish()
	client := testBridgeFoldClient(world, true)
	state := world.caughtUp(client)
	base := state.Base()
	head, err := client.logSettings.BridgeBodyJudge.ReadHead(base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil || head.FoldedThrough() != base.GetFoldedThrough() {
		t.Fatalf("the base's head: %v", err)
	}
	if _, err := client.logSettings.BridgeBodyJudge.ReadHead(99, make([]byte, 32)); !errors.Is(err, ErrConfigHeadUnavailable) {
		t.Fatalf("a head no one has: %v", err)
	}
}

// Whether a plan's tip holds a body a fold there could only conclude void: one sealed to a generation not held, filed
// the wait before, and neither one filed later nor one whose key is held.
func TestAPlanReadsGkmOnlyForAnOldBodyOfAGenerationItLacks(t *testing.T) {
	net := newTestBridgeLedgerNet(t)
	_, laptop, desktop := testBridgeCast(net.testConfigNet)
	wait, _ := testBridgeVoidTimes()
	route := bridge.SignedType_SIGNED_BRIDGE_ROUTE
	judge := net.judge()
	net.mustPost(laptop, route, net.bridgeRoute(laptop, testBridgeRuleId("held"), testBridgeSubnet(testBridgePrefix(10, 20, 0, 0, 16), "h")))
	net.tickAt(net.timeMs + 2*wait)
	if judge.waitsUnformed(net.log.State()) {
		t.Fatal("a body whose key is held asks for a read")
	}
	net.mustPost(desktop, route, net.bridgeRouteAt(desktop, testBridgeRuleId("unheld"), testBridgeSubnet(testBridgePrefix(10, 21, 0, 0, 16), "u"), 2))
	filedMs := net.timeMs
	net.tickAt(filedMs + wait - 1)
	if judge.waitsUnformed(net.log.State()) {
		t.Fatal("a body a millisecond short of the wait asks for a read")
	}
	net.tickAt(filedMs + wait)
	if !judge.waitsUnformed(net.log.State()) {
		t.Fatal("a body the wait old, of a generation not held, asks for no read")
	}
}

// A key client that answers reads of a repo's generations as the test says, and refuses the rest.
type testGenerationReaderGkm struct {
	gkmRefusingClient
	read *BridgeGenerationRead
	// each read's repo
	repoIds []Id
}

// See GkmGenerationReader.
func (self *testGenerationReaderGkm) ReadGenerations(ctx context.Context, repoId Id) *BridgeGenerationRead {
	self.repoIds = append(self.repoIds, repoId)
	return self.read
}

// The fold a follower gives its writer reads the config repo's generations at gkm once for a plan whose tip holds a body
// old enough to be void, never for one that holds none, and freezes the body void on a whole read alone; a key client
// that reads no listing leaves the body waiting.
func TestAFollowersWriterVoidsOnAWholeReadOfGkm(t *testing.T) {
	net := newTestBridgeLedgerNet(t)
	_, laptop, _ := testBridgeCast(net.testConfigNet)
	wait, _ := testBridgeVoidTimes()
	genesis := net.log.State().Genesis()
	configRepoId, err := IdFromBytes(genesis.GetConfigRepoId())
	if err != nil {
		t.Fatal(err)
	}
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}, logSettings: net.readerSettings()}
	client.genesis.Store(genesis)
	foldBy := func(gkm GkmClient) *BridgeLedgerFold {
		t.Helper()
		follower := &SidecarConfigFollower{args: &SidecarConfigFollowerArgs{Gkm: gkm}, settings: DefaultSidecarConfigFollowerSettings(), log: NewNoopLogger()}
		state := net.log.State()
		fold, err := follower.bridgeFoldFor(client)(t.Context(), state)(net.heads[state.Base().GetConfigVersion()], state, state.n, net.log.EntryTimeMs)
		if err != nil {
			t.Fatal(err)
		}
		return fold
	}
	whole := &testGenerationReaderGkm{read: &BridgeGenerationRead{Whole: true, Newest: 1}}

	filing := net.mustPost(laptop, bridge.SignedType_SIGNED_BRIDGE_ROUTE, net.bridgeRouteAt(laptop, testBridgeRuleId("follower void"), testBridgeSubnet(testBridgePrefix(10, 22, 0, 0, 16), "v"), 2))
	if fold := foldBy(whole); fold.Stopped == nil || len(whole.repoIds) != 0 {
		t.Fatalf("a young body: stopped %+v after %d reads", fold.Stopped, len(whole.repoIds))
	}
	tip := net.tickAt(net.timeMs + wait)
	for label, gkm := range map[string]GkmClient{
		"no key client":              nil,
		"one that reads no listing":  gkmRefusingClient{},
		"a read cut short":           &testGenerationReaderGkm{read: &BridgeGenerationRead{Newest: 1}},
		"a generation it lacks":      &testGenerationReaderGkm{read: &BridgeGenerationRead{Whole: true, Newest: 2}},
		"a gkm that does not answer": &testGenerationReaderGkm{read: &BridgeGenerationRead{Err: ErrGkmUnavailable}},
	} {
		if fold := foldBy(gkm); fold.FoldedThrough != filing.Pin.GetVersion()-1 || fold.Stopped == nil || len(fold.Voided) != 0 {
			t.Errorf("%s: through %d, stopped %+v, voided %d", label, fold.FoldedThrough, fold.Stopped, len(fold.Voided))
		}
	}
	if fold := foldBy(whole); fold.FoldedThrough != tip || len(fold.Voided) != 1 || len(whole.repoIds) != 1 || whole.repoIds[0] != configRepoId {
		t.Fatalf("a whole read: through %d, voided %d, repos read %v", fold.FoldedThrough, len(fold.Voided), whole.repoIds)
	}
}

// A poisoned generation this device opened is read under still and never sealed to; one it never opened gives no key.
func TestAPoisonedGenerationsKeyReadsAndNeverSeals(t *testing.T) {
	net := newTestConfigNet(t)
	host := newSearchTestSidecar(t, nil)
	running := host.sidecar
	if _, err := host.instance.createKeychain(net.networkId); err != nil {
		t.Fatal(err)
	}
	running.networkId = &net.networkId
	running.identity = &SidecarIdentity{NetworkId: net.networkId, SidecarId: net.owner.sidecarId, IdentityPublicKey: net.owner.publicKey()}
	keys, generations := gkmTestLadder(t, newGkmTestSigner("poisoned reads"))
	repoId := keys[0].RepoId()
	secrets := running.instance.secrets(net.networkId, gkmUpkeepSecretsNamespace)
	hold := func(held *gkmHeldGeneration) {
		t.Helper()
		encoded, err := held.encode()
		if err != nil {
			t.Fatal(err)
		}
		if err := secrets.Put(gkmGenerationRecordName(repoId, held.generation.Rotate.GetGeneration()), encoded); err != nil {
			t.Fatal(err)
		}
	}
	hold(&gkmHeldGeneration{generation: generations[0], key: keys[0]})
	if running.GkmHeldKey(repoId, 1) == nil || running.GkmReadKey(repoId, 1) == nil {
		t.Fatal("a held generation gives no key")
	}
	hold(&gkmHeldGeneration{generation: generations[0], key: keys[0], poisoned: true})
	if running.GkmHeldKey(repoId, 1) != nil {
		t.Fatal("a poisoned generation's key is given to seal under")
	}
	if key := running.GkmReadKey(repoId, 1); key == nil || key.Generation() != 1 {
		t.Fatal("a poisoned generation's key does not read")
	}
	hold(&gkmHeldGeneration{generation: generations[0], poisoned: true})
	if running.GkmReadKey(repoId, 1) != nil || running.GkmReadKey(repoId, 2) != nil {
		t.Fatal("a generation never opened gives a key")
	}
}
