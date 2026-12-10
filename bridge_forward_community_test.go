//go:build !js && !ios_extension && !sidecar_http

// STORAGE-814 T62's tests (D-SDK-35; FS-146; question storage-plan-vpn-community-handoff): a VPN component following
// its Community store through the pages its sidecar role hands (bridge_forward_community.go, bridge_setup_community.go)
// on the root's fakes. api's local_store marker turns the feed on; a narrowing waits for the role's next run while the
// Pro twin's applies with none, and the Pro twin takes no page; a forged page is refused whole, and a forged statement
// that chains is the judge's to refuse; the gkm handed opens only what verifies; a head is replayed from the role's
// recording through the same evs read, and a tampered answer withholds it; the paired answers reach the compile on
// Community alone; and the hand-off of a long log streams (the working-set probe, in a child process of its own).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// api's answer to F's projection read on a Community network: its 409 local_store marker, counted.
type testForwarderLocalStoreApi struct {
	reads atomic.Int64
}

func (self *testForwarderLocalStoreApi) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	self.reads.Add(1)
	return nil, &SidecarApiError{Route: "GET /network/config/projection", Status: http.StatusConflict, Code: forwarderCommunityLocalStoreCode}
}

// A Forwarder for the world's host whose readers stand on a feed, as an app's VPN component builds one on every tier
// (device_sidecar_forward.go), over api as given; the role's runs hand the world's log as its store serves it.
type testForwarderCommunity struct {
	world     *testForwarderWorld
	feed      *ForwarderCommunity
	forwarder *Forwarder
	// the bound the role hands its pages at, below the component's own
	pageByteCount int64
}

func newTestForwarderCommunity(t *testing.T, world *testForwarderWorld, api ConfigProjectionReader) *testForwarderCommunity {
	t.Helper()
	genesisChain := bridge.GenesisChain(world.net.signedGenesis)
	pending := &bridge.Pending{NetworkId: world.net.networkId.Bytes(), GenesisSha256: genesisChain[:]}
	feed, err := NewForwarderCommunity(&ForwarderCommunityArgs{
		NetworkId:    world.net.networkId,
		Pending:      pending,
		ConfigRepoId: world.net.configRepoId(),
		Store:        world.forwardStore,
	})
	if err != nil {
		t.Fatal(err)
	}
	forwarder, err := NewForwarder(context.Background(), &ForwarderArgs{
		NetworkId:     world.net.networkId,
		SidecarId:     world.host.sidecarId,
		Pending:       pending,
		ConfigRepoId:  world.net.configRepoId(),
		ConfigGroupId: world.groupId,
		Projection:    feed.Projection(api),
		Heads:         world.forwardHeads,
		Gkm:           feed.Gkm(world.gkm),
		Community:     feed,
		Binding: func(ctx context.Context, sidecarId Id) ([]byte, error) {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			if signed, found := world.bindings[sidecarId]; found {
				return signed, nil
			}
			return nil, errors.New("no binding")
		},
		ClientLapsed: world.lapsed.Load,
		Store:        world.forwardStore,
		Keys:         world.keys,
		Sink:         world.sink,
		NameZones:    []string{"net.ur.example"},
		HeapInUse:    world.heapInUse.Load,
		Emit: func(event SidecarEvent) {
			switch event.Kind {
			case SidecarEventBridgeAlarm:
				world.events.add("alarm " + string(event.BridgeAlarm))
			case SidecarEventHeadAlarm:
				world.events.add("head_alarm " + string(event.HeadAlarm))
			}
		},
		Clock:    world.clock,
		Log:      NewNoopLogger(),
		Settings: world.settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(forwarder.Close)
	world.settle(forwarder)
	return &testForwarderCommunity{world: world, feed: feed, forwarder: forwarder, pageByteCount: 16 * 1024}
}

// One page to the component, through TakeFor as the device RPC's ForwardingCommunity hands it, and the Forwarder
// settled on it before the next.
func (self *testForwarderCommunity) send(ctx context.Context, page *ForwarderCommunityPage) error {
	if _, err := self.feed.TakeFor(self.forwarder, page); err != nil {
		return err
	}
	self.world.settle(self.forwarder)
	return nil
}

// One run of the role's log part (HandForwardingCommunity's): the world's log as the store serves it, from where the
// component stands, in pages of the role's bound. Answers how many entries went.
func (self *testForwarderCommunity) run() int {
	self.world.t.Helper()
	ctx := context.Background()
	if err := self.send(ctx, &ForwarderCommunityPage{}); err != nil {
		self.world.t.Fatalf("the run's standing: %v", err)
	}
	standing := self.feed.StandingOf(self.forwarder)
	count, err := forwardingCommunityHandLog(ctx, self.world.projection, standing.Tip.GetVersion(), self.pageByteCount, standing.PageByteCount, 4096, self.send)
	if err != nil {
		self.world.t.Fatalf("the run's log: %v", err)
	}
	return count
}

// The events that reached the sink or raised an alarm since from.
func testForwarderCommunityEventsSince(world *testForwarderWorld, from int) []string {
	return world.events.list()[from:]
}

// The world's whole log as one page, as a role reading the store from its start would hand it, unsplit.
func testForwarderCommunityWholePage(t *testing.T, world *testForwarderWorld) *ForwarderCommunityPage {
	t.Helper()
	projection, err := world.projection.ReadConfigProjection(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if projection.More {
		t.Fatal("CONTROL FAILED: the world's log is past one page")
	}
	return &ForwarderCommunityPage{SignedGenesis: projection.SignedGenesis, Entries: projection.Entries, Rows: projection.Rows}
}

// FS-146's Community clause on the root's fakes: api marks the network's log local_store, so the component's
// Forwarder follows only what the role hands; between the role's runs it keeps its last state, so a narrowing signed
// on another device applies at the role's next run (owner decision 816), reaching the sink as api's would: a delta at
// its own position and no compile.
func TestForwarderCommunityNarrowingAppliesAtTheRolesNextRun(t *testing.T) {
	world := newTestForwarderWorld(t)
	api := &testForwarderLocalStoreApi{}
	community := newTestForwarderCommunity(t, world, api)
	forwarder, net := community.forwarder, world.net

	// api's marker turned the feed on and is kept; the Forwarder holds nothing the role has not handed
	if !community.feed.Community() || api.reads.Load() == 0 || forwarder.Status().Tip != nil || world.stateCount() != 0 {
		t.Fatalf("before a run: community %t, %d reads of api, status %+v, %v", community.feed.Community(), api.reads.Load(), forwarder.Status(), world.events.list())
	}
	if names := world.stored(forwarderCommunityModeName); len(names) != 1 {
		t.Fatalf("the tier was not kept: %v", world.stored(""))
	}

	if count := community.run(); count != int(net.n) {
		t.Fatalf("the first run handed %d of %d entries", count, net.n)
	}
	tip := net.n
	status := forwarder.Status()
	if status.Tip.GetVersion() != tip || status.CompiledPin.GetVersion() != tip || !proto.Equal(status.CompiledPin, net.log.State().Pin()) ||
		!slices.Contains(world.events.list(), fmt.Sprintf("state %d of %d entries", tip, tip)) || len(status.Alarms) != 0 {
		t.Fatalf("the first run: status %+v, %v", status, world.events.list())
	}
	compiles := status.CompileCount

	// a narrowing signed on another device lands in the store; the component, which the role does not run, keeps its
	// last state whatever hint or follow comes
	revoked := net.mustPost(world.host, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(world.peer, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST)).Pin.GetVersion()
	world.publish()
	from := len(world.events.list())
	forwarder.ReceiveHint(revoked)
	world.settle(forwarder)
	world.advance(forwarder, world.settings.FollowRetryInterval)
	if status := forwarder.Status(); status.Tip.GetVersion() != tip || status.Decision.Pin.GetVersion() != tip ||
		slices.ContainsFunc(testForwarderCommunityEventsSince(world, from), func(event string) bool {
			return strings.HasPrefix(event, "deltas ") || strings.HasPrefix(event, "state ")
		}) {
		t.Fatalf("the narrowing applied with no run: %+v, %v", status, testForwarderCommunityEventsSince(world, from))
	}

	// the role's next run hands it
	if count := community.run(); count != 1 {
		t.Fatalf("the next run handed %d entries", count)
	}
	if events := world.events.list(); events[len(events)-1] != fmt.Sprint("deltas ", revoked) {
		t.Fatalf("the next run's calls: %v", testForwarderCommunityEventsSince(world, from))
	}
	if status := forwarder.Status(); status.Tip.GetVersion() != revoked || status.Decision.Pin.GetVersion() != revoked || status.CompileCount != compiles {
		t.Fatalf("after the next run: %+v", status)
	}

	// an opening the store holds reaches the sink by a compile's state at the run after, as api's would
	net.consentedMember("joined between runs")
	opened := net.n
	world.publish()
	community.run()
	if events := world.events.list(); events[len(events)-1] != fmt.Sprintf("state %d of %d entries", opened, opened) {
		t.Fatalf("the opening's calls: %v", testForwarderCommunityEventsSince(world, from))
	}

	// a restarted component follows on from what it stored, and api is still read for the tier
	forwarder.Close()
	reads := api.reads.Load()
	restarted := newTestForwarderCommunity(t, world, api)
	if status := restarted.forwarder.Status(); status.Tip.GetVersion() != opened || !restarted.feed.Community() || api.reads.Load() == reads {
		t.Fatalf("a restart: %+v, community %t", status, restarted.feed.Community())
	}
}

// FS-146's Pro twin on the root's fakes: api serves the log, so the same narrowing reaches the sink with no run of the
// role's at all, and the feed is off: a role's page is refused whole, nothing of the feed's is kept, not even a tier,
// and the compile takes no paired device. The component runs as it did before the feed, call for call.
func TestForwarderCommunityProTwinRefusesPagesAndFollowsApi(t *testing.T) {
	world := newTestForwarderWorld(t)
	community := newTestForwarderCommunity(t, world, world.api)
	forwarder, net := community.forwarder, world.net
	tip := net.n
	if events := world.events.list(); len(events) != 2 || events[0] != "pending" || events[1] != fmt.Sprintf("state %d of %d entries", tip, tip) {
		t.Fatalf("the Pro component's calls: %v", events)
	}
	if community.feed.Community() || forwarder.Status().CompiledPin.GetVersion() != tip {
		t.Fatalf("Pro: community %t, status %+v", community.feed.Community(), forwarder.Status())
	}

	page := testForwarderCommunityWholePage(t, world)
	page.Paired = [][]byte{(&ForwarderCommunityPairedFrame{SidecarId: world.peer.sidecarId, Answered: true, Address: "10.64.0.9", Routes: []string{"192.0.2.0/24"}}).Marshal()}
	if _, err := community.feed.TakeFor(forwarder, page); !errors.Is(err, ErrForwarderCommunityRefused) {
		t.Fatalf("a Pro component took a role's page: %v", err)
	}
	if names := world.stored("community-"); len(names) != 0 {
		t.Fatalf("a Pro component's store holds %v", names)
	}
	local := &BridgeCompileLocal{}
	if _, err := community.feed.compileLocal(local); err != nil {
		t.Fatal(err)
	}
	if local.Community || local.PairedPeers != nil {
		t.Fatalf("a Pro compile took %+v", local)
	}

	// the narrowing, with no run: api serves it
	revoked := net.mustPost(world.host, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(world.peer, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST)).Pin.GetVersion()
	world.hint(forwarder)
	if events := world.events.list(); events[len(events)-1] != fmt.Sprint("deltas ", revoked) {
		t.Fatalf("the narrowing's calls: %v", events)
	}
	if status := forwarder.Status(); status.Decision.Pin.GetVersion() != revoked || status.CompileCount != 1 {
		t.Fatalf("after the narrowing: %+v", status)
	}
	if names := world.stored("community-"); len(names) != 0 {
		t.Fatalf("a Pro component's store holds %v", names)
	}
}

// A page that does not hold is refused whole, and nothing of it is kept: past the page's bound, another genesis than
// the anchor's, an entry of another network, a gap, a break in the chain, an entry 1 off the anchored genesis, a base
// without its rows, rows no base names, a gkm statement or frame of a kind the feed does not know, a paired device
// twice, and a page at or below the Forwarder's tip. A statement whose signature is forged but which chains is taken,
// as a page api served would be, and the judge refuses it: it reaches no sink.
func TestForwarderCommunityRefusesAForgedPageWhole(t *testing.T) {
	world := newTestForwarderWorld(t)
	community := newTestForwarderCommunity(t, world, &testForwarderLocalStoreApi{})
	feed, forwarder, net := community.feed, community.forwarder, world.net
	honest := testForwarderCommunityWholePage(t, world)
	held := world.stored("community-")
	refuse := func(what string, page *ForwarderCommunityPage) {
		t.Helper()
		if _, err := feed.TakeFor(forwarder, page); !errors.Is(err, ErrForwarderCommunityRefused) {
			t.Errorf("%s: %v", what, err)
		}
		if names := world.stored("community-"); !slices.Equal(names, held) {
			t.Errorf("%s kept %v", what, names)
		}
	}
	entry := func(n int) *bridge.AuthEntry {
		parsed := &bridge.AuthEntry{}
		if err := proto.Unmarshal(honest.Entries[n-1], parsed); err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	withEntry := func(n int, change func(entry *bridge.AuthEntry)) *ForwarderCommunityPage {
		changed := entry(n)
		change(changed)
		entries := slices.Clone(honest.Entries)
		entries[n-1] = testConfigMarshal(t, changed)
		return &ForwarderCommunityPage{SignedGenesis: honest.SignedGenesis, Entries: entries, Rows: honest.Rows}
	}
	if len(honest.Entries) < 3 || len(honest.Rows) == 0 {
		t.Fatalf("CONTROL FAILED: the world's log holds %d entries and %d rows", len(honest.Entries), len(honest.Rows))
	}

	refuse("a page past its bound", &ForwarderCommunityPage{Paired: [][]byte{make([]byte, feed.Settings().ForwardingCommunityPageByteCount)}})
	forgedGenesis := bytes.Clone(honest.SignedGenesis)
	forgedGenesis[len(forgedGenesis)-1] ^= 1
	refuse("another genesis", &ForwarderCommunityPage{SignedGenesis: forgedGenesis, Entries: honest.Entries, Rows: honest.Rows})
	refuse("an entry of another network", withEntry(2, func(entry *bridge.AuthEntry) { entry.NetworkId = testConfigId("another network").Bytes() }))
	refuse("a gap", &ForwarderCommunityPage{SignedGenesis: honest.SignedGenesis, Entries: [][]byte{honest.Entries[0], honest.Entries[2]}, Rows: honest.Rows})
	refuse("a break in the chain", withEntry(3, func(entry *bridge.AuthEntry) { entry.PrevChain = bytes.Repeat([]byte{9}, sha256.Size) }))
	refuse("entry 1 off the anchored genesis", withEntry(1, func(entry *bridge.AuthEntry) { entry.PrevChain = bytes.Repeat([]byte{7}, sha256.Size) }))
	refuse("a base without its rows", &ForwarderCommunityPage{SignedGenesis: honest.SignedGenesis, Entries: honest.Entries})
	refuse("rows no base names", &ForwarderCommunityPage{SignedGenesis: honest.SignedGenesis, Entries: honest.Entries, Rows: append(slices.Clone(honest.Rows), []byte("rows of no base"))})
	refuse("a gkm statement of another kind", &ForwarderCommunityPage{Gkm: [][]byte{testConfigMarshal(t, &bridge.Signed{Type: uint32(bridge.SignedType_SIGNED_SIDECAR_REVOKE)})}})
	refuse("a head frame naming no base", &ForwarderCommunityPage{Heads: [][]byte{(&ForwarderCommunityHeadFrame{Data: []byte("answer")}).Marshal()}})
	twice := (&ForwarderCommunityPairedFrame{SidecarId: world.peer.sidecarId, Answered: true, Address: "10.64.0.9"}).Marshal()
	refuse("a paired device twice", &ForwarderCommunityPage{Paired: [][]byte{twice, twice}})
	if forwarder.Status().Tip != nil || world.stateCount() != 0 {
		t.Fatalf("a refused page reached the Forwarder: %+v", forwarder.Status())
	}

	// the honest log is taken, and then a page at or below what the Forwarder holds is refused
	community.run()
	tip := net.n
	if status := forwarder.Status(); status.Tip.GetVersion() != tip || status.CompiledPin.GetVersion() != tip {
		t.Fatalf("the honest log: %+v", status)
	}
	held = world.stored("community-")
	refuse("a page at the Forwarder's tip", &ForwarderCommunityPage{Entries: honest.Entries[tip-1:]})

	// an opening whose signature the role forged chains onto the component's tip, so it is taken as api's page would be,
	// and the judge folds it as api's: refused, it opens nothing. The store's own next entry cannot chain onto it, so the
	// role's next run is the Forwarder's head_alarm fork, as a page of api's off its chain is, and nothing of it is kept
	net.consentedMember("joined by a forged signature")
	world.publish()
	forged := &bridge.AuthEntry{}
	if err := proto.Unmarshal(net.entries[tip], forged); err != nil {
		t.Fatal(err)
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(forged.Body, signed); err != nil {
		t.Fatal(err)
	}
	signed.Signature = bytes.Clone(signed.Signature)
	signed.Signature[0] ^= 1
	forged.Body = testConfigMarshal(t, signed)
	from := len(world.events.list())
	if err := community.send(context.Background(), &ForwarderCommunityPage{Entries: [][]byte{testConfigMarshal(t, forged)}}); err != nil {
		t.Fatalf("a forged statement that chains: %v", err)
	}
	if status := forwarder.Status(); status.Tip.GetVersion() != tip+1 || len(status.Alarms) != 0 {
		t.Fatalf("the forged statement: %+v, %v", status, testForwarderCommunityEventsSince(world, from))
	}
	forks := world.headAlarmCount(SidecarHeadAlarmFork)
	community.run()
	if status := forwarder.Status(); status.Tip.GetVersion() != tip+1 || world.headAlarmCount(SidecarHeadAlarmFork) != forks+1 {
		t.Fatalf("the store's own entry after a forged one: %d forks, %+v, %v", world.headAlarmCount(SidecarHeadAlarmFork)-forks, status, testForwarderCommunityEventsSince(world, from))
	}
}

// The gkm row: on Community the Forwarder's three gkm reads answer from what the role handed, never gkm's own; a
// DelegationWrap whose signature is forged is taken and opens nothing, and the honest wrap, handed by the role's gkm
// part at the next run, opens the config's generation and its bodies link.
func TestForwarderCommunityGkmOpensOnlyWhatVerifies(t *testing.T) {
	world := newTestForwarderWorld(t)
	world.rotate(world.recipient())
	world.bind(world.peer)
	community := newTestForwarderCommunity(t, world, &testForwarderLocalStoreApi{})
	feed, forwarder, net := community.feed, community.forwarder, world.net
	ctx := context.Background()
	world.gkm.stateLock.Lock()
	rotate := world.gkm.generations[0]
	honestWrap := world.gkm.wraps[1][forwarderWrapRecipient(world.delegationId)][0]
	world.gkm.stateLock.Unlock()

	forgedWrap := proto.Clone(honestWrap).(*bridge.Signed)
	forgedWrap.Signature[len(forgedWrap.Signature)-1] ^= 1
	if err := community.send(ctx, &ForwarderCommunityPage{Gkm: [][]byte{testConfigMarshal(t, rotate), testConfigMarshal(t, forgedWrap)}}); err != nil {
		t.Fatalf("a forged wrap's page: %v", err)
	}
	world.gkm.stateLock.Lock()
	world.gkm.generationsReadCount = 0
	world.gkm.stateLock.Unlock()
	community.run()
	world.advancePastKeyWaitAlarm(forwarder)
	if forwarder.RepoKeyAt(1) != nil {
		t.Fatal("a forged wrap opened the config's generation")
	}
	if _, inForce := forwarder.LinkTargets(); inForce {
		if targets, _ := forwarder.LinkTargets(); slices.Contains(targets, world.peer.sidecarId) {
			t.Fatalf("a body sealed under an unopened generation linked: %v", targets)
		}
	}

	// the role's gkm part over the store's gkm hands the rotation and the honest wrap
	standing := feed.StandingOf(forwarder)
	count, err := forwardingCommunityHandGkm(ctx, world.gkm, net.configRepoId(), []Id{world.groupId}, [][]byte{world.delegationId}, standing.NewestGeneration,
		feed.Settings().GkmMaxCount, community.pageByteCount, community.send)
	if err != nil || count != 2 {
		t.Fatalf("the gkm part handed %d: %v", count, err)
	}
	world.advancePastKeyWaitAlarm(forwarder)
	if key := forwarder.RepoKeyAt(1); key == nil || key.Generation() != 1 || key.RepoId() != net.configRepoId() {
		t.Fatalf("the honest wrap opened %v: %+v", key, forwarder.Status())
	}
	if targets, inForce := forwarder.LinkTargets(); !inForce || !slices.Equal(targets, []Id{world.peer.sidecarId}) {
		t.Fatalf("links %v in force %t, status %+v", targets, inForce, forwarder.Status())
	}
	// gkm's generations were read once, by the role's part: the Forwarder's compiles read none of gkm's own
	world.gkm.stateLock.Lock()
	gkmReads := world.gkm.generationsReadCount
	world.gkm.stateLock.Unlock()
	if gkmReads != 1 {
		t.Fatalf("gkm's generations were read %d times", gkmReads)
	}
	if standing := feed.StandingOf(forwarder); standing.NewestGeneration != 1 {
		t.Fatalf("the standing's newest generation %d", standing.NewestGeneration)
	}

	// a run after hands only what is newer than the component holds
	count, err = forwardingCommunityHandGkm(ctx, world.gkm, net.configRepoId(), []Id{world.groupId}, [][]byte{world.delegationId}, feed.StandingOf(forwarder).NewestGeneration,
		feed.Settings().GkmMaxCount, community.pageByteCount, community.send)
	if err != nil || count != 0 {
		t.Fatalf("a run with nothing newer handed %d: %v", count, err)
	}
}

// The heads row: the role reads a base's head with a fresh forwarding head reader through the recorder, and hands its
// answers a frame at a time; the component's Forwarder reads the head at the same anchor by the same reader over the
// replay, which asks evs nothing, and gets the same files. A tampered answer withholds the head, and so does a base
// whose recording is not whole or was never handed.
func TestForwarderCommunityHeadReplaysTheRolesRead(t *testing.T) {
	ctx := context.Background()
	world := newEvsTestWorld(t)
	signedGenesis := newTestConfigNet(t).signedGenesis
	files := map[string][]byte{
		ConfigHeadPolicyPath: evsConfigHeadTestContent(t, ConfigHeadPolicyPath, 96*1024),
		ConfigHeadNamesPath:  evsConfigHeadTestContent(t, ConfigHeadNamesPath, 1024*1024),
		ConfigHeadTagsPath:   evsConfigHeadTestContent(t, ConfigHeadTagsPath, 3000),
	}
	paths := slices.Sorted(maps.Keys(files))
	want := map[string][sha256.Size]byte{}
	for path, content := range files {
		want[path] = sha256.Sum256(content)
	}
	version, chain := evsConfigHeadTestPush(t, world, signedGenesis, files)
	anchor := &testEvsConfigAnchor{
		genesis: &bridge.Genesis{ConfigRepoId: world.repoId.Bytes()},
		keys:    map[Id][]byte{world.signer.sidecarId: world.signer.publicKey()},
	}
	repoKeyAt := func(generation uint64) *EvsRepoKey {
		if generation == 1 {
			return evsTestRepoKey(world.repoId, 1)
		}
		return nil
	}
	sidecarId := testConfigId("forwarding sidecar")
	worldReads := func() int {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		return world.reads
	}

	store := &testForwarderStore{testConfigClientStore: newTestConfigClientStore()}
	genesisChain := bridge.GenesisChain(signedGenesis)
	feed, err := NewForwarderCommunity(&ForwarderCommunityArgs{
		NetworkId: testNetworkId, Pending: &bridge.Pending{NetworkId: testNetworkId.Bytes(), GenesisSha256: genesisChain[:]}, ConfigRepoId: world.repoId, Store: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := feed.Projection(&testForwarderLocalStoreApi{}).ReadConfigProjection(ctx, 0); err != nil || !feed.Community() {
		t.Fatalf("api's marker: %v", err)
	}
	base := ForwarderCommunityBase{Version: version, Chain: chain}
	pages := 0
	send := func(ctx context.Context, page *ForwarderCommunityPage) error {
		pages += 1
		return feed.Take(page, nil)
	}
	args := &forwardingCommunityHeadArgs{
		NetworkId:        testNetworkId,
		SidecarId:        sidecarId,
		ConfigRepoId:     world.repoId,
		RepoKeyAt:        repoKeyAt,
		Anchor:           anchor,
		Wanted:           base,
		Scratch:          newEvsTestStore(t),
		EvsUrl:           "https://evs.example",
		Transport:        &evsTestTransport{handler: world},
		Token:            func(ctx context.Context, resource string, scopes []string) (string, error) { return "token", nil },
		HeadMaxByteCount: 64 * 1024 * 1024,
		PageByteCount:    128 * 1024,
	}
	frames, err := forwardingCommunityHandHead(ctx, args, send)
	if err != nil {
		t.Fatalf("the role's read and hand: %v", err)
	}
	if pages < 8 || frames < pages {
		t.Fatalf("a head of a MiB went in %d pages of %d frames", pages, frames)
	}
	if standing := feed.Standing(nil); !standing.HoldsHead(base) {
		t.Fatalf("the component does not hold the head handed: %+v", standing)
	}

	reader := feed.Heads(nil, &ForwardingConfigHeadsArgs{
		NetworkId: testNetworkId, SidecarId: sidecarId, ConfigRepoId: world.repoId, RepoKeyAt: repoKeyAt, Store: store,
	}).(ConfigHeadAnchorReader)
	read := func() (map[string][sha256.Size]byte, error) {
		head, err := reader.ReadConfigHeadAtAnchor(ctx, version, chain[:], anchor)
		if err != nil {
			return nil, err
		}
		return evsConfigHeadTestDigests(head, paths)
	}
	reads := worldReads()
	digests, err := read()
	if err != nil || !maps.Equal(digests, want) {
		t.Fatalf("the replayed head: %v", err)
	}
	// and again, from what it wiped, as at each compile
	if digests, err := read(); err != nil || !maps.Equal(digests, want) {
		t.Fatalf("the head replayed again: %v", err)
	}
	if worldReads() != reads {
		t.Fatal("the replay asked evs")
	}
	if _, err := reader.ReadConfigHead(ctx, version, chain[:]); !errors.Is(err, ErrConfigHeadUnavailable) {
		t.Fatalf("a plain read on Community: %v", err)
	}
	other := chain
	other[0] ^= 1
	if _, err := reader.ReadConfigHeadAtAnchor(ctx, version, other[:], anchor); !errors.Is(err, ErrConfigHeadUnavailable) {
		t.Fatalf("a base never handed: %v", err)
	}

	// one byte of one answer changed: the read refuses it, as it refuses evs's
	store.stateLock.Lock()
	var tampered string
	for _, name := range slices.Sorted(maps.Keys(store.files)) {
		if strings.HasPrefix(name, forwarderCommunityPartPrefix) && 1024 < len(store.files[name]) {
			tampered = name
			break
		}
	}
	if tampered == "" {
		store.stateLock.Unlock()
		t.Fatal("CONTROL FAILED: no answer part to tamper with")
	}
	original := bytes.Clone(store.files[tampered])
	store.files[tampered][len(store.files[tampered])/2] ^= 1
	store.stateLock.Unlock()
	if digests, err := read(); err == nil && maps.Equal(digests, want) {
		t.Fatalf("a tampered answer %s read as the head", tampered)
	}
	store.stateLock.Lock()
	store.files[tampered] = original
	store.stateLock.Unlock()
	if digests, err := read(); err != nil || !maps.Equal(digests, want) {
		t.Fatalf("the head with its answer put back: %v", err)
	}

	// handed again and cut short, an answer begun again is not whole: the head withholds until a run hands it all
	stop := errors.New("the run ended")
	taken := 0
	if _, err := forwardingCommunityHandHead(ctx, args, func(ctx context.Context, page *ForwarderCommunityPage) error {
		if taken == 2 {
			return stop
		}
		taken += 1
		return feed.Take(page, nil)
	}); !errors.Is(err, stop) {
		t.Fatalf("a run cut short: %v", err)
	}
	if _, err := read(); !errors.Is(err, ErrConfigHeadUnavailable) {
		t.Fatalf("a recording not whole: %v", err)
	}
	if _, err := forwardingCommunityHandHead(ctx, args, send); err != nil {
		t.Fatal(err)
	}
	if digests, err := read(); err != nil || !maps.Equal(digests, want) {
		t.Fatalf("the head handed whole again: %v", err)
	}
}

// The paired row: the paired devices' answers the role hands reach the compile on Community alone, each run's
// answer replacing the last, an unanswered device keeping its last, a device no run names dropped, and the one frame
// of none clearing them; off, a page is refused and the compile takes nothing. The role's frames are each device's
// reach answer, or its frame of no answer.
func TestForwarderCommunityPairedAnswersReachTheCompileOnCommunityAlone(t *testing.T) {
	ctx := context.Background()
	store := &testForwarderStore{testConfigClientStore: newTestConfigClientStore()}
	genesisChain := sha256.Sum256([]byte("a paired network's genesis"))
	feed, err := NewForwarderCommunity(&ForwarderCommunityArgs{
		NetworkId: testNetworkId, Pending: &bridge.Pending{NetworkId: testNetworkId.Bytes(), GenesisSha256: genesisChain[:]}, Store: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	laptop, tablet := testConfigId("paired laptop"), testConfigId("paired tablet")
	answer := func(sidecarId Id, routes ...string) []byte {
		return (&ForwarderCommunityPairedFrame{SidecarId: sidecarId, Answered: true, Address: "10.64.0.9", Derivation: 1, Routes: routes}).Marshal()
	}
	unanswered := func(sidecarId Id) []byte {
		return (&ForwarderCommunityPairedFrame{SidecarId: sidecarId}).Marshal()
	}
	peers := func() []string {
		local := &BridgeCompileLocal{}
		if _, err := feed.compileLocal(local); err != nil {
			t.Fatal(err)
		}
		if !local.Community {
			return nil
		}
		got := []string{}
		for _, peer := range local.PairedPeers {
			got = append(got, fmt.Sprintf("%s %s/%d %v", peer.SidecarId, peer.Address, peer.Derivation, peer.Routes))
		}
		return got
	}
	take := func(frames ...[]byte) error {
		return feed.Take(&ForwarderCommunityPage{Paired: frames}, nil)
	}

	if err := take(answer(laptop, "192.0.2.0/24")); !errors.Is(err, ErrForwarderCommunityRefused) || peers() != nil {
		t.Fatalf("before api's marker: %v, %v", err, peers())
	}
	if _, err := feed.Projection(&testForwarderLocalStoreApi{}).ReadConfigProjection(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if got := peers(); got == nil || len(got) != 0 {
		t.Fatalf("Community with none handed: %v", got)
	}
	if err := take(answer(laptop, "192.0.2.0/24"), answer(tablet, "198.51.100.0/24")); err != nil {
		t.Fatal(err)
	}
	want := []string{
		fmt.Sprintf("%s 10.64.0.9/1 [192.0.2.0/24]", laptop),
		fmt.Sprintf("%s 10.64.0.9/1 [198.51.100.0/24]", tablet),
	}
	if got := peers(); !slices.Equal(got, want) {
		t.Fatalf("the answers: %v", got)
	}
	if err := take(answer(laptop, "203.0.113.0/24"), unanswered(tablet)); err != nil {
		t.Fatal(err)
	}
	want[0] = fmt.Sprintf("%s 10.64.0.9/1 [203.0.113.0/24]", laptop)
	if got := peers(); !slices.Equal(got, want) {
		t.Fatalf("a new answer and an unanswered device: %v", got)
	}
	if err := take(answer(laptop, "203.0.113.0/24")); err != nil {
		t.Fatal(err)
	}
	if got := peers(); !slices.Equal(got, want[:1]) {
		t.Fatalf("a device no longer paired: %v", got)
	}
	if err := take((&ForwarderCommunityPairedFrame{}).Marshal()); err != nil {
		t.Fatal(err)
	}
	if got := peers(); got == nil || len(got) != 0 {
		t.Fatalf("none paired: %v", got)
	}
	for what, frames := range map[string][][]byte{
		"none beside a device":  {(&ForwarderCommunityPairedFrame{}).Marshal(), answer(laptop)},
		"a device twice":        {answer(laptop), answer(laptop)},
		"past the route bound":  {answer(laptop, slices.Repeat([]string{"192.0.2.0/24"}, feed.Settings().PairedRouteMaxCount+1)...)},
		"an address past bound": {(&ForwarderCommunityPairedFrame{SidecarId: laptop, Answered: true, Address: strings.Repeat("1", 65)}).Marshal()},
	} {
		if err := take(frames...); !errors.Is(err, ErrForwarderCommunityRefused) {
			t.Errorf("%s: %v", what, err)
		}
	}

	// the role's frames: an answer, and a device that did not answer within the timeout
	reach := func(ctx context.Context, peerId Id) (*PairReach, error) {
		if peerId == tablet {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return &PairReach{Address: "10.64.0.12", Derivation: 2, Routes: []string{"192.0.2.0/25"}}, nil
	}
	frames := forwardingCommunityPairedFrames(ctx, []PairedPeer{{SidecarId: laptop}, {SidecarId: tablet}}, reach, time.Nanosecond)
	parsed := []*ForwarderCommunityPairedFrame{}
	for _, frame := range frames {
		got, err := ParseForwarderCommunityPairedFrame(frame)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, got)
	}
	if len(parsed) != 2 || !parsed[0].Answered || parsed[0].Address != "10.64.0.12" || parsed[0].Derivation != 2 || !slices.Equal(parsed[0].Routes, []string{"192.0.2.0/25"}) ||
		parsed[1].SidecarId != tablet || parsed[1].Answered {
		t.Fatalf("the role's frames: %+v", parsed)
	}
	if none := forwardingCommunityPairedFrames(ctx, nil, reach, time.Second); len(none) != 1 {
		t.Fatalf("no paired device: %d frames", len(none))
	}

	// api serving the log again turns the feed off and drops what it held
	if err := take(answer(laptop, "192.0.2.0/24")); err != nil {
		t.Fatal(err)
	}
	if _, err := feed.Projection(&testConfigProjection{networkId: testNetworkId, pageCount: 1, retainedFrom: 1}).ReadConfigProjection(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if got := peers(); got != nil {
		t.Fatalf("hosted again: %v", got)
	}
	if names, _ := store.List("community-"); len(names) != 1 || names[0].Name != forwarderCommunityModeName {
		t.Fatalf("hosted again, the store holds %v", names)
	}
}

func TestForwarderCommunityRecompilesPairedChangesAtTheSamePin(t *testing.T) {
	world := newTestForwarderWorld(t)
	api := &testForwarderLocalStoreApi{}
	community := newTestForwarderCommunity(t, world, api)
	community.run()
	before := community.forwarder.Status()
	if before.CompileCount == 0 || before.CompiledPin.GetVersion() == 0 {
		t.Fatalf("initial compile: %+v", before)
	}

	peer := world.peer.sidecarId
	hostBits, err := CommunityBridgeAddress(world.net.networkId, peer, 0)
	if err != nil {
		t.Fatal(err)
	}
	address := bridgePairedAddr(CommunityBridgeBlock(world.net.networkId).GetAddress() | hostBits).String()
	page := &ForwarderCommunityPage{Paired: [][]byte{(&ForwarderCommunityPairedFrame{
		SidecarId: peer, Answered: true, Address: address, Routes: []string{"192.0.2.0/24"},
	}).Marshal()}}
	ctx := context.Background()
	if err := community.send(ctx, page); err != nil {
		t.Fatal(err)
	}
	after := community.forwarder.Status()
	if after.CompileCount != before.CompileCount+1 || !proto.Equal(after.CompiledPin, before.CompiledPin) {
		t.Fatalf("paired page at an unchanged pin: %+v", after)
	}
	if err := community.send(ctx, page); err != nil {
		t.Fatal(err)
	}
	if status := community.forwarder.Status(); status.CompileCount != after.CompileCount {
		t.Fatalf("unchanged paired page recompiled: %+v", status)
	}

	// The component stops after accepting a withdrawal and before compiling it.
	community.forwarder.Close()
	refused := forwardingCommunityPairedFrames(ctx, []PairedPeer{{SidecarId: peer}}, func(context.Context, Id) (*PairReach, error) {
		return nil, ErrIslandPairingUnknown
	}, time.Second)
	if err := community.feed.Take(&ForwarderCommunityPage{Paired: refused}, after.Tip); err != nil {
		t.Fatal(err)
	}
	restarted := newTestForwarderCommunity(t, world, api)
	if peers := restarted.feed.PairedPeers(); len(peers) != 0 {
		t.Fatalf("refused peer still held: %+v", peers)
	}
	if status := restarted.forwarder.Status(); status.CompileCount != 1 || !proto.Equal(status.CompiledPin, before.CompiledPin) {
		t.Fatalf("restart did not compile the withdrawal at the same pin: %+v", status)
	}
}

// The settings refuse what the feed cannot run by, each a settings field (QD-702).
func TestForwarderCommunitySettingsRefuseWhatCannotRun(t *testing.T) {
	if err := DefaultForwarderCommunitySettings().Validate(); err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string]func(settings *ForwarderCommunitySettings){
		"a page under 4 KiB": func(settings *ForwarderCommunitySettings) { settings.ForwardingCommunityPageByteCount = 4095 },
		"no head bound":      func(settings *ForwarderCommunitySettings) { settings.HeadMaxByteCount = 0 },
		"no gkm bound":       func(settings *ForwarderCommunitySettings) { settings.GkmMaxCount = 0 },
		"no paired bound":    func(settings *ForwarderCommunitySettings) { settings.PairedMaxCount = 0 },
	} {
		settings := DefaultForwarderCommunitySettings()
		change(settings)
		if err := settings.Validate(); !errors.Is(err, errInvalidSettings) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := DefaultForwardingCommunityHandSettings().Validate(); err != nil {
		t.Fatal(err)
	}
}

// A store's log of count ticks, each body byteCount long, served in pages of pageCount from its start and only in
// order: a long log the hand-off streams, which nothing holds whole.
type testForwarderLongLog struct {
	networkId     Id
	signedGenesis []byte
	count         uint64
	byteCount     int
	pageCount     int
	// the newest entry served and its chain value
	n     uint64
	chain [sha256.Size]byte
}

func (self *testForwarderLongLog) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	if after != self.n {
		return nil, fmt.Errorf("a read after %d of a long log served through %d", after, self.n)
	}
	projection := &ConfigProjection{}
	if after == 0 {
		projection.SignedGenesis = self.signedGenesis
	}
	for len(projection.Entries) < self.pageCount && self.n < self.count {
		n := self.n + 1
		body := make([]byte, self.byteCount)
		binary.BigEndian.PutUint64(body, n)
		entry := &bridge.AuthEntry{NetworkId: self.networkId.Bytes(), N: n, PrevChain: self.chain[:], Kind: bridge.AuthEntryKindTick, TimeMs: int64(n), Body: body}
		entryBytes, err := proto.Marshal(entry)
		if err != nil {
			return nil, err
		}
		chain, err := bridge.AuthChainDigest(n, entry.PrevChain, entry.Kind, entry.TimeMs, entry.Body)
		if err != nil {
			return nil, err
		}
		projection.Entries = append(projection.Entries, entryBytes)
		self.n, self.chain = n, chain
		projection.Tip = &bridge.AuthPin{Version: n, Chain: chain[:]}
	}
	projection.More = self.n < self.count
	return projection, nil
}

// The working set (§11.15; R-EVS-14): a role handing a log of 64 MiB, a page of its bound at a time, to a component
// that takes each page into a store on disk and reads it back as its Forwarder's follow does, never grows the heap by
// evsTestWorkingSetByteCount; holding the log would. In a child process whose collector stops the world.
func TestForwarderCommunityHandsALongLogWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	ctx := context.Background()
	store := evsReadWorkingSetDiskStore(t)
	signedGenesis := []byte("a long log's signed genesis")
	genesisChain := bridge.GenesisChain(signedGenesis)
	feed, err := NewForwarderCommunity(&ForwarderCommunityArgs{
		NetworkId: testNetworkId, Pending: &bridge.Pending{NetworkId: testNetworkId.Bytes(), GenesisSha256: genesisChain[:]}, Store: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	component := feed.Projection(&testForwarderLocalStoreApi{})
	if _, err := component.ReadConfigProjection(ctx, 0); err != nil || !feed.Community() {
		t.Fatalf("api's marker: %v", err)
	}
	log := &testForwarderLongLog{networkId: testNetworkId, signedGenesis: signedGenesis, count: 64 * 1024, byteCount: 1024, pageCount: 1024, chain: genesisChain}
	var tip *bridge.AuthPin
	send := func(ctx context.Context, page *ForwarderCommunityPage) error {
		if err := feed.Take(page, tip); err != nil {
			return err
		}
		// the Forwarder's follow, which reads the feed after its tip until it holds all and drops each entry it read
		for {
			projection, err := component.ReadConfigProjection(ctx, tip.GetVersion())
			if err != nil {
				return err
			}
			if 0 < len(projection.Entries) {
				last := &bridge.AuthEntry{}
				if err := proto.Unmarshal(projection.Entries[len(projection.Entries)-1], last); err != nil {
					return err
				}
				chain, err := bridge.AuthChainDigest(last.N, last.PrevChain, last.Kind, last.TimeMs, last.Body)
				if err != nil {
					return err
				}
				tip = &bridge.AuthPin{Version: last.N, Chain: chain[:]}
			}
			if !projection.More {
				return nil
			}
		}
	}
	var count int
	var handErr error
	growth := evsHeapGrowthWhile(t, func() {
		count, handErr = forwardingCommunityHandLog(ctx, log, 0, 256*1024, feed.Settings().ForwardingCommunityPageByteCount, 1<<20, send)
	})
	runtime.KeepAlive(feed)
	if handErr != nil {
		t.Fatal(handErr)
	}
	t.Logf("handing a log of %d entries of %d bytes grew the heap by at most %d bytes", log.count, log.byteCount, growth)
	if uint64(count) != log.count || tip.GetVersion() != log.count {
		t.Fatalf("handed %d entries, followed through %d", count, tip.GetVersion())
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the hand-off grew the heap by %d bytes, past %d", growth, evsTestWorkingSetByteCount)
	}
}
