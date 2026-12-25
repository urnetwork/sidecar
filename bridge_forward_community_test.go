//go:build !js && !ios_extension && !sidecar_http

// STORAGE-814 T62's tests (D-SDK-35; FS-146; question storage-plan-vpn-community-handoff): a VPN component following
// its Community store through the pages its sidecar role hands (bridge_forward_community.go, bridge_setup_community.go)
// on the root's fakes. api's local_store marker turns the feed on; a narrowing waits for the role's next run while the
// Pro twin's applies with none, and the Pro twin takes no page; a forged page is refused whole, and a forged statement
// that chains is the judge's to refuse; the gkm handed opens only what verifies; a head is replayed from the role's
// recording through the same evs read, and a tampered answer withholds it; the paired devices' answers are
// bridge_forward_paired_test.go's; and the hand-off of a long log streams (the working-set probe, in a child process of its own).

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

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// api's answer to F's projection read on a Community network: its 409 local_store marker, counted.
type testForwarderLocalStoreApi struct {
	reads atomic.Int64
	err   error
}

func (self *testForwarderLocalStoreApi) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	self.reads.Add(1)
	if self.err != nil {
		return nil, self.err
	}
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
	hostKeySha256 := bridge.SigningKeyHash(world.host.publicKey())
	pending := &bridge.Pending{
		NetworkId: world.net.networkId.Bytes(), GenesisSha256: genesisChain[:], SidecarId: world.host.sidecarId.Bytes(), IdentityKeySha256: hostKeySha256[:],
	}
	feed, err := NewForwarderCommunity(&ForwarderCommunityArgs{
		NetworkId:    world.net.networkId,
		Pending:      pending,
		ConfigRepoId: world.net.configRepoId(),
		Store:        world.forwardStore,
		Clock:        world.clock,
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
			// api's answer that it holds none (ForwardingClient.Binding), which is no outage
			return nil, fmt.Errorf("%w: no binding", ErrSidecarBindingInvalid)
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
// its own position before the compile that takes the revoked device's names out.
func TestForwarderCommunityNarrowingAppliesAtTheRolesNextRun(t *testing.T) {
	world := newTestForwarderWorld(t)
	world.rotate(world.recipient())
	world.bind(world.peer)
	// Keep the two sealed addresses on separate pages regardless of signature sizes. The first compile that
	// sees an address asks for generation 1, and the next waits for the role's GKM handoff.
	world.projection.pageCount = int(world.net.n) - 1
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
	standing := community.feed.StandingOf(forwarder)
	count, err := forwardingCommunityHandGkm(context.Background(), world.gkm, net.log.State(), func() Id { return world.groupId },
		[][]byte{world.delegationId}, standing.NewestGeneration, community.feed.Settings().GkmMaxCount, community.pageByteCount, standing.PageByteCount, community.send)
	if err != nil || count != 2 {
		t.Fatalf("the first run handed %d GKM statements: %v", count, err)
	}
	world.advance(forwarder, world.settings.CompileRetryInterval)
	if targets, inForce := forwarder.LinkTargets(); !inForce || !slices.Equal(targets, []Id{world.peer.sidecarId}) || forwarder.RepoKeyAt(1) == nil {
		t.Fatalf("before narrowing: links %v in force %t, status %+v", targets, inForce, forwarder.Status())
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
	if events := testForwarderCommunityEventsSince(world, from); !slices.Equal(events, []string{fmt.Sprint("deltas ", revoked), fmt.Sprintf("state %d of %d entries", revoked, revoked)}) {
		t.Fatalf("the next run's calls: %v", events)
	}
	if status := forwarder.Status(); status.Tip.GetVersion() != revoked || status.Decision.Pin.GetVersion() != revoked || status.CompileCount != compiles+1 {
		t.Fatalf("after the next run: %+v", status)
	}

	// an opening the store holds reaches the sink by a compile's state at the run after, as api's would
	net.consentedMember("joined between runs")
	opened := net.n
	world.publish()
	from = len(world.events.list())
	if count := community.run(); count != int(opened-revoked) {
		t.Fatalf("the opening handed %d of %d entries", count, opened-revoked)
	}
	if events := testForwarderCommunityEventsSince(world, from); len(events) == 0 || events[len(events)-1] != fmt.Sprintf("state %d of %d entries", opened, opened) {
		t.Fatalf("the opening's calls: %v", events)
	}
	if status := forwarder.Status(); status.CompileCount <= compiles || !proto.Equal(status.CompiledPin, net.log.State().Pin()) ||
		!proto.Equal(status.Decision.StatePin, status.CompiledPin) {
		t.Fatalf("the opening's state: %+v", status)
	}
	if targets, inForce := forwarder.LinkTargets(); !inForce || slices.Contains(targets, world.peer.sidecarId) {
		t.Fatalf("after the opening: links %v in force %t", targets, inForce)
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
	page.Paired = [][]byte{(&ForwarderCommunityPairedFrame{SidecarId: world.peer.sidecarId}).Marshal()}
	if _, err := community.feed.TakeFor(forwarder, page); !errors.Is(err, ErrForwarderCommunityRefused) {
		t.Fatalf("a Pro component took a role's page: %v", err)
	}
	if names := world.stored("community-"); len(names) != 0 {
		t.Fatalf("a Pro component's store holds %v", names)
	}
	local := &BridgeCompileLocal{}
	if _, err := community.feed.compileLocal(local, net.log.State()); err != nil {
		t.Fatal(err)
	}
	if local.Community || local.PairedPeers != nil {
		t.Fatalf("a Pro compile took %+v", local)
	}

	// the narrowing, with no run: api serves it
	revoked := net.mustPost(world.host, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(world.peer, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST)).Pin.GetVersion()
	world.hint(forwarder)
	if events := world.events.list(); events[len(events)-2] != fmt.Sprint("deltas ", revoked) || !strings.HasPrefix(events[len(events)-1], fmt.Sprintf("state %d of ", revoked)) {
		t.Fatalf("the narrowing's calls: %v", events)
	}
	if status := forwarder.Status(); status.Decision.Pin.GetVersion() != revoked || status.CompileCount != 2 {
		t.Fatalf("after the narrowing: %+v", status)
	}
	if names := world.stored("community-"); len(names) != 0 {
		t.Fatalf("a Pro component's store holds %v", names)
	}
}

// A store's records say its log is one the network's own devices hold once api marked it local_store, and go on saying so
// whatever api answers after, a hosted log or a refusal of the client, since neither says whose log api serves then: only
// api serving the anchored log itself ends it. Never before api answered, or on a network api serves.
func TestAForwarderStoreIsHeldLocallyOnlyByApisMarker(t *testing.T) {
	world := newTestForwarderWorld(t)
	held := func(want bool, when string) {
		t.Helper()
		if local, err := ForwarderStoreHeldLocally(world.forwardStore); err != nil || local != want {
			t.Errorf("%s the store is held locally: %t, %v", when, local, err)
		}
	}
	held(false, "before any answer")
	api := &testForwarderLocalStoreApi{}
	feed := newTestForwarderCommunity(t, world, api).feed
	held(true, "after the marker")
	for _, answer := range []struct {
		mode string
		want bool
	}{
		{mode: forwarderCommunityModeRefused, want: true},
		{mode: forwarderCommunityModeOn, want: true},
		{mode: forwarderCommunityModeHosted, want: true},
	} {
		if err := feed.setMode(answer.mode); err != nil {
			t.Fatal(err)
		}
		held(answer.want, "after "+answer.mode)
	}
	if err := feed.anchorServed(); err != nil {
		t.Fatal(err)
	}
	held(false, "once api served the anchored log")
	if names := world.stored(forwarderCommunityModeName); len(names) != 0 {
		t.Errorf("the store of a hosted network's log holds %v", names)
	}
	if err := feed.setMode(forwarderCommunityModeOn); err != nil {
		t.Fatal(err)
	}
	held(true, "after a plan's end")

	hosted := newTestForwarderWorld(t)
	feed = newTestForwarderCommunity(t, hosted, hosted.api).feed
	for _, mode := range []string{forwarderCommunityModeHosted, forwarderCommunityModeRefused} {
		if err := feed.setMode(mode); err != nil {
			t.Fatal(err)
		}
		if local, err := ForwarderStoreHeldLocally(hosted.forwardStore); err != nil || local {
			t.Errorf("a store api never marked is held locally after %s: %t, %v", mode, local, err)
		}
	}
}

// api across a plan's change: its answers are answer's, which a test sets while the Forwarder is settled.
type testForwarderChangingApi struct {
	answer atomic.Pointer[func(ctx context.Context, after uint64) (*ConfigProjection, error)]
}

// Has api answer with answer from now on.
func (self *testForwarderChangingApi) set(answer func(ctx context.Context, after uint64) (*ConfigProjection, error)) {
	self.answer.Store(&answer)
}

// The answer set last.
func (self *testForwarderChangingApi) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	return (*self.answer.Load())(ctx, after)
}

// count entries of another log of the network, from the position from, chained among themselves alone after prevChain.
func testForwarderOtherLog(t *testing.T, networkId Id, from uint64, count int, prevChain []byte) (entries [][]byte, chain []byte) {
	t.Helper()
	chain = prevChain
	for i := range count {
		entry := &bridge.AuthEntry{
			NetworkId: networkId.Bytes(), N: from + uint64(i), PrevChain: chain, Kind: bridge.AuthEntryKindStatement, TimeMs: 1, Body: []byte("another store's"),
		}
		digest, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
		if err != nil {
			t.Fatal(err)
		}
		entryBytes, err := proto.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		entries, chain = append(entries, entryBytes), digest[:]
	}
	return entries, chain
}

// An island whose network upgraded keeps its device's leave to join another store while the log api serves is not the
// island's (owner decision 816): not on an empty page past a shorter log's tip, on entries that do not chain, or on ones
// past the retention point, which start the store again and chain among themselves. Once the sink stands on an entry api
// served, the island's own log is the hosted one, for good and across a restart. So it is where api serves its Genesis.
func TestAnUpgradedIslandsStoreIsHeldLocallyUntilApiServesItsLog(t *testing.T) {
	enforcing := func() (*testForwarderCommunity, *testForwarderChangingApi) {
		t.Helper()
		world := newTestForwarderWorld(t)
		api := &testForwarderChangingApi{}
		api.set((&testForwarderLocalStoreApi{}).ReadConfigProjection)
		community := newTestForwarderCommunity(t, world, api)
		community.run()
		if decision := community.forwarder.Status().Decision; decision.State != BridgeSinkEnforcing || decision.Pin.GetVersion() != world.net.n {
			t.Fatalf("CONTROL FAILED: the island's state is not in force: %+v", decision)
		}
		return community, api
	}
	// one follow of api's answers, and whether the store is still one the network's devices hold
	follow := func(community *testForwarderCommunity) bool {
		t.Helper()
		world := community.world
		follows := community.forwarder.Status().FollowCount
		world.advance(community.forwarder, world.settings.FollowInterval)
		if community.forwarder.Status().FollowCount == follows {
			t.Fatal("CONTROL FAILED: nothing followed")
		}
		if community.feed.Community() {
			t.Fatal("CONTROL FAILED: the feed is still on")
		}
		local, err := ForwarderStoreHeldLocally(world.forwardStore)
		if err != nil {
			t.Fatal(err)
		}
		return local
	}

	community, api := enforcing()
	world := community.world
	tip := world.net.n
	api.set(func(ctx context.Context, after uint64) (*ConfigProjection, error) {
		return &ConfigProjection{}, nil
	})
	if !follow(community) {
		t.Error("an empty page of api's ended the island's tier")
	}
	unchained, _ := testForwarderOtherLog(t, world.net.networkId, tip+1, 2, bytes.Repeat([]byte{0x5a}, sha256.Size))
	api.set(func(ctx context.Context, after uint64) (*ConfigProjection, error) {
		return &ConfigProjection{Entries: unchained}, nil
	})
	if !follow(community) {
		t.Error("another store's entries ended the island's tier")
	}
	world.net.mustPost(world.host, bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.net.revocation(world.peer, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	world.publish()
	api.set(world.api.ReadConfigProjection)
	if follow(community) {
		t.Error("api served the island's own log on and the store still counts as its devices'")
	}
	community.forwarder.Close()
	if follow(newTestForwarderCommunity(t, world, api)) {
		t.Error("after a restart the hosted log counts as its devices'")
	}

	community, api = enforcing()
	tip = community.world.net.n
	past, chain := testForwarderOtherLog(t, community.world.net.networkId, tip+5, 2, bytes.Repeat([]byte{0x5a}, sha256.Size))
	next, _ := testForwarderOtherLog(t, community.world.net.networkId, tip+7, 1, chain)
	api.set(func(ctx context.Context, after uint64) (*ConfigProjection, error) {
		if after < tip+6 {
			return &ConfigProjection{Entries: past}, nil
		}
		return &ConfigProjection{Entries: next}, nil
	})
	for range 2 {
		if !follow(community) {
			t.Error("another store's entries past its retention point ended the island's tier")
		}
	}
	if through := community.forwarder.Status().Tip.GetVersion(); through != tip+7 {
		t.Errorf("CONTROL FAILED: the store followed to %d, not onto the other log's %d", through, tip+7)
	}

	world = newTestForwarderWorld(t)
	api = &testForwarderChangingApi{}
	api.set((&testForwarderLocalStoreApi{}).ReadConfigProjection)
	community = newTestForwarderCommunity(t, world, api)
	if local, err := ForwarderStoreHeldLocally(world.forwardStore); err != nil || !local {
		t.Fatalf("CONTROL FAILED: the marker was not kept: %t, %v", local, err)
	}
	api.set(world.api.ReadConfigProjection)
	if follow(community) {
		t.Error("api served the anchored Genesis and the store still counts as its devices'")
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
	// The first answer and the log are valid. A malformed end or offset
	// later in the page must refuse all of its fields before persistence.
	base := ForwarderCommunityBase{Version: 1, Chain: [sha256.Size]byte{1}}
	key := [sha256.Size]byte{2}
	begin := (&ForwarderCommunityHeadFrame{Base: base, Begin: true, Key: key, Total: 3, Data: []byte("a")}).Marshal()
	for _, last := range []ForwarderCommunityHeadFrame{
		{Base: base, ExchangeCount: 1},
		{Base: base, ExchangeCount: 2},
		{Base: base, Key: key, Offset: 2, Total: 3, Data: []byte("c")},
	} {
		mixed := *honest
		mixed.Heads = [][]byte{begin, last.Marshal()}
		refuse("a later frame contradicts the first", &mixed)
	}
	twice := (&ForwarderCommunityPairedFrame{SidecarId: world.peer.sidecarId}).Marshal()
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

// A device that joined another store of its network reads that store's log, and its component follows the log it left
// until the hand-off (owner decision 816). A page that names the other log is refused, one that carries nothing too, and
// nothing of it is kept or judged, so no fork is raised; the same entries in the name of the anchored log are a fork.
func TestForwarderCommunityRefusesAnotherStoresPage(t *testing.T) {
	world := newTestForwarderWorld(t)
	community := newTestForwarderCommunity(t, world, &testForwarderLocalStoreApi{})
	feed, forwarder, net := community.feed, community.forwarder, world.net
	community.run()
	tip := forwarder.Status().Tip
	if tip.GetVersion() != net.n {
		t.Fatalf("CONTROL FAILED: the component follows to %v of %d", tip, net.n)
	}
	// the other store's entry at the component's next position
	net.consentedMember("joined in another store")
	world.publish()
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(net.entries[tip.GetVersion()], entry); err != nil {
		t.Fatal(err)
	}
	entry.PrevChain = bytes.Repeat([]byte{9}, sha256.Size)
	entries := [][]byte{testConfigMarshal(t, entry)}
	other := bridge.GenesisChain([]byte("another store's genesis"))
	anchored := bridge.GenesisChain(net.signedGenesis)

	held := world.stored("community-")
	for what, page := range map[string]*ForwarderCommunityPage{
		"an empty page": {GenesisSha256: other[:]},
		"its entries":   {GenesisSha256: other[:], Entries: entries},
	} {
		if _, err := feed.TakeFor(forwarder, page); !errors.Is(err, ErrForwarderCommunityRefused) {
			t.Errorf("%s: %v", what, err)
		}
		world.settle(forwarder)
		if names := world.stored("community-"); !slices.Equal(names, held) {
			t.Errorf("%s kept %v", what, names)
		}
	}
	if status := forwarder.Status(); !proto.Equal(status.Tip, tip) || world.headAlarmCount(SidecarHeadAlarmFork) != 0 || world.headAlarmCount(SidecarHeadAlarmWithheld) != 0 {
		t.Fatalf("another store's pages: %+v, %v", status, world.events.list())
	}

	standing, err := feed.TakeFor(forwarder, &ForwarderCommunityPage{GenesisSha256: anchored[:]})
	if err != nil || !proto.Equal(standing.Tip, tip) {
		t.Fatalf("the anchored log's empty page: %+v, %v", standing, err)
	}
	if err := community.send(context.Background(), &ForwarderCommunityPage{GenesisSha256: anchored[:], Entries: entries}); err != nil {
		t.Fatal(err)
	}
	if status := forwarder.Status(); !proto.Equal(status.Tip, tip) || world.headAlarmCount(SidecarHeadAlarmFork) != 1 {
		t.Fatalf("a fork in the anchored log's name: %+v, %v", status, world.events.list())
	}
}

// A run whose whole log compiles before its GKM page arrives. Neither the generation nor its delivery moves
// the config pin. The sealed addresses still have to open when the component retries that generation.
func TestForwarderCommunityGkmCompletesAtAnUnchangedPin(t *testing.T) {
	world := newTestForwarderWorld(t)
	world.rotate(world.recipient())
	community := newTestForwarderCommunity(t, world, &testForwarderLocalStoreApi{})
	forwarder, net := community.forwarder, world.net
	community.pageByteCount = community.feed.Settings().ForwardingCommunityPageByteCount
	if count := community.run(); count != int(net.n) {
		t.Fatalf("the first run handed %d of %d entries", count, net.n)
	}
	before := forwarder.Status()
	if before.CompileCount != 1 || !proto.Equal(before.CompiledPin, net.log.State().Pin()) ||
		!slices.Equal(testForwarderGenerationWaits(before), []uint64{1}) || forwarder.RepoKeyAt(1) != nil {
		t.Fatalf("before the GKM page: %+v", before)
	}
	if targets, inForce := forwarder.LinkTargets(); !inForce || slices.Contains(targets, world.peer.sidecarId) {
		t.Fatalf("before the GKM page: links %v in force %t", targets, inForce)
	}

	// Make the binding available only now. A binding fetched at the first compile would request another
	// compile before the GKM page, starting an independent retry of the generation wait.
	world.bind(world.peer)
	standing := community.feed.StandingOf(forwarder)
	count, err := forwardingCommunityHandGkm(context.Background(), world.gkm, net.log.State(), func() Id { return world.groupId },
		[][]byte{world.delegationId}, standing.NewestGeneration, community.feed.Settings().GkmMaxCount, community.pageByteCount, standing.PageByteCount, community.send)
	if err != nil || count != 2 {
		t.Fatalf("the role handed %d GKM statements: %v", count, err)
	}
	world.advance(forwarder, world.settings.CompileRetryInterval)
	after := forwarder.Status()
	if !proto.Equal(after.Tip, before.Tip) || !proto.Equal(after.CompiledPin, before.CompiledPin) || after.CompileCount <= before.CompileCount ||
		len(testForwarderGenerationWaits(after)) != 0 || forwarder.RepoKeyAt(1) == nil {
		t.Fatalf("after the GKM page: %+v, %v", after, world.events.list())
	}
	if targets, inForce := forwarder.LinkTargets(); !inForce || !slices.Equal(targets, []Id{world.peer.sidecarId}) {
		t.Fatalf("after the GKM page: links %v in force %t", targets, inForce)
	}
}

// The role can hand a GKM page while the previous Community marker stands. The follow that page prompts may
// hear a refusal instead. It must discard the page and leave the prior state untouched.
func TestForwarderCommunityGkmWaitHonorsApiWithdrawal(t *testing.T) {
	world := newTestForwarderWorld(t)
	world.rotate(world.recipient())
	api := &testForwarderLocalStoreApi{}
	community := newTestForwarderCommunity(t, world, api)
	forwarder, net := community.forwarder, world.net
	community.pageByteCount = community.feed.Settings().ForwardingCommunityPageByteCount
	community.run()
	before := forwarder.Status()
	if before.CompileCount != 1 || !slices.Equal(testForwarderGenerationWaits(before), []uint64{1}) || forwarder.RepoKeyAt(1) != nil {
		t.Fatalf("before the GKM page: %+v", before)
	}
	world.bind(world.peer)
	if err := forwarder.onRun(func() {
		api.err = &SidecarApiError{Route: "GET /network/config/projection", Status: http.StatusForbidden}
	}); err != nil {
		t.Fatal(err)
	}
	standing := community.feed.StandingOf(forwarder)
	count, err := forwardingCommunityHandGkm(context.Background(), world.gkm, net.log.State(), func() Id { return world.groupId },
		[][]byte{world.delegationId}, standing.NewestGeneration, community.feed.Settings().GkmMaxCount, community.pageByteCount, standing.PageByteCount, community.send)
	if err != nil || count != 2 {
		t.Fatalf("the role handed %d GKM statements: %v", count, err)
	}
	after := forwarder.Status()
	if community.feed.Community() || len(world.stored(forwarderCommunityGkmPrefix)) != 0 || forwarder.RepoKeyAt(1) != nil ||
		after.CompileCount != before.CompileCount || after.CompileErrorCount != before.CompileErrorCount || !proto.Equal(after.CompiledPin, before.CompiledPin) {
		t.Fatalf("a refused follow used the GKM page: %+v, %v", after, world.events.list())
	}

	// A later marker restores the feed with no page of its own. The withdrawn page must not trigger a retry.
	if err := forwarder.onRun(func() { api.err = nil }); err != nil {
		t.Fatal(err)
	}
	forwarder.ReceiveHint(0)
	world.settle(forwarder)
	world.advance(forwarder, world.settings.CompileRetryInterval)
	restored := forwarder.Status()
	if !community.feed.Community() || restored.CompileCount != before.CompileCount || restored.CompileErrorCount != before.CompileErrorCount ||
		!slices.Equal(testForwarderGenerationWaits(restored), []uint64{1}) || forwarder.RepoKeyAt(1) != nil {
		t.Fatalf("the restored feed retried a withdrawn GKM page: %+v, %v", restored, world.events.list())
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
	count, err := forwardingCommunityHandGkm(ctx, world.gkm, net.log.State(), func() Id { return world.groupId }, [][]byte{world.delegationId}, standing.NewestGeneration,
		feed.Settings().GkmMaxCount, community.pageByteCount, community.feed.Settings().ForwardingCommunityPageByteCount, community.send)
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
	// The role reads the generation and then its empty successor. The Forwarder's
	// compiles read none of gkm's own.
	world.gkm.stateLock.Lock()
	gkmReads := world.gkm.generationsReadCount
	world.gkm.stateLock.Unlock()
	if gkmReads != 2 {
		t.Fatalf("gkm's generations were read %d times", gkmReads)
	}
	if standing := feed.StandingOf(forwarder); standing.NewestGeneration != 1 {
		t.Fatalf("the standing's newest generation %d", standing.NewestGeneration)
	}

	// a run after hands only what is newer than the component holds
	count, err = forwardingCommunityHandGkm(ctx, world.gkm, net.log.State(), func() Id { return world.groupId }, [][]byte{world.delegationId}, feed.StandingOf(forwarder).NewestGeneration,
		feed.Settings().GkmMaxCount, community.pageByteCount, community.feed.Settings().ForwardingCommunityPageByteCount, community.send)
	if err != nil || count != 0 {
		t.Fatalf("a run with nothing newer handed %d: %v", count, err)
	}
}

// A holder can cap a generation reply at one rotation without saying whether there are more.
type testForwarderCommunityPagedGkm struct {
	ForwarderGkm
	after   []uint64
	wrapErr error
}

// Each page contains at most one generation from the holder.
func (self *testForwarderCommunityPagedGkm) Generations(ctx context.Context, repoId Id, groupId Id, since uint64) (*protocol.GkmGenerationsReply, error) {
	self.after = append(self.after, since)
	reply, err := self.ForwarderGkm.Generations(ctx, repoId, groupId, since)
	if len(reply.GetGenerations()) > 1 {
		reply.Generations = reply.Generations[:1]
	}
	return reply, err
}

// Refuses a read when the test interrupts delivery.
func (self *testForwarderCommunityPagedGkm) Wraps(ctx context.Context, repoId Id, groupId Id, generation uint64, query *GkmWrapsQuery) (*protocol.GkmWrapsReply, error) {
	if self.wrapErr != nil {
		return nil, self.wrapErr
	}
	return self.ForwarderGkm.Wraps(ctx, repoId, groupId, generation, query)
}

// A re-seed can leave only the newest group's form, ladder and wrap. The old
// group's signature must survive indexing and the reader must verify it again.
func TestForwarderCommunityCarriesTheActiveGroupsLadderAfterSiteLoss(t *testing.T) {
	world := newTestForwarderWorld(t)
	gkm := newTestForwarderReformGkm(world)
	world.rotate()
	world.rotate()
	gkm.lose()
	active := testConfigId("Community re-seed")
	gkm.reform(active)
	gkm.wrapIn(active, 2, world.recipient())
	world.bind(world.peer)
	world.postRouteSealedTo("carried", 2)
	world.publish()
	community := newTestForwarderCommunity(t, world, &testForwarderLocalStoreApi{})
	reader := &testForwarderCommunityPagedGkm{ForwarderGkm: gkm}
	fallback := func() Id {
		t.Fatal("a re-seed tried to read the original key")
		return Id{}
	}
	count, err := forwardingCommunityHandGkm(context.Background(), reader, world.net.log.State(), fallback,
		[][]byte{world.delegationId}, 0, 4, community.pageByteCount, community.feed.Settings().ForwardingCommunityPageByteCount, community.send)
	if err != nil || count != 4 || !slices.Equal(reader.after, []uint64{0, 1, 2}) {
		t.Fatalf("the active group's listing: %d, %v, %v", count, reader.after, err)
	}
	if rotations, wraps := gkm.readCounts(world.groupId); rotations != 0 || wraps != 0 {
		t.Fatalf("contacted lost group for %d rotations and %d deliveries", rotations, wraps)
	}
	community.run()
	world.advancePastKeyWaitAlarm(community.forwarder)
	for i, signed := range gkm.generationsOf(active) {
		generation := uint64(i + 1)
		held, err := community.feed.records.read(forwarderCommunityRotateName(active, generation))
		if err != nil || !bytes.Equal(held, testConfigMarshal(t, signed)) {
			t.Fatalf("changed the signed generation %d: %v", generation, err)
		}
		if key := community.forwarder.RepoKeyAt(generation); key == nil || key.GroupId() != world.groupId {
			t.Fatalf("generation %d did not open under its original group: %+v", generation, community.forwarder.Status())
		}
	}
	if targets, live := community.forwarder.LinkTargets(); !live || !slices.Equal(targets, []Id{world.peer.sidecarId}) {
		t.Fatalf("links after re-seed: %v, %t", targets, live)
	}
}

// A serving-group hint cannot extend a signed form past its generation. Check
// both the role and an independent component given a manually assembled page.
func TestForwarderCommunityRefusesACarryPastTheSignedForm(t *testing.T) {
	world := newTestForwarderWorld(t)
	gkm := newTestForwarderReformGkm(world)
	world.rotate()
	world.rotate()
	active := testConfigId("Community short ladder")
	ladder := gkm.generationsOf(world.groupId)
	gkm.reformWith(active, world.groupId, ladder, 1)
	gkm.wrapIn(active, 2, world.recipient())
	world.bind(world.peer)
	world.postRouteSealedTo("unsupported carry", 2)
	world.publish()
	community := newTestForwarderCommunity(t, world, &testForwarderLocalStoreApi{})
	ctx := context.Background()
	if _, err := forwardingCommunityHandGkm(ctx, gkm, world.net.log.State(), func() Id { return world.groupId },
		[][]byte{world.delegationId}, 0, 12, community.pageByteCount, community.feed.Settings().ForwardingCommunityPageByteCount, community.send); !errors.Is(err, ErrGkmMalformed) {
		t.Fatalf("the role took a generation above the re-form: %v", err)
	}
	page := &ForwarderCommunityPage{GkmGroup: active.Bytes()}
	for _, form := range gkm.forms {
		page.Gkm = append(page.Gkm, testConfigMarshal(t, form))
	}
	for _, rotation := range ladder {
		page.Gkm = append(page.Gkm, testConfigMarshal(t, rotation))
	}
	wrap := gkm.groups[active].wraps[2][forwarderWrapRecipient(world.delegationId)][0]
	page.Gkm = append(page.Gkm, testConfigMarshal(t, wrap))
	if err := community.send(ctx, page); err != nil {
		t.Fatal(err)
	}
	community.run()
	world.advancePastKeyWaitAlarm(community.forwarder)
	if key := community.forwarder.RepoKeyAt(2); key != nil {
		t.Fatal("the listing hint authorized a generation above its signed form")
	}
}

// A complete form list and a single signed delivery can each exceed the role's batch target. They travel alone at
// the component limit. A byte less refuses the indivisible item without handing a prefix or rewriting its signature.
func TestForwarderCommunityGkmFitsIndivisibleRecordsToTheComponent(t *testing.T) {
	world := newTestForwarderWorld(t)
	world.rotate(world.recipient())
	gkm := newTestForwarderReformGkm(world)
	active := testConfigId("Community group at the page boundary")
	gkm.reform(active)
	forms := [][]byte{testConfigMarshal(t, gkm.forms[0]), testConfigMarshal(t, gkm.forms[1])}
	formBytes := int64(len(forms[0]) + len(forms[1]))
	rotation := testConfigMarshal(t, world.gkm.generations[0])
	wrap := testConfigMarshal(t, world.gkm.wraps[1][forwarderWrapRecipient(world.delegationId)][0])
	wrapBytes := int64(len(wrap))
	if min(formBytes, wrapBytes) <= forwarderCommunityMinPageBytes || int64(len(rotation)+len(active)) >= formBytes {
		t.Fatal("the fixture needs a large form set, a large delivery and a smaller rotation")
	}
	var sent []*ForwarderCommunityPage
	hand := func(holder ForwarderGkm, target, bound int64) (int, error) {
		sent = nil
		return forwardingCommunityHandGkm(context.Background(), holder, world.net.log.State(), func() Id { return world.groupId },
			[][]byte{world.delegationId}, 0, 3, target, bound, func(_ context.Context, page *ForwarderCommunityPage) error {
				if page.ByteCount() > bound {
					t.Fatalf("the component received %d bytes, limit %d", page.ByteCount(), bound)
				}
				sent = append(sent, page)
				return nil
			})
	}
	for _, target := range []int64{forwarderCommunityMinPageBytes, formBytes} {
		n, err := hand(gkm, target, formBytes)
		if err != nil || n != 3 || len(sent) != 2 || !slices.EqualFunc(sent[0].Gkm, forms, bytes.Equal) ||
			!slices.EqualFunc(sent[1].Gkm, [][]byte{rotation}, bytes.Equal) || !bytes.Equal(sent[1].GkmGroup, active.Bytes()) {
			t.Fatalf("forms and carried rotation at target %d: %d statements, %d pages, %v", target, n, len(sent), err)
		}
	}
	if n, err := hand(gkm, forwarderCommunityMinPageBytes, formBytes-1); err == nil || n != 0 || len(sent) != 0 {
		t.Fatalf("a partial form list went to the component: %d statements, %d pages, %v", n, len(sent), err)
	}
	n, err := hand(world.gkm, forwarderCommunityMinPageBytes, wrapBytes)
	if err != nil || n != 2 || len(sent) != 2 || !slices.EqualFunc(sent[0].Gkm, [][]byte{rotation}, bytes.Equal) ||
		!slices.EqualFunc(sent[1].Gkm, [][]byte{wrap}, bytes.Equal) {
		t.Fatalf("a single large delivery: %d statements, %d pages, %v", n, len(sent), err)
	}
	if _, err := hand(world.gkm, forwarderCommunityMinPageBytes, wrapBytes-1); err == nil {
		t.Fatal("a delivery past the component's bound was accepted")
	}
}

// A single stored form record can account for several statements. A page adding to or replacing it must satisfy
// both aggregate limits before the feed writes even an unrelated field of that page.
func TestForwarderCommunityGkmCountsStoredFormsAcrossPages(t *testing.T) {
	world := newTestForwarderWorld(t)
	world.rotate()
	gkm := newTestForwarderReformGkm(world)
	gkm.reform(testConfigId("second Community form"))
	forms := [][]byte{testConfigMarshal(t, gkm.forms[0]), testConfigMarshal(t, gkm.forms[1])}
	packed := binary.AppendUvarint(nil, uint64(len(forms[0])))
	packed = append(packed, forms[0]...)
	packed = binary.AppendUvarint(packed, uint64(len(forms[1])))
	packed = append(packed, forms[1]...)
	rotation := testConfigMarshal(t, world.gkm.generations[0])
	feed := newTestForwarderCommunity(t, world, &testForwarderLocalStoreApi{}).feed
	args := *feed.args
	reopen := func(count int, size int) {
		t.Helper()
		settings := *feed.Settings()
		settings.GkmMaxCount, settings.GkmMaxByteCount = count, int64(size)
		args.Settings = &settings
		var err error
		feed, err = NewForwarderCommunity(&args)
		if err != nil || !feed.Community() {
			t.Fatalf("reload feed: %v", err)
		}
	}
	take := func(items ...[]byte) {
		t.Helper()
		if err := feed.Take(&ForwarderCommunityPage{Gkm: items}, nil); err != nil {
			t.Fatal(err)
		}
	}
	refuse := func(items ...[]byte) {
		t.Helper()
		before := world.stored("community-")
		page := &ForwarderCommunityPage{SignedGenesis: world.net.signedGenesis, Gkm: items}
		if err := feed.Take(page, nil); !errors.Is(err, ErrForwarderCommunityRefused) {
			t.Fatalf("expected refusal, got %v", err)
		}
		if after := world.stored("community-"); !slices.Equal(before, after) {
			t.Fatalf("refused page changed the feed from %v to %v", before, after)
		}
	}
	reopen(2, len(packed)-1)
	refuse(forms...)
	reopen(2, len(packed))
	take(forms...)
	take(forms...)
	reopen(2, len(packed)+len(rotation))
	refuse(rotation)
	reopen(3, len(packed)+len(rotation)-1)
	refuse(rotation)
	reopen(3, len(packed)+len(rotation))
	take(rotation)
	take(rotation)
	take(forms...)
	reopen(2, len(packed)+len(rotation))
	take(forms[0])
	refuse(forms...)
	got, err := feed.Gkm(nil).Forms(context.Background(), world.net.configRepoId())
	if err != nil || len(got.GetForms()) != 1 || !proto.Equal(got.GetForms()[0], gkm.forms[0]) {
		t.Fatalf("the rejected replacement changed the retained form: %v", err)
	}
	// A truncated prefix, an empty statement or a short body in a legacy list must never count as a free slot.
	for _, broken := range [][]byte{{0x80}, {0}, {2, 1}} {
		if err := feed.records.write(forwarderCommunityFormsName, broken); err != nil {
			t.Fatal(err)
		}
		if err := feed.Take(&ForwarderCommunityPage{Gkm: [][]byte{rotation}}, nil); err == nil {
			t.Fatal("the feed took a page with an unreadable form count")
		}
		if _, err := feed.Gkm(nil).Forms(context.Background(), world.net.configRepoId()); err == nil {
			t.Fatal("the reader accepted a malformed retained form list")
		}
	}
	take(forms[0])
}

// A terminal empty reply completes the walk. A read failure or exhausted budget leaves it incomplete.
func TestForwarderCommunityWalksBoundedGenerationsAndReportsReadFailures(t *testing.T) {
	world := newTestForwarderWorld(t)
	world.rotate(world.recipient())
	world.rotate(world.recipient())
	gkm := &testForwarderCommunityPagedGkm{ForwarderGkm: world.gkm}
	var sent []int
	hand := func(limit int) (int, error) {
		gkm.after, sent = nil, nil
		return forwardingCommunityHandGkm(context.Background(), gkm, world.net.log.State(), func() Id { return world.groupId },
			[][]byte{world.delegationId}, 0, limit, 1024*1024, 1024*1024, func(_ context.Context, page *ForwarderCommunityPage) error {
				sent = append(sent, len(page.Gkm))
				return nil
			})
	}
	if n, err := hand(4); err != nil || n != 4 || !slices.Equal(sent, []int{2, 2}) || !slices.Equal(gkm.after, []uint64{0, 1, 2}) {
		t.Fatalf("bounded generations: %d, %v, after %v, %v", n, sent, gkm.after, err)
	}
	if n, err := hand(2); err == nil || n != 2 || !slices.Equal(sent, []int{2}) {
		t.Fatalf("statement limit: %d, %v, %v", n, sent, err)
	}
	gkm.wrapErr = ErrGkmNoAnswer
	if n, err := hand(4); !errors.Is(err, ErrGkmNoAnswer) || n != 0 || len(sent) != 0 {
		t.Fatalf("failed wrap read: %d, %v, %v", n, sent, err)
	}
	gkm.wrapErr = nil
	busy := &GkmError{Status: http.StatusServiceUnavailable}
	world.gkm.onGenerations = func(context.Context) error { return busy }
	if n, err := hand(4); !errors.Is(err, busy) || n != 0 || len(sent) != 0 {
		t.Fatalf("failed generation read: %d, %v, %v", n, sent, err)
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
	if err := feed.records.write(forwarderCommunityBaseName, base.Bytes()); err != nil {
		t.Fatal(err)
	}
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
	store.files[tampered][len(store.files[tampered])/2] ^= 1
	store.stateLock.Unlock()
	if _, err := read(); err == nil {
		t.Fatalf("a tampered answer %s still replayed", tampered)
	}
	restarted, err := NewForwarderCommunity(feed.args)
	if err != nil {
		t.Fatal(err)
	}
	for _, current := range []*ForwarderCommunity{feed, restarted} {
		standing := current.Standing(nil)
		if standing.HoldsHead(base) || standing.Wanted == nil || *standing.Wanted != base {
			t.Fatalf("a rejected recording suppressed the retry: %+v", standing)
		}
	}
	old := feed.replayRevision()
	if _, err := forwardingCommunityHandHead(ctx, args, send); err != nil {
		t.Fatal(err)
	}
	if err := feed.rejectRecording(base, old); err != nil || !feed.Standing(nil).HoldsHead(base) {
		t.Fatalf("a late rejection invalidated the replacement: %v", err)
	}
	if digests, err := read(); err != nil || !maps.Equal(digests, want) {
		t.Fatalf("the retried head: %v", err)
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
	if feed.Standing(nil).HoldsHead(base) {
		t.Fatal("an interrupted replacement kept the previous recording's completion mark")
	}
	if _, err := forwardingCommunityHandHead(ctx, args, send); err != nil {
		t.Fatal(err)
	}
	if digests, err := read(); err != nil || !maps.Equal(digests, want) {
		t.Fatalf("the head handed whole again: %v", err)
	}
}

// Replacing an answer respects the combined limit and clears the old completion marker before a restart.
func TestForwarderCommunityHeadRetriesDiscardOnlyTheOldRecording(t *testing.T) {
	world := newTestForwarderWorld(t)
	feed := newTestForwarderCommunity(t, world, &testForwarderLocalStoreApi{}).feed
	args := *feed.args
	settings := *feed.Settings()
	settings.HeadMaxByteCount = 8
	settings.HeadExchangeMaxCount = 2
	args.Settings = &settings
	reopen := func() {
		var err error
		feed, err = NewForwarderCommunity(&args)
		if err != nil || !feed.Community() {
			t.Fatalf("reload feed: %v", err)
		}
	}
	reopen()
	base := ForwarderCommunityBase{Version: 4, Chain: [sha256.Size]byte{4}}
	if err := feed.records.write(forwarderCommunityBaseName, base.Bytes()); err != nil {
		t.Fatal(err)
	}
	take := func(frames ...ForwarderCommunityHeadFrame) error {
		page := &ForwarderCommunityPage{}
		for _, frame := range frames {
			frame.Base = base
			page.Heads = append(page.Heads, frame.Marshal())
		}
		return feed.Take(page, nil)
	}
	first := ForwarderCommunityHeadFrame{Key: [sha256.Size]byte{1}, Total: 4, Data: []byte("aaaa")}
	second := ForwarderCommunityHeadFrame{Key: [sha256.Size]byte{2}, Total: 4, Data: []byte("bbbb")}
	if err := take(first, second, ForwarderCommunityHeadFrame{ExchangeCount: 2}); err != nil {
		t.Fatal(err)
	}
	large := first
	large.Total = 5
	if err := take(large); !errors.Is(err, ErrForwarderCommunityRefused) || !feed.Standing(nil).HoldsHead(base) {
		t.Fatalf("a replacement past the recording bound: %v", err)
	}
	partial := first
	partial.Data = []byte("aa")
	if err := take(partial); err != nil {
		t.Fatal(err)
	}
	reopen()
	standing := feed.Standing(nil)
	if standing.HoldsHead(base) || standing.Wanted == nil || *standing.Wanted != base {
		t.Fatalf("interrupted older sender: %+v", standing)
	}
	// A new holder read has a different exchange set. The new count must
	// reflect exactly those answers, even after an interrupted prior run.
	fresh := ForwarderCommunityHeadFrame{Begin: true, Key: [sha256.Size]byte{3}, Total: 8, Data: []byte("abcdefgh")}
	if err := take(fresh, ForwarderCommunityHeadFrame{ExchangeCount: 1}); err != nil {
		t.Fatal(err)
	}
	reopen()
	if standing := feed.Standing(nil); !standing.HoldsHead(base) || standing.Wanted != nil {
		t.Fatalf("fresh recording: %+v", standing)
	}
	for _, bad := range []ForwarderCommunityHeadFrame{
		{Begin: true, ExchangeCount: 1},
		{Begin: true, Key: first.Key, Offset: 1, Total: 2, Data: []byte("a")},
		{Key: first.Key, Total: 1, Data: []byte("a"), ExchangeCount: 1},
		{Key: first.Key, Total: 2},
	} {
		if err := take(bad); !errors.Is(err, ErrForwarderCommunityRefused) || !feed.Standing(nil).HoldsHead(base) {
			t.Fatalf("malformed frame changed the recording: %+v, %v", bad, err)
		}
	}
}

// Share's projection client supplies missing public keys to the Forwarder by hash.
func TestForwarderCommunityPreservesSigningKeyLookup(t *testing.T) {
	community := &ForwarderCommunity{}
	projection := &testForwarderLocalStoreApi{}
	if _, ok := community.Projection(projection).(SigningKeyFetcher); ok {
		t.Fatal("a projection-only source advertised public key lookups")
	}
	publicKey := bytes.Repeat([]byte{1}, bridge.SigningPublicKeyByteCount)
	api := newTestSigningKeyApi(publicKey)
	source := struct {
		ConfigProjectionReader
		SigningKeyFetcher
	}{ConfigProjectionReader: projection, SigningKeyFetcher: api}
	fetcher, ok := community.Projection(source).(SigningKeyFetcher)
	if !ok {
		t.Fatal("the forwarding client's signing-key lookup was lost")
	}
	got, err := fetcher.GetSigningKey(context.Background(), bridge.SigningKeyHash(publicKey))
	if err != nil || !bytes.Equal(got, publicKey) || api.askedCount() != 1 {
		t.Fatalf("signing-key lookup: %v", err)
	}
}

// An unreachable API preserves the last Community state. Explicit refusals close intake
// even if the sealed store cannot commit the mode change on the first attempt.
func TestForwarderCommunityHonorsARefusalDuringCachedFollowing(t *testing.T) {
	store := &testForwarderStore{testConfigClientStore: newTestConfigClientStore()}
	genesis := []byte("the anchored genesis")
	chain := bridge.GenesisChain(genesis)
	args := &ForwarderCommunityArgs{
		NetworkId: testNetworkId,
		Pending:   &bridge.Pending{NetworkId: testNetworkId.Bytes(), GenesisSha256: chain[:]},
		Store:     store,
	}
	feed, err := NewForwarderCommunity(args)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	read := func(cause error) (*ConfigProjection, error) {
		return feed.Projection(&testForwarderLocalStoreApi{err: cause}).ReadConfigProjection(ctx, 0)
	}
	if _, err := read(nil); err != nil {
		t.Fatal(err)
	}
	page := &ForwarderCommunityPage{SignedGenesis: genesis}
	if err := feed.Take(page, nil); err != nil {
		t.Fatal(err)
	}
	if projection, err := read(errSidecarApiNoTransport); err != nil || !bytes.Equal(projection.SignedGenesis, genesis) {
		t.Fatalf("offline projection: %v", err)
	}
	if projection, err := read(ErrSidecarApiReply); projection != nil || !errors.Is(err, ErrSidecarApiReply) {
		t.Fatalf("invalid API reply replaced by cache: %v", err)
	}
	refused := &SidecarApiError{Route: "GET /network/config/projection", Status: http.StatusForbidden}
	store.failCommitCount = 1
	if projection, err := read(refused); projection != nil || !errors.Is(err, refused) || feed.Community() {
		t.Fatalf("API refusal with a write failure: %v", err)
	}
	if err := feed.Take(page, nil); !errors.Is(err, ErrForwarderCommunityRefused) {
		t.Fatalf("feed remained open after refusal: %v", err)
	}
	if standing := feed.Standing(&bridge.AuthPin{Version: 1, Chain: chain[:]}); standing.Tip != nil || len(standing.Heads) != 0 || standing.Wanted != nil {
		t.Fatal("a refused component disclosed store metadata")
	}
	if _, err := read(refused); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	feed, err = NewForwarderCommunity(args)
	if err != nil || feed.Community() {
		t.Fatalf("withdrawal was not kept across restart: %v", err)
	}
	if projection, err := read(nil); err != nil || len(projection.SignedGenesis) != 0 {
		t.Fatalf("newly authorized feed reused withdrawn data: %v", err)
	}
}

// The role rejects another delegation's wrap before handing it to the VPN component.
func TestForwarderCommunityGkmHandsOnlyTheRequestedRecipient(t *testing.T) {
	world := newTestForwarderWorld(t)
	world.rotate(world.recipient())
	gkm := world.gkm
	other := bytes.Repeat([]byte{73}, sha256.Size)
	gkm.wraps[1][forwarderWrapRecipient(other)] = gkm.wraps[1][forwarderWrapRecipient(world.delegationId)]
	sent := 0
	count, err := forwardingCommunityHandGkm(context.Background(), gkm, world.net.log.State(), func() Id { return world.groupId },
		[][]byte{other}, 0, 8, 1024*1024, 1024*1024, func(_ context.Context, page *ForwarderCommunityPage) error {
			sent += len(page.Gkm)
			return nil
		})
	if err == nil || count != 0 || sent != 0 {
		t.Fatalf("unrelated wrap handed: %d, %d, %v", count, sent, err)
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
		"no paired bytes":    func(settings *ForwarderCommunitySettings) { settings.PairedMaxByteCount = 0 },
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

// An exhausted page budget allows another run to continue from the last delivered entry.
func TestForwarderCommunityLogReportsUnfinishedPages(t *testing.T) {
	genesis := []byte("anchored genesis")
	log := &testForwarderLongLog{networkId: testNetworkId, signedGenesis: genesis, count: 2, byteCount: 8, pageCount: 1, chain: bridge.GenesisChain(genesis)}
	sent := 0
	hand := func(bound int64) (int, error) {
		return forwardingCommunityHandLog(context.Background(), log, log.n, bound, bound, 1, func(_ context.Context, page *ForwarderCommunityPage) error {
			sent += 1
			if page.ByteCount() > bound || len(page.Entries) != 1 {
				t.Fatalf("unexpected log page: %d bytes, %d entries", page.ByteCount(), len(page.Entries))
			}
			return nil
		})
	}
	if n, err := hand(4096); err == nil || n != 1 || sent != 1 {
		t.Fatalf("log still has a page: %d, %d, %v", n, sent, err)
	}
	if n, err := hand(4096); err != nil || n != 1 || sent != 2 {
		t.Fatalf("resumed log: %d, %d, %v", n, sent, err)
	}
	log = &testForwarderLongLog{count: 1}
	if n, err := hand(4096); err == nil || n != 0 || sent != 2 {
		t.Fatalf("empty page with more: %d, %d, %v", n, sent, err)
	}
	log = &testForwarderLongLog{signedGenesis: make([]byte, 4097)}
	if n, err := hand(4096); err == nil || n != 0 || sent != 2 {
		t.Fatalf("oversize genesis: %d, %d, %v", n, sent, err)
	}
}

// The working set (§11.15; R-EVS-14): a role handing a log of 64 MiB, a page of its bound at a time, to a component
// that takes each page into a store on disk and reads it back as its Forwarder's follow does, never grows the heap by
// evsTestWorkingSetByteCount; holding the log would. In a child process whose collector stops the world.
func TestForwarderCommunityHandsALongLogWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	ctx := context.Background()
	// 65,536 records are written and removed one by one
	store := evsReadWorkingSetUnflushedStore(t)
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
