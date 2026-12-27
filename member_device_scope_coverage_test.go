//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// api's paged projection for the coverage tests: the world's pages, each naming the newest entry api holds as its tip,
// as a paged api's does, with a next page that fails, a stale empty answer and a malformed terminal tip on request.
type testMemberDevicePages struct {
	pages *testConfigProjection

	stateLock sync.Mutex
	// a read after this position fails, 0 for none
	failAfter uint64
	// so many of the next reads fail
	failCount int
	// answer an empty page with no More whose tip is the asked position's, as an api that lost what it advertised
	stale bool
	// a terminal page's tip names another chain at the same position
	malformedTip bool
	// a page's tip is its own newest entry, and none where it holds no entry, as api's and a store's pages have it
	ownTips bool
}

// The pin of entry n of what api holds. Under pages' lock.
func (self *testMemberDevicePages) pinAtWithLock(n uint64) (*bridge.AuthPin, error) {
	if n == 0 || uint64(len(self.pages.entries)) < n {
		return nil, nil
	}
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(self.pages.entries[n-1], entry); err != nil {
		return nil, err
	}
	chain, _ := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
	return &bridge.AuthPin{Version: n, Chain: chain[:]}, nil
}

// One page after position after, as the world's api serves it, then as the test asked it changed.
func (self *testMemberDevicePages) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	self.stateLock.Lock()
	failAfter, stale, malformedTip, ownTips := self.failAfter, self.stale, self.malformedTip, self.ownTips
	failed := 0 < self.failCount
	if failed {
		self.failCount -= 1
	}
	self.stateLock.Unlock()
	if failed || failAfter != 0 && failAfter <= after {
		return nil, errors.New("the next page could not be read")
	}
	if stale && ownTips {
		return &ConfigProjection{}, nil
	}
	if stale {
		self.pages.stateLock.Lock()
		defer self.pages.stateLock.Unlock()
		tip, err := self.pinAtWithLock(after)
		return &ConfigProjection{Tip: tip}, err
	}
	projection, err := self.pages.ReadConfigProjection(ctx, after)
	if err != nil {
		return nil, err
	}
	self.pages.stateLock.Lock()
	defer self.pages.stateLock.Unlock()
	tipAt := uint64(len(self.pages.entries))
	if ownTips && len(projection.Entries) == 0 {
		tipAt = 0
	} else if ownTips {
		if tipAt, err = configAuthEntryPosition(projection.Entries[len(projection.Entries)-1]); err != nil {
			return nil, err
		}
	}
	if projection.Tip, err = self.pinAtWithLock(tipAt); err != nil {
		return nil, err
	}
	if malformedTip && !projection.More && projection.Tip != nil {
		projection.Tip.Chain = bytes.Clone(projection.Tip.Chain)
		projection.Tip.Chain[0] ^= 0xff
	}
	return projection, nil
}

// Changes what the next reads answer.
func (self *testMemberDevicePages) set(update func(*testMemberDevicePages)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	update(self)
}

// A real follower over the paged projection, caught up with the world's net, and an other-device review opened on it
// by the net's owner. The follower's own goroutine is idle once caught up: the test runs each follow with CatchUp.
func testMemberDeviceCoverageScope(t *testing.T, settings *ConfigClientSettings) (*testConfigClientWorld, *testMemberDevicePages, *ConfigClient, *MemberDeviceScope) {
	t.Helper()
	world := newTestConfigClientWorld(t)
	net := world.net
	pages := &testMemberDevicePages{pages: world.projection}
	settings.LogSettings = testConfigLogSettings()
	settings.Log = NewNoopLogger()
	client, err := NewConfigClient(context.Background(), &ConfigClientArgs{
		NetworkId:    net.networkId,
		GenesisChain: bridge.GenesisChain(net.signedGenesis),
		Projection:   pages,
		Heads:        world.heads,
		Store:        world.store,
		Gkm:          world.gkm,
		Clock:        world.clock,
		Settings:     settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	world.caughtUp(client)
	// waits out the follower's first follow, which may still hold followLock past the position WaitFor saw
	testMemberDeviceFollow(t, client)

	core, replica, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{running: true}, net, net.ownerMemberId, net.owner)
	follower := replica.follower
	follower.client.cancel()
	follower.sidecar, follower.log = core, core.log
	follower.ctx, follower.cancel = context.WithCancel(replica.ctx)
	follower.client = client
	core.authorities.stateLock.Lock()
	core.authorities.authority = client.Authority()
	core.authorities.changes += 1
	core.authorities.stateLock.Unlock()
	core.lifecycle.state = SidecarStateOffline
	scope, err := core.CaptureMemberDeviceScope(t.Context(), net.networkId, net.ownerMemberId, net.owner.sidecarId)
	if err != nil {
		t.Fatalf("the caught-up follower did not open the review: %v", err)
	}
	return world, pages, client, scope
}

// One follow of the real client, as a hint or the hourly pass runs it. Answers its error.
func testMemberDeviceFollow(t *testing.T, client *ConfigClient) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	return client.CatchUp(ctx)
}

// Appends two devices of the owner's member, served one per page: page one admits the first and names the second's
// position as api's tip, with More and no hint.
func testMemberDeviceTwoPages(t *testing.T, world *testConfigClientWorld) (testConfigDevice, testConfigDevice) {
	t.Helper()
	net := world.net
	first := net.device("spare admitted on page one", net.ownerMemberId)
	net.admitDevice(net.owner, first, 0)
	second := net.device("spare admitted on page two", net.ownerMemberId)
	net.admitDevice(net.owner, second, 0)
	world.projection.stateLock.Lock()
	world.projection.pageCount = 1
	world.projection.stateLock.Unlock()
	world.publish()
	return first, second
}

// Checks that the original actor's reads are withheld, not ended.
func requireMemberDeviceWithheld(t *testing.T, scope *MemberDeviceScope, earlier *MemberDeviceInventory, targetId Id, why string) {
	t.Helper()
	if inventory, err := scope.Devices(t.Context()); inventory != nil || !errors.Is(err, ErrMemberDeviceScopeUnavailable) {
		t.Fatalf("%s: the inventory was published", why)
	}
	if review, err := earlier.PreviewRevoke(t.Context(), targetId, DeviceRevokeLost, time.Time{}, 0); review != nil ||
		!errors.Is(err, ErrMemberDeviceScopeUnavailable) {
		t.Fatalf("%s: a preview was published", why)
	}
	if scope.Retired() {
		t.Fatalf("%s: the opening actor retired", why)
	}
}

// Checks that the original actor reads exactly these devices after its own.
func requireMemberDeviceInventory(t *testing.T, scope *MemberDeviceScope, others ...testConfigDevice) *MemberDeviceInventory {
	t.Helper()
	inventory, err := scope.Devices(t.Context())
	if err != nil {
		t.Fatalf("the covered state could not be read: %v", err)
	}
	devices := inventory.Devices()
	if len(devices) != 1+len(others) || !devices[0].This || devices[0].SidecarId != scope.ActingSidecarId() {
		t.Fatalf("the inventory was %+v", devices)
	}
	for i, other := range others {
		if devices[i+1].SidecarId != other.sidecarId || devices[i+1].This {
			t.Fatalf("the inventory was %+v", devices)
		}
	}
	return inventory
}

// A follow the page budget ends after page one publishes a verified prefix, not the whole log: the review withholds
// both reads without retiring its actor, as it does at a stale empty answer below the tip page one named and at a
// final page whose tip names another chain. A terminal page at the advertised chain restores the original actor's full
// inventory, and a later verified advance makes the earlier result stale without ending the actor.
func TestMemberDeviceScopeWithholdsAPageBudgetStop(t *testing.T) {
	settings := DefaultConfigClientSettings()
	settings.MaxPagesPerFollow = 1
	world, pages, client, scope := testMemberDeviceCoverageScope(t, settings)
	net := world.net
	opening := requireMemberDeviceInventory(t, scope)
	first, second := testMemberDeviceTwoPages(t, world)

	if err := testMemberDeviceFollow(t, client); err != nil {
		t.Fatal(err)
	}
	if client.Pin().GetVersion() != net.n-1 || client.Pin().GetVersion() <= opening.source.state.n {
		t.Fatalf("the follow did not stop after page one: at %d of %d", client.Pin().GetVersion(), net.n)
	}
	requireMemberDeviceWithheld(t, scope, opening, first.sidecarId, "after a page budget stop")

	pages.set(func(pages *testMemberDevicePages) { pages.stale = true })
	if err := testMemberDeviceFollow(t, client); err != nil {
		t.Fatal(err)
	}
	requireMemberDeviceWithheld(t, scope, opening, first.sidecarId, "after an empty answer below the advertised tip")

	pages.set(func(pages *testMemberDevicePages) { pages.stale, pages.malformedTip = false, true })
	if err := testMemberDeviceFollow(t, client); err != nil {
		t.Fatal(err)
	}
	if client.Pin().GetVersion() != net.n {
		t.Fatalf("page two did not apply: at %d of %d", client.Pin().GetVersion(), net.n)
	}
	requireMemberDeviceWithheld(t, scope, opening, first.sidecarId, "after a terminal page with a malformed tip")

	pages.set(func(pages *testMemberDevicePages) { pages.malformedTip = false })
	if err := testMemberDeviceFollow(t, client); err != nil {
		t.Fatal(err)
	}
	inventory := requireMemberDeviceInventory(t, scope, first, second)
	review, err := inventory.PreviewRevoke(t.Context(), second.sidecarId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if plan, err := review.Plan(); err != nil || plan.SidecarId != second.sidecarId {
		t.Fatalf("the covered inventory's offer gave %v, %v", plan, err)
	}

	late := net.device("admitted after the covered read", net.ownerMemberId)
	net.admitDevice(net.owner, late, 0)
	world.publish()
	if err := testMemberDeviceFollow(t, client); err != nil {
		t.Fatal(err)
	}
	if inventory.Current() || review.Current() || scope.Retired() {
		t.Fatal("a later verified advance kept the earlier result publishable or retired the actor")
	}
	requireMemberDeviceInventory(t, scope, first, second, late)
}

// A follow whose next page cannot be read after page one published its verified prefix withholds the review, which
// reads the whole inventory once that page applies.
func TestMemberDeviceScopeWithholdsAFailedNextPage(t *testing.T) {
	world, pages, client, scope := testMemberDeviceCoverageScope(t, DefaultConfigClientSettings())
	net := world.net
	opening := requireMemberDeviceInventory(t, scope)
	first, second := testMemberDeviceTwoPages(t, world)

	pages.set(func(pages *testMemberDevicePages) { pages.failAfter = net.n - 1 })
	if err := testMemberDeviceFollow(t, client); err == nil {
		t.Fatal("the follow with an unreadable page two succeeded")
	}
	if client.Pin().GetVersion() != net.n-1 {
		t.Fatalf("page one's prefix was not published: at %d of %d", client.Pin().GetVersion(), net.n)
	}
	requireMemberDeviceWithheld(t, scope, opening, first.sidecarId, "after a failed next page")

	pages.set(func(pages *testMemberDevicePages) { pages.failAfter = 0 })
	if err := testMemberDeviceFollow(t, client); err != nil {
		t.Fatal(err)
	}
	requireMemberDeviceInventory(t, scope, first, second)
}

// Whether a client's newest follow covered the log it holds.
func testConfigClientCovered(client *ConfigClient) bool {
	log := client.configLog.Load()
	if log == nil {
		return false
	}
	client.stateLock.Lock()
	defer client.stateLock.Unlock()
	return client.coveredWithLock(log, log.State())
}

// A page with nothing past the log's pin names no tip, by api as by a store, and says that the log ends there: the
// review stays readable however often the follower asks, and a client started again on the kept log is covered by its
// first read. The same empty answer below a position an earlier page named covers nothing.
func TestMemberDeviceScopeStaysCoveredByAPageWithNothingNew(t *testing.T) {
	settings := DefaultConfigClientSettings()
	settings.MaxPagesPerFollow = 1
	// as a desktop keeps its log: whole, so a client started again goes on from it
	settings.RetainFullTail = true
	world, pages, client, scope := testMemberDeviceCoverageScope(t, settings)
	opening := requireMemberDeviceInventory(t, scope)
	pages.set(func(pages *testMemberDevicePages) { pages.ownTips = true })
	for range 2 {
		if err := testMemberDeviceFollow(t, client); err != nil {
			t.Fatal(err)
		}
		requireMemberDeviceInventory(t, scope)
	}

	first, second := testMemberDeviceTwoPages(t, world)
	if err := testMemberDeviceFollow(t, client); err != nil {
		t.Fatal(err)
	}
	requireMemberDeviceWithheld(t, scope, opening, first.sidecarId, "after a page budget stop")
	pages.set(func(pages *testMemberDevicePages) { pages.stale = true })
	if err := testMemberDeviceFollow(t, client); err != nil {
		t.Fatal(err)
	}
	requireMemberDeviceWithheld(t, scope, opening, first.sidecarId, "after an empty answer below the position page one named")
	pages.set(func(pages *testMemberDevicePages) { pages.stale = false })
	for range 2 {
		if err := testMemberDeviceFollow(t, client); err != nil {
			t.Fatal(err)
		}
		requireMemberDeviceInventory(t, scope, first, second)
	}

	client.Close()
	restarted, err := NewConfigClient(context.Background(), client.args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	if err := testMemberDeviceFollow(t, restarted); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(restarted.Pin(), client.Pin()) || !testConfigClientCovered(restarted) {
		t.Fatal("a client started again on the whole log was not covered by a page with nothing new")
	}
}

// A private page of count entries, for what a closed page still says of itself.
type testConfigProjectionIndex struct {
	count int
}

func (self *testConfigProjectionIndex) EntryCount() int { return self.count }
func (self *testConfigProjectionIndex) Entry(int) (BlobSource, error) {
	return nil, errors.New("closed")
}
func (self *testConfigProjectionIndex) entryPosition(int) (uint64, error) {
	return 0, errors.New("closed")
}
func (self *testConfigProjectionIndex) OpenRows([32]byte) (BlobSource, error) {
	return nil, errors.New("closed")
}
func (self *testConfigProjectionIndex) Close() error { return nil }

// Only a page that held no entry says without a tip that the log ends at the pin: one with entries and no tip says
// nothing of where api ends, and neither does it once its private index is closed, as the follower's are by then.
func TestConfigClientCoverageReadsAnEmptyPageAsTheEnd(t *testing.T) {
	net := newTestConfigNet(t)
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}}
	client.configLog.Store(net.log)
	closed := func(count int) *ConfigProjection {
		page := &ConfigProjection{index: &testConfigProjectionIndex{count: count}}
		if err := page.finish(nil); err != nil {
			t.Fatal(err)
		}
		return page
	}
	for _, test := range []struct {
		name    string
		page    *ConfigProjection
		covered bool
	}{
		{name: "an empty page", page: &ConfigProjection{}, covered: true},
		{name: "a page with an entry and no tip", page: &ConfigProjection{Entries: net.entries[:1]}, covered: false},
		{name: "an empty page that says More", page: &ConfigProjection{More: true}, covered: false},
		{name: "an empty private page", page: closed(0), covered: true},
		{name: "a private page with an entry and no tip", page: closed(1), covered: false},
	} {
		client.cover(test.page)
		if covered := testConfigClientCovered(client); covered != test.covered {
			t.Errorf("%s: covered %t", test.name, covered)
		}
	}
}

// An app's call whose read of the log failed, or that ended in the middle of it, withholds the review for as long as the
// follower takes to read the log again, and not until its next hourly follow, and so does the read for a position a peer
// named that the follower applied meanwhile: nothing else follows here, and the clock stands. A call that ended says
// nothing of the log.
func TestMemberDeviceScopeReturnsAfterACallsFailedRead(t *testing.T) {
	_, pages, client, scope := testMemberDeviceCoverageScope(t, DefaultConfigClientSettings())
	requireMemberDeviceInventory(t, scope)
	ended, end := context.WithCancel(t.Context())
	end()
	for _, call := range []struct {
		what string
		ctx  context.Context
		run  func(ctx context.Context) error
		// the follows that end: the follower's, and the call's own where it says something of the log
		follows uint64
		said    bool
	}{
		{what: "a read that failed", ctx: t.Context(), run: client.CatchUp, follows: 2, said: true},
		{what: "a call that ended", ctx: ended, run: client.CatchUp, follows: 1},
		{what: "a read for a peer's position", ctx: t.Context(), run: func(ctx context.Context) error {
			return client.FetchAuth(ctx, client.Pin())
		}, follows: 1},
	} {
		before := client.followsEnded.Value()
		pages.set(func(pages *testMemberDevicePages) { pages.failCount = 1 })
		if err := call.run(call.ctx); err == nil {
			t.Fatalf("%s: the follow succeeded", call.what)
		}
		if err := client.FollowError(); err != nil && !call.said {
			t.Errorf("%s is the log's last word: %v", call.what, err)
		}
		bound := time.After(testScaled(10 * time.Second))
		for {
			count, changed := client.followsEnded.Get()
			if before+call.follows <= count {
				break
			}
			select {
			case <-changed:
			case <-bound:
				t.Fatalf("%s: %d follows ended after it, want %d", call.what, count-before, call.follows)
			}
		}
		if err := client.FollowError(); err != nil {
			t.Errorf("%s: the follower's own read: %v", call.what, err)
		}
		requireMemberDeviceInventory(t, scope)
	}
}

// The coverage is minted only on a full confirmed log at exactly the terminal tip, at or past what any read named: a
// rows-only log, a failed read, a page that says More without a usable tip, and a tip past the covered state each
// leave it unavailable.
func TestConfigClientCoverageMintsOnlyAtAVerifiedTerminalTip(t *testing.T) {
	net := newTestConfigNet(t)
	full := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}}
	full.configLog.Store(net.log)
	covered := func(client *ConfigClient) bool {
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		log := client.configLog.Load()
		return client.coveredWithLock(log, log.State())
	}
	pin := net.log.Pin()
	full.cover(&ConfigProjection{Tip: pin})
	if !covered(full) || full.CoveredState() != net.log.State() {
		t.Fatal("a terminal page at the full log's tip was not covered")
	}
	// a hint past the state names an entry it doesn't hold
	full.hinted = pin.GetVersion() + 1
	if full.CoveredState() != nil {
		t.Fatal("a state behind a hint answered as covered")
	}
	full.hinted = 0
	full.noteCoverageRead(pin.GetVersion(), nil, errors.New("unreadable"))
	if covered(full) || full.CoveredState() != nil {
		t.Fatal("a failed read kept the coverage")
	}
	full.cover(&ConfigProjection{Tip: pin, More: true})
	if covered(full) {
		t.Fatal("a page that says More minted the coverage")
	}
	full.cover(&ConfigProjection{Tip: pin})
	full.noteCoverageRead(pin.GetVersion(), &ConfigProjection{Tip: &bridge.AuthPin{Version: pin.GetVersion() + 1}}, nil)
	if covered(full) {
		t.Fatal("a tip named past the covered state kept the coverage")
	}
	full.cover(&ConfigProjection{Tip: pin})
	if covered(full) {
		t.Fatal("a terminal tip below a position named earlier minted the coverage")
	}

	tipless := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}}
	tipless.configLog.Store(net.log)
	tipless.cover(&ConfigProjection{Tip: pin})
	tipless.noteCoverageRead(pin.GetVersion(), &ConfigProjection{More: true}, nil)
	tipless.cover(&ConfigProjection{Tip: pin})
	if covered(tipless) {
		t.Fatal("a page that says More with no usable tip was covered without verified advancement")
	}

	gate, err := NewConfigLogRowsOnly(testConfigLogSettings(), net.signedGenesis)
	if err != nil {
		t.Fatal(err)
	}
	for _, entryBytes := range net.entries {
		if _, err := gate.Apply(entryBytes, net.rowsOnlySource()); err != nil {
			t.Fatal(err)
		}
	}
	rowsOnly := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}}
	rowsOnly.configLog.Store(gate)
	rowsOnly.cover(&ConfigProjection{Tip: gate.Pin()})
	if !proto.Equal(gate.Pin(), pin) || covered(rowsOnly) {
		t.Fatal("a rows-only log at the same tip was covered")
	}
}
