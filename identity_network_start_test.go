//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An app's sidecar, a child of its device client, in a network whose log nobody started.
type networkStartWorld struct {
	*testEnrollWorld
	t *testing.T
	// the clients the account's sign-in minted
	mints int
}

func newNetworkStartWorld(t *testing.T) *networkStartWorld {
	t.Helper()
	world := &networkStartWorld{testEnrollWorld: newTestEnrollWorld(t), t: t}
	world.api.projection = &sidecarConfigProjectionReply{}
	if err := world.sidecar.Enroll(t.Context(), testChildCredential(world.api.networkId, NewId(), NewId())); err != nil {
		t.Fatal(err)
	}
	world.platform.connected.Set(true)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	if mode, open := world.sidecar.NetworkStartStore(); mode != "" || open {
		t.Fatalf("before the plan is known the network starts in %q: %t", mode, open)
	}
	if err := world.sidecar.StartNetwork(t.Context(), SidecarActConfirmed, world.mint); !errors.Is(err, ErrSidecarNetworkStartStore) || world.mints != 0 {
		t.Fatalf("a network whose plan isn't known took the ask: %v", err)
	}
	world.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierTeam})
	return world
}

func (self *networkStartWorld) mint(context.Context) (*SidecarAuthClientResult, error) {
	self.mints += 1
	return testPageMint(self.api.networkId, NewId()), nil
}

// The follower an app's replica runs, which never bootstraps by itself.
func (self *networkStartWorld) follower(running *Sidecar) *SidecarConfigFollower {
	settings := DefaultSidecarConfigFollowerSettings()
	settings.TrustFirstUse = true
	return &SidecarConfigFollower{ctx: self.t.Context(), sidecar: running, settings: settings, log: NewNoopLogger(),
		clock: running.clock, args: &SidecarConfigFollowerArgs{}, state: NewMonitorValue(SidecarConfigFollowerWaiting),
		anchorAsked: make(chan struct{}, 1)}
}

// The Genesis owner's device signed.
func (self *networkStartWorld) genesis(owner testConfigDevice) []byte {
	network := &testConfigNet{t: self.t}
	return network.sign(owner, bridge.SignedType_SIGNED_GENESIS, &bridge.Genesis{
		NetworkId: self.api.networkId.Bytes(), ConfigRepoId: NewEvsRepoId().Bytes(), OwnerMemberId: owner.memberId.Bytes(),
		OwnerSidecarId: owner.sidecarId.Bytes(), OwnerIdentityPublicKey: owner.publicKey(), TimeMs: testConfigStartMs,
	})
}

// Serves the Genesis of a device and has running's follower trust it.
func (self *networkStartWorld) serve(running *Sidecar, owner testConfigDevice) {
	self.t.Helper()
	self.api.stateLock.Lock()
	self.api.projection = &sidecarConfigProjectionReply{Genesis: self.genesis(owner)}
	self.api.stateLock.Unlock()
	if err := self.follower(running).trustFirstUse(self.api.networkId); err != nil {
		self.t.Fatal(err)
	}
}

func testNetworkStartAsked(running *Sidecar) bool {
	return running.networkStartAsk() != 0
}

func testNetworkStarter() testConfigDevice {
	return testConfigDevice{sidecarId: NewId(), memberId: NewId(), key: testConfigDeviceKey("network start test")}
}

// A device that is only signed in reads that nobody started the network, and starts nothing.
func TestASignInAloneStartsNoNetwork(t *testing.T) {
	world := newNetworkStartWorld(t)
	if start := world.sidecar.NetworkStart(); start != SidecarNetworkStartNone {
		t.Fatalf("before the log was read: %q", start)
	}
	follower := world.follower(world.sidecar)
	for _, mode := range []StorageMode{StorageModeHosted, StorageModeIsland} {
		if follower.bootstraps(mode) {
			t.Fatalf("an app's device starts a %s log unasked", mode)
		}
	}
	world.api.stateLock.Lock()
	world.api.projection = nil
	world.api.stateLock.Unlock()
	if err := follower.trustFirstUse(world.api.networkId); err == nil || world.sidecar.NetworkStart() != SidecarNetworkStartNone {
		t.Fatalf("a read that failed says that nobody started the network: %v", err)
	}
	world.api.stateLock.Lock()
	world.api.projection = &sidecarConfigProjectionReply{}
	world.api.stateLock.Unlock()
	if err := follower.trustFirstUse(world.api.networkId); err == nil {
		t.Fatal("anchored on no genesis")
	}
	if start := world.sidecar.NetworkStart(); start != SidecarNetworkStartAbsent {
		t.Fatalf("the store answered no log: %q", start)
	}
	secrets := world.instance.secrets(world.api.networkId, sidecarCoreSecretsNamespace)
	if _, err := secrets.Get(sidecarFirstConfigDraftName); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("a candidate Genesis was drafted: %v", err)
	}
}

// `ur`'s device starts a log on its own client, and on a paired one only where it holds its own Community store.
func TestUrStartsALogOnItsOwnClientOrInItsOwnStore(t *testing.T) {
	world := newNetworkStartWorld(t)
	follower := world.follower(world.sidecar)
	follower.args.BootstrapFirstOwner = true
	if follower.bootstraps(StorageModeHosted) || follower.bootstraps(StorageModeNetwork) || !follower.bootstraps(StorageModeIsland) {
		t.Fatal("a paired ur starts only its own Community store's log")
	}
	own := newPairTestWorld(t)
	follower = world.follower(own.sidecar)
	follower.args.BootstrapFirstOwner = true
	if !follower.bootstraps(StorageModeHosted) {
		t.Fatal("ur login's device starts its network's log")
	}
}

// The ask binds the client that may post base 1 on the same identity, and the app's child comes back once a log stands.
func TestStartNetworkGoesToTheAccountsClientAndBack(t *testing.T) {
	world := newNetworkStartWorld(t)
	ctx, running := t.Context(), world.sidecar
	child := running.Identity()
	if err := running.StartNetwork(ctx, SidecarActUnconfirmed, world.mint); !errors.Is(err, ErrSidecarActMode) || world.mints != 0 {
		t.Fatalf("started without the person's act: %v", err)
	}
	if err := running.StartNetwork(ctx, SidecarActConfirmed, world.mint); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, running, atStatus(SidecarStateOnline, 2))
	first := running.Identity()
	if first.SidecarId != child.SidecarId || !bytes.Equal(first.IdentityPublicKey, child.IdentityPublicKey) || first.ClientId == child.ClientId {
		t.Fatal("the start changed the device's identity, or kept its client")
	}
	if running.Paired() || world.instance.Networks()[0].Child || running.NetworkStart() != SidecarNetworkStartAsked {
		t.Fatalf("after the ask: paired %t, %q", running.Paired(), running.NetworkStart())
	}
	if !world.follower(running).bootstraps(StorageModeHosted) {
		t.Fatal("the asked device starts no log")
	}
	world.api.stateLock.Lock()
	removed := slices.Contains(world.api.removed, child.ClientId)
	world.api.stateLock.Unlock()
	if !removed {
		t.Fatal("the app's earlier child stayed")
	}
	// asked again, it goes on with the client it has
	if err := running.StartNetwork(ctx, SidecarActConfirmed, world.mint); err != nil || world.mints != 1 {
		t.Fatalf("asked again: %d clients, %v", world.mints, err)
	}
	back := testChildCredential(world.api.networkId, NewId(), NewId())
	if err := running.Enroll(ctx, back); !errors.Is(err, ErrSidecarEnrolled) {
		t.Fatalf("the child came back before a log stood: %v", err)
	}

	starter := testNetworkStarter()
	starter.sidecarId = first.SidecarId
	world.serve(running, starter)
	if start := running.NetworkStart(); start != SidecarNetworkStartReturn {
		t.Fatalf("with the log standing: %q", start)
	}
	if world.follower(running).bootstraps(StorageModeHosted) {
		t.Fatal("an anchored device starts another log")
	}
	if err := running.Enroll(ctx, testChildCredential(world.api.networkId, NewId(), NewId())); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, running, atStatus(SidecarStateOnline, 3))
	if !running.Paired() || running.Identity().SidecarId != child.SidecarId || running.NetworkStart() != SidecarNetworkStartNone {
		t.Fatalf("back at the app's child: paired %t, %q", running.Paired(), running.NetworkStart())
	}
	if id, ok := running.NetworkStarter(); !ok || id != child.SidecarId {
		t.Fatal("this device started the network and doesn't know it")
	}
	if err := running.StartNetwork(ctx, SidecarActConfirmed, world.mint); !errors.Is(err, ErrSidecarNetworkStarted) || world.mints != 1 {
		t.Fatalf("started twice: %v", err)
	}
}

// ur.io's browser runs on a client of the account's own from its sign-in on: it needs no other, and has none to go back
// to.
func TestABrowserStartsTheNetworkOnTheClientItHas(t *testing.T) {
	world := &networkStartWorld{testEnrollWorld: newTestEnrollWorld(t), t: t}
	world.api.projection = &sidecarConfigProjectionReply{}
	ctx, running := t.Context(), world.sidecar
	err := running.EnrollPageClient(ctx, world.api.networkId, false, func(context.Context) (*SidecarAuthClientResult, error) {
		return testPageMint(world.api.networkId, NewId()), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	running.setStorageLimits(&QuotaLimits{Tier: storageTierTeam})
	browser := running.Identity()
	follower := world.follower(running)
	if follower.bootstraps(StorageModeHosted) {
		t.Fatal("a browser that is only signed in starts a log")
	}
	if err := running.StartNetwork(ctx, SidecarActConfirmed, world.mint); err != nil || world.mints != 0 {
		t.Fatalf("minted %d clients beside the browser's own: %v", world.mints, err)
	}
	if running.NetworkStart() != SidecarNetworkStartAsked || !follower.bootstraps(StorageModeHosted) {
		t.Fatalf("after the ask: %q", running.NetworkStart())
	}
	starter := testNetworkStarter()
	starter.sidecarId = browser.SidecarId
	world.serve(running, starter)
	if start := running.NetworkStart(); start != SidecarNetworkStartNone || testNetworkStartAsked(running) || running.Identity().ClientId != browser.ClientId {
		t.Fatalf("with the log standing: %q", start)
	}
	if id, ok := running.NetworkStarter(); !ok || id != browser.SidecarId {
		t.Fatal("the browser started the network and doesn't know it")
	}
}

// On Community the device that holds the store starts its log on the client it has. One that doesn't hold it can't.
func TestAStoresHolderStartsItsLogOnTheClientItHas(t *testing.T) {
	world := newNetworkStartWorld(t)
	ctx, running := t.Context(), world.sidecar
	limit := func(tier string) {
		running.storage.stateLock.Lock()
		defer running.storage.stateLock.Unlock()
		running.storage.limits.limits = &QuotaLimits{Tier: tier}
	}
	limit(storageTierCommunity)
	if err := running.StartNetwork(ctx, SidecarActConfirmed, world.mint); !errors.Is(err, ErrSidecarNetworkStartStore) || testNetworkStartAsked(running) {
		t.Fatalf("a device without the store started its log: %v", err)
	}
	reachable := false
	defer running.RegisterStorageStatusSource("test", func(state *SidecarStorageState) {
		state.HolderThis, state.HolderReachable = true, reachable
	})()
	if err := running.StartNetwork(ctx, SidecarActConfirmed, world.mint); !errors.Is(err, ErrSidecarNetworkStartStore) {
		t.Fatalf("a store that isn't open yet took the ask: %v", err)
	}
	if mode, open := running.NetworkStartStore(); mode != StorageModeIsland || open {
		t.Fatalf("before its store is open the network starts in %q: %t", mode, open)
	}
	reachable = true
	client := running.Identity().ClientId
	if err := running.StartNetwork(ctx, SidecarActConfirmed, world.mint); err != nil || world.mints != 0 {
		t.Fatalf("minted %d clients for the device's own store: %v", world.mints, err)
	}
	follower := world.follower(running)
	if running.NetworkStart() != SidecarNetworkStartAsked || !running.Paired() || running.Identity().ClientId != client ||
		!follower.bootstraps(StorageModeIsland) || follower.bootstraps(StorageModeHosted) {
		t.Fatalf("after the ask: %q", running.NetworkStart())
	}
	// the plan changed before the log stood: a hosted log takes no child's genesis, so the person is asked anew
	limit("pro")
	if running.NetworkStart() == SidecarNetworkStartAsked || follower.bootstraps(StorageModeHosted) || follower.bootstraps(StorageModeIsland) {
		t.Fatalf("on a hosted network: %q", running.NetworkStart())
	}
}

// The store refuses the Genesis of a person who may not start the network, once: the device goes back to the app's child,
// with no ask left, and a new one starts over.
func TestARefusedStartGoesBackToTheChild(t *testing.T) {
	world := newNetworkStartWorld(t)
	ctx, running := t.Context(), world.sidecar
	running.refuseNetworkStart()
	if running.NetworkStartRefused() {
		t.Fatal("a device that was asked nothing was refused")
	}
	if err := running.StartNetwork(ctx, SidecarActConfirmed, world.mint); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, running, atStatus(SidecarStateOnline, 2))
	running.refuseNetworkStart()
	if !running.NetworkStartRefused() || running.NetworkStart() != SidecarNetworkStartReturn || world.follower(running).bootstraps(StorageModeHosted) {
		t.Fatalf("after the refusal: %q", running.NetworkStart())
	}
	if err := running.Enroll(ctx, testChildCredential(world.api.networkId, NewId(), NewId())); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, running, atStatus(SidecarStateOnline, 3))
	if !running.Paired() || testNetworkStartAsked(running) || !running.NetworkStartRefused() {
		t.Fatal("the refused device didn't go back to the app's child")
	}
	if err := running.StartNetwork(ctx, SidecarActConfirmed, world.mint); err != nil || world.mints != 2 {
		t.Fatalf("asked anew: %d clients, %v", world.mints, err)
	}
	if running.NetworkStartRefused() || running.NetworkStart() != SidecarNetworkStartAsked {
		t.Fatalf("asked anew: %q", running.NetworkStart())
	}
	// another device started it meanwhile
	running.refuseNetworkStart()
	world.serve(running, testNetworkStarter())
	if start := running.NetworkStart(); start != SidecarNetworkStartReturn {
		t.Fatalf("with another device's log standing: %q", start)
	}
}

// Another device was first: this one takes its Genesis, names it, and goes back to the app's child to wait.
func TestTheSecondStarterNamesTheFirst(t *testing.T) {
	world := newNetworkStartWorld(t)
	if err := world.sidecar.StartNetwork(t.Context(), SidecarActConfirmed, world.mint); err != nil {
		t.Fatal(err)
	}
	if _, ok := world.sidecar.NetworkStarter(); ok {
		t.Fatal("named a starter before any log stood")
	}
	winner := testNetworkStarter()
	world.serve(world.sidecar, winner)
	if id, ok := world.sidecar.NetworkStarter(); !ok || id != winner.sidecarId {
		t.Fatalf("the starter is %s, not %s", id, winner.sidecarId)
	}
	if err := world.sidecar.Enroll(t.Context(), testChildCredential(world.api.networkId, NewId(), NewId())); err != nil {
		t.Fatal(err)
	}
	if world.sidecar.NetworkStart() != SidecarNetworkStartNone || world.sidecar.Admitted() {
		t.Fatal("a device that came second waits for an admission like any other")
	}
}

// A start cut after the bind goes on after a restart with the client it has. One that never got a client leaves nothing.
func TestACutStartGoesOnOrLeavesNothing(t *testing.T) {
	world := newNetworkStartWorld(t)
	ctx := t.Context()
	offline := errors.New("synthetic: no connection")
	err := world.sidecar.StartNetwork(ctx, SidecarActConfirmed, func(context.Context) (*SidecarAuthClientResult, error) { return nil, offline })
	if !errors.Is(err, offline) || !world.sidecar.Paired() || testNetworkStartAsked(world.sidecar) {
		t.Fatalf("a mint that failed left the ask: %v", err)
	}
	unmarked := testPageMint(world.api.networkId, NewId())
	unmarked.AdminRefused = false
	err = world.sidecar.StartNetwork(ctx, SidecarActConfirmed, func(context.Context) (*SidecarAuthClientResult, error) { return unmarked, nil })
	if !errors.Is(err, ErrSidecarEnrollNotAdminRefused) || testNetworkStartAsked(world.sidecar) {
		t.Fatalf("a client that could administer the network was taken: %v", err)
	}

	world.api.stateLock.Lock()
	world.api.loseBindReply = true
	world.api.stateLock.Unlock()
	if err := world.sidecar.StartNetwork(ctx, SidecarActConfirmed, world.mint); !errors.Is(err, ErrSidecarBindingPending) {
		t.Fatalf("a lost bind reply: %v", err)
	}
	if err := world.sidecar.CloseAndWait(ctx); err != nil {
		t.Fatal(err)
	}
	world.instance.Close()
	instance := newInstanceOn(t, world.backend, newFakeKeyStore())
	running := newTestRunningSidecar(t, instance, &world.api.networkId, testSidecarSettings(newTestSidecarPlatform()))
	running.sidecarApi.setTransport(world.api)
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, running, atStatus(SidecarStateOffline, 2))
	if running.Paired() || running.NetworkStart() != SidecarNetworkStartAsked || !world.follower(running).bootstraps(StorageModeHosted) {
		t.Fatalf("after the restart: paired %t, %q", running.Paired(), running.NetworkStart())
	}
	if err := running.StartNetwork(ctx, SidecarActConfirmed, world.mint); err != nil || world.mints != 1 {
		t.Fatalf("the start minted %d clients: %v", world.mints, err)
	}
}

// The person's page asks for the log at once, not at the follower's next turn.
func TestAskNetworkLogEndsTheWait(t *testing.T) {
	world := newNetworkStartWorld(t)
	reads := make(chan struct{}, 8)
	world.sidecar.sidecarApi.setTransport(testNetworkStartTransport(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == "/network/config/projection" {
			reads <- struct{}{}
		}
		return world.api.RoundTrip(request)
	}))
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	follower := world.follower(world.sidecar)
	follower.ctx = ctx
	follower.settings.AnchorRetryInterval, follower.settings.AnchorRetryMaxInterval = 2*sidecarTestTimeout, 2*sidecarTestTimeout
	done := make(chan struct{})
	go func() {
		defer close(done)
		follower.anchorWithRetry(world.api.networkId)
	}()
	for read := range 3 {
		select {
		case <-reads:
		case <-ctx.Done():
			t.Fatalf("read %d never came", read)
		}
		follower.askAnchor()
	}
	cancel()
	<-done
}

type testNetworkStartTransport func(request *http.Request) (*http.Response, error)

func (self testNetworkStartTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return self(request)
}
