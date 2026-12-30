//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An app's sidecar, a child of its device client, in a network whose log nobody started.
type networkStartWorld struct {
	*testEnrollWorld
	t *testing.T
	// the clients the account's sign-in minted
	mints int
}

// On files, as an app's is: a keychain in memory alone starts no network.
func newTestEnrollWorldOnFiles(t *testing.T) *testEnrollWorld {
	t.Helper()
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return newTestEnrollWorldOn(t, backend)
}

func newNetworkStartWorld(t *testing.T) *networkStartWorld {
	t.Helper()
	world := &networkStartWorld{testEnrollWorld: newTestEnrollWorldOnFiles(t), t: t}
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
	follower := self.follower(running)
	// the enrollment is taken for a moment, by the start's own end too: a running follower reads again (anchorWithRetry)
	for deadline := time.Now().Add(ScaledForTest(30 * time.Second)); ; runtime.Gosched() {
		err := follower.trustFirstUse(self.api.networkId)
		if err == nil {
			return
		}
		if !errors.Is(err, ErrSidecarNoIdentity) || running.currentIdentity() == nil || deadline.Before(time.Now()) {
			self.t.Fatal(err)
		}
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
	if review, err := world.sidecar.ReviewLogout(); !errors.Is(err, ErrSidecarActNoAuthority) {
		t.Fatalf("before the log was read it says what a sign-out would lose: %+v, %v", review, err)
	}
	identity, err := world.sidecar.devicesReady()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.sidecar.signOut(t.Context(), identity); !errors.Is(err, ErrSidecarLogoutUnverified) {
		t.Fatalf("before the log was read it signs out without a word to the log: %v", err)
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
	// whoever goes on to another network from here is asked about nothing
	if review, err := world.sidecar.ReviewLogout(); err != nil || review.ReviewSha256 == "" || review.Queued != 0 || len(review.OnlyCopies)+len(review.Inboxes) != 0 {
		t.Fatalf("a network that nobody started has something to lose: %+v, %v", review, err)
	}
	if removed, err := world.sidecar.signOut(t.Context(), identity); err != nil || removed {
		t.Fatalf("a device can't leave a network that nobody started: %t, %v", removed, err)
	}
	secrets := world.instance.secrets(world.api.networkId, sidecarCoreSecretsNamespace)
	if _, err := secrets.Get(sidecarFirstConfigDraftName); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("a candidate Genesis was drafted: %v", err)
	}
	// the store's earlier answer isn't enough: it may not answer now, and somebody may have started the network since
	for _, change := range []struct {
		projection *sidecarConfigProjectionReply
		start      SidecarNetworkStart
	}{
		{start: SidecarNetworkStartAbsent},
		{projection: &sidecarConfigProjectionReply{Genesis: []byte("a genesis")}, start: SidecarNetworkStartNone},
	} {
		world.api.stateLock.Lock()
		world.api.projection = change.projection
		world.api.stateLock.Unlock()
		if removed, err := world.sidecar.signOut(t.Context(), identity); !errors.Is(err, ErrSidecarLogoutUnverified) || removed {
			t.Fatalf("it leaves without a word to the log, on the store's earlier answer: %t, %v", removed, err)
		}
		if start := world.sidecar.NetworkStart(); start != change.start {
			t.Fatalf("the network's start is %q, not %q", start, change.start)
		}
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

// In an app's own daemon a paired device's log waits for its person, who may restore an export first. One that ur signed
// in starts its log there as anywhere.
func TestAPairedDeviceInAnAppsDaemonWaitsForItsPerson(t *testing.T) {
	paired := newNetworkStartWorld(t)
	// an ask for a store of the device's own counts only where the network keeps its storage on its own devices
	paired.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	follower := paired.follower(paired.sidecar)
	follower.args.BootstrapFirstOwner, follower.args.PairedWaits = true, true
	for _, mode := range []StorageMode{StorageModeIsland, StorageModeHosted, StorageModeNetwork} {
		if follower.bootstraps(mode) {
			t.Fatalf("it starts a log unasked in %q", mode)
		}
	}
	if err := paired.instance.secrets(paired.api.networkId, sidecarCoreSecretsNamespace).Put(sidecarNetworkStartName, []byte{sidecarNetworkStartIsland}); err != nil {
		t.Fatal(err)
	}
	if !follower.bootstraps(StorageModeIsland) {
		t.Fatal("it starts none once its person asked")
	}
	own := newPairTestWorld(t)
	follower = paired.follower(own.sidecar)
	follower.args.BootstrapFirstOwner, follower.args.PairedWaits = true, true
	if !follower.bootstraps(StorageModeIsland) || !follower.bootstraps(StorageModeHosted) {
		t.Fatal("ur login's device starts its network's log")
	}
}

// `ur`'s device that signs in for an export starts no log, after a restart either, until its person restores none.
func TestUrStartsNoLogWhileItWaitsForAnExport(t *testing.T) {
	ctx := t.Context()
	world := newTestEnrollWorld(t)
	if err := world.sidecar.Enroll(ctx, &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), HoldsStart: true}); err != nil {
		t.Fatal(err)
	}
	starts := func(running *Sidecar) bool {
		follower := &SidecarConfigFollower{sidecar: running, args: &SidecarConfigFollowerArgs{BootstrapFirstOwner: true}}
		return follower.bootstraps(StorageModeIsland) || follower.bootstraps(StorageModeHosted)
	}
	if starts(world.sidecar) || world.sidecar.NetworkStart() == SidecarNetworkStartAsked {
		t.Fatal("a device that waits for an export starts a log")
	}
	if err := world.sidecar.CloseAndWait(ctx); err != nil {
		t.Fatal(err)
	}
	world.instance.Close()
	instance := newInstanceOn(t, world.backend, newFakeKeyStore())
	running := newTestRunningSidecar(t, instance, &world.api.networkId, testSidecarSettings(newTestSidecarPlatform()))
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, running, func(status SidecarStatus) bool { return running.Identity() != nil })
	if starts(running) {
		t.Fatal("it starts a log after a restart")
	}
	if err := running.ReleaseNetworkStart(SidecarActUnconfirmed); !errors.Is(err, ErrSidecarActMode) || starts(running) {
		t.Fatalf("released without the person's act: %v", err)
	}
	for range 2 {
		if err := running.ReleaseNetworkStart(SidecarActConfirmed); err != nil || !starts(running) {
			t.Fatalf("the person restores nothing: %v", err)
		}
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
	// the config client that the app's replica opens for the start serves on after it, so what the person confirms in the
	// app, her first policy among it, needs its writer from here on (START-1)
	replica := &MemberReplica{running: running}
	if replica.ConfirmedAclConfigRef() == nil {
		t.Error("the app that starts its network gets no writer for what its person confirms")
	}
	if page := (&MemberReplica{running: running, browserSignIn: true}); page.ConfirmedAclConfigRef() != nil {
		t.Error("a page that only reads gets a writer")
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
	if replica.ConfirmedAclConfigRef() == nil {
		t.Error("the app that started its network gets no writer for what its person confirms")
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

// The person asks twice before the first ask has its client: one client is made, and neither ask is refused.
func TestStartNetworkTwiceAtOnceIsOneStart(t *testing.T) {
	world := newNetworkStartWorld(t)
	ctx, running := t.Context(), world.sidecar
	second := make(chan error, 1)
	err := running.StartNetwork(ctx, SidecarActConfirmed, func(ctx context.Context) (*SidecarAuthClientResult, error) {
		// the second ask takes this back before it waits for the first one's client
		running.networkStartRefusal.Store(true)
		go func() { second <- running.StartNetwork(t.Context(), SidecarActConfirmed, world.mint) }()
		for running.NetworkStartRefused() {
			select {
			case err := <-second:
				return nil, fmt.Errorf("the second ask ended first: %w", err)
			default:
				runtime.Gosched()
			}
		}
		return world.mint(ctx)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-second; err != nil || world.mints != 1 {
		t.Fatalf("the second ask: %d clients, %v", world.mints, err)
	}
	awaitSidecarStatus(t, running, atStatus(SidecarStateOnline, 2))
	if running.Paired() || running.NetworkStart() != SidecarNetworkStartAsked {
		t.Fatalf("after both: paired %t, %q", running.Paired(), running.NetworkStart())
	}
}

// ur.io's browser runs on a client of the account's own from its sign-in on: it needs no other, and has none to go back
// to.
func TestABrowserStartsTheNetworkOnTheClientItHas(t *testing.T) {
	world := &networkStartWorld{testEnrollWorld: newTestEnrollWorldOnFiles(t), t: t}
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
	reachable, restored := false, true
	defer running.RegisterStorageStatusSource("test", func(state *SidecarStorageState) {
		state.HolderThis, state.HolderReachable, state.HolderRestored = true, reachable, restored
	})()
	if err := running.StartNetwork(ctx, SidecarActConfirmed, world.mint); !errors.Is(err, ErrSidecarNetworkStartStore) {
		t.Fatalf("a store that isn't open yet took the ask: %v", err)
	}
	if mode, open := running.NetworkStartStore(); mode != StorageModeIsland || open {
		t.Fatalf("before its store is open the network starts in %q: %t", mode, open)
	}
	reachable = true
	if err := running.StartNetwork(ctx, SidecarActConfirmed, world.mint); !errors.Is(err, ErrSidecarNetworkStartStore) || testNetworkStartAsked(running) {
		t.Fatalf("a store restored from an export took the ask: %v", err)
	}
	restored = false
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
	running.refuseNetworkStart(false)
	if running.NetworkStartRefused() {
		t.Fatal("a device that was asked nothing was refused")
	}
	if err := running.StartNetwork(ctx, SidecarActConfirmed, world.mint); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, running, atStatus(SidecarStateOnline, 2))
	running.refuseNetworkStart(false)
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
	running.refuseNetworkStart(false)
	world.serve(running, testNetworkStarter())
	if start := running.NetworkStart(); start != SidecarNetworkStartReturn {
		t.Fatalf("with another device's log standing: %q", start)
	}
}

// api's log as a device's base 1 meets it: how it answers one, and each Genesis it was sent.
type networkStartLog struct {
	world     *networkStartWorld
	stateLock sync.Mutex
	status    int
	code      string
	unread    bool
	// how many more reads are answered while cut is set
	cut    bool
	reads  int
	team   bool
	posted [][]byte
	// the whole base of each post
	bases []*sidecarConfigProjectionPublishWire
	// a store that takes base 1, and the one still on its way to it, whose answer was lost
	store *ConfigSequencer
	late  *sidecarConfigProjectionPublishWire
	pins  []*bridge.AuthPin
}

// Puts the log in front of the world's api. It gives base 1 no answer of use until refuse.
func (self *networkStartWorld) startLog(running *Sidecar) *networkStartLog {
	log := &networkStartLog{world: self, status: http.StatusServiceUnavailable, code: "unavailable"}
	running.sidecarApi.setTransport(log)
	return log
}

func (self *networkStartLog) refuse() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.status, self.code = http.StatusForbidden, "config_unadmitted"
}

func (self *networkStartLog) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case request.URL.Path == "/sidecar/limits" && self.team:
		return testApiAnswer(http.StatusOK, &QuotaLimits{Tier: storageTierTeam, Limits: map[string]int64{}})
	case request.URL.Path != "/network/config/projection":
	case request.Method == http.MethodGet && self.unread:
		return testApiAnswer(http.StatusServiceUnavailable, map[string]string{"error": "synthetic: unread", "code": "unavailable"})
	case request.Method == http.MethodGet && self.cut:
		if self.reads -= 1; self.reads < 0 {
			return testApiAnswer(http.StatusServiceUnavailable, map[string]string{"error": "synthetic: cut", "code": "unavailable"})
		}
	case request.Method == http.MethodPost:
		wire := &sidecarConfigProjectionPublishWire{}
		if err := json.NewDecoder(request.Body).Decode(wire); err != nil {
			return nil, err
		}
		self.posted, self.bases = append(self.posted, wire.Genesis), append(self.bases, wire)
		if self.store != nil {
			return self.land(request.Context(), wire)
		}
		return testApiAnswer(self.status, map[string]string{"error": "synthetic: no base 1", "code": self.code})
	}
	return self.world.api.RoundTrip(request)
}

// Holds the first base 1 back and answers nothing of it; the next one comes to the store after it.
func (self *networkStartLog) land(ctx context.Context, wire *sidecarConfigProjectionPublishWire) (*http.Response, error) {
	if self.late == nil {
		self.late = wire
		return nil, errors.New("synthetic: the answer was lost")
	}
	for _, base := range []*sidecarConfigProjectionPublishWire{self.late, wire} {
		pin, err := self.store.AppendBase(ctx, self.world.api.networkId,
			&ConfigLogBase{SignedHeader: base.SignedHeader, Rows: base.Rows, Genesis: base.Genesis, ConfigPushes: base.ConfigPushes})
		if err != nil {
			if err := self.serveStore(ctx); err != nil {
				return nil, err
			}
			return testApiAnswer(http.StatusForbidden, map[string]string{"error": err.Error(), "code": "config_refused"})
		}
		self.pins = append(self.pins, pin)
	}
	last := self.pins[len(self.pins)-1]
	return testApiAnswer(http.StatusOK, &sidecarConfigPinReply{N: last.GetVersion(), Chain: last.GetChain()})
}

// Has api answer the log that the store holds from now on.
func (self *networkStartLog) serveStore(ctx context.Context) error {
	stands, err := self.store.Read(ctx, self.world.api.networkId, 0)
	if err != nil {
		return err
	}
	self.world.api.stateLock.Lock()
	defer self.world.api.stateLock.Unlock()
	self.world.api.projection = &sidecarConfigProjectionReply{Genesis: stands.SignedGenesis, Entries: stands.Entries, Rows: stands.Rows}
	return nil
}

// The Genesis posted last.
func (self *networkStartLog) last(t *testing.T) (*bridge.Genesis, []byte) {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.posted) == 0 {
		t.Fatal("no base 1 was posted")
	}
	signed := self.posted[len(self.posted)-1]
	log, err := NewConfigLog(DefaultConfigLogSettings(), signed)
	if err != nil {
		t.Fatal(err)
	}
	return log.State().Genesis(), signed
}

// The config group's first key as a device draws it, and nothing else of gkm.
type testNetworkStartKeys struct {
	GkmClient
}

func (self testNetworkStartKeys) DraftGroup(_ context.Context, args *GkmCreateGroupArgs) (*EvsRepoKey, error) {
	return newGkmDraftedFirstKey(args.RepoId, NewId(), gkmNewRepoKey())
}

// One turn of the follower of the asked device: its read of the log, and its base 1.
func (self *networkStartWorld) turn(running *Sidecar) error {
	return self.turnAfter(running, 0)
}

// A clock that runs ahead of another, or behind it.
type testNetworkStartClock struct {
	Clock
	ahead time.Duration
}

func (self testNetworkStartClock) Now() time.Time {
	return self.Clock.Now().Add(self.ahead)
}

// As turn, by a follower whose clock says that so much time has passed since the device signed.
func (self *networkStartWorld) turnAfter(running *Sidecar, passed time.Duration) error {
	follower := self.follower(running)
	follower.clock = testNetworkStartClock{Clock: running.clock, ahead: passed}
	follower.args.Gkm = testNetworkStartKeys{}
	return follower.trustFirstUse(self.api.networkId)
}

// The draft kept, nil for none.
func (self *networkStartWorld) draft(running *Sidecar) *sidecarFirstConfigDraft {
	self.t.Helper()
	record, err := running.instance.secrets(self.api.networkId, sidecarCoreSecretsNamespace).Get(sidecarFirstConfigDraftName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil
	}
	draft := &sidecarFirstConfigDraft{name: sidecarFirstConfigDraftName}
	if err == nil {
		err = json.Unmarshal(record, draft)
	}
	if err != nil {
		self.t.Fatal(err)
	}
	return draft
}

// Opens the device again after its process ended.
func (self *networkStartWorld) restart(running *Sidecar, generation int64) *Sidecar {
	self.t.Helper()
	if err := running.CloseAndWait(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	running.instance.Close()
	instance := newInstanceOn(self.t, self.backend, newFakeKeyStore())
	next := newTestRunningSidecar(self.t, instance, &self.api.networkId, testSidecarSettings(newTestSidecarPlatform()))
	next.sidecarApi.setTransport(self.api)
	if err := instance.Unlock(testPass); err != nil {
		self.t.Fatal(err)
	}
	awaitSidecarStatus(self.t, next, atStatus(SidecarStateOffline, generation))
	return next
}

// Asks for the start on the client mint makes, and waits for it.
func (self *networkStartWorld) ask(running *Sidecar, generation int64) {
	self.t.Helper()
	if err := running.StartNetwork(self.t.Context(), SidecarActConfirmed, self.mint); err != nil {
		self.t.Fatal(err)
	}
	awaitSidecarStatus(self.t, running, atStatus(SidecarStateOnline, generation))
}

// A refused start leaves nothing to post again. Asked again once the network became a Team, the device signs another
// Genesis: it names the Owner's membership, which keeps the user's id, and a Team's first policy is sealed with it.
func TestARefusedStartSignsAnotherGenesisForATeam(t *testing.T) {
	world := newNetworkStartWorld(t)
	running := world.sidecar
	running.setStorageLimits(&QuotaLimits{Tier: "pro"})
	log := world.startLog(running)
	log.refuse()
	world.ask(running, 2)
	if err := world.turn(running); !errors.Is(err, ErrConfigRefused) || !running.NetworkStartRefused() {
		t.Fatalf("the refused base 1: %v", err)
	}
	_, refused := log.last(t)
	if draft := world.draft(running); draft != nil {
		t.Fatal("the refused genesis stayed on the device")
	}

	memberId := world.api.networkId
	marks := fmt.Sprintf(`"strict_exp":true,"admin_refused":true,"member_id":%q`, memberId)
	childId, clientId := NewId(), NewId()
	child := testChildCredential(world.api.networkId, NewId(), childId)
	child.MintChild = func(context.Context, []byte) (*SidecarAuthClientResult, error) {
		return &SidecarAuthClientResult{ByClientJwt: testPairChildTokenMarked(world.api.networkId, childId, marks), ClientId: childId,
			AdminRefused: true, StrictExp: true}, nil
	}
	if err := running.Enroll(t.Context(), child); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, running, atStatus(SidecarStateOnline, 3))
	running.setStorageLimits(&QuotaLimits{Tier: storageTierTeam})
	log.stateLock.Lock()
	log.team, log.status, log.code = true, http.StatusServiceUnavailable, "unavailable"
	log.stateLock.Unlock()
	err := running.StartNetwork(t.Context(), SidecarActConfirmed, func(context.Context) (*SidecarAuthClientResult, error) {
		return &SidecarAuthClientResult{ByClientJwt: testPairChildTokenMarked(world.api.networkId, clientId, marks+`,"declares_no_egress":true`),
			ClientId: clientId, StrictExp: true, AdminRefused: true, DeclaresNoEgress: true}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, running, atStatus(SidecarStateOnline, 4))
	if err := world.turn(running); err == nil {
		t.Fatal("anchored on no genesis")
	}
	genesis, signed := log.last(t)
	if bytes.Equal(signed, refused) || !bytes.Equal(genesis.GetOwnerMemberId(), memberId.Bytes()) {
		t.Fatalf("the Team's genesis names %x", genesis.GetOwnerMemberId())
	}
	if draft := world.draft(running); draft == nil || !draft.Team || len(draft.PolicyFiles) == 0 {
		t.Fatal("the Team's first head holds no first policy")
	}
}

// A start cut before the log answered posts the Genesis it signed, after a restart too: the one before may have landed.
func TestACutStartPostsTheSameGenesis(t *testing.T) {
	world := newNetworkStartWorld(t)
	running := world.sidecar
	running.setStorageLimits(&QuotaLimits{Tier: "pro"})
	log := world.startLog(running)
	world.ask(running, 2)
	posts := [][]byte{}
	turn := func(running *Sidecar, log *networkStartLog) {
		t.Helper()
		if err := world.turn(running); err == nil || errors.Is(err, ErrConfigRefused) {
			t.Fatalf("the log gave no answer: %v", err)
		}
		_, signed := log.last(t)
		posts = append(posts, signed)
	}
	turn(running, log)
	turn(running, log)
	running = world.restart(running, 2)
	running.setStorageLimits(&QuotaLimits{Tier: "pro"})
	log = world.startLog(running)
	turn(running, log)
	for i, signed := range posts {
		if !bytes.Equal(signed, posts[0]) {
			t.Fatalf("try %d posted another genesis", i)
		}
	}

	// the credential names another owner now: the log would refuse the kept one for good
	draft := world.draft(running)
	draft.OwnerMemberId = NewId()
	if err := draft.keep(running.instance.secrets(world.api.networkId, sidecarCoreSecretsNamespace)); err != nil {
		t.Fatal(err)
	}
	turn(running, log)
	genesis, signed := log.last(t)
	if bytes.Equal(signed, posts[0]) || !bytes.Equal(genesis.GetOwnerMemberId(), world.api.networkId.Bytes()) {
		t.Fatal("the draft of an earlier owner was posted again")
	}
}

// A start held up for more than half of what evs takes signs its first push again, and nothing else, once a read of the log
// says that no start stands: an old push would be refused for its age on every try. The clock may have been set back too.
func TestAHeldUpStartSignsItsFirstPushAgain(t *testing.T) {
	world := newNetworkStartWorld(t)
	running := world.sidecar
	running.setStorageLimits(&QuotaLimits{Tier: "pro"})
	log := world.startLog(running)
	world.ask(running, 2)
	turn := func(passed time.Duration) *sidecarFirstConfigDraft {
		t.Helper()
		if err := world.turnAfter(running, passed); err == nil || errors.Is(err, ErrConfigRefused) {
			t.Fatalf("the log gave no answer: %v", err)
		}
		return world.draft(running)
	}
	first := turn(0)
	if kept := turn(sidecarFirstPushAge - time.Minute); !bytes.Equal(kept.SignedPush, first.SignedPush) || len(kept.Earlier) != 0 {
		t.Fatal("a push that evs still takes was signed again")
	}
	log.stateLock.Lock()
	log.unread = true
	log.stateLock.Unlock()
	if kept := turn(time.Hour); !bytes.Equal(kept.SignedPush, first.SignedPush) || len(kept.Earlier) != 0 {
		t.Fatal("signed again after a read that failed: the start may stand")
	}
	log.stateLock.Lock()
	log.unread = false
	log.stateLock.Unlock()

	last := first
	for i, passed := range []time.Duration{sidecarFirstPushAge + time.Minute, -sidecarFirstPushAge - time.Minute, 48 * time.Hour, time.Hour, time.Hour, time.Hour} {
		if i == 1 {
			running = world.restart(running, 2)
			running.setStorageLimits(&QuotaLimits{Tier: "pro"})
			log = world.startLog(running)
		}
		next := turn(passed)
		if len(next.SignedPush) == 0 || bytes.Equal(next.SignedPush, last.SignedPush) || next.Chain == last.Chain {
			t.Fatalf("try %d kept its old push", i)
		}
		if next.RepoId != first.RepoId || next.TimeMillis != first.TimeMillis || !bytes.Equal(next.BridgeBlock, first.BridgeBlock) {
			t.Fatalf("try %d drew another start", i)
		}
		if _, genesis := log.last(t); !bytes.Equal(genesis, next.genesis(t)) || !bytes.Equal(genesis, first.genesis(t)) {
			t.Fatalf("try %d posted another genesis", i)
		}
		if want := min(i+1, sidecarFirstPushEarlierCount); len(next.Earlier) != want || !bytes.Equal(next.Earlier[want-1].SignedPush, last.SignedPush) ||
			!bytes.Equal(next.Earlier[want-1].SignedHeader, last.Signed[sidecarFirstConfigHeaderName]) {
			t.Fatalf("try %d keeps %d earlier pushes", i, len(next.Earlier))
		}
		log.stateLock.Lock()
		header, err := configBaseHeader(log.bases[len(log.bases)-1].SignedHeader)
		log.stateLock.Unlock()
		if err != nil || !bytes.Equal(header.GetConfigHeadSha256(), next.Chain[:]) {
			t.Fatalf("try %d posted a base that names another push: %v", i, err)
		}
		last = next
	}
}

// The Genesis the draft signed.
func (self *sidecarFirstConfigDraft) genesis(t *testing.T) []byte {
	t.Helper()
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(self.Signed[sidecarFirstConfigSignedName(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_GENESIS)], signed); err != nil {
		t.Fatal(err)
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// A base whose answer was lost lands after the device had signed its push again. That is no refusal, though the log takes
// the later base for none of its own: the device takes back the push that its log names, with the base's own bytes.
func TestAStartSignedAgainTakesBackThePushThatLanded(t *testing.T) {
	world := newNetworkStartWorld(t)
	running := world.sidecar
	running.setStorageLimits(&QuotaLimits{Tier: "pro"})
	log := world.startLog(running)
	log.store = NewConfigSequencer(newMemoryBlobCluster(), &ConfigSequencerSettings{Clock: running.clock}, nil)
	world.ask(running, 2)
	if err := world.turn(running); err == nil || errors.Is(err, ErrConfigRefused) {
		t.Fatalf("the lost answer: %v", err)
	}
	first := world.draft(running)

	err := world.turnAfter(running, time.Hour)
	if !errors.Is(err, errConfigOwnGenesisStands) || running.NetworkStartRefused() || running.NetworkStart() != SidecarNetworkStartAsked {
		t.Fatalf("the device took its own start for a refusal: %v, %q", err, running.NetworkStart())
	}
	again := world.draft(running)
	if again == nil || again.Chain == first.Chain || len(again.Earlier) != 1 || len(log.pins) == 0 {
		t.Fatalf("after the late base: %d pins, %+v", len(log.pins), again)
	}

	// this world has no evs, so the turn is cut once the base is answered
	log.stateLock.Lock()
	log.cut, log.reads = true, 1
	posts, landed := len(log.bases), log.pins[0]
	log.stateLock.Unlock()
	if err := world.turnAfter(running, 2*time.Hour); err == nil || errors.Is(err, ErrConfigRefused) || running.NetworkStartRefused() {
		t.Fatalf("the turn with the push that landed: %v", err)
	}
	if len(log.bases) != posts+1 || !bytes.Equal(log.bases[posts].SignedHeader, log.bases[0].SignedHeader) ||
		!bytes.Equal(log.bases[posts].ConfigPushes[0], first.SignedPush) || !proto.Equal(log.pins[len(log.pins)-1], landed) {
		t.Fatalf("%d posts, none of the base that stands", len(log.bases)-posts)
	}
	if kept := world.draft(running); kept == nil || running.NetworkStart() != SidecarNetworkStartAsked {
		t.Fatal("the start that landed was thrown away")
	}
}

// The first base 1 lands only after a second read of the log said that there is none. The second one carries the same
// Genesis, and the store answers it as the one that landed: the device keeps the network it started.
func TestAStartThatLandsLateIsNotRefused(t *testing.T) {
	world := newNetworkStartWorld(t)
	running := world.sidecar
	running.setStorageLimits(&QuotaLimits{Tier: "pro"})
	log := world.startLog(running)
	log.store = NewConfigSequencer(newMemoryBlobCluster(), &ConfigSequencerSettings{Clock: running.clock}, nil)
	world.ask(running, 2)
	if err := world.turn(running); err == nil || errors.Is(err, ErrConfigRefused) {
		t.Fatalf("the lost answer: %v", err)
	}
	_, first := log.last(t)
	if len(log.pins) != 0 {
		t.Fatal("the first base 1 landed already")
	}

	// it can't write the config repo in this world, so the turn doesn't end the start
	err := world.turn(running)
	_, second := log.last(t)
	switch {
	case !bytes.Equal(first, second):
		t.Fatal("the second base 1 carries another genesis")
	case len(log.posted) != 2 || len(log.pins) != 2 || !proto.Equal(log.pins[0], log.pins[1]):
		t.Fatalf("the store answered %d of %d posts: %v", len(log.pins), len(log.posted), err)
	case errors.Is(err, ErrConfigRefused) || running.NetworkStartRefused():
		t.Fatalf("the device took its own genesis for a refusal: %v", err)
	case world.draft(running) == nil || running.NetworkStart() != SidecarNetworkStartAsked:
		t.Fatalf("the genesis that landed was thrown away: %q", running.NetworkStart())
	}
}

// A refusal ends the ask only beside a read that answered: after one that failed, an earlier base 1 may stand. One that
// does keeps its draft, and the device anchors on it.
func TestARefusedStartKeepsWhatMayHaveLanded(t *testing.T) {
	world := newNetworkStartWorld(t)
	running := world.sidecar
	running.setStorageLimits(&QuotaLimits{Tier: "pro"})
	log := world.startLog(running)
	world.ask(running, 2)
	if err := world.turn(running); err == nil || errors.Is(err, ErrConfigRefused) {
		t.Fatalf("the log gave no answer: %v", err)
	}
	log.refuse()
	log.stateLock.Lock()
	log.unread = true
	log.stateLock.Unlock()
	if err := world.turn(running); !errors.Is(err, ErrConfigRefused) {
		t.Fatalf("the refused base 1: %v", err)
	}
	if running.NetworkStartRefused() || running.NetworkStart() != SidecarNetworkStartAsked || world.draft(running) == nil {
		t.Fatalf("refused beside a log that wasn't read: %q", running.NetworkStart())
	}

	_, landed := log.last(t)
	world.api.stateLock.Lock()
	world.api.projection = &sidecarConfigProjectionReply{Genesis: landed}
	world.api.stateLock.Unlock()
	log.stateLock.Lock()
	log.unread = false
	log.stateLock.Unlock()
	if err := world.turn(running); !errors.Is(err, ErrConfigRefused) {
		t.Fatalf("the refused base 1: %v", err)
	}
	if !running.NetworkStartRefused() || world.draft(running) == nil {
		t.Fatal("the draft of a genesis that stands was dropped")
	}
	if err := world.turn(running); err != nil {
		t.Fatal(err)
	}
	if id, ok := running.NetworkStarter(); !ok || id != running.Identity().SidecarId {
		t.Fatal("the device didn't anchor on the genesis it landed")
	}
}

// The client made for the start doesn't stay in the person's list of devices: api removes it once the app's child is
// back, after a start that went through, after a refused one, and over a restart at either end of the way back.
func TestTheStartersClientIsRemovedOnceTheChildIsBack(t *testing.T) {
	for _, test := range []struct {
		name    string
		refused bool
		// the process ends before the child comes back, or as its bind's answer is lost
		restart, lost bool
	}{
		{name: "started"},
		{name: "refused", refused: true},
		{name: "started, then a restart", restart: true},
		{name: "refused, then a restart", refused: true, restart: true},
		{name: "started, and cut on the way back", lost: true},
		{name: "refused, and cut on the way back", refused: true, lost: true},
	} {
		func() {
			world := newNetworkStartWorld(t)
			running := world.sidecar
			world.ask(running, 2)
			first := running.Identity()
			if test.refused {
				running.refuseNetworkStart(false)
			} else {
				starter := testNetworkStarter()
				starter.sidecarId = first.SidecarId
				world.serve(running, starter)
			}
			if test.restart {
				running = world.restart(running, 2)
			}
			world.api.stateLock.Lock()
			world.api.loseBindReply = test.lost
			world.api.stateLock.Unlock()
			childId := NewId()
			err := running.Enroll(t.Context(), testChildCredential(world.api.networkId, NewId(), childId))
			if test.lost {
				if !errors.Is(err, ErrSidecarBindingPending) {
					t.Fatalf("%s: a lost bind reply: %v", test.name, err)
				}
				running = world.restart(running, 3)
			} else if err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
			// the run loop is what reads the new identity from the keychain, and it may do so after Enroll returned
			awaitSidecarStatus(t, running, func(status SidecarStatus) bool { return status.Generation == 3 })
			if paired, clientId, asked := running.Paired(), running.Identity().ClientId, testNetworkStartAsked(running); !paired || clientId != childId || asked {
				t.Fatalf("%s: the child isn't back: paired %t on %s, not on %s, the start asked %t and %q", test.name, paired, clientId, childId, asked, running.NetworkStart())
			}
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			index := slices.Index(world.api.removed, first.ClientId)
			if index < 0 || slices.Contains(world.api.removed, childId) {
				t.Fatalf("%s: removed %v, want the start's client %s", test.name, world.api.removed, first.ClientId)
			}
			if _, remover, ok := sidecarJwtClient(world.api.removers[index]); !ok || remover != first.ClientId {
				t.Fatalf("%s: the start's client wasn't removed with its own token", test.name)
			}
		}()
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
