//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The withdrawals a host owes for the routes its shares filed (§17.7.1, D-BRIDGE-24): a /32 route whose share ended, or
// whose device moved or went absent, is withdrawn though the first filing fails, the host restarts or its view does not
// hold the route yet, so no device stays reachable after its person stopped sharing it, nor another that took its
// address; and a device shared again keeps the route its share holds.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Waits until done holds, asked again at each pass of the host loop, which every change of the sealed settings and
// every end of its withdrawals wakes.
func (self *discoveryTestShareHost) await(what string, done func() bool) {
	self.t.Helper()
	timeout := time.After(testScaled(time.Minute))
	for {
		_, armed := self.clock.armed.Get()
		if done() {
			return
		}
		select {
		case <-armed:
		case <-timeout:
			self.t.Fatalf("%s: not after a minute; the settings hold %+v", what, self.component.stateWithLockForTest())
		}
	}
}

// Waits until the host loop's own pass over the owed withdrawals has failed, so its next waits for the clock.
func (self *discoveryTestShareHost) awaitWithdrawFailed() {
	self.t.Helper()
	self.await("the host's own withdrawal", func() bool {
		self.component.stateLock.Lock()
		defer self.component.stateLock.Unlock()
		return self.component.withdrawFailed && !self.component.withdrawing
	})
}

// Waits until count withdrawals are owed.
func (self *discoveryTestShareHost) awaitOwed(count int) {
	self.t.Helper()
	self.await(fmt.Sprintf("%d owed", count), func() bool {
		return len(self.component.stateWithLockForTest().Withdrawals) == count
	})
}

// Waits for the next route withdrawn and fails unless it is ruleId's.
func (self *discoveryTestShareHost) awaitWithdrawn(ruleId []byte) {
	self.t.Helper()
	select {
	case id := <-self.filer.closed:
		if !bytes.Equal(id, ruleId) {
			self.t.Fatalf("withdrew %x, want %x", id, ruleId)
		}
	case <-time.After(testScaled(time.Minute)):
		self.t.Fatalf("the route %x was not withdrawn; the settings hold %+v", ruleId, self.component.stateWithLockForTest())
	}
}

// Has the phone announce phone-2 beside its first name, at the address it has, as a device does that another took its name
// from.
func (self *discoveryTestShareHost) renamePhone() {
	self.t.Helper()
	first := discoveryTestGathered("Synthetic Phone", "_remotepairing._tcp", 49152, "phone", "192.168.80.5")
	second := discoveryTestGathered("Synthetic Phone (2)", "_remotepairing._tcp", 49152, "phone-2", "192.168.80.5")
	for _, gathered := range []*BridgeDiscoveryGathered{first, second} {
		gathered.Expires = discoveryTestNow.Add(30 * 24 * time.Hour)
	}
	self.gatherer.set(first, second)
	self.awaitGathered("phone-2")
}

// Shares the phone, which files its /32 route, and answers the route's rule id.
func (self *discoveryTestShareHost) sharePhone() []byte {
	self.t.Helper()
	shared, err := self.component.Share(context.Background(), self.confirmed, "phone")
	if err != nil || shared.State != bridgeDiscoveryShareActive || len(shared.RuleId) != 32 {
		self.t.Fatalf("the phone's share: %+v, %v", shared, err)
	}
	return shared.RuleId
}

// A withdrawal that fails, the host offline or its store refusing, ends the share all the same and says that the route
// still stands; the same command tries again, the host does too at each upkeep, and once it is filed nothing is owed.
func TestBridgeDiscoveryUnshareWithdrawsItsRouteOnceItCan(t *testing.T) {
	for _, refusal := range []error{
		errors.New("no route to the server"),
		fmt.Errorf("%w: the store is full", ErrBridgeFileRefused),
	} {
		host := newDiscoveryTestShareHost(t)
		ruleId := host.sharePhone()
		host.filer.refuse(refusal)
		for range 2 {
			if _, err := host.component.Unshare(context.Background(), host.confirmed, "phone"); !errors.Is(err, refusal) {
				t.Fatalf("an unshare whose withdrawal fails with %q: %v", refusal, err)
			}
			if state := host.component.stateWithLockForTest(); state.share("phone") != nil || len(state.Withdrawals) != 1 {
				t.Fatalf("after it: %+v", state)
			}
		}
		host.awaitWithdrawFailed()
		host.filer.refuse(nil)
		host.clock.Advance(DefaultBridgeDiscoverySettings().ShareUpkeepInterval)
		host.awaitWithdrawn(ruleId)
		host.awaitOwed(0)
		if _, err := host.component.Unshare(context.Background(), host.confirmed, "phone"); !errors.Is(err, ErrBridgeDiscoveryNoDevice) {
			t.Fatalf("an unshare with nothing left: %v", err)
		}
	}
}

// A device that left its address while the host could not file: the route there is still owed after a restart, which
// files it at its start.
func TestBridgeDiscoveryOwedWithdrawalOutlivesARestart(t *testing.T) {
	host := newDiscoveryTestShareHost(t)
	ruleId := host.sharePhone()
	host.filer.refuse(errors.New("no route to the server"))
	moved := discoveryTestGathered("Synthetic Phone", "_remotepairing._tcp", 49152, "phone", "192.168.80.6")
	moved.Expires = discoveryTestNow.Add(30 * 24 * time.Hour)
	host.gatherer.set(moved)
	host.awaitWithdrawFailed()
	host.component.Close()

	sealed, err := readBridgeDiscoveryState(host.store)
	if err != nil || sealed.share("phone") == nil || sealed.share("phone").State != bridgeDiscoveryShareMoved || len(sealed.Withdrawals) != 1 {
		t.Fatalf("the sealed settings: %+v, %v", sealed, err)
	}
	restarted := newDiscoveryTestShareHostOver(t, nil, host.store)
	restarted.awaitWithdrawn(ruleId)
	restarted.awaitOwed(0)
}

// A route its host's view does not hold yet is still owed its withdrawal, filed once the route shows; one that never
// lands is let go past ShareWithdrawKeepTimeout; and one withdrawn before is done.
func TestBridgeDiscoveryWithdrawalWaitsForARouteOnItsWay(t *testing.T) {
	notHeld := fmt.Errorf("%w: %w", ErrBridgeFileRefused, errBridgeFileNotHeld)
	settings := DefaultBridgeDiscoverySettings()
	unshare := func(refusal error) (*discoveryTestShareHost, []byte, error) {
		host := newDiscoveryTestShareHost(t)
		ruleId := host.sharePhone()
		host.filer.refuse(refusal)
		_, err := host.component.Unshare(context.Background(), host.confirmed, "phone")
		return host, ruleId, err
	}

	arriving, ruleId, err := unshare(notHeld)
	if !errors.Is(err, errBridgeFileNotHeld) {
		t.Fatalf("an unshare before the route shows: %v", err)
	}
	arriving.awaitWithdrawFailed()
	arriving.clock.Advance(settings.ShareWithdrawKeepTimeout - settings.ShareUpkeepInterval)
	arriving.awaitWithdrawFailed()
	arriving.awaitOwed(1)
	arriving.filer.refuse(nil)
	arriving.clock.Advance(settings.ShareUpkeepInterval)
	arriving.awaitWithdrawn(ruleId)
	arriving.awaitOwed(0)

	lost, _, err := unshare(notHeld)
	if !errors.Is(err, errBridgeFileNotHeld) {
		t.Fatalf("an unshare of a route that never lands: %v", err)
	}
	lost.awaitWithdrawFailed()
	lost.clock.Advance(settings.ShareWithdrawKeepTimeout)
	lost.awaitOwed(0)

	for _, done := range []error{errBridgeFileWithdrawn, errBridgeFileNotOwn} {
		host, _, err := unshare(fmt.Errorf("%w: %w", ErrBridgeFileRefused, done))
		if err != nil {
			t.Fatalf("an unshare that finds %q: %v", done, err)
		}
		host.awaitOwed(0)
	}
}

// A device shared again while its former route is on its way takes the route the filing answers, which no withdrawal
// then ends; one whose former route could not be withdrawn is not shared until it is, and files nothing meanwhile.
func TestBridgeDiscoveryShareAgainKeepsItsRoute(t *testing.T) {
	settings := DefaultBridgeDiscoverySettings()
	host := newDiscoveryTestShareHost(t)
	host.filer.ruleId = bytes.Repeat([]byte{0x7A}, 32)
	ruleId := host.sharePhone()
	host.filer.refuse(fmt.Errorf("%w: %w", ErrBridgeFileRefused, errBridgeFileNotHeld))
	if _, err := host.component.Unshare(context.Background(), host.confirmed, "phone"); !errors.Is(err, errBridgeFileNotHeld) {
		t.Fatalf("the unshare: %v", err)
	}
	host.awaitWithdrawFailed()
	if again := host.sharePhone(); !bytes.Equal(again, ruleId) {
		t.Fatalf("shared again under %x, want %x", again, ruleId)
	}
	host.awaitOwed(0)
	host.filer.refuse(nil)
	host.clock.Advance(settings.ShareUpkeepInterval)
	host.clock.awaitWaitAt(t, host.clock.Now().Add(settings.ShareUpkeepInterval))
	if share := host.component.stateWithLockForTest().share("phone"); share == nil || share.State != bridgeDiscoveryShareActive || len(host.filer.closed) != 0 {
		t.Fatalf("the share after an upkeep: %+v, %d routes withdrawn", share, len(host.filer.closed))
	}

	offline := newDiscoveryTestShareHost(t)
	first := offline.sharePhone()
	refusal := errors.New("no route to the server")
	offline.filer.refuse(refusal)
	if _, err := offline.component.Unshare(context.Background(), offline.confirmed, "phone"); !errors.Is(err, refusal) {
		t.Fatalf("the unshare: %v", err)
	}
	if _, err := offline.component.Share(context.Background(), offline.confirmed, "phone"); !errors.Is(err, refusal) || offline.filer.exposeCount() != 1 {
		t.Fatalf("a share over a route still owed its withdrawal: %v, %d filings", err, offline.filer.exposeCount())
	}
	offline.filer.refuse(nil)
	second := offline.sharePhone()
	offline.awaitWithdrawn(first)
	if bytes.Equal(first, second) || offline.filer.exposeCount() != 2 {
		t.Fatalf("shared again under %x after %x, %d filings", second, first, offline.filer.exposeCount())
	}
	offline.awaitOwed(0)
}

// A store whose files do not save while failing is set.
type discoveryTestFailingStore struct {
	SidecarStore
	failing atomic.Bool
}

var errDiscoveryTestStoreFull = errors.New("no space left on the disk")

// Refuses to begin a file while the store fails.
func (self *discoveryTestFailingStore) Create(name string) (SidecarStoreWriter, error) {
	if self.failing.Load() {
		return nil, errDiscoveryTestStoreFull
	}
	return self.SidecarStore.Create(name)
}

// A share whose settings do not save is no share, and the route it had filed is withdrawn at once: nothing on this host
// would name it any more, and the device would stay reachable. Where that fails too the person is told which route stands.
func TestBridgeDiscoveryShareThatDoesNotSaveLeavesNoRoute(t *testing.T) {
	store := &discoveryTestFailingStore{SidecarStore: newDiscoveryTestStore()}
	host := newDiscoveryTestShareHostOver(t, nil, store)
	store.failing.Store(true)
	route := func(count byte) []byte { return append([]byte{count}, make([]byte, 31)...) }

	// a caller that left by then leaves no route either
	ctx, cancel := context.WithCancel(context.Background())
	host.filer.exposed = cancel
	if _, err := host.component.Share(ctx, host.confirmed, "phone"); !errors.Is(err, errDiscoveryTestStoreFull) {
		t.Fatalf("the share: %v", err)
	}
	host.awaitWithdrawn(route(1))
	if state := host.component.stateWithLockForTest(); state.share("phone") != nil || len(state.Withdrawals) != 0 {
		t.Fatalf("after it: %+v", state)
	}

	offline := errors.New("no route to the server")
	host.filer.refuse(offline)
	_, err := host.component.Share(context.Background(), host.confirmed, "phone")
	if !errors.Is(err, errDiscoveryTestStoreFull) || !errors.Is(err, offline) || !strings.Contains(err.Error(), "ur bridge close "+hex.EncodeToString(route(2))) {
		t.Fatalf("the share whose route stays: %v", err)
	}

	// the host tries again by itself, so far for nothing
	host.awaitWithdrawFailed()
	if state := host.component.stateWithLockForTest(); state.share("phone") != nil || len(state.Withdrawals) != 1 {
		t.Fatalf("while its route stays: %+v", state)
	}

	host.filer.refuse(nil)
	store.failing.Store(false)
	if ruleId := host.sharePhone(); !bytes.Equal(ruleId, route(3)) {
		t.Fatalf("the share once the settings save: %x", ruleId)
	}
	host.awaitWithdrawn(route(2))
	host.awaitOwed(0)
	if share := host.component.stateWithLockForTest().share("phone"); share == nil || share.RuleId != hex.EncodeToString(route(3)) || len(host.filer.closed) != 0 {
		t.Fatalf("the share that stands: %+v, %d more routes withdrawn", share, len(host.filer.closed))
	}
}

// A route is not in this host's view the moment it is filed, so a share that does not save can seldom withdraw its own at
// once: the host owes it, keeps it owed with whatever setting saves next, and withdraws it once the view shows it.
func TestBridgeDiscoveryShareThatDoesNotSaveOwesARouteOnItsWay(t *testing.T) {
	store := &discoveryTestFailingStore{SidecarStore: newDiscoveryTestStore()}
	host := newDiscoveryTestShareHostOver(t, nil, store)
	store.failing.Store(true)
	host.filer.refuse(fmt.Errorf("%w: %w", ErrBridgeFileRefused, errBridgeFileNotHeld))
	ruleId := append([]byte{1}, make([]byte, 31)...)
	_, err := host.component.Share(context.Background(), host.confirmed, "phone")
	if !errors.Is(err, errDiscoveryTestStoreFull) || !errors.Is(err, errBridgeFileNotHeld) || !strings.Contains(err.Error(), "ur bridge close "+hex.EncodeToString(ruleId)) {
		t.Fatalf("the share: %v", err)
	}
	host.awaitWithdrawFailed()

	store.failing.Store(false)
	if err := host.component.commitState(func(state *bridgeDiscoveryState) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if sealed, err := readBridgeDiscoveryState(store); err != nil || sealed.share("phone") != nil || len(sealed.Withdrawals) != 1 || sealed.Withdrawals[0].RuleId != hex.EncodeToString(ruleId) {
		t.Fatalf("the sealed settings: %+v, %v", sealed, err)
	}
	host.filer.refuse(nil)
	host.clock.Advance(DefaultBridgeDiscoverySettings().ShareUpkeepInterval)
	host.awaitWithdrawn(ruleId)
	host.awaitOwed(0)
}

// A device announces a second name at the address it is shared at, and its share under that name does not save: the route
// is the first share's too, which goes on serving it.
func TestBridgeDiscoveryShareThatDoesNotSaveLeavesAnothersRoute(t *testing.T) {
	store := &discoveryTestFailingStore{SidecarStore: newDiscoveryTestStore()}
	host := newDiscoveryTestShareHostOver(t, nil, store)
	host.filer.ruleId = bytes.Repeat([]byte{0x7A}, 32)
	ruleId := host.sharePhone()
	host.renamePhone()
	store.failing.Store(true)
	if _, err := host.component.Share(context.Background(), host.confirmed, "phone-2"); !errors.Is(err, errDiscoveryTestStoreFull) {
		t.Fatalf("the share under the second name: %v", err)
	}
	state := host.component.stateWithLockForTest()
	if share := state.share("phone"); share == nil || share.RuleId != hex.EncodeToString(ruleId) || state.share("phone-2") != nil ||
		len(state.Withdrawals) != 0 || len(host.filer.closed) != 0 {
		t.Fatalf("the first share: %+v, %d routes withdrawn", state, len(host.filer.closed))
	}
}

// A device shared again at another address, before the host judged its move, takes a route there, and the route at the
// address it left is withdrawn.
func TestBridgeDiscoveryShareAtANewAddressWithdrawsTheOldRoute(t *testing.T) {
	host := newDiscoveryTestShareHost(t)
	first := host.sharePhone()
	func() {
		host.component.stateLock.Lock()
		defer host.component.stateLock.Unlock()
		// the host loop judges a move only while the gatherer looks
		host.component.gatherRunning = false
	}()
	moved := discoveryTestGathered("Synthetic Phone", "_remotepairing._tcp", 49152, "phone", "192.168.80.6")
	moved.Expires = discoveryTestNow.Add(30 * 24 * time.Hour)
	host.gatherer.set(moved)
	second := host.sharePhone()
	host.awaitWithdrawn(first)
	host.awaitOwed(0)
	share := host.component.stateWithLockForTest().share("phone")
	if share == nil || share.State != bridgeDiscoveryShareActive || share.Address != "192.168.80.6" || bytes.Equal(first, second) {
		t.Fatalf("the share at the new address: %+v, route %x after %x", share, second, first)
	}
}

// A device shared under two names it announced at one address is served by one route, the gate answering the second
// share's filing with the first's rule: that route stands until the last of the two ends.
func TestBridgeDiscoveryRouteOfTwoNamesStandsUntilBothEnd(t *testing.T) {
	host := newDiscoveryTestShareHost(t)
	host.filer.ruleId = bytes.Repeat([]byte{0x7A}, 32)
	ruleId := host.sharePhone()
	host.renamePhone()
	second, err := host.component.Share(context.Background(), host.confirmed, "phone-2")
	if err != nil || second.State != bridgeDiscoveryShareActive || !bytes.Equal(second.RuleId, ruleId) {
		t.Fatalf("the share under the second name: %+v, %v", second, err)
	}
	if _, err := host.component.Unshare(context.Background(), host.confirmed, "phone"); err != nil {
		t.Fatal(err)
	}
	state := host.component.stateWithLockForTest()
	if share := state.share("phone-2"); share == nil || share.RuleId != hex.EncodeToString(ruleId) || state.share("phone") != nil ||
		len(state.Withdrawals) != 0 || len(host.filer.closed) != 0 {
		t.Fatalf("once the first name is unshared: %+v, %d routes withdrawn", state, len(host.filer.closed))
	}
	if _, err := host.component.Unshare(context.Background(), host.confirmed, "phone-2"); err != nil {
		t.Fatal(err)
	}
	host.awaitWithdrawn(ruleId)
	host.awaitOwed(0)
}
