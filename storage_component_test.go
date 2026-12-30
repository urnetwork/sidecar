//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// The storage component (storage_component.go): it opens the island this device holds at Unlock, with no client
// generation and no api, from the last mode storage.state kept; it closes the store at a lock, so the store opens again
// (its lock released, its files synced); the network store is held only by a daemon host, which then holds the
// instance off auto-lock, and an app host refuses it; Pro and Team open nothing; restricted sessions follow the mode.
// The run loop (sidecar_core.go) calls a store component's Opened at each Open transition before that open's first
// generation, and its Locked once the generation has ended. On this system's disk under the test's temporary
// directory. Synthetic values only.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// A store component the run loop drives, which records each Opened with the clients the platform had opened by then,
// and each Locked with whether the newest generation it was attached to had ended by then.
type testStoreComponent struct {
	*testComponent
	platform *testSidecarPlatform
	called   *MonitorValue[int]

	callLock sync.Mutex
	calls    []string
}

func (self *testStoreComponent) record(call string) {
	self.callLock.Lock()
	self.calls = append(self.calls, call)
	self.callLock.Unlock()
	self.called.Update(func(count int) int { return count + 1 })
}

func (self *testStoreComponent) Opened(env *SidecarStoreEnv) {
	self.record(fmt.Sprintf("opened %s with %d clients", env.NetworkId, len(self.platform.openedClients())))
}

func (self *testStoreComponent) Locked() {
	self.testComponent.stateLock.Lock()
	ended := 0 < len(self.envs) && self.envs[len(self.envs)-1].Ctx.Err() != nil
	self.testComponent.stateLock.Unlock()
	self.record(fmt.Sprintf("locked, the generation ended %t", ended))
}

// Waits until count calls were made, and answers them all.
func (self *testStoreComponent) awaitCalls(t *testing.T, count int) []string {
	t.Helper()
	deadline := time.After(sidecarTestTimeout)
	for {
		called, changed := self.called.Get()
		if count <= called {
			self.callLock.Lock()
			defer self.callLock.Unlock()
			return slices.Clone(self.calls)
		}
		select {
		case <-changed:
		case <-deadline:
			t.Fatalf("%d store calls, want %d", called, count)
		}
	}
}

// The run loop opens a store component at Unlock before the generation's first client, once per Open transition
// however often the loop reconciles meanwhile, and locks it after the generation ended; Unlock opens it again before
// the next client.
func TestStorageStoreComponentServesBeforeTheFirstGeneration(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestSidecarPlatform()
	store := &testStoreComponent{testComponent: newTestComponent("store"), platform: platform, called: NewMonitorValue(0)}
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(platform), store)

	opened := fmt.Sprintf("opened %s with 0 clients", enrollment.networkId)
	if calls := store.awaitCalls(t, 1); calls[0] != opened {
		t.Fatalf("at the first Open: %q, want %q", calls, opened)
	}
	platform.connected.Set(true)
	awaitSidecarStatus(t, sidecar, atStatus(SidecarStateOnline, 1))
	store.awaitAttached(t, 1)

	instance.Lock()
	awaitSidecarStatus(t, sidecar, atStatus(SidecarStateLocked, 1))
	if calls := store.awaitCalls(t, 2); !slices.Equal(calls, []string{opened, "locked, the generation ended true"}) {
		t.Fatalf("at the lock: %q", calls)
	}

	if err := sidecar.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	reopened := fmt.Sprintf("opened %s with 1 clients", enrollment.networkId)
	if calls := store.awaitCalls(t, 3); calls[2] != reopened {
		t.Fatalf("at the next Open: %q, want %q", calls, reopened)
	}
	awaitSidecarStatus(t, sidecar, atStatus(SidecarStateOnline, 1))
	platform.awaitOpened(t, 2)
	if calls := store.awaitCalls(t, 3); len(calls) != 3 {
		t.Fatalf("calls past the next Open: %q", calls)
	}
}

// A storage component over sidecar on a fresh disk, as a daemon host or an app host.
func newTestStorageComponent(t *testing.T, sidecar *Sidecar, appHost bool) *storageComponent {
	t.Helper()
	disk, err := NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	component := &storageComponent{
		sidecar: sidecar,
		engines: func(host *ServiceHost) (HttpEngine, HttpEngine, error) {
			return hostHttpEngine{}, hostHttpEngine{}, nil
		},
		fs:      disk,
		appHost: appHost,
	}
	t.Cleanup(component.Close)
	return component
}

// The Sidecar's clock check reaches the pairing window through its storage component, so a device that slept past the
// window's end stops listing its island as it wakes.
func TestStorageComponentChecksThePairingWindowsClock(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	device := newTestStorageSidecar(t, instance, thisId)
	device.setIdentity(nil, &SidecarIdentity{SidecarId: thisId, NetworkId: testNetworkId})
	at := time.Now()
	clock := newIslandPairTestClock()
	clock.set(at)
	device.clock = clock
	device.setStorageLimits(&QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 0}})
	component := newTestStorageComponent(t, device, false)
	listens := make(chan bool, 16)
	device.islandPairings().deps.listen = func(_ context.Context, wanted bool) error {
		listens <- wanted
		return nil
	}
	until, err := device.OpenIslandPairing(SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	listed := false
	for 0 < len(listens) {
		listed = <-listens
	}
	if !listed {
		t.Fatal("an open window did not list the island")
	}
	leg := &sidecarConnectLeg{}
	if err := leg.addComponent(component); err != nil {
		t.Fatal(err)
	}
	clock.set(testClockSlept(t, at, time.Second, until.Sub(at)))
	(&Sidecar{leg: leg}).CheckClock()
	select {
	case listed = <-listens:
	case <-time.After(sidecarTestTimeout):
		t.Fatal("the check did not reach the pairing window")
	}
	if listed {
		t.Fatal("an island whose window the device slept past is listed again")
	}
}

// Opened at Unlock, before any generation, the island opens from the last mode kept; Locked closes it, and it opens
// again at the next Open.
func TestStorageComponentOpensTheIslandAtUnlock(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
		record.CapSet, record.CapByteCount = true, 1024*1024
	}); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, false)
	if sidecar.runningGeneration() != nil {
		t.Fatal("a generation runs")
	}
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	service := component.Service()
	if service == nil {
		t.Fatal("the island did not open at Unlock")
	}
	if sidecar.runningGeneration() != nil {
		t.Fatal("opening the store started a generation")
	}
	state := sidecar.StorageStatus()
	if state.Mode != "island" || !state.HolderThis || state.CapBytes != 1024*1024 || !state.HolderReachable || state.DiskBytes <= 0 {
		t.Fatalf("state %+v", state)
	}
	// an island takes no hold: its device locks as before
	if count := instance.holdCount.Load(); count != 0 {
		t.Errorf("an island holds the instance: %d", count)
	}
	// a store still open here is not the holder's once another device holds the one in use
	nasId := NewId()
	setTestStorageMode(t, sidecar, StorageModeNetwork, nasId)
	if given := sidecar.StorageStatus(); component.Service() != service || given.HolderThis || given.CapBytes != 0 || given.DiskBytes != 0 || given.HolderReachable {
		t.Errorf("the nas's store, never dialed, reads as %+v", given)
	}
	setTestStorageMode(t, sidecar, StorageModeIsland, thisId)

	component.Locked()
	if component.Service() != nil {
		t.Fatal("the store stayed open past the lock")
	}
	if state := sidecar.StorageStatus(); state.StoreBytes != 0 || state.HolderReachable {
		t.Errorf("the closed service still reports: %+v", state)
	}
	// closed, synced and unlocked: the next Open opens the same directory again
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	if reopened := component.Service(); reopened == nil || reopened == service || reopened.Directory() != service.Directory() {
		t.Fatal("the store did not open again")
	}
	component.Close()
	if component.Service() != nil {
		t.Fatal("Close left the store open")
	}
}

// The component's own ask of the limits fails, its answer lost on the way, and another part of the Sidecar asks and learns
// that this device holds an island: the follower's first use once that ask ended, or a join while it was still under way.
// The island opens on that answer, with no time passing, and its listeners hear a store they reach, which is what the
// follower waits for (START-1).
func TestStorageComponentOpensTheIslandOnAnothersAnswer(t *testing.T) {
	for _, during := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			instance, _, _ := enrolledInstance(t)
			thisId := NewId()
			sidecar := newTestStorageSidecar(t, instance, thisId)
			sidecar.setIdentity(nil, &SidecarIdentity{NetworkId: testNetworkId, SidecarId: thisId})
			var asks atomic.Int32
			lost := make(chan struct{})
			api := newTestSidecarApi(t, &scriptedApiTransport{answer: func(request *http.Request, _ []byte) (*http.Response, error) {
				if asks.Add(1) == 1 {
					<-lost
					return nil, io.EOF
				}
				return syntheticResponse(request, http.StatusOK, `{"tier": "free", "limits": {}}`, nil), nil
			}})
			sidecar.sidecarApi = api
			sidecar.expectStorageLimits()
			component := newTestStorageComponent(t, sidecar, true)
			leg := &sidecarConnectLeg{sidecar: sidecar}
			if err := leg.addComponent(component); err != nil {
				t.Fatal(err)
			}
			sidecar.leg = leg
			component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
			reached := 0
			defer sidecar.AddStoreListener(func(handle *StorageStoreHandle) {
				if handle.Err() == nil && handle.Ref().Mode == StorageModeIsland {
					reached += 1
				}
			})()
			ctx, cancel := context.WithCancel(t.Context())
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				sidecar.runStorageLimits(ctx, api, component.limitsAnswered)
			}()
			defer func() {
				cancel()
				<-ended
			}()
			synctest.Wait()
			if component.Service() != nil {
				t.Fatal("a store opened before any answer said the mode")
			}
			if during {
				if err := sidecar.refreshStorageLimits(t.Context(), api); err != nil {
					t.Fatal(err)
				}
				close(lost)
			} else {
				close(lost)
				if err := sidecar.learnStorageMode(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			synctest.Wait()
			if mode := sidecar.StorageMode(); mode != StorageModeIsland || asks.Load() != 2 {
				t.Fatalf("the mode is %s after %d asks", mode, asks.Load())
			}
			if component.Service() == nil {
				t.Fatalf("the island stayed closed on another's answer, during the component's ask %t", during)
			}
			if reached == 0 {
				t.Fatal("no listener heard that the island is served")
			}
		})
	}
}

// A person's storage moves to our servers, and its log goes first (DESIGN 20.5, 11.12). The device asks for the limits as the
// store at home says that the log went, and shows the storage as hosted on their answer, with no start and no wait for the
// next interval. An answer that is a few seconds behind the log is asked for again soon. The store here stays open for what
// still moves.
func TestStorageReadsHostedAsTheLogGoesToOurServers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		instance, _, _ := enrolledInstance(t)
		thisId := NewId()
		sidecar := newTestStorageSidecar(t, instance, thisId)
		sidecar.setIdentity(nil, &SidecarIdentity{NetworkId: testNetworkId, SidecarId: thisId})
		var asks atomic.Int32
		api := newTestSidecarApi(t, &scriptedApiTransport{answer: func(request *http.Request, _ []byte) (*http.Response, error) {
			return syntheticResponse(request, http.StatusOK, fmt.Sprintf(`{"tier": "pro", "limits": {}, "storage_hosted": %t}`, 2 < asks.Add(1)), nil), nil
		}})
		sidecar.sidecarApi = api
		sidecar.expectStorageLimits()
		component := newTestStorageComponent(t, sidecar, false)
		leg := &sidecarConnectLeg{sidecar: sidecar}
		if err := leg.addComponent(component); err != nil {
			t.Fatal(err)
		}
		sidecar.leg = leg
		component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
		ctx, cancel := context.WithCancel(t.Context())
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			sidecar.runStorageLimits(ctx, api, component.limitsAnswered)
		}()
		defer func() {
			cancel()
			<-ended
		}()
		requireMode := func(when string, mode StorageMode, askCount int32) {
			t.Helper()
			synctest.Wait()
			if have := sidecar.StorageMode(); have != mode || asks.Load() != askCount || component.Service() == nil {
				t.Fatalf("%s the storage reads %s after %d questions, open here: %t", when, have, asks.Load(), component.Service() != nil)
			}
		}
		requireMode("before the move", StorageModeIsland, 1)
		moved := &StorageLogMovedError{Err: &SidecarApiError{Status: http.StatusConflict, Code: storageLogMovedCode}}
		for range 2 {
			if !sidecar.hostedRepos().heard(moved) {
				t.Fatal("the store at home wasn't heard")
			}
		}
		requireMode("on an answer from before the log went", StorageModeIsland, 2)
		time.Sleep(sidecar.settings.Storage.Device.LimitsFollowInterval)
		requireMode("on the next answer", StorageModeHosted, 3)
		time.Sleep(sidecar.settings.Storage.Device.LimitsRefreshInterval - time.Second)
		requireMode("within the usual interval", StorageModeHosted, 3)
	})
}

// A client of the store in use hears it again once the service on this device opened: the mode is known a while before
// that, and until then the handle can't be reached. After a lock the service is another one, which it hears as well, and
// it hears nothing more of an answer that changes nothing.
func TestStorageComponentTellsTheClientsOnceItsStoreIsOpen(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if ref := sidecar.RefreshCurrentStore(); !storageRefHosted(ref) {
		t.Fatalf("before any answer the clients use %+v", ref)
	}
	heard := []*StorageStoreHandle{}
	defer sidecar.AddStoreListener(func(handle *StorageStoreHandle) { heard = append(heard, handle) })()
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
	}); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, true)
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
	sidecar.RefreshCurrentStore()
	if len(heard) != 1 || !errors.Is(heard[0].Err(), ErrStorageStoreUnreachable) {
		t.Fatalf("before the store opened: %d handles", len(heard))
	}
	transports := []*storageOwnTransport{}
	for opening := range 2 {
		component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
		if len(heard) != 2+opening || heard[1+opening].Err() != nil {
			t.Fatalf("opening %d: %d handles, %v", opening, len(heard), heard[len(heard)-1].Err())
		}
		transport, ok := heard[1+opening].Gkm().Transport.(*storageOwnTransport)
		if !ok || transport.service != component.Service() || !heard[1+opening].Evs().PeerAuthenticated {
			t.Fatalf("opening %d: the clients heard another store than the one that opened", opening)
		}
		transports = append(transports, transport)
		component.limitsAnswered()
		if len(heard) != 2+opening {
			t.Fatalf("opening %d: an answer that changes nothing was told", opening)
		}
		component.Locked()
	}
	if transports[0].service == transports[1].service {
		t.Fatal("the clients kept the service that closed")
	}
}

// An app host that reports no foreground policy, as a page, runs its store's jobs from the open on.
func TestStorageComponentRunsTheJobsOfAnAppWithNoForegroundPolicy(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
	}); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, true)
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	service := component.Service()
	if service == nil {
		t.Fatal("the island did not open")
	}
	ran := make(chan struct{})
	service.tasks.Register("storage_component_test.job", func(ctx context.Context, args []byte) error {
		close(ran)
		return nil
	})
	if err := service.tasks.Schedule(t.Context(), &TaskRequest{Name: "storage_component_test.job", OnceKey: "job"}); err != nil {
		t.Fatal(err)
	}
	testAwait(t, ran, "the store's job")
}

// The store a component opens deletes for real from its first start: replaced versionless content and dropped history.
func TestStorageComponentOpensAStoreThatDeletes(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
	}); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, false)
	defer component.Close()
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	service := component.Service()
	if service == nil {
		t.Fatal("the island did not open")
	}
	if modes := service.Host().Gates.Format2(); modes.Purge() != Format2On || modes.Drop() != Format2On {
		t.Errorf("an island's purge is %s and its drops %s", modes.Purge(), modes.Drop())
	}
}

// The limits that name an app's island come before the island opens, so its store listeners hear first of a store they
// cannot reach. Once it opens they hear of it again, served: a client built before the limits leaves hosted's endpoints,
// and the app's first use makes its group in its own store. The run loop wakes too, which attaches the components that
// found no store to use.
func TestStorageComponentTellsTheListenersItsStoreOpened(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	component := newTestStorageComponent(t, sidecar, true)
	leg := &sidecarConnectLeg{sidecar: sidecar}
	if err := leg.addComponent(component); err != nil {
		t.Fatal(err)
	}
	sidecar.leg = leg
	served := []bool{}
	remove := sidecar.AddStoreListener(func(handle *StorageStoreHandle) {
		served = append(served, handle.Err() == nil && handle.Ref().Mode == StorageModeIsland && handle.Gkm().PeerAuthenticated)
	})
	defer remove()
	if ref := sidecar.RefreshCurrentStore(); ref.Mode != StorageModeHosted {
		t.Fatalf("with no answer from api: %+v", ref)
	}
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	sidecar.RefreshCurrentStore()
	if !slices.Equal(served, []bool{false}) {
		t.Fatalf("the listeners heard %v before the island opened", served)
	}
	wakes := sidecar.wakes.Value()
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	if component.Service() == nil {
		t.Fatal("the island did not open")
	}
	if !slices.Equal(served, []bool{false, true}) {
		t.Fatalf("the listeners heard %v once the island opened", served)
	}
	if sidecar.wakes.Value() == wakes {
		t.Fatal("the run loop slept through the island's opening")
	}
}

// A paired island is listed for its peers again as soon as its log stands after a start. Its store opens before that,
// with no pairing read yet, and the next limits answer is a refresh interval away, in which a peer that unpaired this
// device could not tell it (HOME-9).
func TestStorageComponentListsAPairedIslandOnceItsLogStands(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, NewId())
	component := newTestStorageComponent(t, sidecar, true)
	leg := &sidecarConnectLeg{sidecar: sidecar}
	if err := leg.addComponent(component); err != nil {
		t.Fatal(err)
	}
	sidecar.leg = leg
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	peers := make(chan []PairedPeer, 1)
	peers <- nil
	listed := make(chan bool, 16)
	func() {
		sidecar.storage.pairingLock.Lock()
		defer sidecar.storage.pairingLock.Unlock()
		sidecar.storage.pairing = newIslandPairingEngine(islandPairingDeps{
			clock:       sidecar.clock,
			settings:    func() *SidecarStoragePairingSettings { return sidecar.storageSettings().Pairing },
			networkId:   testNetworkId,
			journalLock: &sidecar.storage.pairingJournal,
			allowed:     func() error { return nil },
			admitted: func() []PairedPeer {
				admitted := <-peers
				peers <- admitted
				return admitted
			},
			listen: func(ctx context.Context, wanted bool) error {
				listed <- wanted
				return nil
			},
		})
	}()

	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	defer component.Close()
	if component.Service() == nil {
		t.Fatal("the island did not open")
	}
	if <-listed {
		t.Fatal("an island whose log is not read yet is listed for a peer")
	}
	<-peers
	peers <- []PairedPeer{{SidecarId: NewId()}}
	storageJoinFollowerStanding(sidecar)
	select {
	case wanted := <-listed:
		if !wanted {
			t.Fatal("a paired island whose log stands is not listed for its peer")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("nothing lists a paired island once its log stands")
	}
}

// The network store: a daemon host holding it holds the instance; an app host refuses it; another holder's network
// and Pro open nothing.
func TestStorageComponentHoldsTheNetworkStoreOnlyOnADaemon(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId, otherId := NewId(), NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &thisId, "desk", true })

	app := newTestStorageComponent(t, sidecar, true)
	if _, _, err := app.holds(); !errors.Is(err, errStorageAppHostNetworkStore) {
		t.Fatalf("an app host's network store: %v", err)
	}
	if err := app.openStore(testNetworkId, true); !errors.Is(err, errStorageAppHostNetworkStore) {
		t.Fatalf("an app host opened the network store: %v", err)
	}
	app.Opened(&SidecarStoreEnv{NetworkId: testNetworkId})
	if app.Service() != nil {
		t.Fatal("an app host holds the network store")
	}

	daemon := newTestStorageComponent(t, sidecar, false)
	daemon.Opened(&SidecarStoreEnv{NetworkId: testNetworkId})
	if daemon.Service() == nil {
		t.Fatal("the store indexer's daemon did not open the network store")
	}
	if count := instance.holdCount.Load(); count != 1 {
		t.Fatalf("the network store's holder holds the instance %d times", count)
	}
	daemon.Locked()
	if count := instance.holdCount.Load(); count != 0 {
		t.Fatalf("the hold outlived the store: %d", count)
	}

	// its log names another device: it holds the store until that one takes it over
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &otherId, "indexer", true })
	daemon.Opened(&SidecarStoreEnv{NetworkId: testNetworkId})
	if daemon.Service() == nil {
		t.Fatal("the store's holder closed it before its move")
	}
	daemon.Locked()
	// another device holds the network store: nothing opens here
	otherInstance, _, _ := enrolledInstance(t)
	other := newTestStorageSidecar(t, otherInstance, thisId)
	other.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	other.setStorageHolderSource(func() (*Id, string, bool) { return &otherId, "indexer", true })
	otherDaemon := newTestStorageComponent(t, other, false)
	otherDaemon.Opened(&SidecarStoreEnv{NetworkId: testNetworkId})
	if otherDaemon.Service() != nil {
		t.Fatal("a device that does not hold the network store opened it")
	}
	// a network hosted from its start: nothing opens
	hostedInstance, _, _ := enrolledInstance(t)
	hosted := newTestStorageSidecar(t, hostedInstance, thisId)
	hosted.setStorageLimits(&QuotaLimits{Tier: "pro"})
	hosted.RefreshCurrentStore()
	hostedDaemon := newTestStorageComponent(t, hosted, false)
	hostedDaemon.Opened(&SidecarStoreEnv{NetworkId: testNetworkId})
	if hostedDaemon.Service() != nil {
		t.Fatal("a network hosted from its start opened a store")
	}
}

// An upgrade names the hosted store at once, but the store this device holds serves its clients until its move completes
// (D-EVS-80), over a restart too.
func TestStorageComponentKeepsItsStoreFromAnUpgradeUntilItsMove(t *testing.T) {
	for _, mode := range []StorageMode{StorageModeIsland, StorageModeNetwork} {
		func() {
			instance, _, _ := enrolledInstance(t)
			thisId := NewId()
			sidecar := newTestStorageSidecar(t, instance, thisId)
			sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
			if mode == StorageModeNetwork {
				sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &thisId, "nas", true })
			}
			component := newTestStorageComponent(t, sidecar, false)
			sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
			component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
			service := component.Service()
			if service == nil {
				t.Fatalf("%s: the store did not open", mode)
			}

			sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
			component.reconcile()
			if component.Service() != service {
				t.Fatalf("%s: the upgrade closed the store its clients use", mode)
			}
			current, inUse := sidecar.StorageStoreRefs()
			if !storageCurrentTestIs(current, StorageModeHosted, nil) || !storageCurrentTestIs(inUse, mode, &thisId) {
				t.Fatalf("%s: after the upgrade: Current %+v, InUse %+v", mode, current, inUse)
			}
			if err := sidecar.CurrentStore().Err(); err != nil {
				t.Fatalf("%s: the clients' store after the upgrade: %v", mode, err)
			}

			component.Close()
			restarted := newTestStorageSidecar(t, instance, thisId)
			again := newTestStorageComponent(t, restarted, false)
			restarted.leg = &sidecarConnectLeg{sidecar: restarted, components: []SidecarComponent{again}}
			// the limits answered first: the pass they woke found no store to listen for
			wake := restarted.storageJoin().wake
			select {
			case <-wake:
			default:
			}
			again.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: restarted.log})
			if again.Service() == nil {
				t.Fatalf("%s: the store did not open again after a restart", mode)
			}
			select {
			case <-wake:
			default:
				t.Fatalf("%s: nothing listens for the other devices of a store that opened after the limits' answer", mode)
			}
			if inUse := restarted.CompleteStoreMove(); !storageCurrentTestIs(inUse, StorageModeHosted, nil) {
				t.Fatalf("%s: after the move: InUse %+v", mode, inUse)
			}
			again.reconcile()
			if again.Service() != nil {
				t.Fatalf("%s: the store stayed open after its move", mode)
			}
		}()
	}
}

// A move another device drives ends on the store it came through: its last step closes that store, whose close waits for
// the route's jobs, and it does not wait for itself.
func TestStorageComponentClosesTheStoreAMoveWasDrivenThrough(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &thisId, "nas", true })
	component := newTestStorageComponent(t, sidecar, false)
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	if component.Service() == nil {
		t.Fatal("the store did not open")
	}
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	route := newStorageMigrateDriverRoute(sidecar)
	component.stateLock.Lock()
	mounted := component.closeDriver
	component.closeDriver = route.close
	component.stateLock.Unlock()
	mounted()

	// another job of the route is waited for
	stopped := make(chan struct{})
	route.job(&StorageMigrateDriverRequest{}, func(ctx context.Context) {
		<-ctx.Done()
		close(stopped)
	})
	switched := make(chan error, 1)
	route.job(&StorageMigrateDriverRequest{}, func(ctx context.Context) {
		switched <- sidecar.switchWholeStore(ctx, StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: bytes.Repeat([]byte{0x28}, 32)})
	})
	select {
	case err := <-switched:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the move waits for the store's close, and the close for the move")
	}
	select {
	case <-stopped:
	default:
		t.Error("the store closed under a job that had not stopped")
	}
	if _, inUse := sidecar.StorageStoreRefs(); component.Service() != nil || !storageCurrentTestIs(inUse, StorageModeHosted, nil) {
		t.Errorf("after the move the store is open or in use: %+v", inUse)
	}
}

// The network store's holder starts again, and api's limits come before the join's first pass and before the holder's
// config is read: the device stays the network store's holder, and the store its clients use stays open.
func TestStorageComponentKeepsTheNetworkStoreOverItsFirstLimitsAnswer(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	first := newTestStorageSidecar(t, instance, thisId)
	// the last limits answer finds an island, and only then does the network's log designate the device
	first.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	first.setStorageHolderSource(func() (*Id, string, bool) { return &thisId, "nas", true })
	component := newTestStorageComponent(t, first, false)
	first.leg = &sidecarConnectLeg{sidecar: first, components: []SidecarComponent{component}}
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: first.log})
	if component.Service() == nil {
		t.Fatal("the network store did not open")
	}
	component.Close()

	localPro := &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 0}}
	for _, limits := range []*QuotaLimits{{Tier: storageTierCommunity}, localPro} {
		func() {
			restarted := newTestStorageSidecar(t, instance, thisId)
			again := newTestStorageComponent(t, restarted, false)
			defer again.Close()
			restarted.leg = &sidecarConnectLeg{sidecar: restarted, components: []SidecarComponent{again}}
			again.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: restarted.log})
			service := again.Service()
			if service == nil {
				t.Fatalf("%s: the network store did not open after a restart", limits.Tier)
			}
			if mode, holderId, _ := restarted.storageModeAndHolder(); mode != StorageModeNetwork || holderId == nil || *holderId != thisId {
				t.Errorf("%s: before the limits the mode is %s, held by %v", limits.Tier, mode, holderId)
			}
			restarted.setStorageLimits(limits)
			again.reconcile()
			if again.Service() != service {
				t.Errorf("%s: the first limits answer closed the store its clients use", limits.Tier)
			}
			if inUse := restarted.RefreshCurrentStore(); !storageCurrentTestIs(inUse, StorageModeNetwork, &thisId) {
				t.Errorf("%s: after the first limits answer InUse is %+v", limits.Tier, inUse)
			}
		}()
	}

	// the limits come before anything read the store in use
	early := newTestStorageSidecar(t, instance, thisId)
	early.installStorageJoinHolder()
	early.setStorageLimits(localPro)
	if mode, holderId, _ := early.storageModeAndHolder(); mode != StorageModeNetwork || holderId == nil || *holderId != thisId {
		t.Fatalf("before the store in use is read the mode is %s, held by %v", mode, holderId)
	}
}

// The network store's holder starts as a new process, whose first Open comes before its keychain is read, and api answers
// it nothing, as when it is offline or its account is closed: the store on its disk opens all the same, before the first
// client, and at the next Open.
func TestStorageComponentOpensTheNetworkStoreWithNoLimitsAnswer(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	before := newTestStorageSidecar(t, instance, enrollment.sidecarId)
	before.networkId = &enrollment.networkId
	if err := before.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeNetwork), &enrollment.sidecarId
		kept := storageStateStoreRef(StorageStoreRef{Mode: StorageModeNetwork, HolderId: &enrollment.sidecarId})
		record.StoreInUse = &kept
	}); err != nil {
		t.Fatal(err)
	}
	disk, err := NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	platform := newTestSidecarPlatform()
	settings := testSidecarSettings(platform)
	settings.Connect.StorageFs = disk
	settings.Connect.StorageEngines = func(host *ServiceHost) (HttpEngine, HttpEngine, error) {
		return hostHttpEngine{}, hostHttpEngine{}, nil
	}
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	for opens := 1; opens <= 2; opens++ {
		platform.awaitOpened(t, opens)
		component := sidecar.storageComponent()
		if component == nil {
			t.Fatal("the sidecar has no storage component")
		}
		if service := component.Service(); service == nil {
			t.Fatalf("open %d: a client started with the network store on this disk not open", opens)
		}
		if handle := sidecar.CurrentStore(); handle.Err() != nil || !storageCurrentTestIs(handle.Ref(), StorageModeNetwork, &enrollment.sidecarId) {
			t.Fatalf("open %d: the store in use is %+v: %v", opens, handle.Ref(), handle.Err())
		}
		if count := instance.holdCount.Load(); count != 1 {
			t.Errorf("open %d: the network store holds the instance %d times", opens, count)
		}
		if opens == 1 {
			instance.Lock()
			awaitSidecarStatus(t, sidecar, atStatus(SidecarStateLocked, 1))
			if err := sidecar.Unlock(nil); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Two limits answers meet, as an ending generation's and the next one's do: the second leaves the store to the first,
// which is opening it, and waits for nothing.
func TestStorageComponentOpensItsStoreOnceForTwoLimitsAnswers(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, NewId())
	logger := &testLineLogger{}
	sidecar.log = logger
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	component := newTestStorageComponent(t, sidecar, false)
	opening, open, openings := make(chan struct{}), make(chan struct{}), 0
	component.engines = func(host *ServiceHost) (HttpEngine, HttpEngine, error) {
		openings++
		if openings == 1 {
			close(opening)
			<-open
		}
		return hostHttpEngine{}, hostHttpEngine{}, nil
	}
	var answers sync.WaitGroup
	answers.Go(func() { component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: logger}) })
	<-opening
	// returns while the first still opens the store, as a job that the first's close would wait for must
	component.reconcile()
	close(open)
	answers.Wait()
	if component.Service() == nil || openings != 1 {
		t.Fatalf("the store stands %t after %d openings", component.Service() != nil, openings)
	}
	if text := logger.text(); strings.Contains(text, "did not open") {
		t.Fatalf("the second answer met the first's lock:\n%s", text)
	}
}

// An upgrade makes the hosted store current, and what the network stored is still here (D-EVS-80): the island, or the
// network store of the device that holds it, stays open for the device's clients, over a lock too, until a move ends.
func TestStorageComponentKeepsTheStoreInUseOpenAfterAnUpgrade(t *testing.T) {
	hosted := true
	for _, network := range []bool{false, true} {
		instance, _, _ := enrolledInstance(t)
		thisId := NewId()
		sidecar := newTestStorageSidecar(t, instance, thisId)
		sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		if network {
			sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &thisId, "desk", true })
		}
		component := newTestStorageComponent(t, sidecar, false)
		sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
		component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
		service := component.Service()
		if service == nil || sidecar.CurrentStore().Err() != nil {
			t.Fatalf("network store %t: before the upgrade the store is not open: %v", network, sidecar.CurrentStore().Err())
		}

		sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierPro, StorageHosted: &hosted})
		component.limitsAnswered()
		if current, _ := sidecar.StorageStoreRefs(); !storageRefHosted(current) {
			t.Fatalf("network store %t: after the upgrade the storage belongs to %+v", network, current)
		}
		if component.Service() != service || sidecar.CurrentStore().Err() != nil {
			t.Fatalf("network store %t: the upgrade closed the store the device uses: %v", network, sidecar.CurrentStore().Err())
		}
		component.Locked()
		component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
		if component.Service() == nil || component.network != network || sidecar.CurrentStore().Err() != nil {
			t.Fatalf("network store %t: past a lock the store the device uses is closed: %v", network, sidecar.CurrentStore().Err())
		}

		if ref := sidecar.CompleteStoreMove(); !storageRefHosted(ref) {
			t.Fatalf("network store %t: at the move's end the device uses %+v", network, ref)
		}
		component.limitsAnswered()
		if component.Service() != nil {
			t.Fatalf("network store %t: the store stayed open once its move ended", network)
		}
	}
}

// A program that starts opens its store before it has read who it is from its keychain, with no answer of api's: what the
// network stored is still on this device after an upgrade, and the device's clients reach it offline. A device whose id is
// about to be replaced opens nothing by the old one.
func TestStorageComponentOpensTheStoreInUseAtAnOfflineStartAfterAnUpgrade(t *testing.T) {
	for _, network := range []bool{false, true} {
		instance, _, _ := enrolledInstance(t)
		record := instance.Networks()[0]
		thisId := record.SidecarId
		before := newTestStorageSidecar(t, instance, thisId)
		before.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		if network {
			before.setStorageHolderSource(func() (*Id, string, bool) { return &thisId, "desk", true })
		}
		before.RefreshCurrentStore()
		hosted := true
		before.setStorageLimits(&QuotaLimits{Tier: storageTierPro, StorageHosted: &hosted})

		started := newTestStorageSidecar(t, instance, thisId)
		started.setIdentity(nil, nil)
		component := newTestStorageComponent(t, started, false)
		started.leg = &sidecarConnectLeg{sidecar: started, components: []SidecarComponent{component}}
		component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: started.log})
		if component.Service() == nil || component.network != network {
			t.Fatalf("network store %t: the store in use is not open at a start", network)
		}
		started.setIdentity(nil, &SidecarIdentity{SidecarId: thisId, NetworkId: testNetworkId})
		if handle := started.CurrentStore(); handle.Err() != nil || storageRefHosted(handle.Ref()) {
			t.Fatalf("network store %t: the clients use %+v: %v", network, handle.Ref(), handle.Err())
		}
		component.Locked()

		// a machine restored from a copy has another's id until it was replaced
		started.setIdentity(nil, nil)
		if err := instance.editDocumentWithLock(func(document *sidecarStateDocument) error {
			document.NetworkRecords[0].ReplaceRequired = true
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if id := started.committedDeviceId(); id != nil {
			t.Fatalf("a restored machine goes by the id %s", id)
		}
	}
}

// Why no store is open can be asked: a browser that keeps none says so, and the next opening that works ends it.
func TestStorageComponentSaysWhyItsStoreIsNotOpen(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
	}); err != nil {
		t.Fatal(err)
	}
	if err := sidecar.StorageOpenError(); err != nil {
		t.Fatalf("a device without the component: %v", err)
	}
	component := newTestStorageComponent(t, sidecar, true)
	disk := component.fs
	component.fs = &storageRefusingFs{StorageFs: disk}
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
	if err := sidecar.StorageOpenError(); err != nil {
		t.Fatalf("before its first opening: %v", err)
	}
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	if err := sidecar.StorageOpenError(); component.Service() != nil || !errors.Is(err, ErrStorageUnsupported) {
		t.Fatalf("a disk that keeps no store: %v", err)
	}
	status := daemonStorageMethodsByName(newDispatchTestDaemon(t))[DaemonMethodStorageStatus]
	if reply, err := callDaemonStorage(t, status, sidecar, &DaemonStorageStatusParams{}, false); err != nil || reply.NotOpen != DaemonStorageNotOpenUnsupported {
		t.Fatalf("storage.status of a disk that keeps no store: %+v %v", reply, err)
	}
	component.fs = disk
	component.reconcile()
	if err := sidecar.StorageOpenError(); component.Service() == nil || err != nil {
		t.Fatalf("once it opens: %v", err)
	}
}

// A disk that keeps no store, as a browser without a private file system.
type storageRefusingFs struct {
	StorageFs
}

func (self *storageRefusingFs) OpenStorageRoot(string) (StorageRoot, error) {
	return nil, ErrStorageUnsupported
}

// D-PROTO-25's restricted sessions follow the mode at each Opened and each limits answer: on for an island and for a
// network store another device holds, off for Pro and Team; nothing is set while the instance is locked, and the
// component a host's settings make takes the Sidecar's switch exactly where the build has one.
func TestStorageComponentSetsRestrictedSessionsByTheMode(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	otherId := NewId()
	sidecar := newTestStorageSidecar(t, instance, NewId())
	component := newTestStorageComponent(t, sidecar, false)
	set := []bool{}
	component.restrictedSessions = func(on bool) {
		set = append(set, on)
	}

	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId})
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	component.reconcile()
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &otherId, "nas", true })
	component.reconcile()
	if want := []bool{true, false, true}; !slices.Equal(set, want) {
		t.Fatalf("restricted sessions set %v, want %v", set, want)
	}
	component.Locked()
	component.reconcile()
	if len(set) != 3 {
		t.Fatalf("a locked component set restricted sessions: %v", set)
	}

	built, ok := sidecarStorageComponentFor(sidecar, &SidecarSettings{Connect: &SidecarConnectSettings{
		StorageEngines: component.engines,
	}}).(*storageComponent)
	if !ok {
		t.Fatal("settings with engines made no storage component")
	}
	_, switchable := any(sidecar).(storageRestrictedSessionsSwitch)
	if (built.restrictedSessions != nil) != switchable {
		t.Fatalf("the component took the switch %t where the Sidecar has one %t", built.restrictedSessions != nil, switchable)
	}
	// every host has the component (QD-1887): one with no engines runs its limits half, with the same switch
	bare, ok := sidecarStorageComponentFor(sidecar, &SidecarSettings{Connect: &SidecarConnectSettings{}}).(*storageComponent)
	if !ok || bare.engines != nil || bare.holdsStores() {
		t.Fatal("settings with no engines made no limits-only storage component")
	}
	if (bare.restrictedSessions != nil) != switchable {
		t.Fatalf("the engine-less component took the switch %t where the Sidecar has one %t", bare.restrictedSessions != nil, switchable)
	}
	if sidecarStorageComponentFor(sidecar, &SidecarSettings{}) != nil {
		t.Fatal("settings with no connect half made a storage component")
	}
}

// A host with no engines (QD-1887): Community's island mode names this device the holder, yet nothing opens, an open
// refuses, pairing lists no island, and restricted sessions still follow the mode at each Opened and limits answer.
func TestStorageComponentWithoutEnginesHoldsNoStore(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
	}); err != nil {
		t.Fatal(err)
	}
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	disk, err := NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	component := &storageComponent{sidecar: sidecar, fs: disk, appHost: true}
	t.Cleanup(component.Close)
	set := []bool{}
	component.restrictedSessions = func(on bool) {
		set = append(set, on)
	}

	if hold, network, err := component.holds(); err != nil || !hold || network {
		t.Fatalf("the island mode reads hold %t, network %t, %v", hold, network, err)
	}
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	if component.Service() != nil {
		t.Fatal("a host with no engines opened its island")
	}
	if err := component.openStore(testNetworkId, false); !errors.Is(err, errStorageNoEngines) {
		t.Fatalf("an open with no engines: %v", err)
	}
	if err := component.syncPairingListen(t.Context(), testNetworkId, true); err == nil {
		t.Fatal("a host with no engines listed an island for pairing")
	}
	if err := component.syncPairingListen(t.Context(), testNetworkId, false); err != nil {
		t.Fatalf("nothing to drop: %v", err)
	}
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	component.limitsAnswered()
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	component.limitsAnswered()
	if want := []bool{true, false, true}; !slices.Equal(set, want) {
		t.Fatalf("restricted sessions set %v, want %v", set, want)
	}
	if component.Service() != nil {
		t.Fatal("a limits answer opened a store with no engines")
	}
	if state := sidecar.StorageStatus(); state.Mode != string(StorageModeIsland) || state.HolderReachable || state.StoreBytes != 0 {
		t.Fatalf("the status of a host with no engines: %+v", state)
	}
	component.Locked()
	component.reconcile()
	if len(set) != 3 {
		t.Fatalf("a locked component set restricted sessions: %v", set)
	}
}

// A storage.state that reads Failed opens nothing.
func TestStorageComponentOpensNothingOnAFailedState(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, NewId())
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	store, _, err := sidecar.storageStateStore()
	if err != nil {
		t.Fatal(err)
	}
	writer, err := store.Create(storageStateFileName)
	if err != nil {
		t.Fatal(err)
	}
	writer.Write([]byte("{"))
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	sidecar.forgetStorageStateRecord()
	component := newTestStorageComponent(t, sidecar, false)
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId})
	if component.Service() != nil {
		t.Fatal("a store opened over a Failed storage.state")
	}
}

// A service in process that says whose client each request came as.
type testOwnTransportService struct {
	StorageHeld
	callerIds []Id
}

func (self *testOwnTransportService) Transport(peer *StoragePeer) http.RoundTripper {
	return testOwnTransportCaller(func(*http.Request) (*http.Response, error) {
		self.callerIds = append(self.callerIds, peer.ClientId)
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})
}

type testOwnTransportCaller func(request *http.Request) (*http.Response, error)

func (self testOwnTransportCaller) RoundTrip(request *http.Request) (*http.Response, error) {
	return self(request)
}

// The device's clients keep the handle to its own store while their client is replaced. The store takes no push that names
// another client than its caller's, so a caller that stayed the first one could write nothing until the app's next start.
func TestStorageOwnTransportCallsAsTheClientOfNow(t *testing.T) {
	first, second, sidecarId := NewId(), NewId(), NewId()
	service, now := &testOwnTransportService{}, first
	handle := newStorageInProcessStoreHandle(StorageStoreRef{Mode: StorageModeIsland, HolderId: &sidecarId}, service,
		&StoragePeer{NetworkId: testNetworkId, ClientId: first, SidecarId: sidecarId, InProcess: true}, func() Id { return now })
	call := func() {
		t.Helper()
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, StorageServiceUrl+"/evs/v1/other", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := handle.Evs().Transport.RoundTrip(request); err != nil {
			t.Fatal(err)
		}
	}
	call()
	now = second
	call()
	// signed out for the moment: nobody else calls instead
	now = Id{}
	call()
	if !slices.Equal(service.callerIds, []Id{first, second, second}) {
		t.Fatalf("the store was called as %v, not as %v, %v and %v", service.callerIds, first, second, second)
	}
	if holder := handle.Evs().Transport.(*storageOwnTransport).HintHolderId(); holder != sidecarId {
		t.Fatalf("the holder is %s, not %s", holder, sidecarId)
	}
}

// An island's holder is busy while another device has a stream open to it, and not for listening alone (§5.9).
func TestStorageComponentIsActiveWhileAStreamIsOpen(t *testing.T) {
	component := &storageComponent{}
	if component.Active() {
		t.Error("active with nothing served")
	}
	component.pairingListener = &StorageListener{streams: map[*storageListenConn]bool{}}
	if component.Active() {
		t.Error("active with no stream open")
	}
	component.pairingListener.streams[&storageListenConn{}] = true
	var active SidecarActiveComponent = component
	if !active.Active() {
		t.Error("not active with a stream open")
	}
}

// An app's island runs its jobs from its open, before any generation and off the network: with the person's cap set, its
// files are counted, which the history's own caps wait for (§11.13.1's work row, §11.13's session caps).
func TestStorageComponentCountsAnAppsIsland(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	// the app runs
	sidecar.ctx = t.Context()
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
		record.CapSet, record.CapByteCount = true, 1024*1024
	}); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, true)
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	service := component.Service()
	if service == nil {
		t.Fatal("the app's island did not open")
	}
	awaitTestState(t, "the count of the app's island's files", func() bool {
		status, err := service.Status()
		if err != nil {
			t.Fatal(err)
		}
		return status.StoreCounted
	})
}

// The jobs stop as the app leaves the foreground, before its grace ends, and go on as it comes back. A generation that
// ends or starts meanwhile doesn't change that.
func TestStorageComponentPausesAnAppsJobsWithTheApp(t *testing.T) {
	local, _, _, clock := openForegroundTestSidecar(t, SidecarForegroundSettings{ForegroundOnly: true, PauseGrace: time.Second})
	tasks := NewStorageTasks(t.Context(), clock, DefaultStorageTasksSettings())
	tasks.SetInUse(false)
	component := &storageComponent{sidecar: local, appHost: true, service: &StorageService{tasks: tasks}}
	awaitInUse := func(want bool, when string) {
		t.Helper()
		awaitTestState(t, fmt.Sprintf("%s the jobs may run: %t", when, want), func() bool {
			tasks.stateLock.Lock()
			defer tasks.stateLock.Unlock()
			return tasks.inUse == want
		})
	}
	leg := local.leg.(*sidecarConnectLeg)
	setComponents := func(components []SidecarComponent) {
		leg.stateLock.Lock()
		defer leg.stateLock.Unlock()
		leg.components = components
	}
	listed := leg.componentList()
	setComponents(append(slices.DeleteFunc(slices.Clone(listed), func(other SidecarComponent) bool {
		return other.Name() == component.Name()
	}), component))
	// the sidecar's own again before it closes them: this service has jobs and no store to close
	t.Cleanup(func() { setComponents(listed) })
	generationCtx, endGeneration := context.WithCancel(t.Context())
	defer endGeneration()
	if err := component.Attach(&SidecarEnv{Ctx: generationCtx, SidecarApi: local.sidecarApi}); err != nil {
		t.Fatal(err)
	}
	awaitInUse(true, "with the app open")

	local.SetForeground(false)
	awaitInUse(false, "with the app in the background")
	clock.Advance(2 * time.Second)
	endGeneration()
	awaitInUse(false, "with the app in the background past its grace")

	local.SetForeground(true)
	awaitTestState(t, "the end of the pause, with the app back", func() bool { return !local.ForegroundPaused() })
	awaitInUse(true, "with the app back and no new generation")
	nextCtx, endNext := context.WithCancel(t.Context())
	defer endNext()
	if err := component.Attach(&SidecarEnv{Ctx: nextCtx, SidecarApi: local.sidecarApi}); err != nil {
		t.Fatal(err)
	}
	awaitInUse(true, "with the app back and a new generation")
}
