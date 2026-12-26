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
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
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

// Opened at Unlock, before any generation, the island opens from the last mode kept; Locked closes it, and it opens
// again at the next Open.
func TestStorageComponentOpensTheIslandAtUnlock(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
		record.CapSet, record.CapByteCount = true, 1<<20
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
	if state.Mode != "island" || !state.HolderThis || state.CapBytes != 1<<20 || !state.HolderReachable || state.DiskBytes <= 0 {
		t.Fatalf("state %+v", state)
	}
	// an island takes no hold: its device locks as before
	if count := instance.holdCount.Load(); count != 0 {
		t.Errorf("an island holds the instance: %d", count)
	}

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

	// another device holds the network store: nothing opens here
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &otherId, "indexer", true })
	daemon.Opened(&SidecarStoreEnv{NetworkId: testNetworkId})
	if daemon.Service() != nil {
		t.Fatal("a device that does not hold the network store opened it")
	}
	// Pro: hosted, nothing opens on a device that held no store before
	unused, _, _ := enrolledInstance(t)
	sidecar = newTestStorageSidecar(t, unused, thisId)
	daemon = newTestStorageComponent(t, sidecar, false)
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	daemon.Opened(&SidecarStoreEnv{NetworkId: testNetworkId})
	if daemon.Service() != nil {
		t.Fatal("a Pro network opened a store")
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
