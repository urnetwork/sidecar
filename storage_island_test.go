//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Islands (storage_island.go): first use makes an island's Genesis only on Community with no store indexer, where this
// device holds the island; the bootstrap's handle is the island's own service or nothing, never api; an island's
// Genesis becomes its store's; D-CORE-25's offer stays off Pro, Team and a network store. The island's own Genesis
// through its service in process is FS-128's (sidecartest/fault/fs128.go). Synthetic values only.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestIslandFirstUseFollowsTheTier(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId, indexerId := NewId(), NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if sidecar.StorageIslandFirstUse() {
		t.Fatal("first use before any limits read")
	}
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	if !sidecar.StorageIslandFirstUse() {
		t.Fatal("Community with no store indexer makes no island")
	}
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &indexerId, "indexer", true })
	if sidecar.StorageIslandFirstUse() {
		t.Fatal("a listed store indexer still makes an island")
	}
	sidecar.setStorageHolderSource(nil)
	for _, tier := range []string{"pro", "team"} {
		sidecar.setStorageLimits(&QuotaLimits{Tier: tier})
		if sidecar.StorageIslandFirstUse() {
			t.Fatalf("%s makes an island", tier)
		}
	}
}

// The device client's child of `ur` makes the Genesis of its own island as any device does. At api's log, before it knows
// the store and in a store another device holds, only a device on its own client does: a child waits for its person's ask
// (StartNetwork). A device stays with the store it uses until a move or a join (storageRefreshMoves), so each store is a
// device's first.
func TestIslandFirstUseOfAnAppsChild(t *testing.T) {
	indexerId := NewId()
	for _, child := range []bool{false, true} {
		for _, c := range []struct {
			name        string
			tier        string
			indexer     bool
			pairedWaits bool
			want        bool
		}{
			{name: "before any limits read", want: !child},
			{name: "at api's log, unasked", tier: "pro", want: !child},
			{name: "on its own island", tier: storageTierCommunity, want: true},
			{name: "of an app on its own island, unasked", tier: storageTierCommunity, pairedWaits: true, want: !child},
			{name: "in a store another device holds", tier: storageTierCommunity, indexer: true, want: !child},
		} {
			instance, _, _ := enrolledInstance(t)
			sidecar := newTestStorageSidecar(t, instance, NewId())
			record, ok := sidecar.networkRecordOf(testNetworkId)
			if !ok {
				t.Fatal("the device has no network record")
			}
			record.Child = child
			if err := instance.RecordNetwork(record); err != nil {
				t.Fatal(err)
			}
			if sidecar.Paired() != child {
				t.Fatalf("a recorded child %t reads paired %t", child, sidecar.Paired())
			}
			if c.indexer {
				sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &indexerId, "indexer", true })
			}
			if c.tier != "" {
				sidecar.setStorageLimits(&QuotaLimits{Tier: c.tier})
			}
			ref := sidecar.CurrentStore().Ref()
			if c.indexer && (ref.Mode != StorageModeNetwork || ref.HolderId == nil || *ref.HolderId != indexerId) ||
				!c.indexer && c.tier == storageTierCommunity && ref.Mode != StorageModeIsland {
				t.Fatalf("child %t %s uses %+v", child, c.name, ref)
			}
			follower := &SidecarConfigFollower{ctx: t.Context(), sidecar: sidecar, settings: DefaultSidecarConfigFollowerSettings(),
				log: NewNoopLogger(), args: &SidecarConfigFollowerArgs{BootstrapFirstOwner: true, PairedWaits: c.pairedWaits}}
			if starts := follower.bootstraps(ref.Mode); starts != c.want {
				t.Errorf("child %t %s starts the log: %t", child, c.name, starts)
			}
		}
	}
}

// The person's press on the set-up page, for a store of this device's own.
func askTestIslandStart(t *testing.T, instance *SidecarInstance) {
	t.Helper()
	if err := instance.secrets(testNetworkId, sidecarCoreSecretsNamespace).Put(sidecarNetworkStartName, []byte{sidecarNetworkStartIsland}); err != nil {
		t.Fatal(err)
	}
}

// A full member page makes the Genesis of the island its browser holds only once its person asked (owner decision 1637),
// and by that ask of no other: not before it knows the store, not at api, and not in a store another device holds.
func TestIslandFirstUseOfAFullMemberPage(t *testing.T) {
	for _, asked := range []bool{false, true} {
		instance, _, _ := enrolledInstance(t)
		thisId, indexerId := NewId(), NewId()
		device := newTestStorageSidecar(t, instance, thisId)
		follower := &SidecarConfigFollower{ctx: t.Context(), sidecar: device, settings: DefaultSidecarConfigFollowerSettings(),
			log: NewNoopLogger(), args: &SidecarConfigFollowerArgs{BootstrapOwnIsland: true, PairedWaits: true}}
		if asked {
			askTestIslandStart(t, instance)
		}
		if follower.bootstraps(device.CurrentStore().Ref().Mode) {
			t.Fatalf("asked %t before any limits read", asked)
		}
		for _, tier := range []string{"pro", "team"} {
			device.setStorageLimits(&QuotaLimits{Tier: tier})
			if follower.bootstraps(device.CurrentStore().Ref().Mode) {
				t.Fatalf("asked %t it makes the Genesis of a %s network at api", asked, tier)
			}
		}
		device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		if follower.bootstraps(device.CurrentStore().Ref().Mode) != asked {
			t.Fatalf("asked %t on the island its browser holds", asked)
		}
		device.setStorageHolderSource(func() (*Id, string, bool) { return &indexerId, "indexer", true })
		if follower.bootstraps(device.CurrentStore().Ref().Mode) {
			t.Fatalf("asked %t in a store another device holds", asked)
		}
	}
}

// Hosted: today's handle and no island. Community: the island's own service or a refusal, never api's handle.
func TestIslandBootstrapHandleNeverApi(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId, indexerId := NewId(), NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	sidecar.sidecarApi = &SidecarApi{}
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	handle := sidecar.CurrentStore()
	island, err := sidecar.storageBootstrapIsIsland(handle)
	if err != nil || island || handle.Ref().Mode != StorageModeHosted {
		t.Fatalf("pro: %v %t %v", handle, island, err)
	}
	if client, err := handle.LogClient(); err != nil || client != ConfigLogClient(sidecar.sidecarApi) {
		t.Fatalf("pro's log is not api's: %v", err)
	}

	// Community with no service open: refused, and api's client is not answered in its place
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	if _, err := sidecar.storageBootstrapIsIsland(sidecar.CurrentStore()); !errors.Is(err, ErrStorageIslandNotOwn) {
		t.Fatalf("an island with no service: %v", err)
	}
	// a network store held elsewhere: no first use of this device's
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &indexerId, "indexer", true })
	if _, err := sidecar.storageBootstrapIsIsland(sidecar.CurrentStore()); !errors.Is(err, ErrStorageIslandNotOwn) {
		t.Fatalf("a network store: %v", err)
	}
}

// Before any answer says the mode, StorageMode reads hosted: the first use asks api for the limits, posts nothing while
// they do not come, and on Community then waits for the island rather than hand api its Genesis.
func TestIslandBootstrapAsksTheTierBeforeAnyGenesis(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	device := newTestStorageSidecar(t, instance, thisId)
	device.setIdentity(nil, &SidecarIdentity{NetworkId: testNetworkId, SidecarId: thisId})
	limits := ""
	api := &scriptedApiTransport{answer: func(request *http.Request, _ []byte) (*http.Response, error) {
		if request.URL.Path != "/sidecar/limits" || limits == "" {
			return syntheticResponse(request, http.StatusServiceUnavailable, "{}", nil), nil
		}
		return syntheticResponse(request, http.StatusOK, limits, nil), nil
	}}
	device.sidecarApi = newTestSidecarApi(t, api)
	if _, err := device.storageBootstrapIsIsland(device.CurrentStore()); !errors.Is(err, ErrStorageIslandNotOwn) {
		t.Fatalf("a bootstrap before the mode is known: %v", err)
	}
	follower := &SidecarConfigFollower{ctx: t.Context(), sidecar: device, settings: DefaultSidecarConfigFollowerSettings(),
		log: NewNoopLogger(), args: &SidecarConfigFollowerArgs{BootstrapFirstOwner: true}}
	if err := follower.trustFirstUse(testNetworkId); err == nil {
		t.Fatal("first use went on with no limits")
	}
	limits = `{"tier": "free", "limits": {}}`
	if err := follower.trustFirstUse(testNetworkId); !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatalf("Community's first use before its island opened: %v", err)
	}
	if mode := device.StorageMode(); mode != StorageModeIsland {
		t.Fatalf("the mode the first use learned: %s", mode)
	}
	for _, request := range api.requests {
		if request.URL.Path != "/sidecar/limits" {
			t.Fatalf("api was asked %s %s", request.Method, request.URL.Path)
		}
	}
}

// Where the storage component asks api at each generation, the first use takes its answer and sends no ask beside it, and
// sends its own once that one failed.
func TestIslandFirstUseTakesTheComponentsAsk(t *testing.T) {
	for _, fails := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			instance, _, _ := enrolledInstance(t)
			device := newTestStorageSidecar(t, instance, NewId())
			api := &scriptedApiTransport{answer: func(request *http.Request, _ []byte) (*http.Response, error) {
				return syntheticResponse(request, http.StatusOK, `{"tier": "free", "limits": {}}`, nil), nil
			}}
			device.sidecarApi = newTestSidecarApi(t, api)
			device.expectStorageLimits()
			learned := make(chan error, 1)
			go func() { learned <- device.learnStorageMode(t.Context()) }()
			synctest.Wait()
			if asked := len(api.requests); asked != 0 {
				t.Fatalf("the first use asked %d times before the component's ask ended", asked)
			}
			if !fails {
				if err := device.refreshStorageLimits(t.Context(), device.sidecarApi); err != nil {
					t.Fatal(err)
				}
			}
			device.storageLimitsAsked()
			if err := <-learned; err != nil {
				t.Fatal(err)
			}
			if mode := device.StorageMode(); mode != StorageModeIsland || len(api.requests) != 1 {
				t.Fatalf("mode %s after %d asks", mode, len(api.requests))
			}
		})
	}
}

// The follower waiting to ask for its anchor again asks once its store changes, though its retry's timer never fires.
func TestIslandFirstUseFollowsItsStoreAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		instance, _, _ := enrolledInstance(t)
		thisId := NewId()
		device := newTestStorageSidecar(t, instance, thisId)
		device.setIdentity(nil, &SidecarIdentity{NetworkId: testNetworkId, SidecarId: thisId})
		api := &scriptedApiTransport{answer: func(request *http.Request, _ []byte) (*http.Response, error) {
			return syntheticResponse(request, http.StatusServiceUnavailable, "{}", nil), nil
		}}
		device.sidecarApi = newTestSidecarApi(t, api)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		settings := DefaultSidecarConfigFollowerSettings()
		settings.TrustFirstUse = true
		follower := &SidecarConfigFollower{ctx: ctx, sidecar: device, settings: settings, clock: newTestConfigClock(), log: NewNoopLogger(),
			args: &SidecarConfigFollowerArgs{}, state: NewMonitorValue(SidecarConfigFollowerWaiting)}
		ended := make(chan error, 1)
		go func() {
			_, err := follower.anchorWithRetry(testNetworkId)
			ended <- err
		}()
		synctest.Wait()
		if asked := len(api.requests); asked != 1 {
			t.Fatalf("hosted was asked %d times before the wait", asked)
		}
		device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		if ref := device.RefreshCurrentStore(); ref.Mode != StorageModeIsland {
			t.Fatalf("the store in use once the tier is known: %+v", ref)
		}
		synctest.Wait()
		if reason := follower.Status().Reason; reason != ErrStorageStoreUnreachable.Error() {
			t.Fatalf("the follower did not ask its island: %q", reason)
		}
		cancel()
		if err := <-ended; !errors.Is(err, context.Canceled) {
			t.Fatalf("the ended follower: %v", err)
		}
	})
}

// An island's Genesis names its store; a hosted device's genesis landing changes nothing here.
func TestIslandGenesisNamesTheStore(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	sidecar.setIdentity(nil, &SidecarIdentity{NetworkId: testNetworkId, SidecarId: thisId})
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	heard := []StorageStoreRef{}
	remove := sidecar.AddStoreListener(func(handle *StorageStoreHandle) { heard = append(heard, handle.Ref()) })
	defer remove()
	if ref := sidecar.RefreshCurrentStore(); ref.Mode != StorageModeIsland || ref.GenesisSha256 != nil {
		t.Fatalf("before the genesis: %+v", ref)
	}
	chain := bytes.Repeat([]byte{0x14}, 32)
	source, err := sidecar.firstUseStore(testNetworkId)
	if err != nil {
		t.Fatal(err)
	}
	if err := sidecar.trustFirstUseAtStore(source, chain, nil); err != nil {
		t.Fatal(err)
	}
	if anchor, err := sidecar.Anchor(); err != nil || !bytes.Equal(anchor.GenesisSha256, chain) {
		t.Fatalf("the island's enrollment anchor: %+v, %v", anchor, err)
	}
	_, inUse := sidecar.StorageStoreRefs()
	if !bytes.Equal(inUse.GenesisSha256, chain) || inUse.HolderId == nil || *inUse.HolderId != thisId {
		t.Fatalf("the island's store: %+v", inUse)
	}
	if len(heard) != 1 || !bytes.Equal(heard[0].GenesisSha256, chain) {
		t.Fatalf("listeners heard %+v", heard)
	}
	source, err = sidecar.firstUseStore(testNetworkId)
	if err != nil {
		t.Fatal(err)
	}
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	newGenesis := bytes.Repeat([]byte{0x28}, 32)
	target := StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: newGenesis}
	if _, err := sidecar.CompleteStoreMoveTo(target); err != nil {
		t.Fatal(err)
	}
	if err := sidecar.trustFirstUseAtStore(source, chain, nil); !errors.Is(err, ErrStorageMoveUnnamed) {
		t.Fatalf("a delayed bootstrap commit changed the selected hosted store: %v", err)
	}
	if _, inUse := sidecar.StorageStoreRefs(); !inUse.Equal(target) {
		t.Fatalf("a delayed bootstrap commit replaced the verified selection: %+v", inUse)
	}

	otherInstance, _, _ := enrolledInstance(t)
	otherId := NewId()
	other := newTestStorageSidecar(t, otherInstance, otherId)
	other.setIdentity(nil, &SidecarIdentity{NetworkId: testNetworkId, SidecarId: otherId})
	other.setStorageLimits(&QuotaLimits{Tier: "pro"})
	otherSource, err := other.firstUseStore(testNetworkId)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.trustFirstUseAtStore(otherSource, chain, nil); err != nil {
		t.Fatal(err)
	}
	if _, inUse := other.StorageStoreRefs(); inUse.GenesisSha256 != nil {
		t.Fatalf("a hosted device's store took an island genesis: %+v", inUse)
	}
}

// D-CORE-25's offer: never on Pro or Team or with bindings off; on an island it waits for the anchored Genesis.
func TestIslandRecoveryBindOfferIsCommunityOnly(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, NewId())
	sidecar.settings.RecoveryBindings = true
	for _, tier := range []string{"pro", "team"} {
		sidecar.setStorageLimits(&QuotaLimits{Tier: tier})
		if offer, err := sidecar.IslandRecoveryBindOffer(); offer || err != nil {
			t.Fatalf("%s: %t %v", tier, offer, err)
		}
	}
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	if offer, err := sidecar.IslandRecoveryBindOffer(); offer || err == nil {
		t.Fatalf("an island with no anchored genesis: %t %v", offer, err)
	}
	sidecar.settings.RecoveryBindings = false
	if offer, err := sidecar.IslandRecoveryBindOffer(); offer || err != nil {
		t.Fatalf("bindings off: %t %v", offer, err)
	}
}

// A device that starts again with its anchor kept reaches its log before its own store has opened: the follower waits
// for the store and starts its client once it is served, rather than refuse the log for its life.
func TestConfigFollowerWaitsForItsOwnStoreToOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		instance, _, _ := enrolledInstance(t)
		thisId := NewId()
		device := newTestStorageSidecar(t, instance, thisId)
		device.setIdentity(nil, &SidecarIdentity{NetworkId: testNetworkId, SidecarId: thisId})
		device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		if err := device.TrustFirstUse(bytes.Repeat([]byte{7}, sha256.Size)); err != nil {
			t.Fatal(err)
		}
		component := newTestStorageComponent(t, device, false)
		device.leg = &sidecarConnectLeg{sidecar: device, components: []SidecarComponent{component}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		// a clock that never fires: the store's opening alone lets the follower go on
		follower := &SidecarConfigFollower{ctx: ctx, sidecar: device, settings: DefaultSidecarConfigFollowerSettings(), clock: newTestConfigClock(),
			log: NewNoopLogger(), args: &SidecarConfigFollowerArgs{}, state: NewMonitorValue(SidecarConfigFollowerWaiting)}
		type start struct {
			client *ConfigClient
			err    error
		}
		started := make(chan start, 1)
		go func() {
			client, _, err := follower.startClientWithRetry(testNetworkId)
			started <- start{client: client, err: err}
		}()
		synctest.Wait()
		if status := follower.Status(); status.State != SidecarConfigFollowerCatchingUp || !strings.Contains(status.Reason, ErrStorageStoreUnreachable.Error()) {
			t.Fatalf("before the store opened the follower is %+v", status)
		}
		component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: device.log})
		if component.Service() == nil {
			t.Fatal("the store did not open")
		}
		synctest.Wait()
		select {
		case start := <-started:
			if start.err != nil {
				t.Fatalf("the client did not start once the store was open: %v", start.err)
			}
			start.client.Close()
		default:
			t.Fatalf("the follower still waits with its store open: %+v", follower.Status())
		}
	})
}

// A device whose store is its own starts on a full disk, with the store's Genesis not noted yet: the note is written
// before the log is read. The follower waits for room and starts by itself, rather than refuse the log for its life.
func TestConfigFollowerWaitsForRoomToNoteItsOwnStoresGenesis(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		disk := &testRoomDisk{SidecarStoreBackend: NewSidecarMemoryBackend()}
		instance := newInstanceOn(t, disk, newFakeKeyStore())
		if err := instance.Unlock(nil); err != nil {
			t.Fatal(err)
		}
		enrollTestNetwork(t, instance, testNetworkId)
		thisId := NewId()
		device := newTestStorageSidecar(t, instance, thisId)
		device.setIdentity(nil, &SidecarIdentity{NetworkId: testNetworkId, SidecarId: thisId})
		device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		if err := device.TrustFirstUse(bytes.Repeat([]byte{7}, sha256.Size)); err != nil {
			t.Fatal(err)
		}
		component := newTestStorageComponent(t, device, false)
		device.leg = &sidecarConnectLeg{sidecar: device, components: []SidecarComponent{component}}
		component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: device.log})
		if component.Service() == nil {
			t.Fatal("the store did not open")
		}
		if _, inUse := device.StorageStoreRefs(); inUse.GenesisSha256 != nil {
			t.Fatalf("the store's Genesis is noted before the follower starts: %+v", inUse)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		follower := &SidecarConfigFollower{ctx: ctx, sidecar: device, settings: DefaultSidecarConfigFollowerSettings(), clock: RealClock{},
			log: NewNoopLogger(), args: &SidecarConfigFollowerArgs{}, state: NewMonitorValue(SidecarConfigFollowerWaiting)}
		type start struct {
			client *ConfigClient
			err    error
		}
		started := make(chan start, 1)
		disk.full.Store(true)
		go func() {
			client, _, err := follower.startClientWithRetry(testNetworkId)
			started <- start{client: client, err: err}
		}()
		synctest.Wait()
		if status := follower.Status(); status.State != SidecarConfigFollowerCatchingUp || status.Reason != sidecarConfigDiskFullReason {
			t.Fatalf("on a full disk the follower is %+v", status)
		}
		disk.full.Store(false)
		// the bubble's clock goes on to the follower's next try
		begun := <-started
		if begun.err != nil {
			t.Fatalf("the client did not start once there was room: %v", begun.err)
		}
		begun.client.Close()
		if _, inUse := device.StorageStoreRefs(); !bytes.Equal(inUse.GenesisSha256, bytes.Repeat([]byte{7}, sha256.Size)) {
			t.Fatalf("the store's Genesis is not noted: %+v", inUse)
		}
	})
}

// A full member page's first use asks the tier first too, and then waits for its own browser's island: its network's
// Genesis at api is not its to make, nor to look for before it knows where the network keeps its store.
func TestIslandFirstUseOfAPageAsksTheTierFirst(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	device := newTestStorageSidecar(t, instance, thisId)
	device.setIdentity(nil, &SidecarIdentity{NetworkId: testNetworkId, SidecarId: thisId})
	api := &scriptedApiTransport{answer: func(request *http.Request, _ []byte) (*http.Response, error) {
		if request.URL.Path != "/sidecar/limits" {
			return syntheticResponse(request, http.StatusServiceUnavailable, "{}", nil), nil
		}
		return syntheticResponse(request, http.StatusOK, `{"tier": "free", "limits": {}}`, nil), nil
	}}
	device.sidecarApi = newTestSidecarApi(t, api)
	follower := &SidecarConfigFollower{ctx: t.Context(), sidecar: device, settings: DefaultSidecarConfigFollowerSettings(),
		log: NewNoopLogger(), args: &SidecarConfigFollowerArgs{BootstrapOwnIsland: true}}
	if err := follower.trustFirstUse(testNetworkId); !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatalf("a page's first use before its island opened: %v", err)
	}
	if request, _ := api.onlyRequest(t); request.URL.Path != "/sidecar/limits" {
		t.Fatalf("api was asked %s %s", request.Method, request.URL.Path)
	}
}

// A log of its own, empty without a Genesis.
type testIslandLog struct {
	ConfigLogClient
	signedGenesis []byte
}

func (self testIslandLog) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	return &ConfigProjection{SignedGenesis: self.signedGenesis}, nil
}

// A full member page on the free plan, whose browser holds its own island with log in it.
func newTestIslandPage(t *testing.T, thisId Id, log testIslandLog) (*SidecarInstance, *Sidecar, *SidecarConfigFollower) {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	device := newTestStorageSidecar(t, instance, thisId)
	device.setIdentity(nil, &SidecarIdentity{NetworkId: testNetworkId, SidecarId: thisId})
	previous := storageIslandStoreHandle
	storageIslandStoreHandle = func(sidecar *Sidecar, ref StorageStoreRef) *StorageStoreHandle {
		if sidecar != device {
			return unreachableStoreHandle(ref, nil)
		}
		return &StorageStoreHandle{ref: ref.clone(), log: StorageEndpoint{PeerAuthenticated: true}, logClient: log}
	}
	t.Cleanup(func() { storageIslandStoreHandle = previous })
	device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	device.sidecarApi = newTestSidecarApi(t, answerWith(http.StatusServiceUnavailable, "{}"))
	device.sidecarApi.SetByJwt(testClientJwt(fmt.Sprintf(`{"user_id":%q}`, NewId())))
	return instance, device, &SidecarConfigFollower{ctx: t.Context(), sidecar: device, settings: DefaultSidecarConfigFollowerSettings(),
		clock: device.clock, log: NewNoopLogger(), args: &SidecarConfigFollowerArgs{BootstrapOwnIsland: true, PairedWaits: true}}
}

// On its own browser's empty island a page signs and keeps nothing by itself: it says that nobody started the network,
// which brings the set-up page. The person's press there begins the island's Genesis, whose draft is kept before anything
// is signed.
func TestIslandFirstUseOfAPageWaitsForItsPerson(t *testing.T) {
	instance, device, follower := newTestIslandPage(t, NewId(), testIslandLog{})
	secrets := instance.secrets(testNetworkId, sidecarCoreSecretsNamespace)
	if err := follower.trustFirstUse(testNetworkId); err == nil || errors.Is(err, ErrGkmUnavailable) {
		t.Fatalf("unasked: %v", err)
	}
	if start := device.NetworkStart(); start != SidecarNetworkStartAbsent {
		t.Fatalf("unasked, the page is told %q", start)
	}
	if _, err := secrets.Get(sidecarFirstConfigDraftName); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("unasked, the Genesis's draft: %v", err)
	}
	askTestIslandStart(t, instance)
	// no key client is open here, which is as far as a Genesis gets
	if err := follower.trustFirstUse(testNetworkId); !errors.Is(err, ErrGkmUnavailable) {
		t.Fatalf("asked: %v", err)
	}
	if _, err := secrets.Get(sidecarFirstConfigDraftName); err != nil {
		t.Fatalf("asked, the Genesis's draft: %v", err)
	}
}

// An ask made while the network's log belonged at api starts no store of the browser's own once the plan changed: the
// person never read what that loses, so the set-up page comes again.
func TestAnAskForTheHostedLogStartsNoIsland(t *testing.T) {
	instance, device, follower := newTestIslandPage(t, NewId(), testIslandLog{})
	secrets := instance.secrets(testNetworkId, sidecarCoreSecretsNamespace)
	if err := secrets.Put(sidecarNetworkStartName, []byte{sidecarNetworkStartStays}); err != nil {
		t.Fatal(err)
	}
	device.setStorageLimits(&QuotaLimits{Tier: storageTierTeam})
	if !follower.bootstraps(StorageModeHosted) {
		t.Fatal("the ask starts no log at api")
	}
	device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	if err := follower.trustFirstUse(testNetworkId); err == nil || errors.Is(err, ErrGkmUnavailable) {
		t.Fatalf("after the plan changed: %v", err)
	}
	if start := device.NetworkStart(); start != SidecarNetworkStartAbsent {
		t.Fatalf("after the plan changed, the page is told %q", start)
	}
	if _, err := secrets.Get(sidecarFirstConfigDraftName); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("after the plan changed, the Genesis's draft: %v", err)
	}
}

// A network that has its storage in this browser goes on without a press, and no set-up page comes.
func TestAPageGoesOnWithTheIslandItsBrowserHas(t *testing.T) {
	owner := testConfigDevice{sidecarId: NewId(), memberId: NewId(), key: testConfigDeviceKey("a browser's island")}
	genesis := (&testConfigNet{t: t}).sign(owner, bridge.SignedType_SIGNED_GENESIS, &bridge.Genesis{
		NetworkId: testNetworkId.Bytes(), ConfigRepoId: NewEvsRepoId().Bytes(), OwnerMemberId: owner.memberId.Bytes(),
		OwnerSidecarId: owner.sidecarId.Bytes(), OwnerIdentityPublicKey: owner.publicKey(), TimeMs: testConfigStartMs,
	})
	_, device, follower := newTestIslandPage(t, owner.sidecarId, testIslandLog{signedGenesis: genesis})
	if err := follower.trustFirstUse(testNetworkId); err != nil {
		t.Fatal(err)
	}
	chain := bridge.GenesisChain(genesis)
	if anchor, err := device.Anchor(); err != nil || !bytes.Equal(anchor.GenesisSha256, chain[:]) {
		t.Fatalf("the browser's own log: %+v, %v", anchor, err)
	}
	if start := device.NetworkStart(); start != SidecarNetworkStartNone {
		t.Fatalf("the page is told %q", start)
	}
}
