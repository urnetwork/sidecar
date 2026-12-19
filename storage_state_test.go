//go:build !ios_extension && !sidecar_http && !js

package sidecar

// §5.9's storage.state (storage_state.go): the person's cap, cache choice, backup switch and last mode survive a
// restart, sealed at net/<n>/storage/storage.state; a file that fails to open or decode reads Failed, never Absent,
// and is never written over. Synthetic values only.

import (
	"context"
	"errors"
	"testing"
)

// A base Sidecar over instance, enrolled in testNetworkId as sidecarId.
func newTestStorageSidecar(t *testing.T, instance *SidecarInstance, sidecarId Id) *Sidecar {
	t.Helper()
	sidecar := newTestSidecar(t)
	sidecar.instance = instance
	networkId := testNetworkId
	sidecar.networkId = &networkId
	sidecar.setIdentity(nil, &SidecarIdentity{SidecarId: sidecarId})
	return sidecar
}

// CO-125 applies the island rule to a local Pro network only when api explicitly reports
// zero hosted storage. Use the ordinary Open entry point and count actual listener requests.
func TestStoragePairProRequiresAnExplicitLocalIsland(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	id := NewId()
	device := newTestStorageSidecar(t, instance, id)
	device.setIdentity(nil, &SidecarIdentity{SidecarId: id, NetworkId: testNetworkId})
	defer device.closeIslandPairings()
	listen := 0
	device.islandPairings().deps.listen = func(_ context.Context, wanted bool) error {
		if wanted {
			listen++
		}
		return nil
	}
	pro := func(bytes int64) *QuotaLimits {
		return &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: bytes}}
	}
	refused := func(limits *QuotaLimits) {
		t.Helper()
		device.setStorageLimits(limits)
		before := listen
		if _, err := device.OpenIslandPairing(SidecarActConfirmed); !errors.Is(err, ErrIslandPairingRefused) || before != listen {
			t.Fatalf("an ineligible store reached pairing: %v with %d new listeners", err, listen-before)
		}
	}
	refused(&QuotaLimits{Tier: storageTierPro})
	refused(pro(-1))
	refused(pro(1))
	refused(&QuotaLimits{Tier: storageTierTeam, Limits: map[string]int64{storageLimitsHostedKey: 0}})
	refused(&QuotaLimits{Tier: "unknown", Limits: map[string]int64{storageLimitsHostedKey: 0}})

	device.setStorageLimits(pro(0))
	if until, err := device.OpenIslandPairing(SidecarActConfirmed); err != nil || until.IsZero() || listen != 1 {
		t.Fatalf("local Pro island: %v %v, %d listener requests", until, err, listen)
	}
	holder := NewId()
	device.setStorageHolderSource(func() (*Id, string, bool) { return &holder, "network store", true })
	refused(pro(0))
}

func TestStorageStateSurvivesARestart(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecarId := NewId()
	first := newTestStorageSidecar(t, instance, sidecarId)
	record, err := first.storageStateRecord()
	if err != nil {
		t.Fatal(err)
	}
	if record.CapSet || record.Cache != "" || record.Backup != nil || record.LastMode != "" {
		t.Fatalf("an absent storage.state reads %+v", record)
	}
	backup := false
	if err := first.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.CapSet, record.CapByteCount = true, 5<<30
		record.Cache, record.CacheByteCount = StorageCacheBytes, 1<<30
		record.Backup = &backup
		record.LastMode, record.LastHolderId, record.LastHolder = string(StorageModeIsland), &sidecarId, "desk"
	}); err != nil {
		t.Fatal(err)
	}

	// a new Sidecar over the same instance reads it from the sealed file
	second := newTestStorageSidecar(t, instance, sidecarId)
	reread, err := second.storageStateRecord()
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultSidecarStorageSettings()
	if reread.capByteCount(settings) != 5<<30 || reread.cacheByteCount(settings) != 1<<30 || reread.Backup == nil ||
		*reread.Backup || reread.LastMode != "island" || reread.LastHolderId == nil || *reread.LastHolderId != sidecarId {
		t.Fatalf("after a restart: %+v", reread)
	}
	// offline, with no limits yet, the mode is the last one kept
	if mode := second.StorageMode(); mode != StorageModeIsland {
		t.Errorf("offline mode %s", mode)
	}
	state := second.StorageStatus()
	if !state.HolderThis || state.Holder != "desk" || state.CacheCapBytes != 1<<30 {
		t.Errorf("offline state %+v", state)
	}
}

// Choices left unmade read the settings'; none means unbounded.
func TestStorageStateChoicesOverSettings(t *testing.T) {
	settings := DefaultSidecarStorageSettings()
	settings.CapByteCount, settings.CacheByteCount = 7, 9
	record := &StorageStateRecord{}
	if record.capByteCount(settings) != 7 || record.cacheByteCount(settings) != 9 {
		t.Errorf("no choice: %d %d", record.capByteCount(settings), record.cacheByteCount(settings))
	}
	record = &StorageStateRecord{CapSet: true, Cache: StorageCacheNone}
	if record.capByteCount(settings) != 0 || record.cacheByteCount(settings) != 0 {
		t.Errorf("none: %d %d", record.capByteCount(settings), record.cacheByteCount(settings))
	}
}

// A storage.state that does not decode reads Failed, and an update does not write over it.
func TestStorageStateFailedIsNeverAbsent(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, NewId())
	store, _, err := sidecar.storageStateStore()
	if err != nil {
		t.Fatal(err)
	}
	writer, err := store.Create(storageStateFileName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("not a record")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	if _, err := sidecar.storageStateRecord(); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("a bad storage.state reads %v", err)
	}
	if err := sidecar.SetStorageCache(StorageCacheNone, 0); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("an update over a Failed file: %v", err)
	}
	if _, err := readStorageStateRecord(store); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("the Failed file was written over: %v", err)
	}
}

// With no network there is no storage.state to keep.
func TestStorageStateNeedsANetwork(t *testing.T) {
	sidecar := newTestSidecar(t)
	if _, err := sidecar.storageStateRecord(); !errors.Is(err, errStorageStateNoNetwork) {
		t.Errorf("no network: %v", err)
	}
	if mode := sidecar.StorageMode(); mode != StorageModeHosted {
		t.Errorf("no network reads %s", mode)
	}
}

// A remembered mode can display the island and let the device finish revoking a peer.
// It never gives a restarted device authority to open pairing or perform a network join.
func TestStoragePairRequiresCurrentLimits(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId, networkId := NewId(), testNetworkId
	island := &QuotaLimits{Tier: storageTierCommunity}
	first := newTestStorageSidecar(t, instance, thisId)
	first.setStorageLimits(island)
	restarted := newTestStorageSidecar(t, instance, thisId)
	restarted.setIdentity(nil, &SidecarIdentity{SidecarId: thisId, NetworkId: networkId})
	defer restarted.closeIslandPairings()
	if state := restarted.StorageStatus(); state.Mode != "island" || !state.HolderThis {
		t.Fatalf("the offline display lost its island: %+v", state)
	}
	refused := func() {
		t.Helper()
		if err := restarted.islandPairingAllowed(); !errors.Is(err, ErrIslandPairingRefused) {
			t.Fatalf("pairing without current limits for this island: %v", err)
		}
		if _, err := restarted.OpenIslandPairing(SidecarActConfirmed); !errors.Is(err, ErrIslandPairingRefused) {
			t.Fatalf("opened without current limits for this island: %v", err)
		}
	}
	refused()
	if sidecarSettingsLeg == sidecarLegWorker {
		return
	}
	if err := restarted.islandPairings().mayUnpair(); err != nil {
		t.Fatalf("offline revocation refused: %v", err)
	}
	other := NewId()
	for _, source := range []*Id{nil, &other} {
		restarted.storage.stateLock.Lock()
		restarted.storage.limits.limits = island
		restarted.storage.limits.networkId = source
		restarted.storage.stateLock.Unlock()
		refused()
	}
	restarted.setStorageLimits(island)
	if err := restarted.islandPairingAllowed(); err != nil {
		t.Fatalf("the island with current limits could not pair: %v", err)
	}
	restarted.stateLock.Lock()
	restarted.networkId = &other
	restarted.stateLock.Unlock()
	refused()
	restarted.stateLock.Lock()
	restarted.networkId = &networkId
	restarted.stateLock.Unlock()
	holder := NewId()
	restarted.setStorageHolderSource(func() (*Id, string, bool) { return &holder, "holder", true })
	restarted.setStorageLimits(island)
	refused()
	if mode, id, _ := restarted.storageModeForNetwork(&networkId); mode != StorageModeNetwork || id == nil || *id != holder {
		t.Fatalf("the current holder is missing: %s %v", mode, id)
	}
	cold := newTestStorageSidecar(t, instance, thisId)
	if mode, id, _ := cold.storageModeForNetwork(&networkId); mode != "" || id != nil || cold.StorageMode() != StorageModeNetwork {
		t.Fatalf("the offline network mode authorized a join: %s %v", mode, id)
	}
}
