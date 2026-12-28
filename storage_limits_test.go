//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The storage component's settings and the mode the limits give (storage_limits.go): D-CORE-24's defaults with the two
// settings:"zero" byte counts, the device's own intervals positive; hosted on Pro and Team, island on Community with no
// store indexer, network with one; the last mode kept in storage.state for an offline start. Synthetic values only.

import (
	"strings"
	"testing"
	"time"
)

func TestStorageSettingsDefaultsAndZeroRules(t *testing.T) {
	settings := DefaultSidecarStorageSettings()
	if settings.CapByteCount != 0 || settings.Device == nil || settings.Device.StatusEventInterval != 5*time.Second ||
		settings.Device.LimitsRefreshInterval != 15*time.Minute {
		t.Fatalf("defaults %+v %+v", settings, settings.Device)
	}
	if !sidecarPhoneLeg && settings.CacheByteCount != 0 {
		t.Errorf("a daemon's cache is unbounded by default: %d", settings.CacheByteCount)
	}
	// the two byte counts take zero, which is unbounded
	sidecarSettings := validSidecarSettings()
	sidecarSettings.Storage.CapByteCount, sidecarSettings.Storage.CacheByteCount = 0, 0
	if err := sidecarSettings.validate(); err != nil {
		t.Fatalf("zero cap and cache: %v", err)
	}
	// the device's intervals do not
	for name, change := range map[string]func(*SidecarStorageDeviceSettings){
		"StatusEventInterval":   func(device *SidecarStorageDeviceSettings) { device.StatusEventInterval = 0 },
		"LimitsRefreshInterval": func(device *SidecarStorageDeviceSettings) { device.LimitsRefreshInterval = 0 },
	} {
		sidecarSettings := validSidecarSettings()
		change(sidecarSettings.Storage.Device)
		if err := sidecarSettings.validate(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s at zero: %v", name, err)
		}
	}
}

// Where the storage page and ur storage say the data lives on each plan (CO-125): a hosted copy on a compute plan and Team
// alone, this device's own store on Pro as on Community, and nothing before api told the plan.
func TestStorageShowsAHostedCopyOnlyWhereThePlanHasOne(t *testing.T) {
	for name, test := range map[string]struct {
		limits *QuotaLimits
		mode   string
	}{
		"not known":       {limits: nil, mode: ""},
		"another tier":    {limits: &QuotaLimits{Tier: "fixture"}, mode: ""},
		"community":       {limits: &QuotaLimits{Tier: storageTierCommunity}, mode: "island"},
		"pro":             {limits: &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 0}}, mode: "island"},
		"a compute plan":  {limits: &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{}}, mode: "hosted"},
		"a compute limit": {limits: &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 1 << 30}}, mode: "hosted"},
		"team":            {limits: &QuotaLimits{Tier: storageTierTeam}, mode: "hosted"},
	} {
		t.Log(name)
		func() {
			instance, _, _ := enrolledInstance(t)
			sidecar := newTestStorageSidecar(t, instance, NewId())
			if test.limits != nil {
				sidecar.setStorageLimits(test.limits)
			}
			state := sidecar.StorageStatus()
			shown := NewDaemonStorageState(state)
			if shown.Mode != test.mode || shown.HolderThis != (test.mode == "island") {
				t.Fatalf("shown %+v", shown)
			}
			if test.mode == "" && state.Mode != string(StorageModeHosted) {
				t.Fatalf("the device's rules read %q", state.Mode)
			}
		}()
	}
}

// A place that was shown stays: a read of the plan that failed changes nothing, and after a restart without a network the page
// shows the one that was kept, never "not known yet".
func TestStorageKeepsThePlaceItShowed(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	id := NewId()
	sidecar := newTestStorageSidecar(t, instance, id)
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	shown := func(sidecar *Sidecar) {
		t.Helper()
		if state := sidecar.StorageStatus(); state.ShownMode() != string(StorageModeIsland) || !state.HolderThis {
			t.Fatalf("shown %q, held here %v", state.ShownMode(), state.HolderThis)
		}
	}
	shown(sidecar)
	sidecar.setStorageLimits(nil)
	shown(sidecar)
	shown(newTestStorageSidecar(t, instance, id))
}

func TestStorageModeFollowsTheTier(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId, indexerId := NewId(), NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if mode := sidecar.StorageMode(); mode != StorageModeHosted {
		t.Fatalf("no limits and no last mode: %s", mode)
	}
	if mode := sidecar.PairedBridgeStorageMode(); mode != "" {
		t.Fatalf("no tier evidence gave the paired bridge mode %s", mode)
	}
	if _, ok := sidecar.StorageLimits(); ok {
		t.Fatal("limits before any answer")
	}

	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity, Enforced: true})
	if limits, ok := sidecar.StorageLimits(); !ok || limits.Tier != "free" {
		t.Fatalf("limits %+v %t", limits, ok)
	}
	state := sidecar.StorageStatus()
	if state.Mode != "island" || state.HolderId == nil || *state.HolderId != thisId || !state.HolderThis {
		t.Fatalf("community, no store indexer: %+v", state)
	}

	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &indexerId, "indexer", true })
	state = sidecar.StorageStatus()
	if state.Mode != "network" || state.HolderId == nil || *state.HolderId != indexerId || state.HolderThis || state.Holder != "indexer" {
		t.Fatalf("community with a store indexer: %+v", state)
	}

	for _, tier := range []string{"pro", "team"} {
		sidecar.setStorageLimits(&QuotaLimits{Tier: tier})
		if state := sidecar.StorageStatus(); state.Mode != "hosted" || state.HolderId != nil || state.Holder != "" {
			t.Fatalf("%s: %+v", tier, state)
		}
		if mode := sidecar.PairedBridgeStorageMode(); mode != StorageModeHosted {
			t.Fatalf("%s gave the paired bridge mode %s", tier, mode)
		}
	}

	// the last answer's mode is kept for an offline start
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	restarted := newTestStorageSidecar(t, instance, thisId)
	restarted.setStorageHolderSource(nil)
	if state := restarted.StorageStatus(); state.Mode != "network" || state.HolderId == nil || *state.HolderId != indexerId {
		t.Fatalf("offline start: %+v", state)
	}
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	otherNetwork := NewId()
	sidecar.stateLock.Lock()
	sidecar.networkId = &otherNetwork
	sidecar.stateLock.Unlock()
	if mode := sidecar.PairedBridgeStorageMode(); mode != "" {
		t.Fatalf("an earlier enrollment's limits supplied mode %s", mode)
	}
}

// A page that shows the storage has the limits asked again, whose hosted size is api's alone, and not at every look.
func TestStorageViewedAsksForTheLimitsAgain(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, NewId())
	asks := func(viewed <-chan struct{}) bool {
		select {
		case <-viewed:
			return true
		default:
			return false
		}
	}
	// nothing asks yet
	sidecar.StorageViewed()
	viewed := sidecar.storageLimitsAsking()
	sidecar.StorageViewed()
	if asks(viewed) {
		t.Fatal("asked again at once")
	}
	func() {
		sidecar.storage.stateLock.Lock()
		defer sidecar.storage.stateLock.Unlock()
		sidecar.storage.limits.askedTime = sidecar.clock.Now().Add(-DefaultSidecarStorageSettings().Device.LimitsViewedInterval)
	}()
	sidecar.StorageViewed()
	sidecar.StorageViewed()
	if !asks(viewed) || asks(viewed) {
		t.Fatal("a look asks once")
	}
}
