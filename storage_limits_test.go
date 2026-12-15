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
