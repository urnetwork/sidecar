//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Islands (storage_island.go): first use makes an island's Genesis only on Community with no store indexer, where this
// device holds the island; the bootstrap's handle is the island's own service or nothing, never api; an island's
// Genesis becomes its store's; D-CORE-25's offer stays off Pro, Team and a network store. The island's own Genesis
// through its service in process is FS-128's (sidecartest/fault/fs128.go). Synthetic values only.

import (
	"bytes"
	"errors"
	"testing"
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

// Hosted: today's handle and no island. Community: the island's own service or a refusal, never api's handle.
func TestIslandBootstrapHandleNeverApi(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId, indexerId := NewId(), NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	sidecar.sidecarApi = &SidecarApi{}
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	handle, island, err := sidecar.storageBootstrapHandle()
	if err != nil || island || handle.Ref().Mode != StorageModeHosted {
		t.Fatalf("pro: %v %t %v", handle, island, err)
	}
	if client, err := handle.LogClient(); err != nil || client != ConfigLogClient(sidecar.sidecarApi) {
		t.Fatalf("pro's log is not api's: %v", err)
	}

	// Community with no service open: refused, and api's client is not answered in its place
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	if handle, _, err := sidecar.storageBootstrapHandle(); !errors.Is(err, ErrStorageIslandNotOwn) || handle != nil {
		t.Fatalf("an island with no service: %v %v", handle, err)
	}
	// a network store held elsewhere: no first use of this device's
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &indexerId, "indexer", true })
	if _, _, err := sidecar.storageBootstrapHandle(); !errors.Is(err, ErrStorageIslandNotOwn) {
		t.Fatalf("a network store: %v", err)
	}
}

// An island's Genesis names its store; a hosted device's genesis landing changes nothing here.
func TestIslandGenesisNamesTheStore(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	heard := []StorageStoreRef{}
	remove := sidecar.AddStoreListener(func(handle *StorageStoreHandle) { heard = append(heard, handle.Ref()) })
	defer remove()
	if ref := sidecar.RefreshCurrentStore(); ref.Mode != StorageModeIsland || ref.GenesisSha256 != nil {
		t.Fatalf("before the genesis: %+v", ref)
	}
	chain := bytes.Repeat([]byte{0x14}, 32)
	sidecar.storageIslandGenesisLanded(chain)
	_, inUse := sidecar.StorageStoreRefs()
	if !bytes.Equal(inUse.GenesisSha256, chain) || inUse.HolderId == nil || *inUse.HolderId != thisId {
		t.Fatalf("the island's store: %+v", inUse)
	}
	if len(heard) != 1 || !bytes.Equal(heard[0].GenesisSha256, chain) {
		t.Fatalf("listeners heard %+v", heard)
	}

	other := newTestStorageSidecar(t, instance, NewId())
	other.setStorageLimits(&QuotaLimits{Tier: "pro"})
	other.storageIslandGenesisLanded(chain)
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
