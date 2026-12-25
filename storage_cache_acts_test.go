//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The person's choices for this device's cache of a store another device holds, as they reach the cache itself
// (storage_acts.go, evs_mirror_cache.go): a new cap evicts at once and is the cap of a client opened after a restart,
// and a repo kept offline stays past any cap. Synthetic values only.

package sidecar

import (
	"errors"
	"net/http"
	"testing"
)

// A Community device whose store the network's holder keeps, its files' client over store.
func newStorageCacheActsTestDevice(t *testing.T, sidecar *Sidecar, store SidecarStore) *evsTestClient {
	t.Helper()
	test := newEvsTestClient(t, http.NotFoundHandler(), store)
	sidecar.setMemberEvsHooks(test.client.args)
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{&EvsComponent{client: test.client}}}
	return test
}

// The storage screen's acts reach this device's cache: a repo the verified state names is kept offline, and the
// person's cap evicts at once what was unused longest.
func TestStorageCacheActsReachTheCache(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, NewId())
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	store := newEvsTestStore(t)
	test := newStorageCacheActsTestDevice(t, sidecar, store)
	repoId, keptId := evsTestId("repo"), evsTestId("kept repo")

	// its own island: nothing is cached, so nothing is kept offline
	var refusal *StorageRefusalError
	if err := sidecar.SetStorageKeepOffline(keptId, true); !errors.As(err, &refusal) || refusal.Code != StorageRefusalRefused {
		t.Fatalf("keep offline on an island: %v", err)
	}
	if _, err := sidecar.StorageKeepsOffline(keptId); !errors.As(err, &refusal) {
		t.Fatalf("kept offline on an island: %v", err)
	}

	holderId := NewId()
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &holderId, "nas", true })
	// a repo its verified state does not name is refused, and nothing is kept
	if err := sidecar.SetStorageKeepOffline(keptId, true); err == nil {
		t.Fatal("a repo no verified state names is kept offline")
	}
	if kept, err := sidecar.StorageKeepsOffline(keptId); err != nil || kept {
		t.Fatalf("a refused repo reads kept: %v %v", kept, err)
	}
	if err := test.client.SetCacheKeepOffline(keptId, true); err != nil {
		t.Fatal(err)
	}
	if kept, err := sidecar.StorageKeepsOffline(keptId); err != nil || !kept {
		t.Fatalf("the kept repo reads %v, %v", kept, err)
	}

	keptSegment, kept := evsMirrorCacheTestSegment("kept", 1000)
	oldSegment, old := evsMirrorCacheTestSegment("old", 1000)
	newSegment, latest := evsMirrorCacheTestSegment("new", 1000)
	evsMirrorCacheTestPut(t, test, keptId, keptSegment, kept, 0)
	test.clock.advance(2 * test.client.settings.CacheAccessGranularity)
	evsMirrorCacheTestPut(t, test, repoId, oldSegment, old, 0)
	test.clock.advance(2 * test.client.settings.CacheAccessGranularity)
	evsMirrorCacheTestPut(t, test, repoId, newSegment, latest, 0)

	// the person's cap evicts at once: the longest unused goes, the kept repo's older content stays
	capByteCount := int64(len(kept)+len(latest)) + 100
	if err := sidecar.SetStorageCache(StorageCacheBytes, capByteCount); err != nil {
		t.Fatal(err)
	}
	for _, segment := range []struct {
		name   string
		repoId Id
		id     []byte
		held   bool
	}{
		{name: "the kept repo's", repoId: keptId, id: keptSegment, held: true},
		{name: "the longest unused", repoId: repoId, id: oldSegment},
		{name: "the newest", repoId: repoId, id: newSegment, held: true},
	} {
		if indexed, stored := evsMirrorCacheTestHeld(t, test, segment.repoId, segment.id); indexed != segment.held || stored != segment.held {
			t.Fatalf("%s: indexed %v, stored %v", segment.name, indexed, stored)
		}
	}

	// a client opened after a restart keeps the cap
	again := newStorageCacheActsTestDevice(t, sidecar, store)
	if usage := evsMirrorCacheTestUsage(t, again); usage.CapByteCount != capByteCount || usage.FileCount != 2 {
		t.Fatalf("the cache after a restart: %+v, want the cap %d", usage, capByteCount)
	}
	// no cap at all, chosen by the person, is none
	if err := sidecar.SetStorageCache(StorageCacheNone, 0); err != nil {
		t.Fatal(err)
	}
	if usage := evsMirrorCacheTestUsage(t, again); usage.CapByteCount != 0 {
		t.Fatalf("no cap reads %d", usage.CapByteCount)
	}
}
