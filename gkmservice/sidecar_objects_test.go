package gkmservice

// FS-136's deletion at a grace's end (FI-31; storage-grace-delete): a network's sidecars' kp/, rk and welcome/
// objects go, another network's sidecar keeps its own, a hold of the network stops the deletion before its next DELETE
// with its end as when to look again, and once it ends a rerun finishes; every DELETE is P0 shred on the budget. The
// network's dkey/ objects go the same way, another network's kept. A sidecar's whole kp/ namespace, many times the
// working set in keys alone, goes with one page of it held (§11.15; owner decisions 814 and 815).

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

func TestDeleteSidecarObjects(t *testing.T) {
	fixture := newGkmFixture(t)
	networkId := testId("grace-network")
	first, second, other := testId("sidecar-1"), testId("sidecar-2"), testId("sidecar-other")
	ref := func(label string) []byte {
		sum := testId(label)
		return append(append([]byte{}, sum[:]...), sum[:]...)
	}
	keysOf := func(sidecarId sidecar.Id) []string {
		kp, err := GkmKeyPackageKey(sidecarId, ref("kp-"+sidecarId.String()))
		if err != nil {
			t.Fatal(err)
		}
		claim, err := GkmKeyPackageClaimKey(sidecarId, ref("kp-"+sidecarId.String()))
		if err != nil {
			t.Fatal(err)
		}
		return []string{kp, claim, GkmReaderKeyKey(sidecarId), GkmWelcomePointerKey(sidecarId, testId("group"), 3)}
	}
	for _, sidecarId := range []sidecar.Id{first, second, other} {
		for _, key := range keysOf(sidecarId) {
			fixture.put("meta-1", key, []byte("object"))
		}
	}
	deps := &SidecarObjectsDeleteDeps{
		Blobs:    fixture.host.Blobs,
		Budget:   fixture.host.Budget,
		Holds:    sidecar.NewHoldSet(fixture.host.Blobs, fixture.clock, nil),
		Clock:    fixture.clock,
		Settings: &SidecarObjectsDeleteSettings{ListPageCount: 1, HoldRecheckInterval: time.Hour},
	}

	// no budget, no write
	_, err := DeleteSidecarObjects(fixture.ctx, &SidecarObjectsDeleteDeps{Blobs: fixture.host.Blobs}, networkId, []sidecar.Id{first})
	connect.AssertEqual(t, err, errGkmWriteUnbudgeted)
	// nor with settings no run can use: a page of no keys, or a recheck that never pauses
	for _, settings := range []*SidecarObjectsDeleteSettings{{ListPageCount: 0, HoldRecheckInterval: time.Hour}, {ListPageCount: 1}} {
		_, err = DeleteSidecarObjects(fixture.ctx, &SidecarObjectsDeleteDeps{Blobs: fixture.host.Blobs, Budget: fixture.host.Budget, Settings: settings}, networkId, []sidecar.Id{first})
		connect.AssertEqual(t, err != nil, true)
	}
	connect.AssertEqual(t, fixture.object("meta-1", GkmReaderKeyKey(first)) != nil, true)

	// a hold of the network, ending in half an hour: nothing goes, and the hold's end is when to look again
	caseId := testId("case")
	holdEnd := fixture.clock.Now().Add(30 * time.Minute)
	holdBytes, err := sidecar.EncodeHoldRecord(&sidecar.HoldRecord{
		NetworkId:  networkId,
		CaseId:     caseId,
		Kind:       sidecar.HoldKindPreserve2703f,
		Scope:      sidecar.HoldScopeNetwork(),
		PlaceTime:  fixture.clock.Now(),
		ExpireTime: holdEnd,
	})
	if err != nil {
		t.Fatal(err)
	}
	fixture.put("meta-1", sidecar.HoldObjectKey(networkId, caseId), holdBytes)
	result, err := DeleteSidecarObjects(fixture.ctx, deps, networkId, []sidecar.Id{first, second})
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, result.Held, true)
	connect.AssertEqual(t, result.DeletedCount, 0)
	connect.AssertEqual(t, result.LookAgainAt.Equal(holdEnd), true)
	for _, sidecarId := range []sidecar.Id{first, second} {
		for _, key := range keysOf(sidecarId) {
			connect.AssertEqual(t, fixture.object("meta-1", key) != nil, true)
		}
	}

	// past the hold's end: every object of the network's sidecars goes, the other network's stays
	fixture.clock.AdvanceTo(holdEnd.Add(time.Minute))
	result, err = DeleteSidecarObjects(fixture.ctx, deps, networkId, []sidecar.Id{first, second})
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, result.Held, false)
	connect.AssertEqual(t, result.DeletedCount, 8)
	for _, sidecarId := range []sidecar.Id{first, second} {
		for _, key := range keysOf(sidecarId) {
			connect.AssertEqual(t, fixture.object("meta-1", key) == nil, true)
		}
	}
	for _, key := range keysOf(other) {
		connect.AssertEqual(t, bytes.Equal(fixture.object("meta-1", key), []byte("object")), true)
	}
	connect.AssertEqual(t, 0 < fixture.host.Budget.P0ByteCount("meta-1", sidecar.WriteP0KindShred), true)

	// a rerun finds nothing and is no error
	result, err = DeleteSidecarObjects(fixture.ctx, deps, networkId, []sidecar.Id{first, second})
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, result.DeletedCount, 0)
}

func TestDeleteSidecarObjectsDelegationKeys(t *testing.T) {
	fixture := newGkmFixture(t)
	networkId, otherNetworkId := testId("grace-network"), testId("other-network")
	delegationId := func(label string) []byte {
		sum := testId(label)
		return append(append([]byte{}, sum[:]...), sum[:]...)
	}
	keyOf := func(networkId sidecar.Id, label string) string {
		key, err := GkmDelegationKeyKey(networkId, delegationId(label))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	own := []string{keyOf(networkId, "delegation-1"), keyOf(networkId, "delegation-2"), keyOf(networkId, "delegation-3")}
	other := keyOf(otherNetworkId, "delegation-1")
	for _, key := range append([]string{other}, own...) {
		fixture.put("meta-1", key, []byte("object"))
	}
	deps := &SidecarObjectsDeleteDeps{
		Blobs:    fixture.host.Blobs,
		Budget:   fixture.host.Budget,
		Clock:    fixture.clock,
		Settings: &SidecarObjectsDeleteSettings{ListPageCount: 2, HoldRecheckInterval: time.Hour},
	}

	// no network, no write
	_, err := DeleteDelegationKeys(fixture.ctx, deps, sidecar.Id{})
	connect.AssertEqual(t, err != nil, true)

	// a hold with no end a reader can trust: nothing goes, and the recheck interval is when to look again
	fixture.put("meta-1", sidecar.HoldObjectKey(networkId, testId("case")), []byte("not a hold record"))
	result, err := DeleteDelegationKeys(fixture.ctx, deps, networkId)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, result.Held, true)
	connect.AssertEqual(t, result.DeletedCount, 0)
	connect.AssertEqual(t, result.LookAgainAt.Equal(fixture.clock.Now().Add(time.Hour)), true)
	for _, key := range own {
		connect.AssertEqual(t, fixture.object("meta-1", key) != nil, true)
	}

	// the hold gone: the network's keys go, a page at a time, and the other network's stays
	if err := fixture.cluster("meta-1").Delete(fixture.ctx, sidecar.HoldObjectKey(networkId, testId("case"))); err != nil {
		t.Fatal(err)
	}
	fixture.clock.Advance(time.Minute)
	result, err = DeleteDelegationKeys(fixture.ctx, deps, networkId)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, result.Held, false)
	connect.AssertEqual(t, result.DeletedCount, len(own))
	for _, key := range own {
		connect.AssertEqual(t, fixture.object("meta-1", key) == nil, true)
	}
	connect.AssertEqual(t, bytes.Equal(fixture.object("meta-1", other), []byte("object")), true)

	// a rerun finds nothing and is no error
	result, err = DeleteDelegationKeys(fixture.ctx, deps, networkId)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, result.DeletedCount, 0)
}

// A first cluster that makes up one sidecar's kp/ namespace as it is listed and keeps only how many of its keys are
// gone, so the namespace is never in the test's heap and what the deletion holds is all a probe sees. It has no hold,
// Welcome pointer or ReaderKey.
type sidecarObjectsProbeStore struct {
	sidecar.BlobStore
	sidecar.BlobCluster
	sidecarId    sidecar.Id
	keyCount     int
	deletedCount int
	listCount    int
}

func (self *sidecarObjectsProbeStore) FirstCluster() (sidecar.BlobCluster, error) {
	return self, nil
}

func (self *sidecarObjectsProbeStore) ClusterId() string {
	return "meta-1"
}

// The index'th KeyPackage's key: its ref ends in the index, so the keys list in index order.
func (self *sidecarObjectsProbeStore) key(index int) (string, error) {
	ref := make([]byte, gkmKeyPackageRefByteCount)
	binary.BigEndian.PutUint64(ref[gkmKeyPackageRefByteCount-8:], uint64(index))
	return GkmKeyPackageKey(self.sidecarId, ref)
}

// The first limit keys not yet deleted.
func (self *sidecarObjectsProbeStore) List(ctx context.Context, keyPrefix string, startAfter string, limit int) ([]*sidecar.BlobInfo, bool, error) {
	if keyPrefix != GkmKeyPackagePrefix(self.sidecarId) {
		return nil, false, nil
	}
	if startAfter != "" {
		return nil, false, errors.New("probe store: the deletion lists each page from the prefix's start")
	}
	end := min(self.deletedCount+limit, self.keyCount)
	page := make([]*sidecar.BlobInfo, 0, end-self.deletedCount)
	for index := self.deletedCount; index < end; index += 1 {
		key, err := self.key(index)
		if err != nil {
			return nil, false, err
		}
		page = append(page, &sidecar.BlobInfo{Key: key})
	}
	self.listCount += 1
	if self.listCount == 2 {
		// the second page is built while the first may still be held: where a deletion holds the most
		heapprobe.Sample()
		runtime.KeepAlive(page)
	}
	return page, end < self.keyCount, nil
}

// Deletes the first key not yet deleted, the only one a page-at-a-time deletion asks for next.
func (self *sidecarObjectsProbeStore) Delete(ctx context.Context, key string) error {
	next, err := self.key(self.deletedCount)
	if err != nil {
		return err
	}
	if self.keyCount <= self.deletedCount || key != next {
		return fmt.Errorf("probe store: delete of %s out of order at %d", key, self.deletedCount)
	}
	self.deletedCount += 1
	return nil
}

// 96,000 KeyPackages, whose keys alone are several times §11.15's 4 MiB: the deletion holds one page of them at a
// time, so the heap stays under the working set whatever the sidecar holds. A deletion that listed the namespace
// whole before its first DELETE fails here.
func TestDeleteSidecarObjectsWorkingSetStaysUnder4MiB(t *testing.T) {
	store := &sidecarObjectsProbeStore{sidecarId: testId("probe-sidecar"), keyCount: 96_000}
	deps := &SidecarObjectsDeleteDeps{
		Blobs:  store,
		Budget: sidecartest.NewFakeWriteBudget(nil),
		Clock:  sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
	}
	heapprobe.Run(t, "sidecar objects delete", func() {
		result, err := DeleteSidecarObjects(t.Context(), deps, testId("probe-network"), []sidecar.Id{store.sidecarId})
		if err != nil {
			t.Fatal(err)
		}
		if result.Held || result.DeletedCount != store.keyCount || store.deletedCount != store.keyCount {
			t.Fatalf("deleted %d of %d keys (the store counts %d), held %t", result.DeletedCount, store.keyCount, store.deletedCount, result.Held)
		}
	}, 4*1024*1024)
}
