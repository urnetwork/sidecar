package gkmservice

// FS-136's deletion at a grace's end (FI-31; storage-grace-delete): a network's sidecars' kp/, rk and welcome/
// objects go, another network's sidecar keeps its own, a hold of the network stops the deletion before its next DELETE
// with its end as when to look again, and once it ends a rerun finishes; every DELETE is P0 shred on the budget.

import (
	"bytes"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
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
	connect.AssertEqual(t, fixture.object("meta-1", GkmReaderKeyKey(first)) != nil, true)

	// a hold of the network, ending in a day: nothing goes, and the hold's end is when to look again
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
