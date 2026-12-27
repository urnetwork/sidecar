//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What becomes of a pair when one of the two is made the network's store (storage_elsewhere.go). Synthetic values only.

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A laptop and an empty phone that are paired, each with a store of its own, whose logs each admit the other for reach.
type storagePairTestWorld struct {
	// the laptop's log and the phone's
	laptop *testConfigNet
	phone  *testConfigNet
	// each as the other's log names it
	phoneThere  testConfigDevice
	laptopThere testConfigDevice
}

func newStoragePairTestWorld(t *testing.T) *storagePairTestWorld {
	t.Helper()
	self := &storagePairTestWorld{
		laptop: newStorageJoinTestNet(t, "joined network", "a paired laptop"),
		phone:  newStorageJoinTestNet(t, "joined network", "a paired phone"),
	}
	self.phoneThere, self.laptopThere = self.phone.owner, self.laptop.owner
	self.phoneThere.memberId, self.laptopThere.memberId = self.laptop.ownerMemberId, self.phone.ownerMemberId
	self.laptop.admitDevice(self.laptop.owner, self.phoneThere, configCapabilityPaired)
	self.phone.admitDevice(self.phone.owner, self.laptopThere, configCapabilityPaired)
	return self
}

// The laptop becomes the network's store.
func (self *storagePairTestWorld) designate() {
	self.laptop.mustPost(self.laptop.owner, bridge.SignedType_SIGNED_INDEXER_SET, self.laptop.storeIndexerSet(self.laptop.owner))
}

// What net's log lets one of the two dial on the other.
func (self *storagePairTestWorld) dial(net *testConfigNet, from testConfigDevice, to testConfigDevice) AclDecision {
	net.t.Helper()
	rules, err := NewAclState(testPairedAclRows(), net.log.State())
	if err != nil {
		net.t.Fatal(err)
	}
	return rules.MayDial(AclSidecarSubject(from.sidecarId), AclSidecarSubject(to.sidecarId), time.UnixMilli(net.timeMs))
}

// A pair ends once one of the two is the network's store: on that device neither reaches the other any more, and they
// can't be paired again. So a paired device isn't made the store before its person ended the pair
// (IndexerStoreElsewhereError).
func TestPairedEndsWhereOneOfTheTwoBecomesTheStore(t *testing.T) {
	world := newStoragePairTestWorld(t)
	laptop, phone := world.laptop.owner, world.phoneThere
	if !world.dial(world.laptop, phone, laptop).Allowed || !world.dial(world.laptop, laptop, phone).Allowed ||
		!world.dial(world.phone, world.laptopThere, world.phone.owner).Allowed {
		t.Fatal("the two don't reach each other as a pair")
	}
	world.designate()
	if decision := world.dial(world.laptop, phone, laptop); decision.Allowed || decision.Reason != AclReasonUnadmitted {
		t.Errorf("the phone's dial of the store: %+v", decision)
	}
	if decision := world.dial(world.laptop, laptop, phone); decision.Allowed {
		t.Errorf("the store's dial of the phone: %+v", decision)
	}
	// the phone's own log knows nothing of it
	if !world.dial(world.phone, world.laptopThere, world.phone.owner).Allowed {
		t.Error("the phone's own log ended the pair")
	}
	world.laptop.mustRefuse(laptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		world.laptop.admission(world.laptop.device("a later phone", world.laptop.ownerMemberId), nil, false, 0, configCapabilityPaired), ErrConfigRule)
}

// An empty phone that was paired with the device that became the store doesn't join by the pair alone. It keeps its own
// store until a person at the store lets it in as a full device, which the pair doesn't stand in the way of, and then
// joins with no number to compare.
func TestStorageJoinEmptyPairedPhoneWaitsToBeLetIn(t *testing.T) {
	world := newStoragePairTestWorld(t)
	world.designate()
	store := newStorageJoinTestStore(world.laptop)
	holderId := world.laptop.owner.sidecarId
	phone := newStorageJoinTestDevice(t, world.laptop.networkId, world.phone.owner)
	phone.islandHolds(world.phone, nil, true, nil)
	phone.holders.serve(holderId, store)
	phone.listing.set(storageJoinTestEntry(world.laptop.owner, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.laptop)))
	status := phone.pass()
	candidate := status.Candidate(holderId)
	if status.Joined != nil || status.Stage != StorageJoinAdmission || candidate == nil || !candidate.Verified ||
		candidate.ConfirmedBy != StorageJoinConfirmedPaired || candidate.Admitted {
		t.Fatalf("by the pair alone: %+v %+v", status, candidate)
	}
	if inUse := phone.inUse(); inUse.Mode != StorageModeIsland {
		t.Fatalf("before it's let in %+v is in use", inUse)
	}

	// a request for the paired phone still opens at the store, and the full admission takes the pair's place
	phoneId, memberId := world.phoneThere.sidecarId, world.phoneThere.memberId
	settled := func() bool {
		authority := newTestActAuthority()
		authority.sidecars[phoneId] = &AclSidecar{MemberId: memberId, Row: world.laptop.log.State().SidecarRow(phoneId)}
		return sidecarAdmissionSettled(authority, &sidecarApprovalRecord{Kind: SidecarApprovalAdmission, SidecarId: &phoneId, MemberId: &memberId})
	}
	if settled() {
		t.Error("the pair counts as let in")
	}
	world.laptop.admitDevice(world.laptop.owner, world.phoneThere, 0)
	if !settled() {
		t.Error("the phone that was let in is still asked for")
	}
	store.publish(world.laptop)
	status = phone.pass()
	if status.Joined == nil || status.Joined.ConfirmedBy != StorageJoinConfirmedPaired || status.Joined.HolderId != holderId {
		t.Fatalf("once let in: %+v", status)
	}
	if inUse := phone.inUse(); inUse.Mode != StorageModeNetwork || inUse.HolderId == nil || *inUse.HolderId != holderId {
		t.Fatalf("once let in %+v is in use", inUse)
	}
}
