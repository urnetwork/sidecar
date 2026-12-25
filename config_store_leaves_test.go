package sidecar

// The store indexer leaving member devices, each on an island of its own.

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	testReasonUnpaired = bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED
	testReasonLost     = bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST
)

// §11.13.1's move back into one device's island: the store indexer, and no other device, leaves each member device on an
// island of its own, the network's first device included. What they signed stands: the device that keeps the store was
// consented by the first one and stays so when that one pairs again, when a store indexer stands again, and when each
// joins that store under the key it had.
func TestStoreIndexerLeavesMemberDevices(t *testing.T) {
	net := newTestConfigNet(t)
	laptop, phone := net.device("laptop", net.ownerMemberId), net.device("phone", net.ownerMemberId)
	net.admitDevice(net.owner, laptop, 0)
	net.admitDevice(net.owner, phone, 0)
	leave := func(device testConfigDevice) *bridge.SidecarRevoke { return net.revocation(device, testReasonUnpaired) }
	owns := func(device testConfigDevice, want bool) {
		t.Helper()
		if net.log.State().OwnersConsentedDevice(device.sidecarId, time.UnixMilli(net.timeMs)) != want {
			t.Fatalf("at %d an Owner's consented device is %t", net.n, !want)
		}
	}
	row := func(device testConfigDevice) *bridge.SidecarRow { return net.log.State().SidecarRow(device.sidecarId) }
	owns(laptop, true)

	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, leave(phone), ErrConfigRule)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(laptop))
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, leave(phone), ErrConfigRule)
	net.mustRefuse(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, leave(laptop), ErrConfigRule)
	for _, device := range []testConfigDevice{net.owner, phone} {
		before, admittedAt := net.log.State(), row(device).GetAdmittedAt()
		net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, leave(device))
		if !configUnpairedAdmission(row(device), device.sidecarId) || row(device).GetAdmittedAt() != admittedAt {
			t.Fatalf("left at %d as %v", net.n, row(device))
		}
		// its keys rotate as any removed device's
		if commits := net.log.State().MayCommit(laptop.sidecarId, device.sidecarId); !commits.Remove || !commits.Rotate {
			t.Errorf("a left device's commits %+v", commits)
		}
		if dropped, err := GkmHoldersDropped(before, net.log.State(), testConfigId("config repo"), time.UnixMilli(net.timeMs)); err != nil || len(dropped) == 0 {
			t.Errorf("a left device dropped %v, %v", dropped, err)
		}
		owns(device, false)
	}
	owns(laptop, true)

	pair := func(device testConfigDevice) *protocol.SidecarAdmit {
		return net.admission(device, nil, false, 0, configCapabilityPaired)
	}
	net.mustRefuse(laptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT, pair(net.owner), ErrConfigRule)
	net.mustPost(laptop, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: net.header(), SidecarId: laptop.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	})
	stale := leave(net.owner)
	other := pair(net.owner)
	other.IdentityPublicKey = net.device("another identity", net.ownerMemberId).publicKey()
	net.mustRefuse(laptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT, other, ErrConfigRule)
	admittedAt := row(net.owner).GetAdmittedAt()
	net.admitDevice(laptop, net.owner, configCapabilityPaired)
	if paired := row(net.owner); !configPairedAdmissionRow(paired, net.owner.sidecarId) || !configFormerMemberDevice(paired) ||
		paired.GetAdmittedAt() != admittedAt || paired.GetLiveSince() != net.n || paired.GetRevokedAt() != 0 {
		t.Fatalf("paired again as %v", paired)
	}
	owns(net.owner, false)
	owns(laptop, true)
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_ADMISSION_CONFIRM, &protocol.AdmissionConfirm{
		Header: net.header(), SidecarId: phone.sidecarId.Bytes(),
	}, ErrConfigRule)
	net.mustRefuse(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, stale, ErrConfigRule)
	net.fold(laptop, net.n, 1)
	net.everyVerifierAgrees()

	// a store indexer again, which both join: one paired since, one not
	net.mustPost(laptop, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(laptop))
	owns(laptop, true)
	for _, device := range []testConfigDevice{net.owner, phone} {
		net.admitDevice(laptop, device, 0)
		if joined := row(device); !configRowMemberDevice(joined) || joined.GetRevokedAt() != 0 || joined.GetLiveSince() != net.n {
			t.Fatalf("joined as %v", joined)
		}
		owns(device, true)
	}
	owns(laptop, true)
	net.everyVerifierAgrees()
}

// A device lost after the store left it never comes back under the key it had.
func TestStoreIndexerLeftDeviceIsLost(t *testing.T) {
	net := newTestConfigNet(t)
	laptop, phone := net.device("laptop", net.ownerMemberId), net.device("phone", net.ownerMemberId)
	net.admitDevice(net.owner, laptop, 0)
	net.admitDevice(net.owner, phone, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(laptop))
	net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(phone, testReasonUnpaired))
	net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(phone, testReasonLost))
	net.mustRefuse(laptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(phone, nil, false, 0, 0), ErrConfigRule)
	net.everyVerifierAgrees()
}

// An Admin who admits a left device again gives it no consent of its member's: that ended as the store left it, and what
// the device signed before stands.
func TestStoreIndexerLeftDeviceComesBackWithoutConsent(t *testing.T) {
	net := newTestConfigNet(t)
	laptop, desk := net.device("laptop", net.ownerMemberId), net.device("desk", testConfigId("desk member"))
	net.admitDevice(net.owner, laptop, 0)
	net.admitMember(net.owner, desk.memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.admitDevice(net.owner, desk, configCapabilityFormer)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{desk.memberId.Bytes()},
	})
	phone := net.device("phone", testConfigId("phone member"))
	net.admitMember(net.owner, phone.memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.admitDevice(net.owner, phone, configCapabilityFormer)
	consented := func(want bool) *AclState {
		t.Helper()
		acl, err := net.log.State().Acl()
		if err != nil {
			t.Fatal(err)
		}
		if acl.ConsentedFor(phone.sidecarId, phone.memberId) != want {
			t.Fatalf("at %d the phone is consented %t", net.n, !want)
		}
		return acl
	}
	consented(true)
	signedAt := net.n
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(laptop))
	net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(phone, testReasonUnpaired))
	if acl := consented(false); !acl.ConsentedForBeforeRemoval(phone.sidecarId, phone.memberId, signedAt) {
		t.Error("what the phone signed before the store left it does not stand")
	}
	net.admitDevice(desk, phone, 0)
	acl := consented(false)
	if !acl.consentSignerCounts(phone.sidecarId.Bytes(), phone.memberId, signedAt+1) {
		t.Error("what the phone signed before it came back does not stand")
	}
	if acl.consentSignerCounts(phone.sidecarId.Bytes(), phone.memberId, net.n+1) {
		t.Error("an Admin's admission gave the phone its member's consent")
	}
	net.fold(laptop, net.n, 1)
	net.everyVerifierAgrees()
	consented(false)
}
