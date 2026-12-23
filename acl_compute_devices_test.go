// The device-only implicit default on synthetic signed config logs.

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A phone and a desktop can each carry an attach to the other. The
// grant covers neither another user nor SSH itself.
func TestAclOwnDeviceAttachDefault(t *testing.T) {
	net := newTestEnclaveNet(t)
	desktop := net.device("desktop", net.member)
	net.admitDevice(net.sponsorDevice, desktop, 0)
	source, target := AclSidecarSubject(net.sponsorDevice.sidecarId), AclSidecarSubject(desktop.sidecarId)
	now := time.UnixMilli(net.timeMs)
	acl := testConsentReplayAcl(t, net.log.State())
	if !acl.AllowsDeviceHarnessAttach(source, target, "agent", now) || !acl.AllowsDeviceHarnessAttach(target, source, "agent", now) {
		t.Fatal("another device of the same member could not attach")
	}
	for _, user := range []string{"", "edit", "root", "Agent", "agent "} {
		if acl.AllowsDeviceHarnessAttach(source, target, user, now) {
			t.Errorf("allowed user %q", user)
		}
	}
	if acl.AllowsDeviceHarnessAttach(source, source, "agent", now) ||
		acl.ComputeAllows(source, AclComputeTarget{Subject: target}, protocol.AclAction_ACL_ACTION_SSH, now).Allowed {
		t.Fatal("the device-only default granted a local loop or a general SSH login")
	}
	blocked := source
	blocked.Deny = AclReasonAbuseHalt
	if acl.AllowsDeviceHarnessAttach(blocked, target, "agent", now) || acl.AllowsDeviceHarnessAttach(target, blocked, "agent", now) {
		t.Fatal("the default bypassed a supplied denial")
	}
	rows := aclRowsCopy(acl.rows)
	rows.HasDocument = true
	explicit, err := NewAclState(rows, net.log.State())
	if err != nil {
		t.Fatal(err)
	}
	if explicit.AllowsDeviceHarnessAttach(source, target, "agent", now) {
		t.Fatal("an explicit document inherited an implicit attach")
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: desktop.sidecarId.Bytes(), SuspendId: aclTestSuspendId("desktop"),
	})
	acl = testConsentReplayAcl(t, net.log.State())
	if acl.AllowsDeviceHarnessAttach(source, target, "agent", now) || acl.AllowsDeviceHarnessAttach(target, source, "agent", now) {
		t.Fatal("the suspended device kept its attach right")
	}
}

// An administrator, a non-sidecar or a forged member field confers no reach.
func TestAclOwnDeviceAttachOtherMemberNeedsGrant(t *testing.T) {
	net := newTestEnclaveNet(t)
	target := AclSidecarSubject(net.sponsorDevice.sidecarId)
	other := AclSidecarSubject(net.owner.sidecarId)
	other.MemberId = net.member
	acl := testConsentReplayAcl(t, net.log.State())
	for _, source := range []AclSubject{other, AclSidecarSubject(testConfigId("unknown")), {Kind: AclSubjectClient, Id: net.owner.sidecarId, MemberId: net.member}} {
		if acl.AllowsDeviceHarnessAttach(source, target, "agent", time.UnixMilli(net.timeMs)) {
			t.Fatal("another member attached without a grant")
		}
	}
}

// Sponsoring a tagged incarnation gives it no device attachment right.
func TestAclOwnDeviceAttachNeverTagged(t *testing.T) {
	net := newTestEnclaveNet(t)
	tagged := net.incarnation("incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(tagged, net.member, testConfigId("enclave")))
	source, target := AclSidecarSubject(net.sponsorDevice.sidecarId), AclSidecarSubject(tagged.sidecarId)
	now := time.UnixMilli(net.timeMs)
	acl := testConsentReplayAcl(t, net.log.State())
	if acl.AllowsDeviceHarnessAttach(source, target, "agent", now) || acl.AllowsDeviceHarnessAttach(target, source, "agent", now) {
		t.Fatal("a tagged incarnation passed as a member device")
	}
}

// A device paired with this island's own attaches to it and is attached to, as the member's device is (D-ACL-29). It is
// no member device for any other rule, two paired devices are nothing to one another, and a denial, an explicit
// document and the unpairing end it.
func TestAclPairedDeviceAttachesToItsIslandsDevice(t *testing.T) {
	net := newTestEnclaveNet(t)
	laptop, tablet := net.admitPaired("laptop"), net.admitPaired("tablet")
	own, paired, other := AclSidecarSubject(net.owner.sidecarId), AclSidecarSubject(laptop.sidecarId), AclSidecarSubject(tablet.sidecarId)
	now := time.UnixMilli(net.timeMs)
	acl := testConsentReplayAcl(t, net.log.State())
	if !acl.AllowsDeviceHarnessAttach(own, paired, "agent", now) || !acl.AllowsDeviceHarnessAttach(paired, own, "agent", now) {
		t.Fatal("a paired device could not attach, or be attached to")
	}
	if acl.AllowsDeviceHarnessAttach(paired, other, "agent", now) || acl.AllowsDeviceHarnessAttach(own, paired, "root", now) ||
		acl.AllowsDeviceHarnessAttach(paired, AclSidecarSubject(net.sponsorDevice.sidecarId), "agent", now) {
		t.Fatal("a pairing opened more than this island's own device to the paired one, as agent")
	}
	if acl.harnessDeviceMember(paired, net.timeMs) != (Id{}) {
		t.Fatal("a paired device passed as a device of the member's")
	}
	if member, isPaired := acl.harnessAttachMember(paired, net.timeMs); member != net.ownerMemberId || !isPaired {
		t.Fatalf("a paired device's attach member: %s, paired %t", member, isPaired)
	}
	blocked := paired
	blocked.Deny = AclReasonAbuseHalt
	if acl.AllowsDeviceHarnessAttach(blocked, own, "agent", now) {
		t.Fatal("a pairing bypassed a supplied denial")
	}
	rows := aclRowsCopy(acl.rows)
	rows.HasDocument = true
	explicit, err := NewAclState(rows, net.log.State())
	if err != nil {
		t.Fatal(err)
	}
	if explicit.AllowsDeviceHarnessAttach(paired, own, "agent", now) {
		t.Fatal("an explicit document inherited a pairing's attach")
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED))
	acl = testConsentReplayAcl(t, net.log.State())
	if acl.AllowsDeviceHarnessAttach(paired, own, "agent", time.UnixMilli(net.timeMs)) || acl.AllowsDeviceHarnessAttach(own, paired, "agent", time.UnixMilli(net.timeMs)) {
		t.Fatal("an unpaired device kept its attach")
	}
}

// The same signed admissions on both readers before the enclaves base.
func TestAclOwnDeviceAttachBeforeFeatureRefusedAlike(t *testing.T) {
	net := newTestConfigNet(t)
	desktop := net.device("desktop", net.ownerMemberId)
	net.admitDevice(net.owner, desktop, 0)
	for _, log := range []*ConfigLog{net.log, net.newReader()} {
		acl := testConsentReplayAcl(t, log.State())
		if log.State().AuthFeatureOn(AuthFeatureEnclaves) ||
			acl.AllowsDeviceHarnessAttach(AclSidecarSubject(net.owner.sidecarId), AclSidecarSubject(desktop.sidecarId), "agent", time.UnixMilli(net.timeMs)) {
			t.Fatal("the feature was off at this base")
		}
	}
}
