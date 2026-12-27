// The own-device default on synthetic signed config logs.

package sidecar

import (
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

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
	if by, explicitBy := acl.deviceHarnessDeniedBy(source, now), explicit.deviceHarnessDeniedBy(source, now); by != "" || explicitBy != RemoteHarnessDeniedByPolicy {
		t.Errorf("the implicit rule is off by %q, with an access policy by %q", by, explicitBy)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: desktop.sidecarId.Bytes(), SuspendId: aclTestSuspendId("desktop"),
	})
	for _, acl := range []*AclState{testConsentReplayAcl(t, net.log.State()), testAclAttachPolicy(t, net.log.State(), nil)} {
		if acl.AllowsDeviceHarnessAttach(source, target, "agent", now) || acl.AllowsDeviceHarnessAttach(target, source, "agent", now) {
			t.Fatal("the suspended device kept its attach right")
		}
		if by, from := acl.deviceHarnessTargetDeniedBy(source, target, now), acl.deviceHarnessDeniedBy(target, now); by != RemoteHarnessDeniedByDevice || from != RemoteHarnessDeniedByDevice {
			t.Errorf("the suspended device is kept apart by %q, and as the caller by %q", by, from)
		}
	}
}

// A policy with a Team's attach rule leaves a member's own devices their attach until its compute block turns it off,
// and opens it to nobody else: no other member, no other user, no SSH, no suspended device (QD-2006).
func TestAclOwnDeviceAttachUnderPolicy(t *testing.T) {
	net := newTestEnclaveNet(t)
	desktop := net.device("desktop", net.member)
	net.admitDevice(net.sponsorDevice, desktop, 0)
	source, target, other := AclSidecarSubject(net.sponsorDevice.sidecarId), AclSidecarSubject(desktop.sidecarId), AclSidecarSubject(net.owner.sidecarId)
	now := time.UnixMilli(net.timeMs)
	for _, off := range []bool{false, true} {
		acl := testAclAttachSwitch(t, net.log.State(), off)
		if acl.AllowsDeviceHarnessAttach(source, target, "agent", now) == off || acl.AllowsDeviceHarnessAttach(target, source, "agent", now) == off {
			t.Fatalf("a policy that turns attaching off %t decided it the other way", off)
		}
		if acl.AllowsDeviceHarnessAttach(other, target, "agent", now) || acl.AllowsDeviceHarnessAttach(target, other, "agent", now) {
			t.Fatal("a policy let another member's device attach")
		}
		if acl.AllowsDeviceHarnessAttach(source, target, "root", now) ||
			acl.ComputeAllows(source, AclComputeTarget{Subject: target}, protocol.AclAction_ACL_ACTION_SSH, now).Allowed {
			t.Fatal("the default gave more than the attach under a policy")
		}
		if by := acl.deviceHarnessDeniedBy(source, now); off && by != RemoteHarnessDeniedByPolicy || !off && by != "" {
			t.Errorf("a policy that turns attaching off %t: off by %q", off, by)
		}
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: desktop.sidecarId.Bytes(), SuspendId: aclTestSuspendId("desktop"),
	})
	acl := testAclAttachPolicy(t, net.log.State(), nil)
	if acl.AllowsDeviceHarnessAttach(source, target, "agent", now) || acl.AllowsDeviceHarnessAttach(target, source, "agent", now) {
		t.Fatal("a suspended device kept its attach under a policy")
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
	for _, acl := range []*AclState{testConsentReplayAcl(t, net.log.State()), testAclAttachPolicy(t, net.log.State(), nil)} {
		if acl.AllowsDeviceHarnessAttach(source, target, "agent", now) || acl.AllowsDeviceHarnessAttach(target, source, "agent", now) {
			t.Fatal("a tagged incarnation passed as a member device")
		}
	}
}

// The row a Team's attach rule compiles to.
func testAclAttachRule() *protocol.AclRule {
	return &protocol.AclRule{
		RuleId: testConfigId("attach rule").Bytes(), Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_ATTACH)},
		SrcAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()},
		Targets:  []*protocol.AclTarget{{Atom: AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF).Bytes()}},
	}
}

// The state's acl under an access policy that is a Team's attach rule alone, its row as edit leaves it.
func testAclAttachPolicy(t *testing.T, state *ConfigState, edit func(rule *protocol.AclRule)) *AclState {
	t.Helper()
	rule := testAclAttachRule()
	if edit != nil {
		edit(rule)
	}
	rows := aclRowsCopy(testConsentReplayAcl(t, state).rows)
	rows.HasDocument = true
	rows.Rules = []*protocol.AclRule{rule}
	acl, err := NewAclState(rows, state)
	if err != nil {
		t.Fatal(err)
	}
	return acl
}

// The policy the state reads: a Team's attach rule, and the compute block's own switch, which wins over it.
func testAclAttachSwitch(t *testing.T, state *ConfigState, off bool) *AclState {
	t.Helper()
	rows := aclRowsCopy(testAclAttachPolicy(t, state, nil).rows)
	if off {
		rows.ComputeRows = &protocol.AclComputeRows{SearchEnabled: true, OwnDeviceAttachOff: true}
	}
	acl, err := NewAclState(rows, state)
	if err != nil {
		t.Fatal(err)
	}
	return acl
}

// Under a policy the attach rule gives a person's two devices each other's Harness, and only in the form a compile
// writes: a row holding anything more, or something else, gives nothing.
func TestAclOwnDeviceAttachTakesOneFormOfRule(t *testing.T) {
	net := newTestEnclaveNet(t)
	desktop := net.device("desktop", net.member)
	net.admitDevice(net.sponsorDevice, desktop, 0)
	source, target := AclSidecarSubject(net.sponsorDevice.sidecarId), AclSidecarSubject(desktop.sidecarId)
	now := time.UnixMilli(net.timeMs)
	attach := uint32(protocol.AclAction_ACL_ACTION_ATTACH)
	other := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()
	for _, c := range []struct {
		name string
		edit func(rule *protocol.AclRule)
		want bool
	}{
		{name: "the rule", want: true},
		{name: "beside dial", edit: func(rule *protocol.AclRule) { rule.Actions = []uint32{1, attach} }},
		{name: "beside an action this build doesn't know", edit: func(rule *protocol.AclRule) { rule.Actions = []uint32{attach, attach + 1} }},
		{name: "ssh alone", edit: func(rule *protocol.AclRule) { rule.Actions = []uint32{uint32(protocol.AclAction_ACL_ACTION_SSH)} }},
		{name: "every member's devices", edit: func(rule *protocol.AclRule) { rule.Targets[0].Atom = other }},
		{name: "a second target", edit: func(rule *protocol.AclRule) { rule.Targets = append(rule.Targets, &protocol.AclTarget{Atom: other}) }},
		{name: "no target", edit: func(rule *protocol.AclRule) { rule.Targets = nil }},
		{name: "an end", edit: func(rule *protocol.AclRule) { rule.Expires = net.timeMs + 60*60*1000 }},
		{name: "ports", edit: func(rule *protocol.AclRule) { rule.PortsLimited = true }},
		{name: "a via", edit: func(rule *protocol.AclRule) { rule.Via = []*protocol.AclTarget{{Atom: other}} }},
		{name: "a field this build doesn't know", edit: func(rule *protocol.AclRule) {
			rule.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 100, protowire.VarintType), 1))
		}},
		{name: "a caller outside its src", edit: func(rule *protocol.AclRule) {
			rule.SrcAtoms = [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_OWNER).Bytes()}
		}},
	} {
		acl := testAclAttachPolicy(t, net.log.State(), c.edit)
		there := acl.AllowsDeviceHarnessAttach(source, target, "agent", now)
		back := acl.AllowsDeviceHarnessAttach(target, source, "agent", now)
		by := acl.deviceHarnessDeniedBy(source, now)
		if there != c.want || back != c.want || (by == "") != c.want || (!c.want && by != RemoteHarnessDeniedByPolicy) {
			t.Errorf("%s: allowed %t and back %t, denied by %q", c.name, there, back, by)
		}
	}
	acl := testAclAttachPolicy(t, net.log.State(), nil)
	for _, action := range []protocol.AclAction{protocol.AclAction_ACL_ACTION_SSH, protocol.AclAction_ACL_ACTION_ATTACH} {
		if acl.ComputeAllows(source, AclComputeTarget{Subject: target}, action, now).Allowed {
			t.Errorf("the attach rule answers a check of %s", AclActionName(action))
		}
	}
	if acl.MayDial(source, target, now).Allowed || acl.Reach(source, target, now).Allowed || acl.AllowsDeviceHarnessAttach(source, target, "root", now) {
		t.Error("the attach rule gave a dial or another user")
	}
	// a device that doesn't stand is refused for that, and the policy isn't named
	unknown := AclSidecarSubject(testConfigId("unknown"))
	if by := acl.deviceHarnessDeniedBy(unknown, now); by != RemoteHarnessDeniedByDevice {
		t.Errorf("an unknown device is kept apart by %q", by)
	}
	if by, own := acl.deviceHarnessTargetDeniedBy(source, unknown, now), acl.deviceHarnessTargetDeniedBy(source, target, now); by != RemoteHarnessDeniedByDevice || own != "" {
		t.Errorf("another device that is unknown is kept apart by %q, one that stands by %q", by, own)
	}
}

// A device paired with this island's own attaches to it and is attached to, as the member's device is (D-ACL-29). It is
// no member device for any other rule, two paired devices are nothing to one another, and a denial, a policy that
// turns attaching off and the unpairing end it.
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
	for _, off := range []bool{false, true} {
		if testAclAttachSwitch(t, net.log.State(), off).AllowsDeviceHarnessAttach(paired, own, "agent", now) == off {
			t.Fatalf("a policy that turns attaching off %t decided a paired device's the other way", off)
		}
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
		by := acl.deviceHarnessDeniedBy(AclSidecarSubject(net.owner.sidecarId), time.UnixMilli(net.timeMs))
		if by != RemoteHarnessDeniedByFeature {
			t.Errorf("the implicit rule is off by %q", by)
		}
	}
}
