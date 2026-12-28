//go:build !js && !ios && !android && !sdk_mobile_bind

// Who may approve a new device, on real Sidecars whose authority is a log every reader verifies (owner decisions 110,
// 112, 126; §5.6's signers row; DESIGN-UI TM3): an Owner's, Admin's or IT admin's device for any member outside the
// AdminSet with one signature, never making the device its member's reader; an AdminSet member's by a proposal another
// admin cosigns; nobody else, and nothing signed for them.

package sidecartest

import (
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const testInvited = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED)

// A world of hosts that hold the network's anchor, so an item carries its safety number.
func newTestApprovalsWorld(t *testing.T) *Fs98World {
	t.Helper()
	world := NewFs98World(t, newTestNet(t), &Fs98Settings{RecoveryBindings: true})
	t.Cleanup(world.Close)
	return world
}

// The host's open item for the device, nil for none.
func testAdmissionItem(host *Fs98Host, sidecarId sidecar.Id) *sidecar.SidecarApprovalItem {
	items := host.Pending()
	index := slices.IndexFunc(items, func(item *sidecar.SidecarApprovalItem) bool {
		return item.Kind == sidecar.SidecarApprovalAdmission && item.SidecarId != nil && *item.SidecarId == sidecarId
	})
	if index < 0 {
		return nil
	}
	return items[index]
}

// Each role that admits approves another member's device alone. The member is alarmed, and the device reads nothing of
// the member's own until the member confirms it. One test a role: a process holds one Net at a time.
func TestOwnerApprovesAnotherMembersDevice(t *testing.T) {
	testRoleApprovesAnotherMembersDevice(t, "owner")
}

// The same for an Admin.
func TestAdminApprovesAnotherMembersDevice(t *testing.T) {
	testRoleApprovesAnotherMembersDevice(t, "admin")
}

// The same for an IT admin.
func TestItAdminApprovesAnotherMembersDevice(t *testing.T) {
	testRoleApprovesAnotherMembersDevice(t, "it admin")
}

// One role's approval, in a network of its own.
func testRoleApprovesAnotherMembersDevice(t *testing.T, role string) {
	t.Helper()
	world := newTestApprovalsWorld(t)
	admission := world.Admission()
	owner := admission.Owner()
	approverId := owner.MemberId
	if role != "owner" {
		approverId = admission.AdmitMember(owner, role, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	}
	approver := world.AddHost(role+" laptop", approverId, owner, testInvited)
	switch role {
	case "admin":
		admission.MustLand(admission.Sign(owner, bridge.SignedType_SIGNED_ADMIN_SET,
			admission.AdminSet([]sidecar.Id{owner.MemberId}, []sidecar.Id{approverId}, 0)))
	case "it admin":
		admission.MustLand(admission.Sign(owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
			Header: admission.Header(), Owners: [][]byte{owner.MemberId.Bytes()}, ItAdmins: [][]byte{approverId.Bytes()}}))
	}
	memberId, first := admission.ConsentedMember("m")
	world.Settle()

	phone := admission.Device("m phone", memberId)
	approvalId := approver.OpenAdmission(phone, 0)
	item := testAdmissionItem(approver, phone.SidecarId)
	if item == nil || !slices.Equal(item.Decisions, []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny}) ||
		item.SignaturesNeeded != 1 || item.SignatureCount != 0 || len(item.SafetyNumber) != 60 {
		t.Fatalf("%s: the item: %+v", role, item)
	}
	before := admission.Tip().GetVersion()
	if err := approver.Decide(approvalId, sidecar.SidecarDecisionApprove); err != nil {
		t.Fatalf("%s: %v", role, err)
	}
	if !admission.Admitted(phone) || admission.Tip().GetVersion() != before+1 {
		t.Fatalf("%s: admitted %t after %d entries", role, admission.Admitted(phone), admission.Tip().GetVersion()-before)
	}
	if admission.Consented(phone, memberId) {
		t.Fatalf("%s: an admin's admission made the device its member's reader", role)
	}
	if testAdmissionItem(approver, phone.SidecarId) != nil {
		t.Fatalf("%s: the decided item still waits", role)
	}
	admission.MustLand(admission.Sign(first, bridge.SignedType_SIGNED_OWNER_CONFIRM, admission.OwnerConfirm(phone)))
	if !admission.Consented(phone, memberId) {
		t.Fatalf("%s: the member's own confirmation did not consent it", role)
	}
}

// A device whose signature would not count is offered no approval, and one forced signs nothing: another member's, a
// billing admin's, a read_only one of an Owner's, one of an Owner's its member has not consented to, and the new
// device's own.
func TestDeviceThatMayNotAdmitSignsNothing(t *testing.T) {
	world := newTestApprovalsWorld(t)
	admission := world.Admission()
	owner := admission.Owner()
	memberId, _ := admission.ConsentedMember("m")
	billingId := admission.AdmitMember(owner, "billing", bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN)
	otherId := admission.AdmitMember(owner, "other", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	secondOwnerId := admission.AdmitMember(owner, "second owner", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	hosts := []*Fs98Host{
		world.AddHost("other laptop", otherId, owner, testInvited),
		world.AddHost("billing laptop", billingId, owner, testInvited),
		world.AddHost("owner page", owner.MemberId, owner, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)),
	}
	// who has no device of their own becomes no Owner
	world.AddHost("second owner phone", secondOwnerId, owner, testInvited)
	admission.MustLand(admission.Sign(owner, bridge.SignedType_SIGNED_ADMIN_SET,
		admission.AdminSet([]sidecar.Id{owner.MemberId, secondOwnerId}, nil, 0)))
	// admitted by the first owner alone and from no invite, so the second owner has not consented to it
	hosts = append(hosts, world.AddHost("second owner laptop", secondOwnerId, owner, 0))
	world.Settle()
	phone := admission.Device("m phone", memberId)
	for _, host := range hosts {
		approvalId := host.OpenAdmission(phone, 0)
		if item := testAdmissionItem(host, phone.SidecarId); item == nil || !slices.Equal(item.Decisions, []string{sidecar.SidecarDecisionDeny}) {
			t.Errorf("%s: %+v", host.Name, item)
		}
		before := admission.Tip().GetVersion()
		if err := host.Decide(approvalId, sidecar.SidecarDecisionApprove); !errors.Is(err, sidecar.ErrSidecarApprovalNotEligible) {
			t.Errorf("%s: approve: %v", host.Name, err)
		}
		if admission.Tip().GetVersion() != before || admission.Admitted(phone) {
			t.Errorf("%s signed something", host.Name)
		}
		if _, err := host.Sidecar.Sidecar().OpenDeviceAdmission(admission.Context(), phone.SidecarId, memberId); !errors.Is(err, sidecar.ErrSidecarApprovalNotEligible) {
			t.Errorf("%s: open: %v", host.Name, err)
		}
	}
}

// An admin whose role ended between the item's opening and the yes signs nothing: the right is the newest state's.
func TestApprovalFollowsTheNewestRole(t *testing.T) {
	world := newTestApprovalsWorld(t)
	admission := world.Admission()
	owner := admission.Owner()
	adminId := admission.AdmitMember(owner, "admin", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	admin := world.AddHost("admin laptop", adminId, owner, testInvited)
	set := func(admins ...sidecar.Id) {
		admission.MustLand(admission.Sign(owner, bridge.SignedType_SIGNED_ADMIN_SET, admission.AdminSet([]sidecar.Id{owner.MemberId}, admins, 0)))
		world.Settle()
	}
	set(adminId)
	memberId, _ := admission.ConsentedMember("m")
	phone := admission.Device("m phone", memberId)
	approvalId := admin.OpenAdmission(phone, 0)
	if item := testAdmissionItem(admin, phone.SidecarId); item == nil || !slices.Contains(item.Decisions, sidecar.SidecarDecisionApprove) {
		t.Fatalf("the admin's item: %+v", item)
	}
	set()
	if err := admin.Decide(approvalId, sidecar.SidecarDecisionApprove); !errors.Is(err, sidecar.ErrSidecarApprovalNotEligible) {
		t.Fatalf("a former admin's approve: %v", err)
	}
	if admission.Admitted(phone) {
		t.Fatal("admitted")
	}
}

// self_admit off: the member's own device no longer admits its member's next one, which its item says at once, and an
// admin's does.
func TestSelfAdmitOffLeavesItToAnAdmin(t *testing.T) {
	world := newTestApprovalsWorld(t)
	admission := world.Admission()
	owner := admission.Owner()
	memberId := admission.AdmitMember(owner, "m", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	laptop := world.AddHost("m laptop", memberId, owner, testInvited)
	admin := world.AddHost("owner laptop", owner.MemberId, owner, 0)
	phone := admission.Device("m phone", memberId)
	approvalId := laptop.OpenAdmission(phone, 0)
	if item := testAdmissionItem(laptop, phone.SidecarId); item == nil || !slices.Contains(item.Decisions, sidecar.SidecarDecisionApprove) {
		t.Fatalf("with self_admit on: %+v", item)
	}
	admission.SetServiceSettings(&protocol.ServiceSettings{SelfAdmit: protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF})
	world.Settle()
	if item := testAdmissionItem(laptop, phone.SidecarId); item == nil || !slices.Equal(item.Decisions, []string{sidecar.SidecarDecisionDeny}) {
		t.Fatalf("with self_admit off: %+v", item)
	}
	if err := laptop.Decide(approvalId, sidecar.SidecarDecisionApprove); !errors.Is(err, sidecar.ErrSidecarApprovalNotEligible) {
		t.Fatalf("the member's own approve: %v", err)
	}
	if err := admin.Decide(admin.OpenAdmission(phone, 0), sidecar.SidecarDecisionApprove); err != nil || !admission.Admitted(phone) {
		t.Fatalf("the owner's approve: %v", err)
	}
}

// Three Owners and Admins, so k is 2: an Owner's yes to an admin's new phone files a proposal and admits nothing; every
// other admin's device holds it as an item nobody had to send there, in place of a request it had for the same phone,
// and one's yes completes it. The proposer's item waits with nothing left to answer; a member's device sees none.
func TestAnAdminsDeviceTakesTwoAdmins(t *testing.T) {
	world := newTestApprovalsWorld(t)
	admission := world.Admission()
	owner := admission.Owner()
	bId, _ := admission.ConsentedMember("b")
	cId := admission.AdmitMember(owner, "c", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	mId := admission.AdmitMember(owner, "m", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	ownerHost := world.AddHost("owner laptop", owner.MemberId, owner, 0)
	cHost := world.AddHost("c laptop", cId, owner, testInvited)
	mHost := world.AddHost("m laptop", mId, owner, testInvited)
	admission.MustLand(admission.Sign(owner, bridge.SignedType_SIGNED_ADMIN_SET, admission.AdminSet([]sidecar.Id{owner.MemberId}, []sidecar.Id{bId, cId}, 0)))
	world.Settle()

	phone := admission.Device("b phone", bId)
	cHost.OpenAdmission(phone, 0)
	approvalId := ownerHost.OpenAdmission(phone, 0)
	if item := testAdmissionItem(ownerHost, phone.SidecarId); item == nil || item.SignaturesNeeded != 2 || item.SignatureCount != 0 ||
		!slices.Contains(item.Decisions, sidecar.SidecarDecisionApprove) {
		t.Fatalf("the owner's request: %+v", item)
	}
	if err := ownerHost.Decide(approvalId, sidecar.SidecarDecisionApprove); err != nil {
		t.Fatal(err)
	}
	if admission.Admitted(phone) || len(admission.State().OpenProposalIds()) != 1 {
		t.Fatalf("admitted %t on one signature, %d proposals", admission.Admitted(phone), len(admission.State().OpenProposalIds()))
	}
	waiting := testAdmissionItem(ownerHost, phone.SidecarId)
	if waiting == nil || waiting.SignatureCount != 1 || waiting.SignaturesNeeded != 2 || len(waiting.Decisions) != 0 {
		t.Fatalf("the proposer's item: %+v", waiting)
	}
	if err := ownerHost.Decide(waiting.ApprovalId, sidecar.SidecarDecisionApprove); !errors.Is(err, sidecar.ErrSidecarApprovalNotEligible) {
		t.Fatalf("the proposer cosigned its own proposal: %v", err)
	}
	if item := testAdmissionItem(mHost, phone.SidecarId); item != nil {
		t.Fatalf("a member's device is asked: %+v", item)
	}
	asked := testAdmissionItem(cHost, phone.SidecarId)
	if asked == nil || len(asked.ProposalId) != 32 || asked.SignatureCount != 1 || asked.SignaturesNeeded != 2 || len(asked.SafetyNumber) != 60 ||
		!slices.Contains(asked.Decisions, sidecar.SidecarDecisionApprove) {
		t.Fatalf("c's item: %+v", asked)
	}
	if count := len(cHost.Pending()); count != 1 {
		t.Fatalf("c is asked %d times", count)
	}
	if err := cHost.Decide(asked.ApprovalId, sidecar.SidecarDecisionApprove); err != nil {
		t.Fatal(err)
	}
	if !admission.Admitted(phone) || len(admission.State().OpenProposalIds()) != 0 {
		t.Fatalf("admitted %t, %d proposals", admission.Admitted(phone), len(admission.State().OpenProposalIds()))
	}
	for _, host := range []*Fs98Host{ownerHost, cHost} {
		if item := testAdmissionItem(host, phone.SidecarId); item != nil {
			t.Errorf("%s still holds %+v", host.Name, item)
		}
	}
}

// An admin that dismisses a proposal is not asked again and signs nothing, and another still completes it.
func TestADismissedProposalStaysDismissed(t *testing.T) {
	world := newTestApprovalsWorld(t)
	admission := world.Admission()
	owner := admission.Owner()
	bId := admission.AdmitMember(owner, "b", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	cId := admission.AdmitMember(owner, "c", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	bHost := world.AddHost("b laptop", bId, owner, testInvited)
	cHost := world.AddHost("c laptop", cId, owner, testInvited)
	admission.MustLand(admission.Sign(owner, bridge.SignedType_SIGNED_ADMIN_SET, admission.AdminSet([]sidecar.Id{owner.MemberId}, []sidecar.Id{bId, cId}, 0)))
	phone := admission.Device("owner phone", owner.MemberId)
	admission.Propose(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admission.Admission(phone, nil, false, 0, 0))
	world.Settle()
	item := testAdmissionItem(cHost, phone.SidecarId)
	if item == nil {
		t.Fatal("c is not asked")
	}
	before := admission.Tip().GetVersion()
	if err := cHost.Decide(item.ApprovalId, sidecar.SidecarDecisionDeny); err != nil {
		t.Fatal(err)
	}
	if testAdmissionItem(cHost, phone.SidecarId) != nil || admission.Tip().GetVersion() != before {
		t.Fatal("the dismissed proposal is still asked, or signed")
	}
	if item = testAdmissionItem(bHost, phone.SidecarId); item == nil {
		t.Fatal("b is not asked")
	}
	if err := bHost.Decide(item.ApprovalId, sidecar.SidecarDecisionApprove); err != nil || !admission.Admitted(phone) {
		t.Fatalf("b's yes: %v", err)
	}
}

// A person who recovers by their code while self_admit is off waits for one admin, whose device lists it.
func TestARecoveredDeviceWaitsForAnAdmin(t *testing.T) {
	world := newTestApprovalsWorld(t)
	admission := world.Admission()
	owner := admission.Owner()
	admin := world.AddHost("owner laptop", owner.MemberId, owner, 0)
	memberId, first := admission.ConsentedMember("m")
	key := admission.RecoveryKey(memberId, "m")
	admission.MustLand(admission.Sign(first, bridge.SignedType_SIGNED_RECOVERY_BIND, admission.RecoveryBind(key)))
	admission.SetServiceSettings(&protocol.ServiceSettings{SelfAdmit: protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF})
	phone := admission.Device("m phone", memberId)
	admission.MustLand(admission.SignByRecovery(key, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL,
		admission.Proposal(bridge.SignedType_SIGNED_SIDECAR_ADMIT, admission.Admission(phone, nil, false, 0, 0))))
	world.Settle()
	item := testAdmissionItem(admin, phone.SidecarId)
	if item == nil || item.SignaturesNeeded != 1 || !slices.Contains(item.Decisions, sidecar.SidecarDecisionApprove) {
		t.Fatalf("the owner's item: %+v", item)
	}
	if err := admin.Decide(item.ApprovalId, sidecar.SidecarDecisionApprove); err != nil {
		t.Fatal(err)
	}
	if !admission.Admitted(phone) || !admission.Consented(phone, memberId) {
		t.Fatal("the recovered device is not admitted and consented")
	}
}

// A device that enrolled and waits, known by its id alone: its item carries the key its own binding signed. api naming
// another device, or one already in the log, opens nothing.
func TestOpenDeviceAdmissionReadsTheBinding(t *testing.T) {
	world := newTestApprovalsWorld(t)
	admission := world.Admission()
	owner := admission.Owner()
	memberId, _ := admission.ConsentedMember("m")
	approver := world.AddHost("owner laptop", owner.MemberId, owner, 0)
	waiting, err := world.net.AddSidecarIn("m phone", admission.NetworkId(), sidecar.DefaultSidecarSettings())
	if err != nil {
		t.Fatal(err)
	}
	identity := waiting.Sidecar().Identity()
	running := approver.Sidecar.Sidecar()
	approvalId, err := running.OpenDeviceAdmission(admission.Context(), identity.SidecarId, memberId)
	if err != nil {
		t.Fatal(err)
	}
	item := testAdmissionItem(approver, identity.SidecarId)
	genesisChain := admission.GenesisChain()
	want, err := sidecar.SafetyNumber(genesisChain[:], bridge.SigningKeyHash(identity.IdentityPublicKey))
	if err != nil || item == nil || item.ApprovalId != approvalId || item.SafetyNumber != want {
		t.Fatalf("%+v, want %s, %v", item, want, err)
	}
	if again, err := running.OpenDeviceAdmission(admission.Context(), identity.SidecarId, memberId); err != nil || again != approvalId {
		t.Fatalf("opened twice: %v %v", again, err)
	}
	if err := approver.Decide(approvalId, sidecar.SidecarDecisionApprove); err != nil {
		t.Fatal(err)
	}
	if row := admission.State().SidecarRow(identity.SidecarId); row == nil || row.GetRevokedAt() != 0 {
		t.Fatalf("not admitted: %+v", row)
	}
	if _, err := running.OpenDeviceAdmission(admission.Context(), identity.SidecarId, memberId); !errors.Is(err, sidecar.ErrSidecarAdmissionSettled) {
		t.Fatalf("an admitted device: %v", err)
	}
	if _, err := running.OpenDeviceAdmission(admission.Context(), sidecar.NewId(), memberId); err == nil {
		t.Fatal("a device api does not hold opened an item")
	}
}

// api lists an attacker's device as a colleague's. Its item names the colleague, as api said, and carries the number of
// the key the device signed itself, which is not the one the colleague reads from their own device. An answer that is
// not the device's own binding opens nothing.
func TestAWronglyListedDeviceShowsItsOwnNumber(t *testing.T) {
	world := newTestApprovalsWorld(t)
	admission := world.Admission()
	owner := admission.Owner()
	memberId, _ := admission.ConsentedMember("m")
	approver := world.AddHost("owner laptop", owner.MemberId, owner, 0)
	enrolled := func(name string) *sidecar.SidecarIdentity {
		testSidecar, err := world.net.AddSidecarIn(name, admission.NetworkId(), sidecar.DefaultSidecarSettings())
		if err != nil {
			t.Fatal(err)
		}
		return testSidecar.Sidecar().Identity()
	}
	genesisChain := admission.GenesisChain()
	number := func(identity *sidecar.SidecarIdentity) string {
		safetyNumber, err := sidecar.SafetyNumber(genesisChain[:], bridge.SigningKeyHash(identity.IdentityPublicKey))
		if err != nil {
			t.Fatal(err)
		}
		return safetyNumber
	}
	colleague, attacker := enrolled("m phone"), enrolled("attacker phone")
	running := approver.Sidecar.Sidecar()
	if _, err := running.OpenDeviceAdmission(admission.Context(), attacker.SidecarId, memberId); err != nil {
		t.Fatal(err)
	}
	item := testAdmissionItem(approver, attacker.SidecarId)
	if item == nil || item.MemberId == nil || *item.MemberId != memberId || item.SafetyNumber != number(attacker) || item.SafetyNumber == number(colleague) {
		t.Fatalf("the attacker's device: %+v, the colleague's own shows %s", item, number(colleague))
	}

	api, err := world.net.Api()
	if err != nil {
		t.Fatal(err)
	}
	for _, lie := range []*FakeApiIdentityLie{
		{FromId: attacker.SidecarId, Key: true},
		{FromId: attacker.SidecarId, Binding: true},
		{FromId: attacker.SidecarId, Key: true, Binding: true},
	} {
		api.SetIdentityLie(colleague.SidecarId, lie)
		if _, err := running.OpenDeviceAdmission(admission.Context(), colleague.SidecarId, memberId); !errors.Is(err, sidecar.ErrSidecarAdmissionIdentity) {
			t.Errorf("the attacker's key %t and binding %t as the colleague's: %v", lie.Key, lie.Binding, err)
		}
		if item := testAdmissionItem(approver, colleague.SidecarId); item != nil {
			t.Errorf("the attacker's key %t and binding %t opened %+v", lie.Key, lie.Binding, item)
		}
	}
	api.SetIdentityLie(colleague.SidecarId, nil)
	if _, err := running.OpenDeviceAdmission(admission.Context(), colleague.SidecarId, memberId); err != nil {
		t.Fatal(err)
	}
	if item := testAdmissionItem(approver, colleague.SidecarId); item == nil || item.SafetyNumber != number(colleague) {
		t.Fatalf("the colleague's own: %+v, want %s", item, number(colleague))
	}
}

// Two approvers holding a request for one device: the first yes settles it for the other, whose item closes with
// nothing signed.
func TestAnotherApproversYesClosesTheRequest(t *testing.T) {
	world := newTestApprovalsWorld(t)
	admission := world.Admission()
	owner := admission.Owner()
	secondId := admission.AdmitMember(owner, "second", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	first := world.AddHost("owner laptop", owner.MemberId, owner, 0)
	second := world.AddHost("second laptop", secondId, owner, testInvited)
	admission.MustLand(admission.Sign(owner, bridge.SignedType_SIGNED_ADMIN_SET, admission.AdminSet([]sidecar.Id{owner.MemberId, secondId}, nil, 0)))
	memberId, _ := admission.ConsentedMember("m")
	world.Settle()
	phone := admission.Device("m phone", memberId)
	firstApprovalId, secondApprovalId := first.OpenAdmission(phone, 0), second.OpenAdmission(phone, 0)
	if err := first.Decide(firstApprovalId, sidecar.SidecarDecisionApprove); err != nil {
		t.Fatal(err)
	}
	if item := testAdmissionItem(second, phone.SidecarId); item != nil {
		t.Fatalf("still asked: %+v", item)
	}
	before := admission.Tip().GetVersion()
	if err := second.Decide(secondApprovalId, sidecar.SidecarDecisionApprove); !errors.Is(err, sidecar.ErrSidecarApprovalUnknown) {
		t.Fatalf("a settled item decided: %v", err)
	}
	if admission.Tip().GetVersion() != before {
		t.Fatal("a second admission was signed")
	}
}
