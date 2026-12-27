//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A member's first device (identity_first_device.go), on real Sidecars whose authority is a log every reader verifies:
// what an honest device signs, whoever asks, beside what §8.5's invited clause then says of the device.

package sidecar_test

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

const (
	testFirstInvited  = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED)
	testFirstReadOnly = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	testFirstPaired   = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED)
)

// A network whose owner's laptop is a real Sidecar.
type testFirstDeviceWorld struct {
	t         *testing.T
	world     *sidecartest.Fs98World
	admission *sidecartest.AdmissionNet
	owner     *sidecartest.AdmissionDevice
	host      *sidecartest.Fs98Host
	// ends it before the test does, for one that has a network for each case
	close func()
}

func newTestFirstDeviceWorld(t *testing.T) *testFirstDeviceWorld {
	t.Helper()
	net := sidecartest.NewNet(t.Context(), nil)
	world := sidecartest.NewFs98World(t, net, nil)
	end := sync.OnceFunc(func() {
		world.Close()
		net.Close()
	})
	t.Cleanup(end)
	admission := world.Admission()
	owner := admission.Owner()
	return &testFirstDeviceWorld{
		t: t, world: world, admission: admission, owner: owner, close: end,
		host: world.AddHost("owner laptop", owner.MemberId, owner, 0),
	}
}

// What the owner's laptop answers when it is asked to sign the statement, at the newest state.
func (self *testFirstDeviceWorld) sign(signedType bridge.SignedType, statement proto.Message) error {
	self.t.Helper()
	self.world.Settle()
	body, err := proto.Marshal(statement)
	if err != nil {
		self.t.Fatal(err)
	}
	_, err = self.host.Sidecar.Sidecar().Sign(bridge.SignedPurposeAuthority, signedType, body, nil)
	return err
}

func (self *testFirstDeviceWorld) signAdmission(device *sidecartest.AdmissionDevice, capabilities uint32) error {
	self.t.Helper()
	return self.sign(bridge.SignedType_SIGNED_SIDECAR_ADMIT, self.admission.Admission(device, nil, false, 0, capabilities))
}

func (self *testFirstDeviceWorld) hold(device *sidecartest.AdmissionDevice) (release func()) {
	return sidecar.HoldMemberJoinForTest(self.host.Sidecar.Sidecar(), device.MemberId, device.SidecarId, device.PublicKey())
}

func (self *testFirstDeviceWorld) member(label string) sidecar.Id {
	self.t.Helper()
	return self.admission.AdmitMember(self.owner, label, bridge.MemberRole_MEMBER_ROLE_MEMBER)
}

// A person with no device yet: their first is not opened for approval, an item opened for it offers no approval, and
// nothing is signed for it alone, in a proposal or under the invited bit, which without the proof is a claim.
func TestAMembersFirstDeviceNeedsItsInvitesProof(t *testing.T) {
	world := newTestFirstDeviceWorld(t)
	admission := world.admission
	memberId := world.member("m")
	phone := admission.Device("m phone", memberId)
	world.world.Settle()
	running := world.host.Sidecar.Sidecar()
	if _, err := running.OpenDeviceAdmission(admission.Context(), phone.SidecarId, memberId); !errors.Is(err, sidecar.ErrSidecarFirstDeviceProof) {
		t.Errorf("open: %v", err)
	}

	approvalId := world.host.OpenAdmission(phone, 0)
	items := world.host.Pending()
	index := slices.IndexFunc(items, func(item *sidecar.SidecarApprovalItem) bool { return item.ApprovalId == approvalId })
	if index < 0 || slices.Contains(items[index].Decisions, sidecar.SidecarDecisionApprove) {
		t.Fatalf("the items: %+v", items)
	}
	before := admission.Tip().GetVersion()
	if err := world.host.Decide(approvalId, sidecar.SidecarDecisionApprove); err == nil {
		t.Error("approved")
	}
	for _, capabilities := range []uint32{0, testFirstInvited} {
		if err := world.signAdmission(phone, capabilities); !errors.Is(err, sidecar.ErrSidecarFirstDeviceProof) {
			t.Errorf("capabilities %d: %v", capabilities, err)
		}
		proposal := admission.Proposal(bridge.SignedType_SIGNED_SIDECAR_ADMIT, admission.Admission(phone, nil, false, 0, capabilities))
		proposal.Header = admission.Header()
		if err := world.sign(bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, proposal); !errors.Is(err, sidecar.ErrSidecarFirstDeviceProof) {
			t.Errorf("proposed with capabilities %d: %v", capabilities, err)
		}
	}
	if admission.Tip().GetVersion() != before || admission.Row(phone) != nil {
		t.Error("something landed")
	}
}

// A verified proof admits exactly the device, key and member it names, with the invited bit, and only while it is held.
func TestAProofAdmitsItsOwnDeviceAlone(t *testing.T) {
	world := newTestFirstDeviceWorld(t)
	admission := world.admission
	memberId, otherId := world.member("m"), world.member("other")
	phone := admission.Device("m phone", memberId)
	release := world.hold(phone)
	if err := world.signAdmission(phone, testFirstInvited); err != nil {
		t.Fatalf("the proven device: %v", err)
	}
	anotherKey := *admission.Device("another key", memberId)
	anotherKey.SidecarId = phone.SidecarId
	anotherMember := *phone
	anotherMember.MemberId = otherId
	for _, c := range []struct {
		name         string
		device       *sidecartest.AdmissionDevice
		capabilities uint32
	}{
		{name: "without the bit", device: phone},
		{name: "another device", device: admission.Device("m tablet", memberId), capabilities: testFirstInvited},
		{name: "another key", device: &anotherKey, capabilities: testFirstInvited},
		{name: "another member", device: &anotherMember, capabilities: testFirstInvited},
	} {
		if err := world.signAdmission(c.device, c.capabilities); !errors.Is(err, sidecar.ErrSidecarFirstDeviceProof) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	release()
	release()
	if err := world.signAdmission(phone, testFirstInvited); !errors.Is(err, sidecar.ErrSidecarFirstDeviceProof) {
		t.Errorf("after the approval ended: %v", err)
	}
}

// Which device holds the first place is the consent replay's own answer: an ephemeral or a read_only device admitted
// before leaves it free, so the invited laptop after it is signed for and consented; any other takes it, revoked or not,
// so the bit is refused there, and one admitted with it by another build is not consented.
func TestTheFirstPlaceIsTheConsentRulesOwn(t *testing.T) {
	for _, c := range []struct {
		name         string
		ephemeral    bool
		capabilities uint32
		revoked      bool
		takes        bool
	}{
		{name: "an ephemeral device", ephemeral: true},
		{name: "a read_only device", capabilities: testFirstReadOnly},
		{name: "a plain device", takes: true},
		{name: "a revoked device", revoked: true, takes: true},
	} {
		// a network of its own that ends with the case: each one's test hooks are the whole process's
		t.Log(c.name)
		world := newTestFirstDeviceWorld(t)
		admission := world.admission
		memberId := world.member("m")
		before := admission.Device("before", memberId)
		notAfter := int64(0)
		if c.ephemeral {
			notAfter = admission.State().TimeMs() + time.Hour.Milliseconds()
		}
		admission.MustLand(admission.Sign(world.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
			admission.Admission(before, nil, c.ephemeral, notAfter, c.capabilities)))
		if c.revoked {
			admission.MustLand(admission.Sign(world.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
				admission.Revocation(before, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, 0)))
		}
		laptop := admission.Device("invited laptop", memberId)
		release := world.hold(laptop)
		err := world.signAdmission(laptop, testFirstInvited)
		if c.takes && !errors.Is(err, sidecar.ErrSidecarInvitedLater) || !c.takes && err != nil {
			t.Errorf("the invited laptop after it: %v", err)
		}
		release()
		admission.AdmitDevice(world.owner, laptop, testFirstInvited)
		if consented := admission.Consented(laptop, memberId); consented == c.takes {
			t.Errorf("the invited laptop after it: consented %t", consented)
		}
		world.close()
	}
}

// A person's later device: an admin signs it while a device of theirs is left to confirm it or a recovery key is bound.
// With neither, the reason says that only a new invitation helps, and while a parked device may still return, that it is
// not known yet.
func TestALaterDeviceNeedsSomeoneToConfirmIt(t *testing.T) {
	world := newTestFirstDeviceWorld(t)
	admission := world.admission
	lose := func(device *sidecartest.AdmissionDevice) {
		t.Helper()
		admission.MustLand(admission.Sign(world.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
			admission.Revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, 0)))
	}

	memberId, first := admission.ConsentedMember("m")
	phone := admission.Device("m phone", memberId)
	if err := world.signAdmission(phone, 0); err != nil {
		t.Errorf("beside a consented device: %v", err)
	}
	release := world.hold(phone)
	if err := world.signAdmission(phone, testFirstInvited); !errors.Is(err, sidecar.ErrSidecarInvitedLater) {
		t.Errorf("a later device under the invited bit: %v", err)
	}
	release()
	lose(first)
	if err := world.signAdmission(phone, 0); !errors.Is(err, sidecar.ErrSidecarMemberNoConsent) {
		t.Errorf("after the only device was lost: %v", err)
	}
	if _, err := world.host.Sidecar.Sidecar().OpenDeviceAdmission(admission.Context(), phone.SidecarId, memberId); !errors.Is(err, sidecar.ErrSidecarMemberNoConsent) {
		t.Errorf("open after the only device was lost: %v", err)
	}

	boundId, boundFirst := admission.ConsentedMember("bound")
	admission.MustLand(admission.Sign(boundFirst, bridge.SignedType_SIGNED_RECOVERY_BIND, admission.RecoveryBind(admission.RecoveryKey(boundId, "bound"))))
	lose(boundFirst)
	if err := world.signAdmission(admission.Device("bound phone", boundId), 0); err != nil {
		t.Errorf("with a recovery key bound: %v", err)
	}

	unconfirmedId := world.member("unconfirmed")
	admission.AdmitDevice(world.owner, admission.Device("admitted without the invite", unconfirmedId), 0)
	if err := world.signAdmission(admission.Device("unconfirmed phone", unconfirmedId), 0); !errors.Is(err, sidecar.ErrSidecarMemberNoConsent) {
		t.Errorf("beside a device no one confirmed: %v", err)
	}

	spare := admission.Device("owner spare", world.owner.MemberId)
	admission.AdmitDevice(world.owner, spare, 0)
	parkedId := world.member("parked")
	sinceN := admission.Tip().GetVersion() + 1
	parked := admission.Device("parked laptop", parkedId)
	admission.AdmitDevice(spare, parked, testFirstInvited)
	admission.MustLand(admission.Sign(world.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		admission.Revocation(spare, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE, sinceN)))
	if admission.Row(parked).GetParkedAt() == 0 {
		t.Fatal("the cascade parked nothing")
	}
	if err := world.signAdmission(admission.Device("parked phone", parkedId), 0); !errors.Is(err, sidecar.ErrSidecarMemberConsentUnknown) {
		t.Errorf("beside a parked device: %v", err)
	}
}

// Devices that are never a member's first are signed for without a proof, and never under the invited bit.
func TestOtherKindsOfDevicesNeedNoInvite(t *testing.T) {
	world := newTestFirstDeviceWorld(t)
	admission := world.admission
	memberId := world.member("m")
	notAfter := admission.State().TimeMs() + time.Hour.Milliseconds()
	device := admission.Device("m page", memberId)
	release := world.hold(device)
	defer release()
	for _, c := range []struct {
		name  string
		admit *protocol.SidecarAdmit
	}{
		{name: "tagged", admit: admission.Admission(device, []sidecar.Id{admission.Id("tag:ci")}, false, notAfter, 0)},
		{name: "ephemeral", admit: admission.Admission(device, nil, true, notAfter, 0)},
		{name: "read_only", admit: admission.Admission(device, nil, false, 0, testFirstReadOnly)},
		{name: "paired", admit: admission.Admission(device, nil, false, 0, testFirstPaired)},
	} {
		if err := world.sign(bridge.SignedType_SIGNED_SIDECAR_ADMIT, c.admit); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		c.admit.Capabilities |= testFirstInvited
		if err := world.sign(bridge.SignedType_SIGNED_SIDECAR_ADMIT, c.admit); !errors.Is(err, sidecar.ErrSidecarInvitedLater) {
			t.Errorf("%s under the invited bit: %v", c.name, err)
		}
	}
}

// Three Owners and Admins: another build's proposal of an admin's first device is not cosigned here, and one of a
// device beside a consented one is.
func TestNoCosignAdmitsAnUnprovenFirstDevice(t *testing.T) {
	world := newTestFirstDeviceWorld(t)
	admission := world.admission
	bId, _ := admission.ConsentedMember("b")
	cId, cFirst := admission.ConsentedMember("c")
	dId := world.member("d")
	admission.MustLand(admission.Sign(world.owner, bridge.SignedType_SIGNED_ADMIN_SET,
		admission.AdminSet([]sidecar.Id{world.owner.MemberId}, []sidecar.Id{bId, cId, dId}, 0)))
	for _, c := range []struct {
		device       *sidecartest.AdmissionDevice
		capabilities uint32
		want         error
	}{
		{device: admission.Device("d phone", dId), want: sidecar.ErrSidecarFirstDeviceProof},
		{device: admission.Device("d tablet", dId), capabilities: testFirstInvited, want: sidecar.ErrSidecarFirstDeviceProof},
		{device: admission.Device("b phone", bId)},
	} {
		proposalId, _ := admission.Propose(cFirst, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admission.Admission(c.device, nil, false, 0, c.capabilities))
		cosign := admission.Cosign(proposalId)
		if err := world.sign(bridge.SignedType_SIGNED_AUTHORITY_COSIGN, cosign); !errors.Is(err, c.want) || c.want == nil && err != nil {
			t.Errorf("%s: %v", c.device.Name, err)
		}
	}
}
