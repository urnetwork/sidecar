package sidecar

// CORE-M2-04: the authority approvals on a device. OwnerConfirm never from MCP, a hook or an unconfirmed call; a
// parked device stays parked on deny; a read_only device signs none; a veto carries its countersignature where the log
// covers it; the safety number beside an admission alarm; and the owner-consent rows of §22.7's admission suite: a
// consented device confirms an admin's admission, an unconsented one cannot.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An admission alarm under this device's member, an admin having admitted byAdmin, and the item it opened.
func openTestAdmissionAlarm(t *testing.T, world *alarmTestWorld) (Id, *SidecarApprovalItem) {
	t.Helper()
	byAdmin := NewId()
	world.admit(byAdmin, world.memberId)
	world.authority.stateLock.Lock()
	world.authority.sidecars[byAdmin].IdentityKey = bytes.Repeat([]byte{7}, 32)
	world.authority.sidecars[byAdmin].Row.IdentityKeySha256 = testSigningKeyHash(bytes.Repeat([]byte{7}, 32))
	world.authority.stateLock.Unlock()
	world.apply(func(entry *SidecarAuthorityEntry) {
		entry.Effects = []*SidecarAuthorityEffect{alarmTestAdmit(t, byAdmin, world.memberId, alarmTestSigner(NewId()))}
	})
	items, err := world.sidecar.PendingApprovals()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if item.Kind == SidecarApprovalAdmissionAlarm && item.SidecarId != nil && *item.SidecarId == byAdmin {
			return byAdmin, item
		}
	}
	t.Fatalf("no admission alarm item in %+v", items)
	return Id{}, nil
}

// This device as its member's consented device.
func (self *alarmTestWorld) consentSelf() {
	self.authority.stateLock.Lock()
	defer self.authority.stateLock.Unlock()
	self.authority.consents[[2]Id{self.sidecar.currentIdentity().SidecarId, self.memberId}] = true
}

// The statements the delta route took, decoded.
func postedStatements(t *testing.T, sidecar *Sidecar) []*bridge.Signed {
	t.Helper()
	deltaApi := sidecar.sidecarApi.Transport().(*absoluteUrlTransport).transport.(*testDeltaApi)
	signeds := []*bridge.Signed{}
	for _, post := range deltaApi.postsSoFar() {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(post, signed); err != nil {
			t.Fatal(err)
		}
		signeds = append(signeds, signed)
	}
	return signeds
}

// D-CORE-13: an OwnerConfirm, or any approval, from MCP, a hook or an unconfirmed control call is refused, nothing
// signed, the item still open; the person's confirmation signs it.
func TestOwnerConfirmNeverFromMcp(t *testing.T) {
	world := newAlarmTestWorld(t)
	world.consentSelf()
	byAdmin, item := openTestAdmissionAlarm(t, world)
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if err := world.sidecar.DecideApproval(t.Context(), item.ApprovalId, SidecarDecisionApprove, origin, nil); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("origin %d: %v", origin, err)
		}
	}
	if posted := postedStatements(t, world.sidecar); len(posted) != 0 {
		t.Fatalf("%d statements signed", len(posted))
	}
	if err := world.sidecar.DecideApproval(t.Context(), item.ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	posted := postedStatements(t, world.sidecar)
	if len(posted) != 1 || bridge.SignedType(posted[0].GetType()) != bridge.SignedType_SIGNED_OWNER_CONFIRM {
		t.Fatalf("%+v", posted)
	}
	confirm := &protocol.OwnerConfirm{}
	proto.Unmarshal(posted[0].GetBody(), confirm)
	if !bytes.Equal(confirm.GetSidecarId(), byAdmin.Bytes()) {
		t.Error("the OwnerConfirm names another device")
	}
	if items, _ := world.sidecar.PendingApprovals(); len(items) != 0 {
		t.Errorf("still pending: %+v", items)
	}
}

// §2.10: deny dismisses an admission alarm and signs nothing, so the parked device stays parked; the item closes.
func TestParkedDeviceStaysParkedOnDeny(t *testing.T) {
	world := newAlarmTestWorld(t)
	world.consentSelf()
	_, item := openTestAdmissionAlarm(t, world)
	if err := world.sidecar.DecideApproval(t.Context(), item.ApprovalId, SidecarDecisionDeny, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if posted := postedStatements(t, world.sidecar); len(posted) != 0 {
		t.Errorf("deny signed %d statements", len(posted))
	}
	if err := world.sidecar.DecideApproval(t.Context(), item.ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarApprovalUnknown) {
		t.Errorf("a decided item decided again: %v", err)
	}
	// revoke is RevokeDevice's (TestAlarmRevokeAnswerRunsRevokeDevice): on a sidecar that is not past enrollment it
	// refuses, signing nothing, the item staying open
	_, other := openTestAdmissionAlarm(t, world)
	if err := world.sidecar.DecideApproval(t.Context(), other.ApprovalId, SidecarDecisionRevoke, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarDevicesPrecondition) {
		t.Errorf("revoke: %v", err)
	}
	if posted := postedStatements(t, world.sidecar); len(posted) != 0 {
		t.Errorf("a refused revoke signed %d statements", len(posted))
	}
	if items, err := world.sidecar.PendingApprovals(); err != nil || !slices.ContainsFunc(items, func(pending *SidecarApprovalItem) bool {
		return pending.ApprovalId == other.ApprovalId
	}) {
		t.Errorf("the refused item closed: %v", err)
	}
}

// §7.9: a read_only device signs none of these, and neither does a device its member has not consented: deny is all
// it may answer.
func TestReadOnlyDeviceSignsNoApproval(t *testing.T) {
	world := newAlarmTestWorld(t)
	world.consentSelf()
	identity := world.sidecar.currentIdentity()
	world.authority.stateLock.Lock()
	world.authority.sidecars[identity.SidecarId].Row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	world.authority.stateLock.Unlock()
	_, item := openTestAdmissionAlarm(t, world)
	if len(item.Decisions) != 1 || item.Decisions[0] != SidecarDecisionDeny {
		t.Errorf("a read_only device may answer %v", item.Decisions)
	}
	if err := world.sidecar.DecideApproval(t.Context(), item.ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarApprovalNotEligible) {
		t.Errorf("a read_only approve: %v", err)
	}

	unconsented := newAlarmTestWorld(t)
	_, item = openTestAdmissionAlarm(t, unconsented)
	if err := unconsented.sidecar.DecideApproval(t.Context(), item.ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarApprovalNotEligible) {
		t.Errorf("an unconsented device's OwnerConfirm: %v", err)
	}
	if posted := postedStatements(t, unconsented.sidecar); len(posted) != 0 {
		t.Errorf("%d statements signed", len(posted))
	}
}

// A recovery window's deny signs RecoveryVeto on an AdminSet member's device, countersigned where the log covers it,
// as §7.9's presence row asks; a device outside the AdminSet may only let the window run.
func TestVetoCountersignedWhenCovered(t *testing.T) {
	world := newAlarmTestWorld(t)
	identity := world.sidecar.currentIdentity()
	key, keyId := addTestPresenceKey(t, world.authority)
	world.authority.stateLock.Lock()
	world.authority.covered[bridge.SignedType_SIGNED_RECOVERY_VETO] = true
	world.authority.stateLock.Unlock()
	proposalId := sha256.Sum256([]byte("a recovery proposal"))
	openWindow := func(admins []Id) *SidecarApprovalItem {
		world.apply(func(entry *SidecarAuthorityEntry) {
			entry.AdminMemberIds = admins
			entry.Windows = []SidecarRecoveryWindow{{ProposalId: proposalId[:], State: SidecarRecoveryWindowPending, Start: world.n + 1, MemberId: world.memberId, RecoverySigned: true}}
		})
		items, err := world.sidecar.PendingApprovals()
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range items {
			if item.Kind == SidecarApprovalRecoveryWindow {
				return item
			}
		}
		t.Fatal("no recovery window item")
		return nil
	}
	item := openWindow([]Id{NewId()})
	if err := world.sidecar.DecideApproval(t.Context(), item.ApprovalId, SidecarDecisionDeny, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarApprovalNotEligible) {
		t.Fatalf("a veto outside the AdminSet: %v", err)
	}

	world.apply(func(entry *SidecarAuthorityEntry) { entry.AdminMemberIds = []Id{world.memberId} })
	var seen []byte
	if err := world.sidecar.DecideApproval(t.Context(), item.ApprovalId, SidecarDecisionDeny, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPresence) {
		t.Fatalf("a covered veto with no check: %v", err)
	}
	if err := world.sidecar.DecideApproval(t.Context(), item.ApprovalId, SidecarDecisionDeny, SidecarActConfirmed, testPresenceCheck(t, key, keyId, &seen)); err != nil {
		t.Fatal(err)
	}
	posted := postedStatements(t, world.sidecar)
	if len(posted) != 1 || bridge.SignedType(posted[0].GetType()) != bridge.SignedType_SIGNED_RECOVERY_VETO {
		t.Fatalf("%+v", posted)
	}
	signed := posted[0]
	if !bytes.Equal(signed.GetSignerId(), identity.SidecarId.Bytes()) {
		t.Error("the veto does not name the standing admin device as signer")
	}
	if err := bridge.VerifySigned(signed, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_RECOVERY_VETO,
		bridge.SignedKeyAlgDouble, identity.IdentityPublicKey); err != nil {
		t.Errorf("the veto's identity signature: %v", err)
	}
	publicKey := world.authority.LiveKeys(identity.SidecarId)[0].GetPublicKey()
	if err := bridge.VerifyPresenceCountersign(signed, bridge.SignedPurposeAuthority, bridge.SignedKeyAlgEcdsaP256, publicKey); err != nil {
		t.Errorf("the veto's countersignature: %v", err)
	}
	veto := &protocol.RecoveryVeto{}
	proto.Unmarshal(signed.GetBody(), veto)
	if !bytes.Equal(veto.GetProposalId(), proposalId[:]) {
		t.Error("the veto names another proposal")
	}
}

// D-CORE-13: the admission alarm's item carries the safety number over the anchored genesis and the admitted device's
// identity key's hash, which ur approve and the apps show before an OwnerConfirm. The hash is the admission row's, so
// the number shows though the view's key store holds no key for it.
func TestApproveShowsSafetyNumber(t *testing.T) {
	world := newAlarmTestWorld(t)
	world.consentSelf()
	byAdmin, item := openTestAdmissionAlarm(t, world)
	if item.SafetyNumber != "" {
		t.Fatal("a safety number with no anchor")
	}
	genesis := sha256.Sum256([]byte("the network's genesis"))
	if err := world.sidecar.TrustFirstUse(genesis[:]); err != nil {
		t.Fatal(err)
	}
	items, err := world.sidecar.PendingApprovals()
	if err != nil {
		t.Fatal(err)
	}
	want, _ := SafetyNumber(genesis[:], bridge.SigningKeyHash(bytes.Repeat([]byte{7}, 32)))
	if len(items) == 0 || items[0].SafetyNumber != want || len(want) != 60 {
		t.Errorf("%+v, want %s", items, want)
	}

	world.authority.stateLock.Lock()
	world.authority.sidecars[byAdmin].IdentityKey = nil
	world.authority.stateLock.Unlock()
	if items, err = world.sidecar.PendingApprovals(); err != nil {
		t.Fatal(err)
	}
	if len(items) == 0 || items[0].SafetyNumber != want {
		t.Errorf("with no key in the view: %+v, want %s", items, want)
	}
}

// The safety number takes the identity key's hash (QD-1731), on every leg: genesis_sha256 0x01..0x20 with the hash
// 0x21..0x40 gives plan-CORE-safety-number's digits, with the hash of a double key's 1,984 bytes of 0xa1 its own, and
// with the hash of the seam key 0x21..0x40 others than over that key's bytes; computed apart from this code.
func TestSafetyNumberTakesTheKeyHash(t *testing.T) {
	genesisSha256 := make([]byte, 32)
	var sequence [bridge.SigningKeyHashSize]byte
	for i := range 32 {
		genesisSha256[i] = byte(i + 1)
		sequence[i] = byte(i + 33)
	}
	for _, vector := range []struct {
		name              string
		identityKeySha256 [bridge.SigningKeyHashSize]byte
		number            string
		formatted         string
	}{
		{
			name:              "the hash 0x21..0x40",
			identityKeySha256: sequence,
			number:            "565625921663244531324035006436199424699255817544032889870537",
			formatted:         "56562 59216 63244 53132\n40350 06436 19942 46992\n55817 54403 28898 70537",
		},
		{
			name:              "a double key's hash",
			identityKeySha256: bridge.SigningKeyHash(bytes.Repeat([]byte{0xa1}, bridge.SigningPublicKeySize)),
			number:            "526640013348461836429425448806720186317440720858317314723292",
			formatted:         "52664 00133 48461 83642\n94254 48806 72018 63174\n40720 85831 73147 23292",
		},
		{
			name:              "a seam key's hash",
			identityKeySha256: bridge.SigningKeyHash(sequence[:]),
			number:            "359863421068114263450935878843515152302691787243639211862006",
		},
	} {
		number, err := SafetyNumber(genesisSha256, vector.identityKeySha256)
		if err != nil {
			t.Fatalf("%s: %v", vector.name, err)
		}
		if number != vector.number {
			t.Errorf("%s: %s, want %s", vector.name, number, vector.number)
		}
		if vector.formatted != "" && FormatSafetyNumber(number) != vector.formatted {
			t.Errorf("%s: formatted %q", vector.name, FormatSafetyNumber(number))
		}
	}
	if _, err := SafetyNumber(genesisSha256, [bridge.SigningKeyHashSize]byte{}); !errors.Is(err, ErrSidecarSafetyNumber) {
		t.Errorf("a zero hash: %v", err)
	}
}

// §22.7's admission suite, owner consent: a new device of the member, opened as an admission, is admitted by the
// member's consented device alone with the SidecarAdmit it signs; a device that is not consented may only deny.
func TestConsentedDeviceAdmitsItsMembersDevice(t *testing.T) {
	world := newAlarmTestWorld(t)
	newDevice := NewId()
	approvalId, err := world.sidecar.OpenAdmission(&SidecarAdmissionRequest{SidecarId: newDevice, MemberId: world.memberId, IdentityPublicKey: bytes.Repeat([]byte{9}, bridge.SigningPublicKeySize)})
	if err != nil {
		t.Fatal(err)
	}
	if err := world.sidecar.DecideApproval(t.Context(), approvalId, SidecarDecisionApprove, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarApprovalNotEligible) {
		t.Fatalf("an unconsented device admitted: %v", err)
	}
	world.consentSelf()
	if err := world.sidecar.DecideApproval(t.Context(), approvalId, SidecarDecisionApprove, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	posted := postedStatements(t, world.sidecar)
	if len(posted) != 1 || bridge.SignedType(posted[0].GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT {
		t.Fatalf("%+v", posted)
	}
	admit := &protocol.SidecarAdmit{}
	proto.Unmarshal(posted[0].GetBody(), admit)
	if !bytes.Equal(admit.GetSidecarId(), newDevice.Bytes()) || !bytes.Equal(admit.GetMemberId(), world.memberId.Bytes()) || admit.GetIdentityAlg() != configIdentityAlgDouble {
		t.Errorf("%+v", admit)
	}
}

// An authority whose log takes one signature for another member's device.
type testAdmitsAloneAuthority struct {
	*testActAuthority
	admits func(signerId Id, sidecarId Id, memberId Id) bool
}

// The test's answer.
func (self *testAdmitsAloneAuthority) AdmissionSigning(signerId Id, sidecarId Id, memberId Id) SidecarAdmissionSigning {
	return SidecarAdmissionSigning{Counts: self.admits(signerId, sidecarId, memberId), SignaturesNeeded: 1}
}

// None waits.
func (self *testAdmitsAloneAuthority) AdmissionProposals() []*SidecarAdmissionProposal {
	return nil
}

// INST-9, owner decision 110: an admin's device admits another member's new device with the one signature the log
// takes. A device the log would refuse is offered Deny alone, and so is one that is consented for nobody and asks
// about its own member's device, and a read_only one.
func TestAnAdminsDeviceAdmitsAnotherMembersDevice(t *testing.T) {
	for _, row := range []struct {
		name     string
		admits   bool
		own      bool
		readOnly bool
		want     error
	}{
		{name: "an admin", admits: true},
		{name: "a member", want: ErrSidecarApprovalNotEligible},
		{name: "an admin's own, not consented", admits: true, own: true, want: ErrSidecarApprovalNotEligible},
		{name: "an admin's page", admits: true, readOnly: true, want: ErrSidecarApprovalNotEligible},
	} {
		world := newAlarmTestWorld(t)
		signerId, newDevice, memberId := world.sidecar.currentIdentity().SidecarId, NewId(), NewId()
		if row.own {
			memberId = world.memberId
		} else {
			// a device of theirs that can confirm the new one: a member's first takes an invite
			standing := NewId()
			world.admit(standing, memberId)
			world.authority.consents[[2]Id{standing, memberId}] = true
		}
		if row.readOnly {
			world.authority.sidecars[signerId].Row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
		}
		t.Cleanup(world.sidecar.InstallAuthority(&testAdmitsAloneAuthority{testActAuthority: world.authority, admits: func(signer Id, sidecarId Id, member Id) bool {
			return row.admits && signer == signerId && sidecarId == newDevice && member == memberId
		}}))
		approvalId, err := world.sidecar.OpenAdmission(&SidecarAdmissionRequest{SidecarId: newDevice, MemberId: memberId, IdentityPublicKey: bytes.Repeat([]byte{9}, bridge.SigningPublicKeySize)})
		if err != nil {
			t.Fatal(err)
		}
		items, err := world.sidecar.PendingApprovals()
		if err != nil || len(items) != 1 || slices.Contains(items[0].Decisions, SidecarDecisionApprove) != (row.want == nil) {
			t.Fatalf("%s: the list holds %+v, %v", row.name, items, err)
		}
		if err := world.sidecar.DecideApproval(t.Context(), approvalId, SidecarDecisionApprove, SidecarActConfirmed, nil); !errors.Is(err, row.want) {
			t.Fatalf("%s approves: %v, want %v", row.name, err, row.want)
		}
		posted := postedStatements(t, world.sidecar)
		if row.want != nil {
			if len(posted) != 0 {
				t.Errorf("%s signed %d statements", row.name, len(posted))
			}
			continue
		}
		admit := &protocol.SidecarAdmit{}
		if len(posted) != 1 || bridge.SignedType(posted[0].GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT || proto.Unmarshal(posted[0].GetBody(), admit) != nil {
			t.Fatalf("%s: %+v", row.name, posted)
		}
		if !bytes.Equal(admit.GetSidecarId(), newDevice.Bytes()) || !bytes.Equal(admit.GetMemberId(), memberId.Bytes()) {
			t.Errorf("%s: %+v", row.name, admit)
		}
	}
}
