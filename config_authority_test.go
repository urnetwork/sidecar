// §7.9's authority on the test network: k of n with its default and its forced 1, who counts, and proposals with
// their cosigns, §22.7's admission suite's authority rows at k = 2 among them; an agents' enclave's admission where
// self_admit is off, an enclave proposal one admission signer's cosign completes (QD-1533); and a personal network's
// authority carrying its team's records once it converts into a team in place (owner decision 934).

package sidecar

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

// A team: the owner and two admins, b and c, so k = 2 of n = 3, each with one admitted device.
type testConfigTeam struct {
	*testConfigNet
	adminB testConfigDevice
	adminC testConfigDevice
}

// The team, built at k = 1 before its AdminSet grows to three, each admin's device its member's first admission from an
// invite, so consented (§8.5's invited clause).
func newTestConfigTeam(t testing.TB) *testConfigTeam {
	net := newTestConfigNet(t)
	team := &testConfigTeam{testConfigNet: net}
	memberB, memberC := testConfigId("admin b"), testConfigId("admin c")
	net.admitMember(net.owner, memberB, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.admitMember(net.owner, memberC, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	team.adminB = net.device("admin b laptop", memberB)
	team.adminC = net.device("admin c laptop", memberC)
	net.admitDevice(net.owner, team.adminB, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	net.admitDevice(net.owner, team.adminC, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, team.adminSet(0))
	if k, n := net.log.State().Threshold(); k != 2 || n != 3 {
		t.Fatalf("k %d of n %d", k, n)
	}
	return team
}

// An AdminSet of the owner, b and c, plus extra admins.
func (self *testConfigTeam) adminSet(threshold uint32, extraAdmins ...Id) *protocol.AdminSet {
	adminSet := &protocol.AdminSet{
		Header:    self.header(),
		Owners:    [][]byte{self.ownerMemberId.Bytes()},
		Admins:    [][]byte{self.adminB.memberId.Bytes(), self.adminC.memberId.Bytes()},
		Threshold: threshold,
	}
	for _, admin := range extraAdmins {
		adminSet.Admins = append(adminSet.Admins, admin.Bytes())
	}
	return adminSet
}

// Signs and sequences an AuthorityProposal of body, returning its verdict and its proposal_id.
func (self *testConfigNet) propose(signer testConfigDevice, signedType bridge.SignedType, body proto.Message) (ConfigVerdict, []byte) {
	self.t.Helper()
	proposal := &protocol.AuthorityProposal{
		Header:        self.header(),
		StatementType: uint32(signedType),
		Statement:     testConfigMarshal(self.t, body),
	}
	verdict := self.post(signer, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, proposal)
	return verdict, verdict.StatementId[:]
}

// Signs and sequences an AuthorityCosign of a proposal.
func (self *testConfigNet) cosign(signer testConfigDevice, proposalId []byte) ConfigVerdict {
	self.t.Helper()
	return self.post(signer, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, &protocol.AuthorityCosign{Header: self.header(), ProposalId: proposalId})
}

// An entry carries its own statement, or the proposal its cosign completed, and no other's, for a log that applied it, for
// one restored from what that keeps, and for a statement alone once the entry itself is gone.
func TestAnEntryCarriesItsOwnStatementAlone(t *testing.T) {
	team := newTestConfigTeam(t)
	member, phone := team.consentedMember("m")
	laptop, tablet := team.device("m laptop", member), team.device("m tablet", member)
	team.admitDevice(phone, laptop, 0)
	team.admitDevice(phone, tablet, 0)
	lost := bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST
	first := team.mustPost(phone, bridge.SignedType_SIGNED_SIDECAR_REVOKE, team.revocation(laptop, lost))
	second := team.mustPost(phone, bridge.SignedType_SIGNED_SIDECAR_REVOKE, team.revocation(tablet, lost))
	_, openId := team.propose(team.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, team.revocation(team.adminC, lost))
	_, proposalId := team.propose(team.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, team.revocation(team.adminC, lost))
	third := team.cosign(team.adminB, proposalId)
	if row := team.log.State().SidecarRow(team.adminC.sidecarId); row.GetRevokedAt() != third.Pin.GetVersion() {
		t.Fatalf("admin c was removed at %d, %v", row.GetRevokedAt(), third.Refusal)
	}
	restored, err := RestoreConfigLog(testConfigLogSettings(), team.log.Retained(), team.source)
	if err != nil {
		t.Fatal(err)
	}
	check := func(label string, log *ConfigLog, held []ConfigVerdict) {
		t.Helper()
		ids := [][sha256.Size]byte{first.StatementId, second.StatementId, [sha256.Size]byte(proposalId), [sha256.Size]byte(openId)}
		for i, verdict := range []ConfigVerdict{first, second, third} {
			for j, id := range ids {
				want := i == j && slices.ContainsFunc(held, func(one ConfigVerdict) bool { return one.StatementId == verdict.StatementId })
				if got := log.entryCarries(verdict.Pin.GetVersion(), id); got != want {
					t.Errorf("%s: entry %d and statement %d: %t", label, i, j, got)
				}
			}
		}
	}
	check("the log that applied them", team.log, []ConfigVerdict{first, second, third})
	check("a log restored", restored, []ConfigVerdict{first, second, third})
	team.fold(team.owner, team.n, 2)
	team.fold(team.owner, team.n, 3)
	if team.log.keptEntry(third.Pin.GetVersion()) != nil {
		t.Fatal("the entries are still kept")
	}
	check("the entries gone", team.log, []ConfigVerdict{first, second})
}

// k is 1 whenever n <= 2, 2 by default from n = 3, and the AdminSet's threshold when set.
func TestThresholdDefaultsAndTheForcedOne(t *testing.T) {
	net := newTestConfigNet(t)
	if k, n := net.log.State().Threshold(); k != 1 || n != 1 {
		t.Errorf("one owner: k %d of n %d", k, n)
	}
	memberB, memberC, memberD := testConfigId("b"), testConfigId("c"), testConfigId("d")
	for _, member := range []Id{memberB, memberC, memberD} {
		net.admitMember(net.owner, member, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	}
	adminSet := func(threshold uint32, admins ...Id) *protocol.AdminSet {
		adminSet := &protocol.AdminSet{Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Threshold: threshold}
		for _, admin := range admins {
			adminSet.Admins = append(adminSet.Admins, admin.Bytes())
		}
		return adminSet
	}
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet(2, memberB), ErrConfigRule)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet(0, memberB))
	if k, n := net.log.State().Threshold(); k != 1 || n != 2 {
		t.Errorf("two: k %d of n %d", k, n)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet(1, memberB))
	if k, n := net.log.State().Threshold(); k != 1 || n != 2 {
		t.Errorf("two, threshold 1: k %d of n %d", k, n)
	}
	// at k = 1 the owner adds two admins alone, which neither of them counts toward
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet(1, memberB, memberC, memberD), ErrConfigRule)
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet(5, memberB, memberC, memberD), ErrConfigRule)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet(3, memberB, memberC, memberD))
	if k, n := net.log.State().Threshold(); k != 3 || n != 4 {
		t.Errorf("four, threshold 3: k %d of n %d", k, n)
	}
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet(0, memberB), ErrConfigAuthority)
}

// §22.7: at k = 2 one signer's authority statement is refused, whichever kind it is.
func TestOneSignersAuthorityStatementIsRefusedAtTwo(t *testing.T) {
	team := newTestConfigTeam(t)
	team.mustRefuse(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, team.adminSet(0), ErrConfigAuthority)
	team.mustRefuse(team.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{
		Header: team.header(), MemberId: team.adminB.memberId.Bytes(),
	}, ErrConfigAuthority)
	phone := team.device("owner phone", team.ownerMemberId)
	team.mustRefuse(team.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, team.admission(phone, nil, false, 0, 0), ErrConfigAuthority)
	team.mustRefuse(team.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: team.header(), SidecarId: team.adminB.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	}, ErrConfigAuthority)
	team.mustRefuse(team.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{
		Header: team.header(), MemberId: team.adminC.memberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER,
	}, ErrConfigAuthority)
}

// §22.7: AdminSet changes both ways, each a proposal and one cosign at k = 2, the change taking effect at the cosign.
func TestAdminSetChangesBothWaysOnAProposalAndACosign(t *testing.T) {
	team := newTestConfigTeam(t)
	memberX := testConfigId("x")
	team.admitMember(team.owner, memberX, bridge.MemberRole_MEMBER_ROLE_MEMBER)

	proposal, proposalId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, team.adminSet(0, memberX))
	if !proposal.Accepted() || proposal.CompletedProposalId != nil {
		t.Fatalf("the proposal: %v, completed %x", proposal.Refusal, proposal.CompletedProposalId)
	}
	if team.log.State().Member(memberX).GetRole() != bridge.MemberRole_MEMBER_ROLE_MEMBER {
		t.Fatal("a proposal took effect alone")
	}
	cosign := team.cosign(team.adminB, proposalId)
	if !cosign.Accepted() || !slices.Equal(cosign.CompletedProposalId, proposalId) {
		t.Fatalf("the cosign: %v", cosign.Refusal)
	}
	if role := team.log.State().Member(memberX).GetRole(); role != bridge.MemberRole_MEMBER_ROLE_ADMIN {
		t.Errorf("x is %s", role)
	}
	if k, n := team.log.State().Threshold(); k != 2 || n != 4 {
		t.Errorf("k %d of n %d", k, n)
	}
	if len(team.log.State().OpenProposalIds()) != 0 {
		t.Error("a completed proposal stays open")
	}

	_, removalId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, team.adminSet(0))
	if verdict := team.cosign(team.adminC, removalId); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	if role := team.log.State().Member(memberX).GetRole(); role != bridge.MemberRole_MEMBER_ROLE_MEMBER {
		t.Errorf("x is %s after the removal", role)
	}
}

// §22.7: a target never counts: an AdminSet change's target member's cosign, a MemberRevoke's target's, nor the
// target device proposing its own revocation.
func TestATargetNeverCounts(t *testing.T) {
	team := newTestConfigTeam(t)
	withoutB := &protocol.AdminSet{
		Header: team.header(), Owners: [][]byte{team.ownerMemberId.Bytes()}, Admins: [][]byte{team.adminC.memberId.Bytes()},
	}
	_, proposalId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, withoutB)
	if verdict := team.cosign(team.adminB, proposalId); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigAuthority) {
		t.Errorf("the target's cosign: %v", verdict.Refusal)
	}

	_, revokeId := team.propose(team.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{
		Header: team.header(), MemberId: team.adminC.memberId.Bytes(),
	})
	if verdict := team.cosign(team.adminC, revokeId); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigAuthority) {
		t.Errorf("a MemberRevoke's target's cosign: %v", verdict.Refusal)
	}

	selfProposal, _ := team.propose(team.adminB, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: team.header(), SidecarId: team.adminB.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
	})
	if selfProposal.Accepted() || !errors.Is(selfProposal.Refusal, ErrConfigAuthority) {
		t.Errorf("the target device's own proposal: %v", selfProposal.Refusal)
	}

	if verdict := team.cosign(team.adminB, revokeId); !verdict.Accepted() {
		t.Errorf("another admin's cosign: %v", verdict.Refusal)
	}
	if team.log.State().Member(team.adminC.memberId) != nil {
		t.Error("c survived its revocation")
	}
}

// §22.7: an AdminSet member's existing device counts as one for its own new device, and its phone revokes its laptop
// on one other admin's cosign.
func TestAnAdminSetMembersOwnDeviceCountsAsOne(t *testing.T) {
	team := newTestConfigTeam(t)
	phone := team.device("owner phone", team.ownerMemberId)
	_, admitId := team.propose(team.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, team.admission(phone, nil, false, 0, 0))
	if team.log.State().SidecarRow(phone.sidecarId) != nil {
		t.Fatal("an open proposal admitted")
	}
	if verdict := team.cosign(team.adminB, admitId); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	row := team.log.State().SidecarRow(phone.sidecarId)
	if row == nil || row.GetAdmittedAt() != team.n {
		t.Fatal("the phone was not admitted at the cosign")
	}
	if len(row.GetAdmissionSigners()) != 2 {
		t.Errorf("admission signers %x", row.GetAdmissionSigners())
	}
	if !team.log.State().IsConfigWriter(phone.sidecarId) {
		t.Error("the owner's new device writes no config")
	}

	_, revokeId := team.propose(phone, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: team.header(), SidecarId: team.owner.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
	})
	if verdict := team.cosign(team.adminC, revokeId); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	if team.log.State().SidecarRow(team.owner.sidecarId).GetRevokedAt() != team.n {
		t.Error("the laptop is not revoked at the cosign")
	}
}

// An IT admin is in the AdminSet but counts toward nothing but its own devices: its device counts as one for its new
// device, and alone it cannot propose another's.
func TestAnItAdminsDeviceCountsOnlyForItsOwnDevices(t *testing.T) {
	team := newTestConfigTeam(t)
	itAdmin := testConfigId("it admin")
	team.admitMember(team.owner, itAdmin, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	itLaptop := team.device("it laptop", itAdmin)
	team.admitDevice(team.owner, itLaptop, 0)
	withIt := team.adminSet(0)
	withIt.ItAdmins = [][]byte{itAdmin.Bytes()}
	_, setId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, withIt)
	if verdict := team.cosign(team.adminB, setId); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}

	itPhone := team.device("it phone", itAdmin)
	_, admitId := team.propose(itLaptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT, team.admission(itPhone, nil, false, 0, 0))
	if verdict := team.cosign(team.adminC, admitId); !verdict.Accepted() {
		t.Fatalf("the IT admin's own new device: %v", verdict.Refusal)
	}
	other := team.device("owner tablet", team.ownerMemberId)
	proposal, _ := team.propose(itLaptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT, team.admission(other, nil, false, 0, 0))
	if proposal.Accepted() || !errors.Is(proposal.Refusal, ErrConfigAuthority) {
		t.Errorf("an IT admin proposing an owner's device: %v", proposal.Refusal)
	}
}

// A member's second device adds nothing its first already counted, and an expired proposal takes no cosign.
func TestACosignMustBeAFurtherCountedSignerBeforeExpiry(t *testing.T) {
	team := newTestConfigTeam(t)
	phone := team.device("owner phone", team.ownerMemberId)
	_, admitId := team.propose(team.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, team.admission(phone, nil, false, 0, 0))
	team.cosign(team.adminB, admitId)

	memberX := testConfigId("x")
	team.admitMember(team.owner, memberX, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	_, proposalId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, team.adminSet(0, memberX))
	if verdict := team.cosign(phone, proposalId); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigAuthority) {
		t.Errorf("the proposer's member again: %v", verdict.Refusal)
	}

	team.timeMs += 2 * 60 * 60 * 1000
	if verdict := team.cosign(team.adminC, proposalId); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigRule) {
		t.Errorf("an expired proposal: %v", verdict.Refusal)
	}
	if verdict := team.cosign(team.adminC, make([]byte, sha256.Size)); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigRule) {
		t.Errorf("no such proposal: %v", verdict.Refusal)
	}
}

// At k = 1 a proposal completes at its own entry, and its id is the completed one; a proposal of a type no
// proposal carries yet, or of a proposal, is refused.
func TestAProposalAtOneCompletesAtItsOwnEntry(t *testing.T) {
	net := newTestConfigNet(t)
	verdict, proposalId := net.propose(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("proposed"))
	if !verdict.Accepted() || !slices.Equal(verdict.CompletedProposalId, proposalId) {
		t.Fatalf("got %v, completed %x", verdict.Refusal, verdict.CompletedProposalId)
	}
	if net.log.State().Member(testConfigId("proposed")) == nil {
		t.Error("the proposed statement did not take effect")
	}
	keyRegister, _ := net.propose(net.owner, bridge.SignedType_SIGNED_KEY_REGISTER, &protocol.KeyRegister{Header: net.header()})
	if keyRegister.Accepted() || !errors.Is(keyRegister.Refusal, ErrConfigRuleMissing) {
		t.Errorf("a KeyRegister proposal, which no proposal carries: %v", keyRegister.Refusal)
	}
	nested, _ := net.propose(net.owner, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, &protocol.AuthorityCosign{Header: net.header()})
	if nested.Accepted() {
		t.Error("a proposal of a cosign")
	}
}

// Rows carry every open proposal (DESIGN-DETAILS 5.2.2), so one a base folds stays open on every reader alike, as does
// one in the base's tail, and a cosign completes either.
func TestAProposalABaseFoldsStaysOpen(t *testing.T) {
	team := newTestConfigTeam(t)
	memberX, memberY := testConfigId("x"), testConfigId("y")
	team.admitMember(team.owner, memberX, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	team.admitMember(team.owner, memberY, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	_, foldedId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, team.adminSet(0, memberX))
	foldPoint := team.n
	_, tailId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, team.adminSet(0, memberY))
	team.fold(team.owner, foldPoint, 2)

	open := team.log.State().OpenProposalIds()
	if len(open) != 2 || !slices.ContainsFunc(open, func(id []byte) bool { return slices.Equal(id, tailId) }) ||
		!slices.ContainsFunc(open, func(id []byte) bool { return slices.Equal(id, foldedId) }) {
		t.Fatalf("open after the base: %x", open)
	}
	testConfigStatesEqual(t, team.newReader().State(), team.log.State())
	if verdict := team.cosign(team.adminB, foldedId); !verdict.Accepted() {
		t.Errorf("the folded proposal: %v", verdict.Refusal)
	}
	if team.log.State().Member(memberX).GetRole() != bridge.MemberRole_MEMBER_ROLE_ADMIN {
		t.Error("x is no admin")
	}
	if verdict := team.cosign(team.adminB, tailId); !verdict.Accepted() {
		t.Errorf("the tail's proposal: %v", verdict.Refusal)
	}
	if team.log.State().Member(memberY).GetRole() != bridge.MemberRole_MEMBER_ROLE_ADMIN {
		t.Error("y is no admin")
	}
}

// A completion re-applied in a base's tail keeps its verdict: the proposed statement stands on the new rows, and a
// new device starting at that base reaches the same state.
func TestACompletionInABasesTailStands(t *testing.T) {
	team := newTestConfigTeam(t)
	foldPoint := team.n
	phone := team.device("owner phone", team.ownerMemberId)
	_, admitId := team.propose(team.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, team.admission(phone, nil, false, 0, 0))
	team.cosign(team.adminB, admitId)
	team.fold(team.owner, foldPoint, 2)
	if team.log.State().SidecarRow(phone.sidecarId) == nil {
		t.Fatal("the completion did not re-apply")
	}
	restored, err := RestoreConfigLog(testConfigLogSettings(), team.log.Retained(), team.source)
	if err != nil {
		t.Fatal(err)
	}
	testConfigStatesEqual(t, restored.State(), team.log.State())
}

// Counted on a state: each member once, never a revoked device or a target, never a member outside the Owners and
// Admins.
func TestCountedCountsEachMemberOnce(t *testing.T) {
	team := newTestConfigTeam(t)
	phone := team.device("owner phone", team.ownerMemberId)
	_, admitId := team.propose(team.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, team.admission(phone, nil, false, 0, 0))
	team.cosign(team.adminB, admitId)
	state := team.log.State()
	sidecar := func(device testConfigDevice) ConfigSigner {
		return ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: device.sidecarId}
	}
	signers := []ConfigSigner{sidecar(team.owner), sidecar(phone), sidecar(team.adminB)}
	if counted := state.Counted(signers, ConfigTargets{}); len(counted) != 2 {
		t.Errorf("counted %v", counted)
	}
	if counted := state.Counted(signers, ConfigTargets{MemberIds: []Id{team.adminB.memberId}}); len(counted) != 1 {
		t.Errorf("with b a target: %v", counted)
	}
	if !state.Authority(signers, ConfigTargets{}) || state.Authority(signers[:2], ConfigTargets{}) {
		t.Error("authority")
	}
	recovery := ConfigSigner{Kind: ConfigSignerRecovery, MemberId: team.adminC.memberId, RecoveryKeySha256: make([]byte, sha256.Size)}
	if counted := state.Counted([]ConfigSigner{recovery}, ConfigTargets{}); len(counted) != 0 {
		t.Error("a recovery key counted before TEAM-M2-05")
	}
}

// A personal network's config authority once the network converts into a team in place (owner decision 934;
// team-create-in-place): its genesis's one member is the person, whose id the server keeps as the team's first Owner's
// member_id, and its member devices are the person's, so the authority holds the team's first Owner as it stands and
// the conversion signs no record. The person's devices then sign the team's records as that Owner, a device admitted
// while the network was personal among them, counting as one member, and k rises with n as in any team, so that
// device's lone signature no longer moves the admin set.
func TestAConvertedNetworksOwnerHoldsItsTeamsAuthority(t *testing.T) {
	net := newTestConfigNet(t)
	laptop := net.device("converted owner laptop", net.ownerMemberId)
	net.admitDevice(net.owner, laptop, 0)
	state := net.log.State()
	if k, n := state.Threshold(); k != 1 || n != 1 || state.Member(net.ownerMemberId).GetRole() != bridge.MemberRole_MEMBER_ROLE_OWNER {
		t.Fatalf("the personal network: k %d of n %d, its member %v", k, n, state.Member(net.ownerMemberId))
	}

	// the team's members and their devices, admitted by the person's laptop as the team's Owner
	memberB, memberC := testConfigId("converted admin b"), testConfigId("converted admin c")
	net.admitMember(laptop, memberB, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.admitMember(laptop, memberC, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	deviceB := net.device("converted admin b phone", memberB)
	deviceC := net.device("converted admin c phone", memberC)
	net.admitDevice(laptop, deviceB, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	net.admitDevice(laptop, deviceC, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	adminSet := func(admins ...Id) *protocol.AdminSet {
		adminSet := &protocol.AdminSet{Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}}
		for _, admin := range admins {
			adminSet.Admins = append(adminSet.Admins, admin.Bytes())
		}
		return adminSet
	}
	net.mustPost(laptop, bridge.SignedType_SIGNED_ADMIN_SET, adminSet(memberB, memberC))
	state = net.log.State()
	if k, n := state.Threshold(); k != 2 || n != 3 {
		t.Fatalf("the team: k %d of n %d", k, n)
	}

	// the person's two devices count once, as the Owner
	sidecar := func(device testConfigDevice) ConfigSigner {
		return ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: device.sidecarId}
	}
	if counted := state.Counted([]ConfigSigner{sidecar(net.owner), sidecar(laptop)}, ConfigTargets{}); !slices.Equal(counted, []Id{net.ownerMemberId}) {
		t.Fatalf("the person's devices count as %v", counted)
	}
	if state.Authority([]ConfigSigner{sidecar(net.owner), sidecar(laptop)}, ConfigTargets{}) {
		t.Fatal("one member's devices hold k = 2")
	}
	// so the laptop alone no longer moves the admin set, and with an admin's cosign it does
	net.mustRefuse(laptop, bridge.SignedType_SIGNED_ADMIN_SET, adminSet(memberB), ErrConfigAuthority)
	_, proposalId := net.propose(laptop, bridge.SignedType_SIGNED_ADMIN_SET, adminSet(memberB))
	if verdict := net.cosign(deviceB, proposalId); !verdict.Accepted() {
		t.Fatalf("the cosign: %v", verdict.Refusal)
	}
	if k, n := net.log.State().Threshold(); k != 1 || n != 2 {
		t.Fatalf("after the change: k %d of n %d", k, n)
	}
}

// The open proposal's row a state's rows carry, nil for none.
func testConfigProposalRow(state *ConfigState, proposalId []byte) *bridge.ProposalRow {
	for _, row := range state.Rows().GetProposals() {
		if bytes.Equal(row.GetProposalId(), proposalId) {
			return row
		}
	}
	return nil
}

// A base folding the log through its tip whose head keeps the enclaves feature on and turns self_admit on or off.
func (self *testConfigNet) foldEnclavesSelfAdmit(on bool) {
	self.t.Helper()
	mode := protocol.SelfAdmitMode_SELF_ADMIT_MODE_ON
	if !on {
		mode = protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF
	}
	configVersion := self.log.State().Base().GetConfigVersion() + 1
	self.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{
		SelfAdmit: mode, AuthFeatures: uint32(AuthFeatureEnclaves),
	}
	if verdict := self.fold(self.owner, self.n, configVersion); !verdict.Accepted() {
		self.t.Fatalf("the base at config version %d: %v", configVersion, verdict.Refusal)
	}
	if self.log.State().SelfAdmit() != on || !self.log.State().AuthFeatureOn(AuthFeatureEnclaves) {
		self.t.Fatalf("self_admit is not %v under the enclaves feature after the base", on)
	}
}

// An enclave net with self_admit off (DESIGN-COMPUTE §11.4; QD-1533): the owner, an Admin and an IT admin with a device
// each, so k = 1 of n = 2, the sponsor, a plain member, with their consented device, and another plain member with
// theirs.
type testEnclaveCosignNet struct {
	*testEnclaveNet
	admin   testConfigDevice
	itAdmin testConfigDevice
	other   testConfigDevice
}

func newTestEnclaveCosignNet(t *testing.T) *testEnclaveCosignNet {
	t.Helper()
	net := newTestEnclaveNet(t)
	adminMember, itAdminMember := testConfigId("cosign admin"), testConfigId("cosign it admin")
	net.admitMember(net.owner, adminMember, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.admitMember(net.owner, itAdminMember, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	admin, itAdmin := net.device("cosign admin laptop", adminMember), net.device("cosign it admin laptop", itAdminMember)
	net.admitDevice(net.owner, admin, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	net.admitDevice(net.owner, itAdmin, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{adminMember.Bytes()},
		ItAdmins: [][]byte{itAdminMember.Bytes()},
	})
	_, other := net.consentedMember("another member")
	net.foldEnclavesSelfAdmit(false)
	if k, n := net.log.State().Threshold(); k != 1 || n != 2 {
		t.Fatalf("k %d of n %d", k, n)
	}
	return &testEnclaveCosignNet{testEnclaveNet: net, admin: admin, itAdmin: itAdmin, other: other}
}

// With self_admit off the sponsor's device alone is refused; its proposal opens as an enclave's, its signature alone and
// no window, admitting nothing; one Admin's cosign completes it, the incarnation's row its sponsor's bit-3 device
// admitted at the cosign by both and its tag claimed for the sponsor; an IT admin's cosign completes the next
// incarnation's; and every reader agrees.
func TestAnEnclaveAdmissionCompletesOnOneAdmissionSignersCosign(t *testing.T) {
	net := newTestEnclaveCosignNet(t)
	enclaveId := testConfigId("cosigned enclave")
	incarnation := net.incarnation("cosigned incarnation 1")
	net.mustRefuse(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclaveId), ErrConfigAuthority)

	verdict, proposalId := net.propose(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclaveId))
	if !verdict.Accepted() || verdict.CompletedProposalId != nil {
		t.Fatalf("the proposal: %v, completed %x", verdict.Refusal, verdict.CompletedProposalId)
	}
	row := testConfigProposalRow(net.log.State(), proposalId)
	if row == nil || bridge.ProposalKind(row.GetKind()) != bridge.ProposalKind_PROPOSAL_KIND_ENCLAVE || len(row.GetSigners()) != 1 ||
		!bytes.Equal(row.GetSigners()[0].GetSigner(), net.sponsorDevice.sidecarId.Bytes()) || row.GetWindowEntry() != 0 || row.GetWindowTimeMs() != 0 {
		t.Fatalf("the open row: %v", row)
	}
	if net.log.State().SidecarRow(incarnation.sidecarId) != nil {
		t.Fatal("the proposal admitted the incarnation alone")
	}

	cosign := net.cosign(net.admin, proposalId)
	if !cosign.Accepted() || !bytes.Equal(cosign.CompletedProposalId, proposalId) {
		t.Fatalf("the Admin's cosign: %v", cosign.Refusal)
	}
	state := net.log.State()
	admitted := state.SidecarRow(incarnation.sidecarId)
	if admitted == nil || !configRowEnclave(admitted) || !bytes.Equal(admitted.GetMemberId(), net.member.Bytes()) ||
		!bytes.Equal(admitted.GetSponsor(), net.member.Bytes()) || admitted.GetAdmittedAt() != cosign.Pin.GetVersion() ||
		len(admitted.GetAdmissionSigners()) != 2 || !bytes.Equal(admitted.GetAdmissionSigners()[0], net.sponsorDevice.sidecarId.Bytes()) ||
		!bytes.Equal(admitted.GetAdmissionSigners()[1], net.admin.sidecarId.Bytes()) {
		t.Fatalf("the incarnation's row: %v", admitted)
	}
	if claim := state.EnclaveTagClaim(EnclaveIdTagAtom(enclaveId)); claim == nil || claim.GetAdmins() || !bytes.Equal(claim.GetMemberId(), net.member.Bytes()) {
		t.Errorf("the claim: %v", claim)
	}
	if len(state.OpenProposalIds()) != 0 {
		t.Error("the completed proposal stays open")
	}
	if verdict := net.cosign(net.itAdmin, proposalId); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigRule) {
		t.Errorf("a cosign of the completed proposal: %v", verdict.Refusal)
	}

	next := net.incarnation("cosigned incarnation 2")
	_, nextId := net.propose(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(next, net.member, enclaveId))
	if verdict := net.cosign(net.itAdmin, nextId); !verdict.Accepted() || !bytes.Equal(verdict.CompletedProposalId, nextId) {
		t.Fatalf("the IT admin's cosign: %v", verdict.Refusal)
	}
	if net.log.State().SidecarRow(next.sidecarId) == nil {
		t.Error("the IT admin's cosign admitted nothing")
	}
	net.everyReaderAgrees()
}

// No other cosign completes it: the proposer's own device, the sponsor's other device, another member's, an Owner's
// enclave's incarnation, an Admin's read_only device and the incarnation it admits are each refused, admitting nothing
// and leaving it open; and at its not_after it closes unadmitted, an Admin's late cosign refused.
func TestAnEnclaveAdmissionTakesNoOtherCosign(t *testing.T) {
	net := newTestEnclaveCosignNet(t)
	ownerIncarnation := net.incarnation("owner's incarnation")
	_, ownerProposalId := net.propose(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(ownerIncarnation, net.ownerMemberId, testConfigId("owner's enclave")))
	if verdict := net.cosign(net.admin, ownerProposalId); !verdict.Accepted() {
		t.Fatalf("the Owner's own enclave: %v", verdict.Refusal)
	}
	sponsorPhone := net.device("sponsor phone", net.member)
	net.admitDevice(net.owner, sponsorPhone, 0)
	adminReadOnly := net.device("cosign admin read-only", net.admin.memberId)
	net.admitDevice(net.owner, adminReadOnly, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))

	incarnation := net.incarnation("refused cosigns' incarnation")
	_, proposalId := net.propose(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, testConfigId("refused cosigns' enclave")))
	cases := []struct {
		name   string
		signer testConfigDevice
		want   error
	}{
		{name: "the proposer's own device", signer: net.sponsorDevice, want: ErrConfigAuthority},
		{name: "the sponsor's other device", signer: sponsorPhone, want: ErrConfigAuthority},
		{name: "another member's device", signer: net.other, want: ErrConfigAuthority},
		{name: "an Owner's enclave's incarnation", signer: ownerIncarnation, want: ErrConfigAuthority},
		// owner decision 704: a read_only device's statements are refused before any rule reads them
		{name: "an Admin's read_only device", signer: adminReadOnly, want: ErrConfigReadOnly},
	}
	for _, c := range cases {
		if verdict := net.cosign(c.signer, proposalId); verdict.Accepted() || !errors.Is(verdict.Refusal, c.want) {
			t.Errorf("%s: %v", c.name, verdict.Refusal)
		}
	}
	if verdict := net.cosign(incarnation, proposalId); verdict.Accepted() {
		t.Error("the incarnation it admits cosigned it")
	}
	if net.log.State().SidecarRow(incarnation.sidecarId) != nil || testConfigProposalRow(net.log.State(), proposalId) == nil {
		t.Fatal("a refused cosign admitted the incarnation or closed the proposal")
	}

	net.wait(2 * testConfigHourMs)
	if verdict := net.cosign(net.admin, proposalId); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigRule) {
		t.Errorf("a cosign past the proposal's not_after: %v", verdict.Refusal)
	}
	if net.log.State().SidecarRow(incarnation.sidecarId) != nil {
		t.Error("an expired proposal admitted the incarnation")
	}
}

// Only a config_signer device of the member the admission names proposes it: an Admin's, the Owner's, another member's
// and the sponsor's read_only device are refused, and so are a recovery key's, which devices alone may admit an
// enclave by; no refused proposal stays open.
func TestAnEnclaveAdmissionIsProposedByItsSponsorsDevice(t *testing.T) {
	net := newTestEnclaveCosignNet(t)
	enclaveId := testConfigId("proposers' enclave")
	sponsorReadOnly := net.device("sponsor read-only", net.member)
	net.admitDevice(net.owner, sponsorReadOnly, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	cases := []struct {
		name   string
		signer testConfigDevice
		want   error
	}{
		{name: "an Admin's device", signer: net.admin, want: ErrConfigAuthority},
		{name: "the Owner's device", signer: net.owner, want: ErrConfigAuthority},
		{name: "another member's device", signer: net.other, want: ErrConfigAuthority},
		{name: "the sponsor's read_only device", signer: sponsorReadOnly, want: ErrConfigReadOnly},
	}
	for _, c := range cases {
		admit := net.enclaveAdmission(net.incarnation("proposed by "+c.name), net.member, enclaveId)
		if verdict, _ := net.propose(c.signer, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit); verdict.Accepted() || !errors.Is(verdict.Refusal, c.want) {
			t.Errorf("%s: %v", c.name, verdict.Refusal)
		}
	}

	// the Owner's recovery key, which proposes as one of k for an AdminSet member's own device
	key := testConfigRecovery(net.ownerMemberId, "enclave owner")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key))
	recovered := net.enclaveAdmission(net.incarnation("proposed by a recovery key"), net.ownerMemberId, testConfigId("recovered enclave"))
	if verdict := net.postByRecovery(key, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, net.longProposal(bridge.SignedType_SIGNED_SIDECAR_ADMIT, recovered)); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigAuthority) {
		t.Errorf("a recovery key's proposal: %v", verdict.Refusal)
	}
	if open := net.log.State().OpenProposalIds(); len(open) != 0 {
		t.Errorf("refused proposals stayed open: %x", open)
	}
}

// Never the AdminSet's k of n: at k = 3 of n = 4 the Owner's own enclave's proposal is an enclave's and one Admin's
// cosign completes it, while the kinds before it are unchanged: an AdminSet change and the indexer enclave's admission,
// which carries no bit 3, each stay k of n, open after one cosign and complete at the k-th.
func TestAnEnclaveAdmissionIsNoKOfN(t *testing.T) {
	net := newTestEnclaveNet(t)
	admins := []testConfigDevice{}
	adminSet := &protocol.AdminSet{Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Threshold: 3}
	for _, label := range []string{"k admin b", "k admin c", "k admin d"} {
		memberId := testConfigId(label)
		net.admitMember(net.owner, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
		device := net.device(label+" laptop", memberId)
		net.admitDevice(net.owner, device, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
		admins = append(admins, device)
		adminSet.Admins = append(adminSet.Admins, memberId.Bytes())
	}
	adminSet.Header = net.header()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet)
	if k, n := net.log.State().Threshold(); k != 3 || n != 4 {
		t.Fatalf("k %d of n %d", k, n)
	}
	net.foldEnclavesSelfAdmit(false)

	incarnation := net.incarnation("owner's incarnation at k = 3")
	_, proposalId := net.propose(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.ownerMemberId, testConfigId("owner's enclave at k = 3")))
	if row := testConfigProposalRow(net.log.State(), proposalId); row == nil || bridge.ProposalKind(row.GetKind()) != bridge.ProposalKind_PROPOSAL_KIND_ENCLAVE {
		t.Fatalf("the Owner's enclave's row: %v", row)
	}
	if verdict := net.cosign(admins[0], proposalId); !verdict.Accepted() || !bytes.Equal(verdict.CompletedProposalId, proposalId) {
		t.Fatalf("one Admin's cosign: %v", verdict.Refusal)
	}
	if net.log.State().SidecarRow(incarnation.sidecarId) == nil {
		t.Fatal("the Owner's incarnation was not admitted")
	}

	without := &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Threshold: 3,
		Admins: [][]byte{admins[0].memberId.Bytes(), admins[1].memberId.Bytes(), admins[2].memberId.Bytes()},
	}
	indexer := net.incarnation("indexer at k = 3")
	for _, c := range []struct {
		name       string
		signedType bridge.SignedType
		body       proto.Message
	}{
		{name: "an AdminSet change", signedType: bridge.SignedType_SIGNED_ADMIN_SET, body: without},
		{name: "the indexer's admission", signedType: bridge.SignedType_SIGNED_SIDECAR_ADMIT, body: net.indexerEnclaveAdmission(indexer, testConfigId("indexer enclave at k = 3"))},
	} {
		_, id := net.propose(net.owner, c.signedType, c.body)
		if row := testConfigProposalRow(net.log.State(), id); row == nil || bridge.ProposalKind(row.GetKind()) != bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY {
			t.Fatalf("%s's row: %v", c.name, row)
		}
		if verdict := net.cosign(admins[1], id); !verdict.Accepted() || verdict.CompletedProposalId != nil {
			t.Fatalf("%s's second signature: %v, completed %x", c.name, verdict.Refusal, verdict.CompletedProposalId)
		}
		if verdict := net.cosign(admins[2], id); !verdict.Accepted() || !bytes.Equal(verdict.CompletedProposalId, id) {
			t.Fatalf("%s's third signature: %v", c.name, verdict.Refusal)
		}
	}
	if net.log.State().SidecarRow(indexer.sidecarId) == nil {
		t.Error("the indexer was not admitted at k")
	}
}

// Before the base that turns enclaves on, a reader with the feature and one that predates it refuse an enclave
// proposal alike, the first for the feature (§16.6's before row), so none opens while the feature is unregistered.
func TestAnEnclaveProposalIsRefusedBeforeTheFeature(t *testing.T) {
	net := newTestConfigNet(t)
	member, device := net.consentedMember("early sponsor")
	implements := net.log
	implements.authFeatures = AuthFeatureEnclaves
	predates := net.newReader()
	predates.authFeatures = 0
	testFeatureCatchUp(t, net, predates, 1)

	admit := net.enclaveAdmission(net.incarnation("early proposed incarnation"), member, testConfigId("early proposed enclave"))
	proposal := &protocol.AuthorityProposal{
		Header: net.header(), StatementType: uint32(bridge.SignedType_SIGNED_SIDECAR_ADMIT), Statement: testConfigMarshal(t, admit),
	}
	entry := net.makeEntry(bridge.AuthEntryKindStatement, net.sign(device, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, proposal))
	testFeatureSequence(t, net, entry)
	verdicts := []ConfigVerdict{}
	for _, reader := range []*ConfigLog{implements, predates} {
		verdict, err := reader.Apply(entry, net.source)
		if err != nil {
			t.Fatal(err)
		}
		verdicts = append(verdicts, verdict)
	}
	if verdicts[0].Accepted() || verdicts[1].Accepted() || verdicts[0].tailBits() != verdicts[1].tailBits() ||
		!bytes.Equal(testConfigRowsBytes(t, implements.State()), testConfigRowsBytes(t, predates.State())) {
		t.Fatalf("the readers judged the proposal apart: %v, %v", verdicts[0].Refusal, verdicts[1].Refusal)
	}
	if !errors.Is(verdicts[0].Refusal, ErrAuthFeatureOff) {
		t.Errorf("the reader with the feature refused it for %v", verdicts[0].Refusal)
	}
	if len(implements.State().OpenProposalIds()) != 0 {
		t.Error("a proposal opened before the feature")
	}
}

// Rows carry an enclave proposal only under the enclaves feature, open as its sponsor's device's alone, with no
// window, proposing an agents' enclave's admission; any other such row is refused, and the rows of the kinds before it
// read as they did.
func TestAnEnclaveProposalsRowStandsUnderTheFeatureAlone(t *testing.T) {
	net := newTestEnclaveCosignNet(t)
	incarnation := net.incarnation("row incarnation")
	admit := net.enclaveAdmission(incarnation, net.member, testConfigId("row enclave"))
	_, proposalId := net.propose(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	state := net.log.State()
	row := testConfigProposalRow(state, proposalId)
	if row == nil {
		t.Fatal("no row")
	}
	if statement, err := state.proposalRowStatement(row, AuthFeatureEnclaves); err != nil || !configEnclaveProposal(statement) {
		t.Fatalf("the row under the feature: %v", err)
	}
	notEnclave := proto.Clone(admit).(*protocol.SidecarAdmit)
	notEnclave.Capabilities = 0
	cases := []struct {
		name     string
		features AuthFeature
		mutate   func(row *bridge.ProposalRow)
	}{
		{name: "without the feature", features: 0, mutate: func(row *bridge.ProposalRow) {}},
		{name: "a second signer", features: AuthFeatureEnclaves, mutate: func(row *bridge.ProposalRow) {
			row.Signers = append(row.Signers, &bridge.ProposalSigner{Signer: net.admin.sidecarId.Bytes(), At: row.GetProposedAt() + 1})
		}},
		{name: "a window", features: AuthFeatureEnclaves, mutate: func(row *bridge.ProposalRow) {
			row.WindowEntry, row.WindowTimeMs = row.GetProposedAt(), net.timeMs
		}},
		{name: "a recovery key's signer", features: AuthFeatureEnclaves, mutate: func(row *bridge.ProposalRow) {
			row.Signers[0].Signer = make([]byte, sha256.Size)
		}},
		{name: "an admission without bit 3", features: AuthFeatureEnclaves, mutate: func(row *bridge.ProposalRow) {
			row.Statement = testConfigMarshal(t, notEnclave)
		}},
		{name: "a restored kind", features: AuthFeatureEnclaves, mutate: func(row *bridge.ProposalRow) { row.Kind = 3 }},
	}
	for _, c := range cases {
		mutated := proto.Clone(row).(*bridge.ProposalRow)
		c.mutate(mutated)
		if _, err := state.proposalRowStatement(mutated, c.features); err == nil {
			t.Errorf("%s: the row stands", c.name)
		}
	}
	// a k-of-n row reads as before, whatever the features
	authority := proto.Clone(row).(*bridge.ProposalRow)
	authority.Kind = uint32(bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY)
	authority.Statement = testConfigMarshal(t, notEnclave)
	if _, err := state.proposalRowStatement(authority, 0); err != nil {
		t.Errorf("a k-of-n row: %v", err)
	}
}

// An enclave proposal a base folds stays open as an enclave's on every reader alike, as does one in the base's tail,
// which takes its kind again there; an Admin's cosign completes the one and an IT admin's the other.
func TestAnEnclaveProposalSurvivesABase(t *testing.T) {
	net := newTestEnclaveCosignNet(t)
	enclaveId := testConfigId("folded enclave")
	folded, tail := net.incarnation("folded incarnation"), net.incarnation("tail incarnation")
	_, foldedId := net.propose(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(folded, net.member, enclaveId))
	foldPoint := net.n
	_, tailId := net.propose(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(tail, net.member, enclaveId))
	configVersion := net.log.State().Base().GetConfigVersion() + 1
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{
		SelfAdmit: protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF, AuthFeatures: uint32(AuthFeatureEnclaves),
	}
	if verdict := net.fold(net.owner, foldPoint, configVersion); !verdict.Accepted() {
		t.Fatalf("the base: %v", verdict.Refusal)
	}
	for _, proposalId := range [][]byte{foldedId, tailId} {
		if row := testConfigProposalRow(net.log.State(), proposalId); row == nil || bridge.ProposalKind(row.GetKind()) != bridge.ProposalKind_PROPOSAL_KIND_ENCLAVE {
			t.Fatalf("after the base, %x: %v", proposalId, row)
		}
	}
	net.everyReaderAgrees()
	if verdict := net.cosign(net.admin, foldedId); !verdict.Accepted() || !bytes.Equal(verdict.CompletedProposalId, foldedId) {
		t.Errorf("the folded proposal: %v", verdict.Refusal)
	}
	if verdict := net.cosign(net.itAdmin, tailId); !verdict.Accepted() || !bytes.Equal(verdict.CompletedProposalId, tailId) {
		t.Errorf("the tail's proposal: %v", verdict.Refusal)
	}
	if net.log.State().SidecarRow(folded.sidecarId) == nil || net.log.State().SidecarRow(tail.sidecarId) == nil {
		t.Error("an incarnation was not admitted after the base")
	}
	net.everyReaderAgrees()
}

// The kind reads no setting once fixed: a proposal opened with self_admit off, which a base then turns on, still takes
// an admission signer's cosign alone, another member's refused though the enclave rule would now take the sponsor's
// signature alone, and the Admin's completes it.
func TestAnEnclaveProposalTakesItsCosignWhateverSelfAdmit(t *testing.T) {
	net := newTestEnclaveCosignNet(t)
	incarnation := net.incarnation("self_admit turned on incarnation")
	_, proposalId := net.propose(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, testConfigId("self_admit turned on enclave")))
	net.foldEnclavesSelfAdmit(true)
	if row := testConfigProposalRow(net.log.State(), proposalId); row == nil || bridge.ProposalKind(row.GetKind()) != bridge.ProposalKind_PROPOSAL_KIND_ENCLAVE {
		t.Fatalf("after the base: %v", row)
	}
	if verdict := net.cosign(net.other, proposalId); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigAuthority) {
		t.Errorf("another member's cosign with self_admit on: %v", verdict.Refusal)
	}
	if verdict := net.cosign(net.admin, proposalId); !verdict.Accepted() || !bytes.Equal(verdict.CompletedProposalId, proposalId) {
		t.Fatalf("the Admin's cosign: %v", verdict.Refusal)
	}
	if net.log.State().SidecarRow(incarnation.sidecarId) == nil {
		t.Error("the incarnation was not admitted")
	}
}
