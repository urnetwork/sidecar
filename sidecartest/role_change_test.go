//go:build !js && !ios && !android && !sdk_mobile_bind

// A person's role and the changes of people that wait for a second admin (identity_role_change.go,
// identity_admin_set_sign.go), on real Sidecars over a log every reader verifies (DESIGN §7.5, §7.9; DESIGN-UI TM6, TM7).

package sidecartest

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network of an Owner and further admins, each with a laptop.
type testRoleWorld struct {
	t         *testing.T
	world     *Fs98World
	admission *AdmissionNet
	owner     *AdmissionDevice
	hosts     map[string]*Fs98Host
	memberIds map[string]sidecar.Id
	// how the ones whose device has a presence key are asked for it; the others' acts ask for none
	checks map[string]sidecar.SidecarPresenceCheck
}

// admins hold the role; people are members with a laptop of their own.
func newTestRoleWorld(t *testing.T, threshold uint32, admins []string, people []string) *testRoleWorld {
	t.Helper()
	world := NewFs98World(t, newTestNet(t), &Fs98Settings{RecoveryBindings: true, StatementTimeout: 7 * 24 * time.Hour})
	t.Cleanup(world.Close)
	admission := world.Admission()
	owner := admission.Owner()
	self := &testRoleWorld{t: t, world: world, admission: admission, owner: owner,
		hosts:     map[string]*Fs98Host{"owner": world.AddHost("owner laptop", owner.MemberId, owner, 0)},
		memberIds: map[string]sidecar.Id{"owner": owner.MemberId}}
	adminIds := []sidecar.Id{}
	for i, name := range append(append([]string{}, admins...), people...) {
		memberId := admission.AdmitMember(owner, name, bridge.MemberRole_MEMBER_ROLE_MEMBER)
		self.memberIds[name] = memberId
		self.hosts[name] = world.AddHost(name+" laptop", memberId, owner, testInvited)
		if i < len(admins) {
			adminIds = append(adminIds, memberId)
		}
	}
	if 0 < len(adminIds) {
		admission.MustLand(admission.Sign(owner, bridge.SignedType_SIGNED_ADMIN_SET, admission.AdminSet([]sidecar.Id{owner.MemberId}, adminIds, threshold)))
	}
	world.Settle()
	return self
}

// The address the server's member list shows for name.
func testRoleAddress(name string) string {
	return name + "@example.com"
}

func (self *testRoleWorld) addresses() map[sidecar.Id]string {
	addresses := map[sidecar.Id]string{}
	for name, memberId := range self.memberIds {
		addresses[memberId] = testRoleAddress(name)
	}
	return addresses
}

func (self *testRoleWorld) running(name string) *sidecar.Sidecar {
	return self.hosts[name].Sidecar.Sidecar()
}

func (self *testRoleWorld) plan(signer string, name string, role bridge.MemberRole) *sidecar.SidecarRolePlan {
	self.t.Helper()
	self.world.Settle()
	plan, err := self.running(signer).PlanRoleChange(self.memberIds[name], role, testRoleAddress(name))
	if err != nil {
		self.t.Fatalf("%s plans %s for %s: %v", signer, role, name, err)
	}
	return plan
}

// The signer's change, as they read it.
func (self *testRoleWorld) change(signer string, name string, role bridge.MemberRole) *sidecar.SidecarRoleResult {
	self.t.Helper()
	plan := self.plan(signer, name, role)
	result, err := self.running(signer).SignRoleChange(self.admission.Context(), self.memberIds[name], role, testRoleAddress(name), plan.Digest, sidecar.SidecarActConfirmed,
		self.checks[signer])
	if err != nil {
		self.t.Fatalf("%s gives %s to %s: %v", signer, role, name, err)
	}
	if (result.ProposalId != "") != (1 < plan.Needed) {
		self.t.Fatalf("%d signatures needed: %+v", plan.Needed, result)
	}
	self.world.Settle()
	return result
}

func (self *testRoleWorld) role(name string) bridge.MemberRole {
	return self.admission.State().Member(self.memberIds[name]).GetRole()
}

// The waiting change as signer reads it, nil for none.
func (self *testRoleWorld) waiting(signer string, proposalId string) *sidecar.TeamAccessProposal {
	self.t.Helper()
	self.world.Settle()
	access, err := self.running(signer).TeamAccess()
	if err != nil {
		self.t.Fatal(err)
	}
	for _, proposal := range access.Proposals {
		if proposal.ProposalId == proposalId {
			return proposal
		}
	}
	return nil
}

func (self *testRoleWorld) cosign(signer string, proposal *sidecar.TeamAccessProposal) error {
	_, err := self.running(signer).CosignTeamProposal(self.admission.Context(), proposal.ProposalId, self.addresses(), proposal.Digest, sidecar.SidecarActConfirmed, nil)
	self.world.Settle()
	return err
}

// With one or two Owners and Admins one signature changes a role, every way a role can move, and the plan says what
// lands.
func TestOneAdminChangesARole(t *testing.T) {
	world := newTestRoleWorld(t, 0, nil, []string{"lin"})
	for _, role := range []bridge.MemberRole{
		bridge.MemberRole_MEMBER_ROLE_AUDITOR, bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN, bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN,
		bridge.MemberRole_MEMBER_ROLE_ADMIN, bridge.MemberRole_MEMBER_ROLE_OWNER, bridge.MemberRole_MEMBER_ROLE_IT_ADMIN, bridge.MemberRole_MEMBER_ROLE_MEMBER,
	} {
		plan := world.plan("owner", "lin", role)
		if plan.Needed != 1 || len(plan.Roles) != 1 || plan.Roles[0].MemberId != world.memberIds["lin"] || plan.Replaces != "" || plan.NeededAfter != 0 {
			t.Fatalf("%s: %+v", role, plan)
		}
		world.change("owner", "lin", role)
		if world.role("lin") != role || world.role("owner") != bridge.MemberRole_MEMBER_ROLE_OWNER {
			t.Fatalf("%s: lin is %s, the owner %s", role, world.role("lin"), world.role("owner"))
		}
	}
}

// The role of an admin whose device is a thief's, in a Team of two: the other's signature alone takes it.
func TestTheOtherAdminTakesARole(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"lin"}, nil)
	world.change("owner", "lin", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	if world.role("lin") != bridge.MemberRole_MEMBER_ROLE_MEMBER {
		t.Fatalf("lin is %s", world.role("lin"))
	}
}

// Each change the device refuses before it signs, with its reason.
func TestARoleChangeIsRefused(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"lin"}, []string{"sam"})
	bare := world.admission.AdmitMember(world.owner, "no device", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.memberIds["bare"], world.memberIds["nobody"] = bare, sidecar.NewId()
	world.world.Settle()
	for _, c := range []struct {
		name   string
		signer string
		member string
		role   bridge.MemberRole
		want   error
	}{
		{name: "nobody", signer: "owner", member: "nobody", role: bridge.MemberRole_MEMBER_ROLE_MEMBER, want: sidecar.ErrSidecarRoleMember},
		{name: "the same role", signer: "owner", member: "lin", role: bridge.MemberRole_MEMBER_ROLE_ADMIN, want: sidecar.ErrSidecarRoleSame},
		{name: "no role", signer: "owner", member: "lin", role: bridge.MemberRole(99), want: sidecar.ErrSidecarRoleSame},
		{name: "an admin to auditor", signer: "owner", member: "lin", role: bridge.MemberRole_MEMBER_ROLE_AUDITOR, want: sidecar.ErrSidecarRoleStep},
		{name: "the last Owner", signer: "lin", member: "owner", role: bridge.MemberRole_MEMBER_ROLE_ADMIN, want: sidecar.ErrSidecarRoleLastOwner},
		{name: "an admin role with no device", signer: "owner", member: "bare", role: bridge.MemberRole_MEMBER_ROLE_ADMIN, want: sidecar.ErrSidecarRoleNoDevice},
		{name: "one's own role", signer: "lin", member: "lin", role: bridge.MemberRole_MEMBER_ROLE_OWNER, want: sidecar.ErrSidecarApprovalAuthority},
		{name: "a member's word", signer: "sam", member: "lin", role: bridge.MemberRole_MEMBER_ROLE_MEMBER, want: sidecar.ErrSidecarApprovalAuthority},
		{name: "a member's word on a member", signer: "sam", member: "bare", role: bridge.MemberRole_MEMBER_ROLE_AUDITOR, want: sidecar.ErrSidecarApprovalAuthority},
	} {
		plan, err := world.running(c.signer).PlanRoleChange(world.memberIds[c.member], c.role, testRoleAddress(c.member))
		if plan != nil || !errors.Is(err, c.want) {
			t.Errorf("%s: %+v %v, want %v", c.name, plan, err, c.want)
		}
		before := world.admission.Tip().GetVersion()
		if _, err := world.running(c.signer).SignRoleChange(world.admission.Context(), world.memberIds[c.member], c.role, testRoleAddress(c.member), "", sidecar.SidecarActConfirmed, nil); !errors.Is(err, c.want) || world.admission.Tip().GetVersion() != before {
			t.Errorf("%s: signed: %v", c.name, err)
		}
	}
}

// From three Owners and Admins on a change waits for a second: it says whose role changes and how many sign, its proposer
// signs once, it ends after three days, and the second signature puts it into effect.
func TestARoleChangeWaitsForASecondAdmin(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"lin", "sam"}, []string{"kim"})
	plan := world.plan("owner", "kim", bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN)
	if plan.Needed != 2 || plan.NeededAfter != 0 {
		t.Fatalf("%+v", plan)
	}
	now := world.admission.Clock().Now()
	result := world.change("owner", "kim", bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN)
	if world.role("kim") != bridge.MemberRole_MEMBER_ROLE_MEMBER {
		t.Fatal("one signature changed the role")
	}
	if own := world.waiting("owner", result.ProposalId); own == nil || !own.Signed || own.MaySign {
		t.Fatalf("the proposer reads %+v", own)
	}
	if kims := world.waiting("kim", result.ProposalId); kims == nil || kims.MaySign {
		t.Fatalf("the person it is about reads %+v", kims)
	}
	shown := world.waiting("lin", result.ProposalId)
	if shown == nil || !shown.MaySign || !shown.Completes || shown.Counted != 1 || shown.Needed != 2 || len(shown.Roles) != 1 || shown.Roles[0].MemberId != world.memberIds["kim"] ||
		shown.Roles[0].Before != "member" || shown.Roles[0].After != "network_admin" || shown.NotAfterMs > now.Add(3*24*time.Hour+time.Minute).UnixMilli() {
		t.Fatalf("the second admin reads %+v", shown)
	}
	if err := world.cosign("lin", shown); err != nil {
		t.Fatal(err)
	}
	if world.role("kim") != bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN || world.waiting("lin", result.ProposalId) != nil {
		t.Errorf("kim is %s", world.role("kim"))
	}
	// the change is made: the same yes is worth nothing
	if err := world.cosign("sam", shown); !errors.Is(err, sidecar.ErrSidecarTeamProposalUnknown) {
		t.Errorf("signed again: %v", err)
	}
}

// Two sets wait: only the later one is signed here, by the call an app makes and by the identity key itself, since the
// earlier one would undo it.
func TestOnlyTheNewestSetOfRolesIsSigned(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"lin", "sam"}, []string{"kim"})
	first := world.change("owner", "kim", bridge.MemberRole_MEMBER_ROLE_ADMIN)
	if plan := world.plan("sam", "kim", bridge.MemberRole_MEMBER_ROLE_IT_ADMIN); plan.Replaces != first.ProposalId {
		t.Fatalf("%+v replaces %s", plan, first.ProposalId)
	}
	second := world.change("sam", "kim", bridge.MemberRole_MEMBER_ROLE_IT_ADMIN)
	earlier, later := world.waiting("lin", first.ProposalId), world.waiting("lin", second.ProposalId)
	if earlier == nil || !earlier.Superseded || earlier.MaySign || later == nil || later.Superseded || !later.MaySign {
		t.Fatalf("lin reads %+v and %+v", earlier, later)
	}
	if err := world.cosign("lin", earlier); !errors.Is(err, sidecar.ErrSidecarRoleSuperseded) {
		t.Errorf("signed the earlier: %v", err)
	}
	firstId, err := hex.DecodeString(first.ProposalId)
	if err != nil {
		t.Fatal(err)
	}
	cosignBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(world.admission.Cosign(firstId))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.running("lin").Sign(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, cosignBytes, nil); !errors.Is(err, sidecar.ErrSidecarRoleSuperseded) {
		t.Errorf("the identity key: %v", err)
	}
	if err := world.cosign("lin", later); err != nil {
		t.Fatal(err)
	}
	if world.role("kim") != bridge.MemberRole_MEMBER_ROLE_IT_ADMIN {
		t.Errorf("kim is %s", world.role("kim"))
	}
	// the earlier one still waits in the log and says what it would do now
	if earlier := world.waiting("lin", first.ProposalId); earlier == nil || len(earlier.Roles) != 1 || earlier.Roles[0].Before != "it_admin" || earlier.Roles[0].After != "admin" {
		t.Errorf("afterwards lin reads %+v", earlier)
	}
}

// What was read is what is signed: a change of the roles since makes the digest another, before the call and during the
// presence check.
func TestAChangedSetIsReadAgain(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"lin"}, []string{"kim"})
	plan := world.plan("owner", "kim", bridge.MemberRole_MEMBER_ROLE_ADMIN)
	if _, err := world.running("owner").SignRoleChange(world.admission.Context(), world.memberIds["kim"], bridge.MemberRole_MEMBER_ROLE_OWNER, testRoleAddress("kim"), plan.Digest, sidecar.SidecarActConfirmed, nil); !errors.Is(err, sidecar.ErrSidecarApprovalChanged) {
		t.Errorf("another role under the digest: %v", err)
	}
	if _, err := world.running("owner").SignRoleChange(world.admission.Context(), world.memberIds["kim"], bridge.MemberRole_MEMBER_ROLE_ADMIN, testRoleAddress("kim"), plan.Digest, sidecar.SidecarActMcp, nil); !errors.Is(err, sidecar.ErrSidecarActMode) {
		t.Errorf("an agent's call: %v", err)
	}

	owner := world.hosts["owner"]
	if _, err := owner.AddPresenceKey(); err != nil {
		t.Fatal(err)
	}
	plan = world.plan("owner", "kim", bridge.MemberRole_MEMBER_ROLE_ADMIN)
	prompt := owner.Daemon.PresencePrompt(world.running("owner"))
	before := world.admission.Tip().GetVersion()
	_, err := world.running("owner").SignRoleChange(world.admission.Context(), world.memberIds["kim"], bridge.MemberRole_MEMBER_ROLE_ADMIN, testRoleAddress("kim"), plan.Digest, sidecar.SidecarActConfirmed,
		func(countersignedBytes []byte) (*bridge.WebAuthnEvidence, error) {
			// the other admin makes kim an auditor meanwhile
			world.change("lin", "kim", bridge.MemberRole_MEMBER_ROLE_AUDITOR)
			return prompt(countersignedBytes)
		})
	if !errors.Is(err, sidecar.ErrSidecarApprovalChanged) || world.role("kim") != bridge.MemberRole_MEMBER_ROLE_AUDITOR || world.admission.Tip().GetVersion() != before+1 {
		t.Errorf("%v, kim is %s, %d entries", err, world.role("kim"), world.admission.Tip().GetVersion()-before)
	}
	// with no check at all nothing is signed
	plan = world.plan("owner", "kim", bridge.MemberRole_MEMBER_ROLE_ADMIN)
	if _, err := world.running("owner").SignRoleChange(world.admission.Context(), world.memberIds["kim"], bridge.MemberRole_MEMBER_ROLE_ADMIN, testRoleAddress("kim"), plan.Digest, sidecar.SidecarActConfirmed, nil); !errors.Is(err, sidecar.ErrSidecarActPresence) {
		t.Errorf("no presence check: %v", err)
	}
}

// Nothing here asks every admin's signature: a set that drops an admin asks one fewer where it has to, and one written
// elsewhere that would is neither offered nor signed.
func TestNoSetAsksEveryAdmin(t *testing.T) {
	world := newTestRoleWorld(t, 3, []string{"lin", "sam", "kim"}, nil)
	plan := world.plan("owner", "kim", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	if plan.Needed != 3 || plan.NeededBefore != 3 || plan.NeededAfter != 2 {
		t.Fatalf("%+v", plan)
	}
	admission := world.admission
	locking := admission.AdminSet([]sidecar.Id{world.owner.MemberId}, []sidecar.Id{world.memberIds["lin"], world.memberIds["sam"]}, 3)
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(locking)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.running("owner").Sign(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_ADMIN_SET, body, nil); !errors.Is(err, sidecar.ErrSidecarRoleThreshold) {
		t.Errorf("the identity key: %v", err)
	}
	admission.Propose(world.owner, bridge.SignedType_SIGNED_ADMIN_SET, locking)
	world.world.Settle()
	access, err := world.running("lin").TeamAccess()
	if err != nil || len(access.Proposals) != 1 {
		t.Fatalf("%+v %v", access, err)
	}
	proposal := access.Proposals[0]
	if !proposal.Locking || proposal.MaySign || proposal.NeededAfter != 0 {
		t.Errorf("lin reads %+v", proposal)
	}
	if err := world.cosign("lin", proposal); !errors.Is(err, sidecar.ErrSidecarRoleThreshold) {
		t.Errorf("signed: %v", err)
	}
}

// A role that takes a paid seat, proposed while one was free: with none left the change that waits says so to the admin
// who is asked to sign it, whose signature is refused, also where the seat goes while they are asked for their key. Once
// one is bought the same digest signs, since a seat makes it no other change.
func TestAWaitingChangeNeedsAFreeSeat(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"lin", "sam"}, []string{"kim"})
	seats := func(limit int64, used int64) {
		world.world.net.Fakes().Quota.SetTeamSeats(connect.Id(world.admission.NetworkId()), &FakeTeamSeats{Limit: limit, Used: used})
	}
	world.change("owner", "kim", bridge.MemberRole_MEMBER_ROLE_AUDITOR)
	seats(4, 3)
	proposalId := world.change("owner", "kim", bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN).ProposalId
	read := func() *sidecar.TeamAccessProposal {
		t.Helper()
		access, err := world.running("lin").ReadTeamAccess(world.admission.Context())
		if err != nil || len(access.Proposals) != 1 || access.Proposals[0].ProposalId != proposalId || !access.Proposals[0].MaySign {
			t.Fatalf("the changes that wait: %+v, %v", access, err)
		}
		return access.Proposals[0]
	}
	refused := func(name string, err error) {
		t.Helper()
		if refusal := sidecar.TeamSeatsRefusalOf(err); refusal == nil || refusal.LimitKey != sidecar.QuotaLimitKeyTeamSeats || err.Error() != sidecar.LimitSentence(refusal) {
			t.Errorf("%s with no seat free: %v", name, err)
		}
		if world.role("kim") != bridge.MemberRole_MEMBER_ROLE_AUDITOR {
			t.Fatalf("%s: kim is %s", name, world.role("kim"))
		}
	}
	free := read()
	if free.Seats != nil {
		t.Errorf("with a seat free: %+v", free.Seats)
	}
	seats(3, 3)
	full := read()
	if full.Seats == nil || full.Seats.Limit != 3 || full.Seats.Used != 3 || full.Seats.Notice == "" || full.Digest != free.Digest {
		t.Fatalf("with no seat free: %+v", full)
	}
	refused("a signature", world.cosign("lin", full))
	if plan, err := world.running("lin").PlanRoleChangeWithKeys(world.admission.Context(), world.memberIds["kim"], bridge.MemberRole_MEMBER_ROLE_IT_ADMIN, testRoleAddress("kim")); err != nil ||
		plan.Seats == nil || plan.Seats.Notice != full.Seats.Notice {
		t.Errorf("the plan of another role with no seat free: %+v, %v", plan, err)
	}

	// free as the person reads the change, and taken while they are asked for their key
	lin := world.hosts["lin"]
	if _, err := lin.AddPresenceKey(); err != nil {
		t.Fatal(err)
	}
	world.world.Settle()
	seats(4, 3)
	prompt, asked := lin.Daemon.PresencePrompt(world.running("lin")), 0
	check := func(taken func()) error {
		_, err := world.running("lin").CosignTeamProposal(world.admission.Context(), proposalId, world.addresses(), full.Digest, sidecar.SidecarActConfirmed,
			func(countersignedBytes []byte) (*bridge.WebAuthnEvidence, error) {
				asked += 1
				taken()
				return prompt(countersignedBytes)
			})
		world.world.Settle()
		return err
	}
	refused("a signature that lost its seat", check(func() { seats(4, 4) }))
	if asked != 1 {
		t.Errorf("asked for the key %d times", asked)
	}
	seats(5, 4)
	if err := check(func() {}); err != nil || world.role("kim") != bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN {
		t.Errorf("with a seat free: %v, kim is %s", err, world.role("kim"))
	}
}

// The removal of an admin another admin proposed is signed the same way, which nothing signed before.
func TestAnAdminsRemovalTakesASecondSignature(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"lin", "sam"}, nil)
	plan, err := world.running("owner").PlanMemberRevoke(world.memberIds["sam"])
	if err != nil {
		t.Fatal(err)
	}
	revocation, err := world.running("owner").SignMemberRevoke(world.admission.Context(), world.memberIds["sam"], plan.PlanId(), sidecar.SidecarActConfirmed, nil)
	if err != nil || len(revocation.ProposalId) == 0 {
		t.Fatalf("%+v %v", revocation, err)
	}
	world.world.Settle()
	access, err := world.running("lin").TeamAccess()
	if err != nil || len(access.Proposals) != 1 {
		t.Fatalf("%+v %v", access, err)
	}
	proposal := access.Proposals[0]
	if proposal.Change != sidecar.TeamAccessChangeMemberRemove || proposal.MemberId == nil || *proposal.MemberId != world.memberIds["sam"] || !proposal.Completes {
		t.Fatalf("lin reads %+v", proposal)
	}
	if err := world.cosign("lin", proposal); err != nil {
		t.Fatal(err)
	}
	if world.admission.State().Member(world.memberIds["sam"]) != nil {
		t.Error("sam is still a member")
	}
}

// A person who manages a Team of three gets a recovery code, and another in its place, once a second admin has signed
// it; one who manages nothing gets theirs alone.
func TestAManagersRecoveryCodeTakesASecondSignature(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"kim", "lin"}, []string{"sam"})
	code := func(name string) []byte {
		return world.admission.State().Member(world.memberIds[name]).GetRecoveryKeySha256()
	}
	rotation, err := world.hosts["sam"].RotateRecovery(false)
	if err != nil || rotation.Entry == nil || len(rotation.ProposalId) != 0 || !bytes.Equal(code("sam"), rotation.KeySha256) {
		t.Fatalf("sam's: %+v %v", rotation, err)
	}
	for _, turn := range []struct {
		person      string
		signer      string
		compromised bool
	}{{"owner", "kim", false}, {"owner", "lin", true}, {"lin", "owner", false}} {
		before := code(turn.person)
		rotation, err := world.hosts[turn.person].RotateRecovery(turn.compromised)
		if err != nil || rotation.Entry != nil || len(rotation.ProposalId) == 0 {
			t.Fatalf("%+v: %+v %v", turn, rotation, err)
		}
		proposalId := hex.EncodeToString(rotation.ProposalId)
		own := world.waiting(turn.person, proposalId)
		if own == nil || !own.Signed || own.MaySign || !bytes.Equal(code(turn.person), before) {
			t.Fatalf("%+v: the person reads %+v", turn, own)
		}
		proposal := world.waiting(turn.signer, proposalId)
		if proposal == nil || proposal.Change != sidecar.TeamAccessChangeRecoveryCode || !proposal.Shown || proposal.MemberId == nil ||
			*proposal.MemberId != world.memberIds[turn.person] || proposal.Compromised != turn.compromised || proposal.Replaces != (len(before) != 0) || !proposal.Completes {
			t.Fatalf("%+v: the signer reads %+v", turn, proposal)
		}
		if err := world.cosign(turn.signer, proposal); err != nil {
			t.Fatalf("%+v: %v", turn, err)
		}
		if !bytes.Equal(code(turn.person), rotation.KeySha256) {
			t.Errorf("%+v: the code isn't in effect", turn)
		}
	}
}
