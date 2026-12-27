//go:build !js && !ios && !android && !sdk_mobile_bind

// A person removed from a Team and one invited to it by a device that holds no sign-in (config_member_remove_browser.go,
// identity_member_invite_browser.go; DESIGN §7.5, §7.10), on real Sidecars over a log every reader verifies: who may,
// what the person's key stands before, and what a stop between the server's half and this device's leaves.

package sidecartest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A person whom the world has let in with a role that is none of its admins', with a laptop.
func (self *testRoleWorld) addPerson(name string, role bridge.MemberRole) {
	self.t.Helper()
	memberId := self.admission.AdmitMember(self.owner, name, role)
	self.memberIds[name] = memberId
	self.hosts[name] = self.world.AddHost(name+" laptop", memberId, self.owner, testInvited)
	self.world.Settle()
}

// Gives name rights by a role of the Team's own.
func (self *testRoleWorld) giveRights(name string, rights sidecar.MemberRights) {
	self.t.Helper()
	self.admission.MustLand(self.admission.Sign(self.owner, bridge.SignedType_SIGNED_ROLE_RIGHTS, &bridge.RoleRights{
		Header: self.admission.Header(), RoleId: sidecar.NewId().Bytes(), Rights: uint32(rights), MemberIds: [][]byte{self.memberIds[name].Bytes()},
	}))
	self.world.Settle()
}

func (self *testRoleWorld) removal(signer string, name string) *sidecar.MemberRemoval {
	self.t.Helper()
	self.world.Settle()
	removal, err := self.running(signer).PlanMemberRemoval(self.admission.Context(), self.memberIds[name], testRoleAddress(name))
	if err != nil {
		self.t.Fatalf("%s plans %s's removal: %v", signer, name, err)
	}
	return removal
}

func (self *testRoleWorld) stands(name string) bool {
	self.world.Settle()
	return self.admission.State().Member(self.memberIds[name]) != nil
}

// Whose removal signer's device still owes, once it read what others signed.
func (self *testRoleWorld) owed(signer string) []string {
	self.t.Helper()
	self.world.Settle()
	owed, err := self.running(signer).MemberRemovalsOwed()
	if err != nil {
		self.t.Fatal(err)
	}
	addresses := []string{}
	for _, each := range owed {
		addresses = append(addresses, each.Address)
	}
	return addresses
}

// Gives name's device a presence key that the log has, and answers how each act of theirs asks for it from then on.
func (self *testRoleWorld) key(name string) sidecar.SidecarPresenceCheck {
	self.t.Helper()
	host := self.hosts[name]
	if _, err := host.AddPresenceKey(); err != nil {
		self.t.Fatalf("%s's key: %v", name, err)
	}
	if self.checks == nil {
		self.checks = map[string]sidecar.SidecarPresenceCheck{}
	}
	self.checks[name] = host.Daemon.PresencePrompt(host.Sidecar.Sidecar())
	return self.checks[name]
}

// The server's own check of what signer's device sends with its request, over the log as the server holds it.
func (self *testRoleWorld) takes(signer string, statement []byte, kind protocol.MemberActKind, name string) error {
	self.t.Helper()
	identity := self.running(signer).Identity()
	_, err := self.admission.State().VerifyMemberAct(statement, identity.IdentityPublicKey, &sidecar.MemberActExpectation{
		NetworkId: identity.NetworkId, SignerMemberId: self.memberIds[signer], Now: self.admission.Clock().Now(),
		Subject: &sidecar.MemberActSubject{Kind: kind, MemberId: self.memberIds[name]},
	})
	return err
}

// Without the person's yes the server is asked nothing and nothing is signed. With it, which is one for both statements,
// the server's denial comes first, by a statement that it takes for this person's removal alone, then the log's own is
// filed, and nothing is owed.
func TestABrowserRemovesAPersonOnlyWithTheirKey(t *testing.T) {
	world := newTestRoleWorld(t, 0, nil, []string{"sam", "tom"})
	owner := world.running("owner")
	removal := world.removal("owner", "sam")
	if removal.Plan == nil || len(removal.Plan.DeviceIds) != 1 || removal.Plan.Signatures != 1 || removal.AddressHeld {
		t.Fatalf("the removal: %+v", removal)
	}
	denials := 0
	deny := func(ctx context.Context, statement []byte) error {
		denials += 1
		if !world.stands("sam") {
			t.Error("the log's statement went out before the server denied them")
		}
		if err := world.takes("owner", statement, protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE, "sam"); err != nil {
			t.Errorf("what the server gets: %v", err)
		}
		if err := world.takes("owner", statement, protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE, "tom"); !errors.Is(err, sidecar.ErrMemberActMismatch) {
			t.Errorf("the same for another person: %v", err)
		}
		if err := world.takes("owner", statement, protocol.MemberActKind_MEMBER_ACT_KIND_SUSPEND, "sam"); !errors.Is(err, sidecar.ErrMemberActMismatch) {
			t.Errorf("the same for another act: %v", err)
		}
		return nil
	}

	check, presence := world.key("owner"), world.hosts["owner"].Presence
	refused := errors.New("the person said no")
	presence.Refuse(refused)
	for name, check := range map[string]sidecar.SidecarPresenceCheck{"nobody to ask": nil, "a no": check} {
		if _, err := owner.RemoveMember(world.admission.Context(), removal, false, check, deny); err == nil || check == nil && !errors.Is(err, sidecar.ErrSidecarActPresence) {
			t.Errorf("%s: %v", name, err)
		}
		if owed := world.owed("owner"); denials != 0 || !world.stands("sam") || len(owed) != 0 {
			t.Fatalf("%s: %d denials, owed %v", name, denials, owed)
		}
	}

	presence.Refuse(nil)
	asked := presence.AssertCount()
	revocation, err := owner.RemoveMember(world.admission.Context(), removal, false, check, deny)
	if err != nil || revocation == nil || revocation.Entry == nil {
		t.Fatalf("the removal: %+v, %v", revocation, err)
	}
	if count := presence.AssertCount() - asked; denials != 1 || count != 1 || world.stands("sam") || len(world.owed("owner")) != 0 {
		t.Errorf("%d denials, the key asked %d times, owed %v", denials, count, world.owed("owner"))
	}
}

// Who may remove whom is the signed log's word, asked before the person and before the server.
func TestWhoRemovesAPersonFromABrowser(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"lin"}, []string{"mia", "noel", "pat", "sam"})
	world.addPerson("bill", bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN)
	world.addPerson("aud", bridge.MemberRole_MEMBER_ROLE_AUDITOR)
	world.giveRights("noel", sidecar.MemberRightRead|sidecar.MemberRightDevices)
	world.giveRights("pat", sidecar.MemberRightRead|sidecar.MemberRightPeople)
	for _, test := range []struct {
		signer string
		name   string
		want   error
	}{
		{signer: "owner", name: "sam"},
		{signer: "owner", name: "lin"},
		{signer: "owner", name: "bill"},
		{signer: "lin", name: "sam"},
		{signer: "lin", name: "bill"},
		{signer: "pat", name: "sam"},
		{signer: "mia", name: "sam", want: sidecar.ErrSidecarApprovalAuthority},
		{signer: "bill", name: "sam", want: sidecar.ErrSidecarApprovalAuthority},
		{signer: "aud", name: "sam", want: sidecar.ErrSidecarApprovalAuthority},
		// a role of the Team's own that manages devices and no people
		{signer: "noel", name: "sam", want: sidecar.ErrSidecarApprovalAuthority},
		// with the right to people alone, nobody who holds a right or another role
		{signer: "pat", name: "noel", want: sidecar.ErrSidecarApprovalAuthority},
		{signer: "pat", name: "bill", want: sidecar.ErrSidecarApprovalAuthority},
		{signer: "pat", name: "lin", want: sidecar.ErrSidecarApprovalAuthority},
		// somebody who manages the Team is removed by an Owner alone, and the last Owner by nobody
		{signer: "lin", name: "pat", want: sidecar.ErrSidecarRoleOwner},
		{signer: "lin", name: "owner", want: sidecar.ErrSidecarRoleLastOwner},
		{signer: "owner", name: "owner", want: sidecar.ErrSidecarApprovalAuthority},
		{signer: "lin", name: "lin", want: sidecar.ErrSidecarApprovalAuthority},
	} {
		removal, err := world.running(test.signer).PlanMemberRemoval(world.admission.Context(), world.memberIds[test.name], testRoleAddress(test.name))
		if !errors.Is(err, test.want) || (err == nil) != (test.want == nil) || (removal == nil) != (err != nil) {
			t.Errorf("%s removes %s: %+v, %v, want %v", test.signer, test.name, removal, err, test.want)
		}
	}

	// a role that is taken while the key is asked removes nobody any more
	removal := world.removal("lin", "sam")
	world.change("owner", "lin", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	_, err := world.running("lin").RemoveMember(world.admission.Context(), removal, false, nil, func(ctx context.Context, statement []byte) error {
		t.Error("the server was asked")
		return nil
	})
	if !errors.Is(err, sidecar.ErrSidecarApprovalAuthority) || !world.stands("sam") {
		t.Errorf("after the role went: %v", err)
	}
}

// What the person was shown is what happens: another device of the person's, or another address, asks anew, and the
// server is asked nothing.
func TestARemovalThatChangedIsAskedAgain(t *testing.T) {
	world := newTestRoleWorld(t, 0, nil, []string{"sam"})
	owner := world.running("owner")
	never := func(ctx context.Context, statement []byte) error {
		t.Error("the server was asked")
		return nil
	}
	shown := world.removal("owner", "sam")
	other := *shown
	other.Address = testRoleAddress("dana")
	if other.Digest() == shown.Digest() {
		t.Error("another address is the same removal")
	}

	world.world.AddHost("sam phone", world.memberIds["sam"], world.owner, testInvited)
	world.world.Settle()
	if _, err := owner.RemoveMember(world.admission.Context(), shown, false, nil, never); !errors.Is(err, sidecar.ErrMemberPlanChanged) || !world.stands("sam") {
		t.Errorf("after another device: %v", err)
	}
	if again := world.removal("owner", "sam"); again.Digest() == shown.Digest() || len(again.Plan.DeviceIds) != 2 {
		t.Errorf("shown again: %+v", again.Plan)
	}
}

// Somebody who alone reads a shared inbox takes its keys along: the question names it, and without a yes to that too the
// server is asked nothing and nothing is signed.
func TestABrowsersRemovalIsHeldForAnInboxsKeys(t *testing.T) {
	world := newTestRoleWorld(t, 0, nil, []string{"sam"})
	owner, groupId := world.running("owner"), sidecar.NewId()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.RepoCreate{
		Header: world.admission.Header(), RepoId: groupId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_GROUP,
	})
	if err != nil {
		t.Fatal(err)
	}
	purpose, _ := sidecar.ConfigStatementPurpose(bridge.SignedType_SIGNED_REPO_CREATE)
	signed, err := world.running("sam").Sign(purpose, bridge.SignedType_SIGNED_REPO_CREATE, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.admission.MustLand(world.admission.Marshal(signed))

	removal := world.removal("owner", "sam")
	if len(removal.Plan.Inboxes) != 1 || removal.Plan.Inboxes[0].RepoId != groupId || removal.Plan.Held() == nil {
		t.Fatalf("the question names %+v", removal.Plan.Inboxes)
	}
	denials := 0
	deny := func(ctx context.Context, statement []byte) error {
		denials += 1
		return nil
	}
	if _, err := owner.RemoveMember(world.admission.Context(), removal, false, nil, deny); !errors.Is(err, sidecar.ErrInboxKeysLost) {
		t.Errorf("without a yes to the loss: %v", err)
	}
	if owed := world.owed("owner"); denials != 0 || len(owed) != 0 || !world.stands("sam") {
		t.Fatalf("held, with %d denials and owed %v", denials, owed)
	}
	if revocation, err := owner.RemoveMember(world.admission.Context(), removal, true, nil, deny); err != nil || revocation.Entry == nil || denials != 1 || world.stands("sam") {
		t.Errorf("with a yes to it: %+v, %v, %d denials", revocation, err, denials)
	}
}

// A server that refuses leaves nothing owed. One whose answer never came, and a denial without a signature, are found at
// the next start, and the same removal ends them.
func TestAnUnfinishedRemovalIsOwed(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"lin"}, []string{"sam", "tom"})
	ctx, owner := world.admission.Context(), world.running("owner")
	errRefused := errors.New("refused")
	if _, err := owner.RemoveMember(ctx, world.removal("owner", "sam"), false, nil, func(ctx context.Context, statement []byte) error { return errRefused }); !errors.Is(err, errRefused) {
		t.Errorf("refused: %v", err)
	}
	if owed := world.owed("owner"); len(owed) != 0 || !world.stands("sam") {
		t.Errorf("refused, and owed %v", owed)
	}

	lost := fmt.Errorf("%w: no answer", sidecar.ErrMemberAnswerUnknown)
	if _, err := owner.RemoveMember(ctx, world.removal("owner", "sam"), false, nil, func(ctx context.Context, statement []byte) error { return lost }); !errors.Is(err, sidecar.ErrMemberAnswerUnknown) {
		t.Errorf("no answer: %v", err)
	}
	if owed := world.owed("owner"); !slices.Equal(owed, []string{testRoleAddress("sam")}) || !world.stands("sam") {
		t.Fatalf("no answer, and owed %v", owed)
	}
	if revocation, err := owner.RemoveMember(ctx, world.removal("owner", "sam"), false, nil, func(ctx context.Context, statement []byte) error { return nil }); err != nil || revocation.Entry == nil {
		t.Fatalf("again: %+v, %v", revocation, err)
	}
	if owed := world.owed("owner"); len(owed) != 0 || world.stands("sam") {
		t.Errorf("signed, and owed %v", owed)
	}

	// lin's role goes between the denial and lin's signature
	_, err := world.running("lin").RemoveMember(ctx, world.removal("lin", "tom"), false, nil, func(ctx context.Context, statement []byte) error {
		world.change("owner", "lin", bridge.MemberRole_MEMBER_ROLE_MEMBER)
		return nil
	})
	if !errors.Is(err, sidecar.ErrMemberRemovalOwed) || !world.stands("tom") {
		t.Fatalf("a denial without a signature: %v", err)
	}
	if owed := world.owed("lin"); !slices.Equal(owed, []string{testRoleAddress("tom")}) {
		t.Errorf("owed %v", owed)
	}
	// and somebody else's signature ends it everywhere
	if _, err := owner.RemoveMember(ctx, world.removal("owner", "tom"), false, nil, func(ctx context.Context, statement []byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if owed := world.owed("lin"); world.stands("tom") || len(owed) != 0 {
		t.Errorf("removed, and owed %v", owed)
	}
}

// Somebody who manages the Team is removed by a proposal that the other signs, and is owed nothing meanwhile.
func TestABrowserProposesAnAdminsRemoval(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"lin", "sam"}, nil)
	removal := world.removal("owner", "sam")
	if removal.Plan.Signatures != 2 || !removal.Plan.AdminSet {
		t.Fatalf("the plan: %+v", removal.Plan)
	}
	revocation, err := world.running("owner").RemoveMember(world.admission.Context(), removal, false, nil, func(ctx context.Context, statement []byte) error { return nil })
	if err != nil || len(revocation.ProposalId) == 0 || revocation.Entry != nil {
		t.Fatalf("%+v, %v", revocation, err)
	}
	if owed := world.owed("owner"); !world.stands("sam") || len(owed) != 0 {
		t.Errorf("proposed, and owed %v", owed)
	}
}

// Somebody the server lists and the log doesn't hold has nothing to file there: the key's yes and what the server asks for
// are all that there is.
func TestABrowserRefusesAPersonNobodyLetIn(t *testing.T) {
	world := newTestRoleWorld(t, 0, nil, []string{"mia"})
	owner, stranger := world.running("owner"), sidecar.NewId()
	if _, err := world.running("mia").PlanMemberRemoval(world.admission.Context(), stranger, "new@example.com"); !errors.Is(err, sidecar.ErrSidecarApprovalAuthority) {
		t.Errorf("a Member: %v", err)
	}
	removal, err := owner.PlanMemberRemoval(world.admission.Context(), stranger, "new@example.com")
	if err != nil || removal.Plan != nil {
		t.Fatalf("%+v, %v", removal, err)
	}
	check, presence := world.key("owner"), world.hosts["owner"].Presence
	world.memberIds["the stranger"] = stranger
	denials, tip := 0, world.admission.Tip().GetVersion()
	deny := func(ctx context.Context, statement []byte) error {
		denials += 1
		return world.takes("owner", statement, protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE, "the stranger")
	}
	if _, err := owner.RemoveMember(world.admission.Context(), removal, false, nil, deny); !errors.Is(err, sidecar.ErrSidecarActPresence) || denials != 0 {
		t.Errorf("without the key: %v, %d denials", err, denials)
	}
	asked := presence.AssertCount()
	revocation, err := owner.RemoveMember(world.admission.Context(), removal, false, check, deny)
	if err != nil || revocation != nil || denials != 1 || presence.AssertCount()-asked != 1 || world.admission.Tip().GetVersion() != tip {
		t.Errorf("%+v, %v, %d denials", revocation, err, denials)
	}
}

// Ending a person's access and giving it back is for who may remove them and stands behind the person's key each time. The
// server gets a statement for that alone, and the log nothing.
func TestABrowserEndsAPersonsAccessOnlyWithTheirKey(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"lin"}, []string{"mia", "sam"})
	for _, test := range []struct {
		signer string
		name   string
		want   error
	}{
		{signer: "owner", name: "sam"},
		{signer: "owner", name: "lin"},
		{signer: "lin", name: "sam"},
		{signer: "mia", name: "sam", want: sidecar.ErrSidecarApprovalAuthority},
		{signer: "lin", name: "owner", want: sidecar.ErrSidecarRoleLastOwner},
		{signer: "owner", name: "owner", want: sidecar.ErrSidecarApprovalAuthority},
	} {
		for _, suspends := range []bool{true, false} {
			plan, err := world.running(test.signer).PlanMemberSuspension(world.memberIds[test.name], testRoleAddress(test.name), suspends)
			if !errors.Is(err, test.want) || (err == nil) != (test.want == nil) || (plan == nil) != (err != nil) {
				t.Errorf("%s about %s: %+v, %v, want %v", test.signer, test.name, plan, err, test.want)
			}
		}
	}
	owner := world.running("owner")
	if _, err := owner.PlanMemberSuspension(sidecar.NewId(), "new@example.com", true); !errors.Is(err, sidecar.ErrMemberPlanNoMember) {
		t.Errorf("somebody nobody let in: %v", err)
	}
	ends, err := owner.PlanMemberSuspension(world.memberIds["lin"], testRoleAddress("lin"), true)
	if err != nil || ends.Role != bridge.MemberRole_MEMBER_ROLE_ADMIN {
		t.Fatalf("%+v, %v", ends, err)
	}
	returns, err := owner.PlanMemberSuspension(world.memberIds["lin"], testRoleAddress("lin"), false)
	if err != nil || returns.Digest() == ends.Digest() {
		t.Fatalf("the end and the return are one question: %+v, %v", returns, err)
	}

	check, presence := world.key("owner"), world.hosts["owner"].Presence
	sent, tip := 0, world.admission.Tip().GetVersion()
	send := func(kind protocol.MemberActKind) func(ctx context.Context, statement []byte) error {
		return func(ctx context.Context, statement []byte) error {
			sent += 1
			return world.takes("owner", statement, kind, "lin")
		}
	}
	suspend, restore := protocol.MemberActKind_MEMBER_ACT_KIND_SUSPEND, protocol.MemberActKind_MEMBER_ACT_KIND_RESTORE
	refused := errors.New("the person said no")
	presence.Refuse(refused)
	for _, plan := range []*sidecar.MemberSuspension{ends, returns} {
		if err := owner.SuspendMember(world.admission.Context(), plan, nil, send(suspend)); !errors.Is(err, sidecar.ErrSidecarActPresence) || sent != 0 {
			t.Errorf("without the key: %v, sent %d", err, sent)
		}
		if err := owner.SuspendMember(world.admission.Context(), plan, check, send(suspend)); err == nil || sent != 0 {
			t.Errorf("a no: %v, sent %d", err, sent)
		}
	}
	presence.Refuse(nil)
	if err := owner.SuspendMember(world.admission.Context(), ends, check, send(suspend)); err != nil || sent != 1 {
		t.Errorf("with the key: %v, sent %d", err, sent)
	}
	if err := owner.SuspendMember(world.admission.Context(), returns, check, send(restore)); err != nil || sent != 2 {
		t.Errorf("the return: %v, sent %d", err, sent)
	}
	no := errors.New("refused")
	if err := owner.SuspendMember(world.admission.Context(), returns, check, func(ctx context.Context, statement []byte) error { return no }); !errors.Is(err, no) {
		t.Errorf("the server's refusal: %v", err)
	}
	if world.admission.Tip().GetVersion() != tip || !world.stands("lin") {
		t.Error("the log has something of it")
	}
	// another role than the one that was shown asks anew
	world.change("owner", "lin", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	if err := owner.SuspendMember(world.admission.Context(), ends, check, send(suspend)); !errors.Is(err, sidecar.ErrMemberPlanChanged) || sent != 2 {
		t.Errorf("after the role changed: %v, sent %d", err, sent)
	}
}

// Has a browser's page ask its person, who has no key there, and counts how often.
func testNoKey(running *sidecar.Sidecar, asked *[]sidecar.HarnessSave) {
	running.SetHarnessSavePresence(func(ctx context.Context, step *sidecar.HarnessSaveStep) sidecar.SidecarPresenceCheck {
		*asked = append(*asked, step.Save)
		return nil
	})
}

func testInviteAsk(role bridge.MemberRole) *sidecar.MemberInviteAsk {
	return &sidecar.MemberInviteAsk{Email: testInviteEmail, Role: role, ExpireDays: 7}
}

// Who invites as what is the signed log's word, asked before the person and before the server.
func TestWhoInvitesFromABrowser(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"lin"}, []string{"mia", "noel", "pat"})
	world.addPerson("bill", bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN)
	world.giveRights("noel", sidecar.MemberRightRead|sidecar.MemberRightDevices)
	world.giveRights("pat", sidecar.MemberRightRead|sidecar.MemberRightPeople)
	member, admin, billing, owner := bridge.MemberRole_MEMBER_ROLE_MEMBER, bridge.MemberRole_MEMBER_ROLE_ADMIN,
		bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN, bridge.MemberRole_MEMBER_ROLE_OWNER
	for _, test := range []struct {
		signer string
		role   bridge.MemberRole
		want   error
	}{
		{signer: "owner", role: member},
		{signer: "owner", role: owner},
		{signer: "owner", role: billing},
		{signer: "lin", role: member},
		{signer: "lin", role: admin},
		{signer: "lin", role: owner, want: sidecar.ErrSidecarRoleOwner},
		{signer: "lin", role: billing, want: sidecar.ErrSidecarApprovalAuthority},
		{signer: "pat", role: member},
		{signer: "pat", role: admin, want: sidecar.ErrSidecarApprovalAuthority},
		{signer: "mia", role: member, want: sidecar.ErrSidecarApprovalAuthority},
		{signer: "bill", role: member, want: sidecar.ErrSidecarApprovalAuthority},
		{signer: "noel", role: member, want: sidecar.ErrSidecarApprovalAuthority},
	} {
		asks := 0
		if test.want == nil {
			if err := world.running(test.signer).CheckMemberInvite(testInviteAsk(test.role)); err != nil {
				t.Errorf("%s invites as %s: %v", test.signer, test.role, err)
			}
			continue
		}
		link, err := world.running(test.signer).MakeMemberInvite(world.admission.Context(), testInviteAsk(test.role),
			func(ctx context.Context) (string, time.Time, error) {
				asks += 1
				return testInviteBearer("a"), world.admission.Clock().Now().Add(time.Hour), nil
			})
		if !errors.Is(err, test.want) || link != "" || asks != 0 {
			t.Errorf("%s invites as %s: %v after %d requests, want %v", test.signer, test.role, err, asks, test.want)
		}
	}
	for _, ask := range []*sidecar.MemberInviteAsk{
		{Email: "nobody", Role: member, ExpireDays: 7},
		{Email: "lin@team.example\u202e", Role: member, ExpireDays: 7},
		{Email: "lin@team.example or not", Role: member, ExpireDays: 7},
		{Email: testInviteEmail, Role: member},
		{Email: testInviteEmail, Role: member, ExpireDays: 31},
		{Email: testInviteEmail, ExpireDays: 7},
	} {
		if err := world.running("owner").CheckMemberInvite(ask); !errors.Is(err, sidecar.ErrMemberInviteMalformed) {
			t.Errorf("%+v: %v", ask, err)
		}
	}
}

// The person's yes names the role, the address and the days that they were shown: whatever else a page asks for with it is
// another invite, which they were not asked about.
func TestAnInvitesYesNamesItsRole(t *testing.T) {
	shown := testInviteAsk(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	if again := testInviteAsk(bridge.MemberRole_MEMBER_ROLE_MEMBER); again.Digest() != shown.Digest() {
		t.Fatal("the same invite has two digests")
	}
	owner, other, longer := *shown, *shown, *shown
	owner.Role = bridge.MemberRole_MEMBER_ROLE_OWNER
	other.Email = "x" + other.Email
	longer.ExpireDays += 1
	for name, ask := range map[string]*sidecar.MemberInviteAsk{"as an Owner": &owner, "at another address": &other, "for longer": &longer} {
		if ask.Digest() == shown.Digest() {
			t.Errorf("%s: the yes to %+v takes %+v", name, shown, ask)
		}
	}
}

// The person's key says yes to the address, the role and the days before the server is asked, and this device alone then
// holds what lets the person's device in: the link does it, and the bearer that the page saw doesn't.
func TestABrowserInvitesOnlyWithThePersonsKey(t *testing.T) {
	world := newTestInviteWorld(t)
	ctx, asks := world.admission.Context(), 0
	bearer := testInviteBearer("a")
	request := func(ctx context.Context) (string, time.Time, error) {
		asks += 1
		if ask, err := world.running().MemberInviteUnfinished(); err != nil || ask == nil || *ask != *testInviteAsk(bridge.MemberRole_MEMBER_ROLE_AUDITOR) {
			t.Errorf("asked, and kept %+v, %v", ask, err)
		}
		return bearer, world.admission.Clock().Now().Add(7 * 24 * time.Hour), nil
	}
	asked := []sidecar.HarnessSave{}
	testNoKey(world.running(), &asked)
	if link, err := world.running().MakeMemberInvite(ctx, testInviteAsk(bridge.MemberRole_MEMBER_ROLE_AUDITOR), request); !errors.Is(err, sidecar.ErrSidecarActPresence) || link != "" {
		t.Errorf("without the key: %v", err)
	}
	if ask, err := world.running().MemberInviteUnfinished(); !slices.Equal(asked, []sidecar.HarnessSave{sidecar.HarnessSaveTeamInvite}) || asks != 0 || ask != nil || err != nil {
		t.Fatalf("without the key: asked %v, %d requests, kept %+v, %v", asked, asks, ask, err)
	}

	world.running().SetHarnessSavePresence(nil)
	link, err := world.running().MakeMemberInvite(ctx, testInviteAsk(bridge.MemberRole_MEMBER_ROLE_AUDITOR), request)
	if err != nil || asks != 1 || testParseInvite(t, link).Bearer() != bearer || testParseInvite(t, link).Fragment() == nil {
		t.Fatalf("the invite: %v after %d requests", err, asks)
	}
	if err := world.running().MemberInviteHandedOver(); err != nil {
		t.Fatal(err)
	}
	if ask, err := world.running().MemberInviteUnfinished(); ask != nil || err != nil {
		t.Errorf("handed over, and kept %+v, %v", ask, err)
	}

	phone, memberId := world.enrolled("lin phone"), sidecar.NewId()
	world.take(world.ask(phone, link, memberId))
	item := world.offered(phone)
	if item.Invite.Email != testInviteEmail || item.Invite.AdmitRole != bridge.MemberRole_MEMBER_ROLE_AUDITOR {
		t.Errorf("the item: %+v", item.Invite)
	}
	if err := world.laptop.Decide(item.ApprovalId, sidecar.SidecarDecisionApprove); err != nil {
		t.Fatal(err)
	}
	world.letIn(phone, memberId, bridge.MemberRole_MEMBER_ROLE_AUDITOR)
}

// An invite that stopped on its way is named at the next start, and lets nobody in once the person ends it or invites
// anew. One the server refused is none.
func TestAnUnfinishedInviteIsNamed(t *testing.T) {
	world := newTestInviteWorld(t)
	ctx, running := world.admission.Context(), world.running()
	member := bridge.MemberRole_MEMBER_ROLE_MEMBER
	invite := func(bearer string, err error) (string, error) {
		return running.MakeMemberInvite(ctx, testInviteAsk(member), func(ctx context.Context) (string, time.Time, error) {
			return bearer, world.admission.Clock().Now().Add(time.Hour), err
		})
	}
	unfinished := func(name string, want bool) {
		t.Helper()
		ask, err := running.MemberInviteUnfinished()
		if err != nil || (ask != nil) != want || want && *ask != *testInviteAsk(member) {
			t.Errorf("%s: %+v, %v", name, ask, err)
		}
	}
	kept := func(name string, want int) {
		t.Helper()
		if invites, err := running.MemberInvites(); err != nil || len(invites) != want {
			t.Errorf("%s: keeps %+v, %v", name, invites, err)
		}
	}

	errRefused := errors.New("refused")
	if _, err := invite("", errRefused); !errors.Is(err, errRefused) {
		t.Errorf("refused: %v", err)
	}
	unfinished("refused", false)
	if _, err := invite("", fmt.Errorf("%w: no answer", sidecar.ErrMemberAnswerUnknown)); !errors.Is(err, sidecar.ErrMemberAnswerUnknown) {
		t.Errorf("no answer: %v", err)
	}
	unfinished("no answer", true)
	if _, err := invite("something else", nil); !errors.Is(err, sidecar.ErrMemberAnswerUnknown) {
		t.Errorf("an answer without an invite: %v", err)
	}
	unfinished("an answer without an invite", true)
	kept("no invite yet", 0)

	// sealed, and the browser closed before anybody saw the link
	lost, err := invite(testInviteBearer("a"), nil)
	if err != nil {
		t.Fatal(err)
	}
	unfinished("not handed over", true)
	kept("not handed over", 1)
	if _, err := invite(testInviteBearer("b"), nil); err != nil {
		t.Fatal(err)
	}
	kept("anew", 1)
	if err := running.EndMemberInviteUnfinished(); err != nil {
		t.Fatal(err)
	}
	unfinished("ended", false)
	kept("ended", 0)
	phone, memberId := world.enrolled("lin phone"), sidecar.NewId()
	if result := world.take(world.ask(phone, lost, memberId))[0]; !errors.Is(result.Err, sidecar.ErrSidecarMemberInviteUnknown) {
		t.Errorf("by a link that nobody was given: %+v", result)
	}
	world.letsNobodyIn("by a link that nobody was given", phone, memberId)
}
