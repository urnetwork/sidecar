// ur admin members role and ur admin changes: a role or a signature goes out only after a yes and by the digest of what
// was shown, and whoever gains by it is named by the server's member list. Synthetic values only.

package cli

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A daemon's answers for roles and waiting changes, and what it was sent.
type testUrRoleStand struct {
	plan  *sidecar.SidecarRolePlan
	err   error
	reply *sidecar.DaemonTeamRoleReply

	planned []*sidecar.DaemonTeamRoleParams
	changed []*sidecar.DaemonTeamRoleParams
	signed  []*sidecar.DaemonTeamChangeSignParams
}

func (self *testUrRoleStand) methods(stand *testUrAclEditStand) []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{
		stand.method(sidecar.DaemonMethodTeamRolesPlan, false, func(call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonTeamRoleParams{}
			if err := errors.Join(decodeUrParams(call, params), self.err); err != nil {
				return nil, err
			}
			self.planned = append(self.planned, params)
			return self.plan, nil
		}),
		stand.method(sidecar.DaemonMethodTeamRolesChange, true, func(call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonTeamRoleParams{}
			err := decodeUrParams(call, params)
			self.changed = append(self.changed, params)
			return self.reply, err
		}),
		stand.method(sidecar.DaemonMethodTeamChangesSign, true, func(call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonTeamChangeSignParams{}
			err := decodeUrParams(call, params)
			self.signed = append(self.signed, params)
			return self.reply, err
		}),
	}
}

func newTestUrRoleWorld(t *testing.T) (*testUrAclWorld, *testUrRoleStand) {
	t.Helper()
	roles := &testUrRoleStand{reply: &sidecar.DaemonTeamRoleReply{Position: 7}}
	return newTestUrAclWorld(t, roles.methods), roles
}

func TestUrAdminMembersRoleSignsWhatWasShown(t *testing.T) {
	world, roles := newTestUrRoleWorld(t)
	reads := world.directory(t, map[string]sidecar.Id{"kim@team.example": world.kim})
	roles.plan = &sidecar.SidecarRolePlan{MemberId: world.kim, Needed: 2, NeededBefore: 2, NeededAfter: 3, Digest: "d1",
		Roles: []*sidecar.TeamAccessRoleChange{{MemberId: world.kim, Before: "member", After: "network_admin"}}}
	roles.reply = &sidecar.DaemonTeamRoleReply{ProposalId: "abcd"}
	words := []string{"admin", "members", "role", "Kim@team.example", "Network-Admin"}
	if code := world.ur(nil, words...); code != urExitFailed || len(roles.planned) != 0 || *reads != 0 {
		t.Fatalf("no terminal: exit %d, %d plans, %d reads", code, len(roles.planned), *reads)
	}
	if code := world.ur([]string{"n"}, words...); code != urExitOk || len(roles.planned) != 1 || len(roles.changed) != 0 {
		t.Fatalf("a no: exit %d, %d plans, %d changes, %s", code, len(roles.planned), len(roles.changed), world.errs)
	}
	for _, want := range []string{
		"kim@team.example, member " + world.kim.String() + ": Member now, Network admin then\n", "    devices: kims-laptop\n",
		"2 admins must sign, you among them", "From then on a change of the admins takes 3 of them, 2 now.\n",
	} {
		if !strings.Contains(world.out.String(), want) {
			t.Errorf("it doesn't show %q:\n%s", want, world.out)
		}
	}
	if code := world.ur([]string{"y"}, words...); code != urExitOk || len(roles.changed) != 1 || !strings.Contains(world.out.String(), "It waits as abcd") {
		t.Fatalf("a yes: exit %d, %d changes, %s%s", code, len(roles.changed), world.out, world.errs)
	}
	if changed := roles.changed[0]; changed.MemberId != world.kim || changed.Role != "network_admin" || changed.Digest != "d1" || changed.Address == nil || *changed.Address != "kim@team.example" {
		t.Errorf("it signed %+v", changed)
	}

	// a role taken away from a member_id needs no lookup, and no role of that name asks nothing
	before := *reads
	roles.plan = &sidecar.SidecarRolePlan{MemberId: world.ana, Needed: 1, Digest: "d2", Roles: []*sidecar.TeamAccessRoleChange{{MemberId: world.ana, Before: "admin", After: "member"}}}
	if code := world.ur([]string{"y"}, "admin", "members", "role", world.ana.String(), "member"); code != urExitOk || len(roles.changed) != 2 || *reads != before {
		t.Errorf("a role taken away: exit %d, %d changes, %d reads more, %s", code, len(roles.changed), *reads-before, world.errs)
	}
	if code := world.ur([]string{"y"}, "admin", "members", "role", world.ana.String(), "boss"); code != urExitFailed || len(roles.planned) != 3 {
		t.Errorf("no such role: exit %d, %d plans", code, len(roles.planned))
	}
	roles.err = sidecar.ErrSidecarRoleMember
	if code := world.ur([]string{"y"}, "admin", "members", "role", world.ana.String(), "member"); code != urExitFailed || !strings.Contains(world.errs.String(), "no such person in this network") {
		t.Errorf("nobody of the network: exit %d, %s", code, world.errs)
	}
}

// A role that would lose the admin inbox's keys: the plan says so and nothing is asked or signed; with --lose-inboxes the
// person is asked about the loss, and the daemon is told they read it. So it is for the Team's record, which is no inbox,
// and for a repo that would lose what was moved into it, and then the question speaks of the line that names it.
func TestAdminMembersRoleIsHeldForTheAdminInboxsKeys(t *testing.T) {
	world, roles := newTestUrRoleWorld(t)
	words := []string{"admin", "members", "role", world.ana.String(), "member"}
	for _, test := range []struct {
		inbox *sidecar.InboxKeys
		asks  string
	}{
		{inbox: &sidecar.InboxKeys{RepoId: sidecar.NewId(), Inbox: protocol.RepoInbox_REPO_INBOX_ADMIN, Keys: sidecar.InboxKeysWaiting}, asks: "lose what the admin inbox holds?"},
		{inbox: &sidecar.InboxKeys{RepoId: sidecar.NewId(), Record: true, Keys: sidecar.InboxKeysWaiting}, asks: "lose what the lines above name?"},
		{inbox: &sidecar.InboxKeys{RepoId: sidecar.NewId(), Moved: true, Name: "synthetic notes", Keys: sidecar.InboxKeysNobody}, asks: "lose what the lines above name?"},
	} {
		changed := len(roles.changed)
		roles.plan = &sidecar.SidecarRolePlan{MemberId: world.ana, Needed: 1, Digest: "d3", Roles: []*sidecar.TeamAccessRoleChange{{MemberId: world.ana, Before: "admin", After: "member"}},
			Inboxes: sidecar.InboxKeysAnswersOf([]*sidecar.InboxKeys{test.inbox})}
		if code := world.ur([]string{"y"}, words...); code != urExitFailed || len(roles.changed) != changed || !strings.Contains(world.errs.String(), "--lose-inboxes") ||
			!strings.Contains(world.out.String(), sidecar.ApprovalPrintable(test.inbox.Notice())) {
			t.Fatalf("held for the %s: exit %d, %d changes, %s%s", test.inbox.Kind(), code, len(roles.changed)-changed, world.out, world.errs)
		}
		if code := world.ur([]string{"n"}, append(slices.Clone(words), "--lose-inboxes")...); code != urExitOk || len(roles.changed) != changed {
			t.Fatalf("a no to losing the %s: exit %d, %d changes", test.inbox.Kind(), code, len(roles.changed)-changed)
		}
		if code := world.ur([]string{"y"}, append(slices.Clone(words), "--lose-inboxes")...); code != urExitOk || len(roles.changed) != changed+1 || !roles.changed[changed].LoseInboxes {
			t.Fatalf("a person who read what the %s loses: exit %d, %d changes, %s", test.inbox.Kind(), code, len(roles.changed)-changed, world.errs)
		}
		if !strings.Contains(world.asked, test.asks) {
			t.Errorf("before the %s is lost it asks %q", test.inbox.Kind(), world.asked)
		}
	}

	// one that only other people's devices read is named, and holds nothing
	roles.plan.Inboxes = sidecar.InboxKeysAnswersOf([]*sidecar.InboxKeys{{RepoId: sidecar.NewId(), Inbox: protocol.RepoInbox_REPO_INBOX_ADMIN, Keys: sidecar.InboxKeysOthers}})
	changed := len(roles.changed)
	if code := world.ur([]string{"y"}, words...); code != urExitOk || len(roles.changed) != changed+1 || roles.changed[changed].LoseInboxes {
		t.Errorf("an inbox that others read: exit %d, %d changes, %s", code, len(roles.changed)-changed, world.errs)
	}
}

// A role or a signature that needs a paid seat where the Team has none free: the terminal says so in the refused join's
// words, the list of changes too, and nobody is asked for a yes, whichever command signs.
func TestAdminMembersRoleNeedsAFreeSeat(t *testing.T) {
	world, roles := newTestUrRoleWorld(t)
	reads := world.directory(t, map[string]sidecar.Id{"kim@team.example": world.kim})
	refusal := &sidecar.QuotaRefusal{LimitKey: sidecar.QuotaLimitKeyTeamSeats, Limit: 3, Used: 3, Upgrade: true}
	raised := []*sidecar.TeamAccessRoleChange{{MemberId: world.kim, Before: "auditor", After: "admin"}}
	roles.plan = &sidecar.SidecarRolePlan{MemberId: world.kim, Needed: 1, Digest: "d8", Roles: raised, Seats: sidecar.TeamSeatsAnswerOf(refusal)}
	proposal := &sidecar.TeamAccessProposal{ProposalId: strings.Repeat("cd", 32), Change: sidecar.TeamAccessChangeRoles, Shown: true, MaySign: true, Completes: true,
		Counted: 1, Needed: 2, NotAfterMs: 1798156800000, Digest: "d9", Roles: raised, Signers: []*sidecar.TeamAccessSigner{{MemberId: &world.ana}},
		Seats: sidecar.TeamSeatsAnswerOf(refusal)}
	world.stand.access.Proposals = []*sidecar.TeamAccessProposal{proposal}
	for _, words := range [][]string{
		{"admin", "members", "role", "kim@team.example", "admin"}, {"admin", "changes", "sign", proposal.ProposalId}, {"approve", proposal.ProposalId},
	} {
		before := *reads
		if code := world.ur([]string{"yes", "yes"}, words...); code != urExitFailed || !strings.Contains(world.errs.String(), "nothing changed: "+sidecar.LimitSentence(refusal)) {
			t.Errorf("%v: exit %d, %s%s", words, code, world.out, world.errs)
		}
		if world.asked != "" || len(roles.changed) != 0 || len(roles.signed) != 0 || words[0] == "approve" && *reads != before {
			t.Errorf("%v: asked %q, %d changes, %d signatures, %d reads of the member list", words, world.asked, len(roles.changed), len(roles.signed), *reads-before)
		}
	}
	if code := world.ur(nil, "admin", "changes"); code != urExitOk || !strings.Contains(world.out.String(), sidecar.ApprovalPrintable(sidecar.LimitSentence(refusal))) ||
		strings.Contains(world.out.String(), "to sign it") {
		t.Errorf("the list: exit %d, %s%s", code, world.out, world.errs)
	}

	// a seat is bought
	roles.plan.Seats, proposal.Seats = nil, nil
	if code := world.ur([]string{"yes"}, "admin", "members", "role", "kim@team.example", "admin"); code != urExitOk || len(roles.changed) != 1 {
		t.Errorf("a role with a seat free: exit %d, %d changes, %s", code, len(roles.changed), world.errs)
	}
	if code := world.ur([]string{"yes"}, "admin", "changes", "sign", proposal.ProposalId); code != urExitOk || len(roles.signed) != 1 {
		t.Errorf("a signature with a seat free: exit %d, %d signatures, %s", code, len(roles.signed), world.errs)
	}
}

// A role that a person has already, or that is none, is refused before anything is asked or signed, and a signature whose
// answer was lost is said to go again by itself.
func TestUrAdminMembersRoleSaysWhatBecameOfIt(t *testing.T) {
	world, roles := newTestUrRoleWorld(t)
	words := []string{"admin", "members", "role", world.ana.String(), "member"}
	roles.err = sidecar.ErrSidecarRoleSame
	if code := world.ur([]string{"y"}, words...); code != urExitFailed || world.asked != "" || len(roles.changed) != 0 || !strings.Contains(world.errs.String(), "nothing to change") {
		t.Errorf("the role they have: exit %d, asked %q, %s", code, world.asked, world.errs)
	}
	roles.err = sidecar.ErrSidecarApprovalAuthority
	if code := world.ur([]string{"y"}, words...); code != urExitFailed || world.asked != "" || !strings.Contains(world.errs.String(), "ur approve lists it there") {
		t.Errorf("on a computer that its person never confirmed: exit %d, asked %q, %s", code, world.asked, world.errs)
	}
	roles.err = nil
	roles.plan = &sidecar.SidecarRolePlan{MemberId: world.ana, Needed: 1, Digest: "d4", Roles: []*sidecar.TeamAccessRoleChange{{MemberId: world.ana, Before: "admin", After: "member"}}}
	if code := world.ur([]string{"n"}, words...); code != urExitOk || len(roles.changed) != 0 || !strings.Contains(world.out.String(), "nothing changed") || strings.Contains(world.out.String(), "must sign") {
		t.Errorf("a no to a change that one admin makes alone: exit %d, %d changes, %s", code, len(roles.changed), world.out)
	}
	roles.reply = &sidecar.DaemonTeamRoleReply{Position: 42}
	if code := world.ur([]string{"yes"}, words...); code != urExitOk || len(roles.changed) != 1 || !strings.Contains(world.out.String(), "In force from 42") {
		t.Errorf("a yes: exit %d, %d changes, %s%s", code, len(roles.changed), world.out, world.errs)
	}
	roles.reply = &sidecar.DaemonTeamRoleReply{Pending: true}
	if code := world.ur([]string{"yes"}, words...); code != urExitOk || len(roles.changed) != 2 || !strings.Contains(world.out.String(), "sent again until it lands") {
		t.Errorf("a change whose answer was lost: exit %d, %d changes, %s%s", code, len(roles.changed), world.out, world.errs)
	}
}

// Another admin's signature is asked for with what the change takes along and with when it ends. Nothing holds it, since
// whoever proposed it was held, and one that closed meanwhile isn't there to sign.
func TestUrAdminChangesSayWhichKeysGo(t *testing.T) {
	world, roles := newTestUrRoleWorld(t)
	world.directory(t, map[string]sidecar.Id{"kim@team.example": world.kim, "ana@team.example": world.ana})
	inbox := &sidecar.InboxKeys{RepoId: sidecar.NewId(), Inbox: protocol.RepoInbox_REPO_INBOX_ADMIN, Keys: sidecar.InboxKeysWaiting}
	proposal := &sidecar.TeamAccessProposal{ProposalId: strings.Repeat("cd", 32), Change: sidecar.TeamAccessChangeRoles, Shown: true, MaySign: true, Completes: true,
		Counted: 1, Needed: 2, NotAfterMs: 1798156800000, Digest: "d7", Signers: []*sidecar.TeamAccessSigner{{MemberId: &world.ana}},
		Roles:   []*sidecar.TeamAccessRoleChange{{MemberId: world.kim, Before: "admin", After: "member"}},
		Inboxes: sidecar.InboxKeysAnswersOf([]*sidecar.InboxKeys{inbox})}
	world.stand.access.Proposals = []*sidecar.TeamAccessProposal{proposal}
	sign := []string{"admin", "changes", "sign", proposal.ProposalId}
	for _, words := range [][]string{{"admin", "changes"}, sign} {
		if code := world.ur([]string{"n"}, words...); code != urExitOk || len(roles.signed) != 0 {
			t.Fatalf("%v: exit %d, %d signatures, %s", words, code, len(roles.signed), world.errs)
		}
		for _, want := range []string{sidecar.ApprovalPrintable(inbox.Notice()), "It ends " + urAclTimeText(proposal.NotAfterMs), "1 of 2 signatures"} {
			if !strings.Contains(world.out.String(), want) {
				t.Errorf("%v doesn't say %q:\n%s", words, want, world.out)
			}
		}
	}
	if code := world.ur([]string{"y"}, sign...); code != urExitOk || len(roles.signed) != 1 || roles.signed[0].Digest != "d7" || !strings.Contains(world.out.String(), "In force from 7") {
		t.Fatalf("a yes: exit %d, %d signatures, %s%s", code, len(roles.signed), world.out, world.errs)
	}
	world.stand.access.Proposals = nil
	if code := world.ur([]string{"y"}, sign...); code != urExitFailed || len(roles.signed) != 1 || !strings.Contains(world.errs.String(), "no such change waits") {
		t.Errorf("a closed one: exit %d, %d signatures, %s", code, len(roles.signed), world.errs)
	}
}

func TestUrAdminChangesSignsTheOneShown(t *testing.T) {
	world, roles := newTestUrRoleWorld(t)
	world.directory(t, map[string]sidecar.Id{"kim.of.the.list@team.example": world.kim})
	proposal := &sidecar.TeamAccessProposal{ProposalId: strings.Repeat("ab", 32), Change: sidecar.TeamAccessChangeRoles, Shown: true, MaySign: true, Completes: true,
		Counted: 1, Needed: 2, NotAfterMs: 1798156800000, Digest: "d5", Signers: []*sidecar.TeamAccessSigner{{MemberId: &world.ana}},
		Roles: []*sidecar.TeamAccessRoleChange{{MemberId: world.kim, Before: "member", After: "admin"}}}
	if code := world.ur(nil, "admin", "changes"); code != urExitOk || !strings.Contains(world.out.String(), "No change waits") {
		t.Fatalf("none: exit %d, %s", code, world.out)
	}
	world.stand.access.Proposals = []*sidecar.TeamAccessProposal{proposal}
	if code := world.ur(nil, "admin", "changes", "list"); code != urExitOk || !strings.Contains(world.out.String(), "Member now, Admin then") ||
		!strings.Contains(world.out.String(), "1 of 2 signatures, by ana@team.example") || !strings.Contains(world.out.String(), "ur admin changes sign "+proposal.ProposalId) {
		t.Fatalf("the list: exit %d, %s", code, world.out)
	}
	sign := []string{"admin", "changes", "sign", proposal.ProposalId}
	if code := world.ur([]string{"n"}, sign...); code != urExitOk || len(roles.signed) != 0 {
		t.Fatalf("a no: exit %d, %d signatures", code, len(roles.signed))
	}
	// by the server's list, not by the name that the rules have
	if text := world.out.String(); !strings.Contains(text, "kim.of.the.list@team.example, member "+world.kim.String()) || strings.Contains(text, "kim@team.example") {
		t.Errorf("the question names the person so:\n%s", text)
	}
	if code := world.ur([]string{"y"}, sign...); code != urExitOk || len(roles.signed) != 1 || roles.signed[0].ProposalId != proposal.ProposalId || roles.signed[0].Digest != "d5" ||
		len(roles.signed[0].Addresses) != 1 || roles.signed[0].Addresses[world.kim] != "kim.of.the.list@team.example" {
		t.Fatalf("a yes: exit %d, %d signatures, %s", code, len(roles.signed), world.errs)
	}
	// a removal, and whoever signed it, go by the server's list too, where somebody may be gone from it already
	removal := &sidecar.TeamAccessProposal{ProposalId: proposal.ProposalId, Change: sidecar.TeamAccessChangeMemberRemove, Shown: true, MaySign: true, Counted: 1, Needed: 2, Digest: "d6",
		MemberId: &world.kim, Signers: []*sidecar.TeamAccessSigner{{MemberId: &world.ana}}}
	world.stand.access.Proposals = []*sidecar.TeamAccessProposal{removal}
	if code := world.ur([]string{"n"}, sign...); code != urExitOk || !strings.Contains(world.out.String(), "removes kim.of.the.list@team.example, member "+world.kim.String()) ||
		!strings.Contains(world.out.String(), "by somebody who isn't in the member list, member "+world.ana.String()) {
		t.Errorf("a removal: exit %d, %s%s", code, world.out, world.errs)
	}
	for want, change := range map[string]func(proposal *sidecar.TeamAccessProposal){
		"can't say what the change does": func(proposal *sidecar.TeamAccessProposal) { proposal.Shown = false },
		"doesn't sign it. Update ur":     func(proposal *sidecar.TeamAccessProposal) { proposal.Change = "later" },
		"signed by ur approve":           func(proposal *sidecar.TeamAccessProposal) { proposal.Change = sidecar.TeamAccessChangeDeviceRevoke },
		"signed it already":              func(proposal *sidecar.TeamAccessProposal) { proposal.Signed = true },
		"sign that one":                  func(proposal *sidecar.TeamAccessProposal) { proposal.Superseded = true },
		"none could be removed":          func(proposal *sidecar.TeamAccessProposal) { proposal.Locking = true },
		"no device of their own":         func(proposal *sidecar.TeamAccessProposal) { proposal.NoDevice = true },
		"an Owner has to sign it first":  func(proposal *sidecar.TeamAccessProposal) { proposal.OwnerFirst = true },
		"doesn't count":                  func(proposal *sidecar.TeamAccessProposal) { proposal.MaySign = false },
		"ur approve lists it there":      func(proposal *sidecar.TeamAccessProposal) { proposal.MaySign = false },
		"no such change":                 func(proposal *sidecar.TeamAccessProposal) { proposal.ProposalId = "other" },
	} {
		changed := *proposal
		change(&changed)
		world.stand.access.Proposals = []*sidecar.TeamAccessProposal{&changed}
		if code := world.ur([]string{"y"}, sign...); code != urExitFailed || len(roles.signed) != 1 || !strings.Contains(world.errs.String(), want) {
			t.Errorf("%s: exit %d, %d signatures, %s", want, code, len(roles.signed), world.errs)
		}
	}
}

// The admission that gives a member another role says which role they have and get, never that it lets them in, and looks
// nobody up as gaining by a lesser one (TEAM-4).
func TestUrAdminChangesSayAMembersOtherRole(t *testing.T) {
	member := sidecar.NewId()
	names := newUrTeamNames(&sidecar.TeamAccess{Devices: []*sidecar.TeamAccessDevice{{SidecarId: sidecar.NewId(), MemberId: &member, Name: "phone"}}}, nil)
	for _, c := range []struct {
		before, after string
		want          string
		gains         int
	}{
		{before: "admin", after: "member", want: "member " + member.String() + ": Admin now, Member then"},
		{before: "member", after: "admin", want: "member " + member.String() + ": Member now, Admin then", gains: 1},
		{after: "member", want: "lets in member " + member.String() + ", as Member", gains: 1},
	} {
		proposal := &sidecar.TeamAccessProposal{Change: sidecar.TeamAccessChangeMemberAdmit, MemberId: &member, RoleBefore: c.before, Role: c.after}
		for _, asked := range []bool{false, true} {
			lines, said := names.proposalLines(proposal, nil, asked)
			if lines[0] != c.want || !said || slices.Contains(lines, "    devices: phone") != (asked && c.before != "") {
				t.Errorf("%q to %q, asked %t: %q, not %q", c.before, c.after, asked, lines, c.want)
			}
		}
		if ids := urTeamProposalGains(proposal); len(ids) != c.gains {
			t.Errorf("%q to %q: %v gain", c.before, c.after, ids)
		}
	}
}

// Each kind of waiting change says what it does and to whom, and one that this ur doesn't know says so.
func TestUrAdminChangesSayWhatTheyDo(t *testing.T) {
	member, device := sidecar.NewId(), sidecar.NewId()
	names := newUrTeamNames(&sidecar.TeamAccess{Devices: []*sidecar.TeamAccessDevice{{SidecarId: device, Name: "build-3"}}}, nil)
	for change, want := range map[string]string{
		sidecar.TeamAccessChangeMemberAdmit:  "lets in member " + member.String() + ", as Admin",
		sidecar.TeamAccessChangeMemberRemove: "removes member " + member.String(),
		sidecar.TeamAccessChangeDeviceAdmit:  "lets in device build-3 (" + device.String() + ") of member " + member.String(),
		sidecar.TeamAccessChangeDeviceRevoke: "removes device build-3 (" + device.String() + ")",
		sidecar.TeamAccessChangeRecoveryCode: "gives member " + member.String() + " a recovery code: they have none now",
		sidecar.TeamAccessChangeSuspend:      "suspends device build-3 (" + device.String() + ")",
		sidecar.TeamAccessChangeUnsuspend:    "ends the suspension of device build-3 (" + device.String() + ")",
		"later":                              "a change that this ur can't show: update ur to read it",
	} {
		lines, said := names.proposalLines(&sidecar.TeamAccessProposal{Change: change, MemberId: &member, SidecarId: &device, Role: "admin"}, nil, false)
		if lines[0] != want || said != (change != "later") {
			t.Errorf("%s: %q, not %q, words %t", change, lines[0], want, said)
		}
	}
	// a member's enclave, with what it reaches, and one that the daemon says nothing of
	enclave := &sidecar.TeamAccessProposal{Change: sidecar.TeamAccessChangeEnclaveAdmit, MemberId: &member, SidecarId: &device,
		Enclave: &sidecar.TeamAccessEnclave{NotAfterMs: 1798156800000, IdentityKeySha256: strings.Repeat("cd", 32)}}
	lets, said := names.proposalLines(enclave, nil, true)
	if text := strings.Join(lets, "\n"); !said || !strings.Contains(text, "a cloud computer that agents of member "+member.String()+" work on") ||
		!strings.Contains(text, "everything that their own devices do") || !strings.Contains(text, enclave.Enclave.IdentityKeySha256) {
		t.Errorf("a member's enclave: %s, words %t", text, said)
	}
	if ids := urTeamProposalGains(enclave); len(ids) != 1 || ids[0] != member {
		t.Errorf("whose enclave it is: %v", ids)
	}
	if !slices.Contains(urTeamSignedHere, sidecar.TeamAccessChangeEnclaveAdmit) {
		t.Error("ur signs no enclave's admission")
	}
	enclave.Enclave = nil
	if _, said := names.proposalLines(enclave, nil, true); said {
		t.Error("an enclave that nothing is known of has words")
	}
	// a code in the place of another, with what it opens
	code, _ := names.proposalLines(&sidecar.TeamAccessProposal{Change: sidecar.TeamAccessChangeRecoveryCode, MemberId: &member, Replaces: true}, nil, true)
	if text := strings.Join(code, "\n"); !strings.Contains(text, "their old one stops working") || !strings.Contains(text, "let in their next device") || !strings.Contains(text, "told you themselves") {
		t.Errorf("a code in the place of another: %s", text)
	}
	if !slices.Contains(urTeamSignedHere, sidecar.TeamAccessChangeRecoveryCode) {
		t.Error("ur signs no recovery code")
	}
	// what a role's people may manage, and who gains it
	role := sidecar.NewId()
	rights := &sidecar.TeamAccessProposal{Change: sidecar.TeamAccessChangeRoleRights, RoleId: &role, RightsBefore: []string{"read", "keys"}, RightsAfter: []string{"read", "devices"},
		People: []*sidecar.TeamAccessRightsChange{{MemberId: member, Gains: []string{"devices"}, Loses: []string{"keys"}}}}
	if ids := urTeamProposalGains(rights); len(ids) != 1 || ids[0] != member {
		t.Errorf("who gains rights: %v", ids)
	}
	// whoever the core says gains is looked up too, once
	if ids := urTeamProposalGains(&sidecar.TeamAccessProposal{Change: "later", Gaining: []sidecar.Id{member}}); len(ids) != 1 || ids[0] != member {
		t.Errorf("who gains by the core's word: %v", ids)
	}
	rights.Gaining = []sidecar.Id{member}
	if ids := urTeamProposalGains(rights); len(ids) != 1 {
		t.Errorf("who gains, named twice: %v", ids)
	}
	lines, _ := names.proposalLines(rights, map[sidecar.Id]string{member: "lee@team.example"}, true)
	text := strings.Join(lines, "\n")
	for _, want := range []string{role.String(), "  + may let devices in and remove them (devices)\n", "  - may make and end the team's auth keys, API keys and OAuth clients (keys)\n",
		"lee@team.example, member " + member.String() + ": no role\n    gains: devices\n    loses: keys\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("a role's rights don't say %q:\n%s", want, text)
		}
	}
}

// The rules' own table, which one person who edits the rules can write, never names anybody in a question that a member
// list was read for, and where none was read the name says where it is from.
func TestUrTeamNamesSayWhoseWordAnAddressIs(t *testing.T) {
	member := sidecar.NewId()
	names := newUrTeamNames(&sidecar.TeamAccess{Roles: []*sidecar.TeamAccessRole{{Kind: sidecar.TeamAccessRoleBuiltIn, Name: "owner",
		People: []*sidecar.TeamAccessPerson{{MemberId: &member, Email: "leaver@team.example"}}}}}, nil)
	for want, addresses := range map[string]map[sidecar.Id]string{
		"owner@team.example":                          {member: "owner@team.example"},
		"somebody with no address in the member list": {member: ""},
		"somebody who isn't in the member list":       {},
		"leaver@team.example by the access rules":     nil,
	} {
		if text := names.asked(member, addresses); text != want+", member "+member.String() {
			t.Errorf("%v: %q", addresses, text)
		}
	}
}
