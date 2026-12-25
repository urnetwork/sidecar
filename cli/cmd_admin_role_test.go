// ur admin members role and ur admin changes: a role or a signature goes out only after a yes and by the digest of what
// was shown, and whoever gains by it is named by the server's member list. Synthetic values only.

package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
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
	if changed := roles.changed[0]; changed.MemberId != world.kim || changed.Role != "network_admin" || changed.Digest != "d1" {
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
	if code := world.ur([]string{"y"}, sign...); code != urExitOk || len(roles.signed) != 1 || roles.signed[0].ProposalId != proposal.ProposalId || roles.signed[0].Digest != "d5" {
		t.Fatalf("a yes: exit %d, %d signatures, %s", code, len(roles.signed), world.errs)
	}
	for want, change := range map[string]func(proposal *sidecar.TeamAccessProposal){
		"can't say what the change does": func(proposal *sidecar.TeamAccessProposal) { proposal.Shown = false },
		"signed it already":              func(proposal *sidecar.TeamAccessProposal) { proposal.Signed = true },
		"sign that one":                  func(proposal *sidecar.TeamAccessProposal) { proposal.Superseded = true },
		"none could be removed":          func(proposal *sidecar.TeamAccessProposal) { proposal.Locking = true },
		"doesn't count":                  func(proposal *sidecar.TeamAccessProposal) { proposal.MaySign = false },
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

// Each kind of waiting change says what it does and to whom, and one that this ur doesn't know says so.
func TestUrAdminChangesSayWhatTheyDo(t *testing.T) {
	member, device := sidecar.NewId(), sidecar.NewId()
	names := newUrTeamNames(&sidecar.TeamAccess{Devices: []*sidecar.TeamAccessDevice{{SidecarId: device, Name: "build-3"}}}, nil)
	for change, want := range map[string]string{
		sidecar.TeamAccessChangeMemberAdmit:  "lets in member " + member.String() + ", as Admin",
		sidecar.TeamAccessChangeMemberRemove: "removes member " + member.String(),
		sidecar.TeamAccessChangeDeviceAdmit:  "lets in device build-3 (" + device.String() + ") of member " + member.String(),
		sidecar.TeamAccessChangeDeviceRevoke: "removes device build-3 (" + device.String() + ")",
		sidecar.TeamAccessChangeSuspend:      "suspends device build-3 (" + device.String() + ")",
		sidecar.TeamAccessChangeUnsuspend:    "ends the suspension of device build-3 (" + device.String() + ")",
		"later":                              "a change that this ur can't show: update ur to read it",
	} {
		lines := names.proposalLines(&sidecar.TeamAccessProposal{Change: change, MemberId: &member, SidecarId: &device, Role: "admin"}, nil, false)
		if lines[0] != want {
			t.Errorf("%s: %q, not %q", change, lines[0], want)
		}
	}
	// before a signature, nobody who gains goes by the rules' name
	if lines := names.proposalLines(&sidecar.TeamAccessProposal{Change: sidecar.TeamAccessChangeMemberAdmit, MemberId: &member, Role: "admin"}, nil, true); !strings.Contains(lines[0], "no address in the member list") {
		t.Errorf("without an address: %q", lines[0])
	}
}
