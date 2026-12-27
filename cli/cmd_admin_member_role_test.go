// ur admin members role shows the change's plan and, on a yes, has the daemon sign it; ur approve shows another admin
// what an open change does and cosigns exactly that.

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A daemon target whose role plan and open proposals a test sets, and which records what it signs.
type testUrMemberRolesTarget struct {
	testUrDaemonTarget
	signatures int
	pending    bool
	inboxes    []*sidecar.InboxKeys
	seats      *sidecar.QuotaRefusal
	loses      []bool
	changes    []sidecar.MemberRoleMove
	proposals  []*sidecar.MemberProposal
	cosigned   []string
	// the network each call named, by its method
	networks []string
}

func (self *testUrMemberRolesTarget) planMemberRole(ctx context.Context, network string, memberId sidecar.Id, role bridge.MemberRole) (*sidecar.MemberRolePlan, error) {
	self.networks = append(self.networks, urMethodAdminMemberRolePlan+" "+network)
	if role == bridge.MemberRole_MEMBER_ROLE_MEMBER {
		return nil, sidecar.ErrMemberRoleSame
	}
	return &sidecar.MemberRolePlan{
		MemberId: memberId, Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, NewRole: role,
		AdminSet: role == bridge.MemberRole_MEMBER_ROLE_ADMIN, Signatures: self.signatures, AdminCount: 3, AdminThreshold: 2,
		Inboxes: self.inboxes, Seats: self.seats,
	}, nil
}

func (self *testUrMemberRolesTarget) changeMemberRole(ctx context.Context, network string, memberId sidecar.Id, role bridge.MemberRole, loseInboxes bool) (*sidecar.MemberRoleChange, error) {
	self.networks = append(self.networks, urMethodAdminMemberRole+" "+network)
	self.loses = append(self.loses, loseInboxes)
	self.changes = append(self.changes, sidecar.MemberRoleMove{MemberId: memberId, NewRole: role})
	switch {
	case self.pending:
		return &sidecar.MemberRoleChange{Pending: true}, sidecar.ErrSidecarActPending
	case 1 < self.signatures:
		return &sidecar.MemberRoleChange{Entry: &bridge.AuthPin{Version: 42}, ProposalId: bytes.Repeat([]byte{0xab}, 32)}, nil
	}
	return &sidecar.MemberRoleChange{Entry: &bridge.AuthPin{Version: 42}}, nil
}

func (self *testUrMemberRolesTarget) memberProposals(ctx context.Context, network string) ([]*sidecar.MemberProposal, error) {
	self.networks = append(self.networks, urMethodAdminMemberProposals+" "+network)
	return self.proposals, nil
}

func (self *testUrMemberRolesTarget) cosignMemberProposal(ctx context.Context, network string, proposalId []byte, effect string) (*sidecar.MemberCosign, error) {
	self.networks = append(self.networks, urMethodAdminMemberCosign+" "+network)
	self.cosigned = append(self.cosigned, hex.EncodeToString(proposalId)+" "+effect)
	for _, proposal := range self.proposals {
		if bytes.Equal(proposal.ProposalId, proposalId) {
			if proposal.Effect != effect {
				return nil, sidecar.ErrMemberProposalChanged
			}
			return &sidecar.MemberCosign{Proposal: proposal, Entry: &bridge.AuthPin{Version: 43}}, nil
		}
	}
	return nil, sidecar.ErrMemberProposalUnknown
}

func TestAdminMembersRoleShowsThePlanThenSigns(t *testing.T) {
	target := &testUrMemberRolesTarget{signatures: 1}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	memberId := sidecar.NewId()
	run := func(role string, answer string) (int, string) {
		stdout.Reset()
		stderr.Reset()
		tty := &testTty{lines: []string{answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		code := cli.main(context.Background(), []string{"ur", "admin", "members", "role", memberId.String(), role})
		return code, tty.written.String()
	}

	code, shown := run("auditor", "n")
	if code != urExitOk || len(target.changes) != 0 || !strings.Contains(stdout.String(), "nothing changed") {
		t.Fatalf("a no: exit %d, changes %v", code, target.changes)
	}
	if !strings.Contains(shown, "change member "+memberId.String()+" from member to auditor") || strings.Contains(shown, "signatures") {
		t.Errorf("the plan: %s", shown)
	}
	if code, _ = run("auditor", "yes"); code != urExitOk || len(target.changes) != 1 ||
		target.changes[0].MemberId != memberId || target.changes[0].NewRole != bridge.MemberRole_MEMBER_ROLE_AUDITOR ||
		!strings.Contains(stdout.String(), "is auditor, at entry 42") {
		t.Fatalf("a yes: exit %d, changes %v: %s%s", code, target.changes, stdout, stderr)
	}

	// k of n: the plan says so, and the output names what the other admin runs
	target.signatures = 2
	code, shown = run("admin", "yes")
	if code != urExitOk || !strings.Contains(stdout.String(), "ur approve "+strings.Repeat("ab", 32)) {
		t.Fatalf("a proposed change: exit %d: %s%s", code, stdout, stderr)
	}
	if !strings.Contains(shown, "it takes 2 of the admins' signatures") || !strings.Contains(shown, "3 Owner(s) and Admin(s), and 2 of them") {
		t.Errorf("the plan of a proposed change: %s", shown)
	}

	target.signatures, target.pending = 1, true
	if code, _ = run("auditor", "yes"); code != urExitOk || !strings.Contains(stdout.String(), "sent again until it lands") {
		t.Errorf("a change whose answer was lost: exit %d: %s", code, stdout)
	}
	for role, want := range map[string]error{"member": sidecar.ErrMemberRoleSame, "Admin": sidecar.ErrMemberRoleUnknown, "boss": sidecar.ErrMemberRoleUnknown} {
		if code, shown := run(role, "yes"); code != urExitFailed || shown != "" || !strings.Contains(stderr.String(), want.Error()) {
			t.Errorf("the role %q: exit %d, shown %q: %s", role, code, shown, stderr)
		}
	}
	if len(target.changes) != 3 {
		t.Errorf("a refused role was signed: %v", target.changes)
	}
}

// A role that would lose the admin inbox's keys: the plan says so and nothing is asked or signed; with --lose-inboxes the
// person is asked about the loss, and the daemon is told they read it.
func TestAdminMembersRoleIsHeldForTheAdminInboxsKeys(t *testing.T) {
	inbox := &sidecar.InboxKeys{RepoId: sidecar.NewId(), Inbox: protocol.RepoInbox_REPO_INBOX_ADMIN, Keys: sidecar.InboxKeysWaiting}
	target := &testUrMemberRolesTarget{signatures: 1, inboxes: []*sidecar.InboxKeys{inbox}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	words := []string{"ur", "admin", "members", "role", sidecar.NewId().String(), "auditor"}
	if code := cli.main(t.Context(), words); code != urExitFailed || len(target.changes) != 0 || !strings.Contains(stderr.String(), "--lose-inboxes") ||
		!strings.Contains(tty.written.String(), inbox.Notice()) || strings.Contains(tty.written.String(), "change the role") {
		t.Fatalf("a held change: exit %d, changes %v, shown %q: %s", code, target.changes, tty.written.String(), stderr)
	}
	if code := cli.main(t.Context(), append(words, "--lose-inboxes")); code != urExitOk || !slices.Equal(target.loses, []bool{true}) ||
		!strings.Contains(tty.written.String(), "lose what the admin inbox holds?") {
		t.Fatalf("a change by a person who read what is lost: exit %d, %v: %s%s", code, target.loses, stdout, stderr)
	}

	// so does the Team's record, which is no inbox, and the question speaks of the line that names it
	record := &sidecar.InboxKeys{RepoId: sidecar.NewId(), Record: true, Keys: sidecar.InboxKeysWaiting}
	target.inboxes = []*sidecar.InboxKeys{record}
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(t.Context(), words); code != urExitFailed || len(target.changes) != 1 || !strings.Contains(tty.written.String(), record.Notice()) {
		t.Fatalf("a change held for the Team's record: exit %d, changes %v, shown %q", code, target.changes, tty.written.String())
	}
	if code := cli.main(t.Context(), append(words, "--lose-inboxes")); code != urExitOk || !slices.Equal(target.loses, []bool{true, true}) ||
		!strings.Contains(tty.written.String(), "lose what the lines above name?") {
		t.Fatalf("a change by a person who read that the record may be lost: exit %d, %v, shown %q", code, target.loses, tty.written.String())
	}

	// a repo that would lose what was moved into it holds the change as well, and the question speaks of it
	moved := &sidecar.InboxKeys{RepoId: sidecar.NewId(), Moved: true, Name: "synthetic notes", Keys: sidecar.InboxKeysNobody}
	target.inboxes = []*sidecar.InboxKeys{moved}
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(t.Context(), words); code != urExitFailed || len(target.changes) != 2 || !strings.Contains(tty.written.String(), moved.Notice()) {
		t.Fatalf("a change held for a moved repo: exit %d, changes %v, shown %q", code, target.changes, tty.written.String())
	}
	if code := cli.main(t.Context(), append(words, "--lose-inboxes")); code != urExitOk || !slices.Equal(target.loses, []bool{true, true, true}) ||
		!strings.Contains(tty.written.String(), "lose what the lines above name?") {
		t.Fatalf("a change by a person who read which repo loses what: exit %d, %v, shown %q", code, target.loses, tty.written.String())
	}
}

// A role or an approval that needs a paid seat where the Team has none free: the terminal says so in the refused join's
// words, and nobody is asked for a yes.
func TestAdminMembersRoleNeedsAFreeSeat(t *testing.T) {
	refusal := &sidecar.QuotaRefusal{LimitKey: sidecar.QuotaLimitKeyTeamSeats, Limit: 3, Used: 3, Upgrade: true}
	memberId := sidecar.NewId()
	target := &testUrMemberRolesTarget{signatures: 1, seats: refusal, proposals: []*sidecar.MemberProposal{{
		ProposalId: bytes.Repeat([]byte{0xcd}, 32), AdminCount: 4, AdminThreshold: 2, SignedBy: []sidecar.Id{sidecar.NewId()}, Signatures: 2,
		Moves:   []sidecar.MemberRoleMove{{MemberId: memberId, Role: bridge.MemberRole_MEMBER_ROLE_AUDITOR, NewRole: bridge.MemberRole_MEMBER_ROLE_ADMIN}},
		MaySign: true, Effect: "synthetic-effect", Seats: refusal,
	}}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"yes", "yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "admin", "members", "role", memberId.String(), "admin"}); code != urExitFailed ||
		!strings.Contains(stderr.String(), "nothing changed: "+sidecar.LimitSentence(refusal)) {
		t.Errorf("a role change: exit %d: %s", code, stderr)
	}
	if found, err := runUrApproveMemberProposal(t.Context(), cli, "", strings.Repeat("cd", 32)); !found || err == nil || !strings.Contains(err.Error(), sidecar.LimitSentence(refusal)) {
		t.Errorf("an approval: found %t: %v", found, err)
	}
	if tty.written.String() != "" || len(target.changes) != 0 || len(target.cosigned) != 0 {
		t.Errorf("shown %q, changed %v, cosigned %v", tty.written.String(), target.changes, target.cosigned)
	}
}

func TestApproveCosignsAMemberProposalAsShown(t *testing.T) {
	proposerId, memberId := sidecar.NewId(), sidecar.NewId()
	proposal := &sidecar.MemberProposal{
		ProposalId: bytes.Repeat([]byte{0xcd}, 32), AdminCount: 4, AdminThreshold: 2, SignedBy: []sidecar.Id{proposerId}, Signatures: 2,
		Moves: []sidecar.MemberRoleMove{{
			MemberId: memberId, Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, NewRole: bridge.MemberRole_MEMBER_ROLE_ADMIN,
		}},
		ProposedAt: 41, NotAfter: time.Date(2027, time.January, 15, 8, 0, 0, 0, time.UTC), MaySign: true, Effect: "synthetic-effect",
		Inboxes: []*sidecar.InboxKeys{{RepoId: sidecar.NewId(), Inbox: protocol.RepoInbox_REPO_INBOX_ADMIN, Keys: sidecar.InboxKeysWaiting}},
	}
	target := &testUrMemberRolesTarget{proposals: []*sidecar.MemberProposal{proposal}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	approve := func(answer string) (found bool, shown string, err error) {
		stdout.Reset()
		tty := &testTty{lines: []string{answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		found, err = runUrApproveMemberProposal(t.Context(), cli, "", strings.Repeat("cd", 32))
		return found, tty.written.String(), err
	}

	found, shown, err := approve("n")
	if !found || err != nil || len(target.cosigned) != 0 {
		t.Fatalf("a no: found %t, cosigned %v: %v", found, target.cosigned, err)
	}
	for _, want := range []string{
		"member " + memberId.String() + " from member to admin", proposerId.String() + ": 1 of the 2", "2027-01-15T08:00:00Z", "4 Owner(s) and Admin(s)",
		proposal.Inboxes[0].Notice(),
	} {
		if !strings.Contains(shown, want) {
			t.Errorf("the terminal does not show %q: %s", want, shown)
		}
	}
	if _, _, err := approve("yes"); err != nil || len(target.cosigned) != 1 || target.cosigned[0] != strings.Repeat("cd", 32)+" synthetic-effect" ||
		!strings.Contains(stdout.String(), "approved at entry 43") {
		t.Fatalf("a yes: cosigned %v: %v: %s", target.cosigned, err, stdout)
	}
	pending, err := urPendingMemberProposals(t.Context(), cli, "")
	if err != nil || len(pending) != 1 {
		t.Errorf("ur approve lists %d changes: %v", len(pending), err)
	}

	// one this device's member signed, or is changed by, is not this device's to sign, and is not listed
	proposal.MaySign = false
	if found, _, err := approve("yes"); !found || err == nil || len(target.cosigned) != 1 {
		t.Errorf("a change of another's: found %t, cosigned %v: %v", found, target.cosigned, err)
	}
	if pending, err := urPendingMemberProposals(t.Context(), cli, ""); err != nil || len(pending) != 0 {
		t.Errorf("ur approve lists %d changes it may not sign: %v", len(pending), err)
	}
	target.proposals = nil
	if found, _, err := approve("yes"); found || err != nil {
		t.Errorf("a closed proposal: found %t: %v: %s", found, err, stderr)
	}

	confirmed := map[string]bool{}
	for _, method := range urAdminMemberRoleMethods(target) {
		confirmed[method.Name] = method.Confirm
	}
	if len(confirmed) != 4 || !confirmed[urMethodAdminMemberRole] || !confirmed[urMethodAdminMemberCosign] ||
		confirmed[urMethodAdminMemberRolePlan] || confirmed[urMethodAdminMemberProposals] {
		t.Errorf("the methods' confirmations: %v", confirmed)
	}
}
