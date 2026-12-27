// ur approve: the list, a decision confirmed on /dev/tty with the safety number shown first, a no that decides
// nothing, and the decide method a Confirm one, so nothing but a confirmed control call reaches it (D-CORE-13).

package cli

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A daemon target that runs a Sidecar's approvals, as a test sets them.
type testUrApprovalsTarget struct {
	testUrDaemonTarget
	items     []*sidecar.SidecarApprovalItem
	decisions []string
	// the plan a revoke answer signs, nil for a device that may sign none
	revokePlan *sidecar.DeviceRevokePlan
}

func (self *testUrApprovalsTarget) pendingApprovals(ctx context.Context) ([]*sidecar.SidecarApprovalItem, error) {
	return self.items, nil
}

func (self *testUrApprovalsTarget) decideApproval(ctx context.Context, approvalId sidecar.Id, decision string) error {
	self.decisions = append(self.decisions, approvalId.String()+" "+decision)
	return nil
}

func (self *testUrApprovalsTarget) approvalRevokePlan(ctx context.Context, approvalId sidecar.Id) (*sidecar.DeviceRevokePlan, error) {
	if self.revokePlan == nil {
		return nil, &sidecar.DeviceRevokeError{Code: sidecar.DeviceRevokeCodeNotCapable}
	}
	return self.revokePlan, nil
}

// TestApproveShowsSafetyNumber's CLI half: ur approve <id> prints the device's safety number to the terminal before it
// asks, decides only on a yes, and the list names each item with what this device may answer.
func TestApproveShowsSafetyNumber(t *testing.T) {
	approvalId := sidecar.NewId()
	subject := sidecar.NewId()
	number := strings.Repeat("0123456789", 6)
	target := &testUrApprovalsTarget{items: []*sidecar.SidecarApprovalItem{{
		ApprovalId:   approvalId,
		Kind:         sidecar.SidecarApprovalAdmissionAlarm,
		SidecarId:    &subject,
		SafetyNumber: number,
		Decisions:    []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionRevoke, sidecar.SidecarDecisionDeny},
	}}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "approve"}); code != urExitOk || !strings.Contains(stdout.String(), approvalId.String()) {
		t.Fatalf("the list: exit %d: %s", code, stdout.String())
	}

	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "approve", approvalId.String()}); code != urExitOk || len(target.decisions) != 0 {
		t.Fatalf("a no decided: exit %d, %v", code, target.decisions)
	}
	if !strings.Contains(tty.written.String(), sidecar.FormatSafetyNumber(number)) {
		t.Errorf("the terminal showed no safety number: %q", tty.written.String())
	}
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), []string{"ur", "approve", approvalId.String()}); code != urExitOk || len(target.decisions) != 1 || target.decisions[0] != approvalId.String()+" approve" {
		t.Fatalf("a yes: exit %d, %v", code, target.decisions)
	}
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), []string{"ur", "approve", approvalId.String(), "--deny"}); code != urExitOk || target.decisions[1] != approvalId.String()+" deny" {
		t.Errorf("--deny: exit %d, %v", code, target.decisions)
	}
}

// approvals.decide is a Confirm method: only a confirmed control call runs it, never MCP or an unconfirmed call.
func TestApprovalsDecideIsConfirmOnly(t *testing.T) {
	methods := urApproveMethods(&testUrApprovalsTarget{})
	for _, method := range methods {
		if method.Name == urMethodApprovalsDecide && !method.Confirm {
			t.Error("approvals.decide runs unconfirmed")
		}
	}
	if len(methods) != 3 {
		t.Errorf("%d methods", len(methods))
	}
	if methods := urApproveMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Error("a target with no Sidecar serves the approve methods")
	}
}

// A target that opens admissions as well.
type testUrAdmissionTarget struct {
	testUrApprovalsTarget
	opened     []sidecar.Id
	approvalId sidecar.Id
}

func (self *testUrAdmissionTarget) openDeviceAdmission(ctx context.Context, sidecarId sidecar.Id, memberId sidecar.Id) (sidecar.Id, error) {
	self.opened = append(self.opened, sidecarId, memberId)
	return self.approvalId, nil
}

// approvals.open names the device and the member, answers the item's id, and runs from a confirmed call alone.
func TestApprovalsOpenIsConfirmOnly(t *testing.T) {
	target := &testUrAdmissionTarget{approvalId: sidecar.NewId()}
	sidecarId, memberId := sidecar.NewId(), sidecar.NewId()
	daemon := startTestControlDaemon(t, target, nil)
	client, err := sidecar.DialDaemon(context.Background(), daemon.socketPath, &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, Version: sidecar.Version})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	params := &urOpenAdmissionParams{SidecarId: sidecarId, MemberId: memberId}
	reply := &urOpenAdmissionReply{}
	if err := client.Call(context.Background(), urMethodApprovalsOpen, params, false, reply); err == nil || len(target.opened) != 0 {
		t.Fatalf("an unconfirmed call opened %v: %v", target.opened, err)
	}
	if err := client.Call(context.Background(), urMethodApprovalsOpen, params, true, reply); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(target.opened, []sidecar.Id{sidecarId, memberId}) || reply.ApprovalId != target.approvalId {
		t.Fatalf("opened %v as %v", target.opened, reply.ApprovalId)
	}
}

// A target that also says what a waiting device says of itself.
type testUrDeviceTarget struct {
	testUrAdmissionTarget
	claims map[sidecar.Id]sidecar.SidecarAdmissionClaims
}

func (self *testUrDeviceTarget) admissionClaims(ctx context.Context, items []*sidecar.SidecarApprovalItem) map[sidecar.Id]sidecar.SidecarAdmissionClaims {
	return self.claims
}

// ur approve device <sidecar_id> opens the item of a device that waits under this device's own member, shows its safety
// number, what it says its name is, what a yes gives and the command a browser takes, and lets it in on a yes alone.
// Nothing opens without a terminal to ask on.
func TestApproveDeviceOpensAndAsks(t *testing.T) {
	number := strings.Repeat("0123456789", 6)
	for _, test := range []struct {
		name string
		// what the person answers, "" for a command with no terminal
		answer  string
		gone    bool
		code    int
		opens   bool
		decides bool
		// the device says that it is a browser
		browser bool
		says    string
	}{
		{name: "yes", answer: "yes", code: urExitOk, opens: true, decides: true, says: ": approve"},
		{name: "yes to a browser", answer: "yes", code: urExitOk, opens: true, decides: true, browser: true, says: ": approve"},
		{name: "no", answer: "n", code: urExitOk, opens: true, says: "nothing changed"},
		{name: "no terminal", code: urExitFailed, says: "terminal"},
		{name: "another device was faster", answer: "yes", gone: true, code: urExitFailed, opens: true, says: "waits no more"},
	} {
		sidecarId, approvalId := sidecar.NewId(), sidecar.NewId()
		target := &testUrDeviceTarget{claims: map[sidecar.Id]sidecar.SidecarAdmissionClaims{approvalId: {DeviceName: "Pocket phone"}}}
		target.approvalId = approvalId
		if !test.gone {
			target.items = []*sidecar.SidecarApprovalItem{{
				ApprovalId: approvalId, Kind: sidecar.SidecarApprovalAdmission, SidecarId: &sidecarId, SafetyNumber: number,
				Decisions: []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny}, Browser: test.browser,
			}}
		}
		daemon := startTestControlDaemon(t, target, nil)
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{test.answer}}
		if test.answer != "" {
			cli.openTty = func() (urTty, error) { return tty, nil }
		}
		code := cli.main(t.Context(), []string{"ur", "approve", "device", sidecarId.String()})
		if printed := stdout.String() + stderr.String(); code != test.code || !strings.Contains(printed, test.says) {
			t.Errorf("%s: exit %d, printed %q", test.name, code, printed)
		}
		opened, decided := []sidecar.Id{}, []string{}
		if test.opens {
			opened = []sidecar.Id{sidecarId, {}}
		}
		if test.decides {
			decided = []string{approvalId.String() + " approve"}
		}
		if !slices.Equal(target.opened, opened) || !slices.Equal(target.decisions, decided) {
			t.Errorf("%s: opened %v and decided %v", test.name, target.opened, target.decisions)
		}
		for _, shown := range []string{sidecar.FormatSafetyNumber(number), "It says its name is Pocket phone", "like this one", "ur approve browser " + sidecarId.String()} {
			if asked := test.opens && !test.gone; asked != strings.Contains(tty.written.String(), shown) {
				t.Errorf("%s: %q on the terminal: %v, want %v", test.name, shown, !asked, asked)
			}
		}
		if said := strings.Contains(tty.written.String(), sidecar.ApprovalBrowserMeaning().Text); said != test.browser {
			t.Errorf("%s: what a browser can do was said: %v", test.name, said)
		}
	}
}

// An admission that takes several admins says how many have signed, in the list and before it asks, and one this
// device's member signed is not asked for again.
func TestApproveCountsTheAdminsWhoSigned(t *testing.T) {
	waits, signed := sidecar.NewId(), sidecar.NewId()
	number := strings.Repeat("0123456789", 6)
	target := &testUrApprovalsTarget{items: []*sidecar.SidecarApprovalItem{
		{
			ApprovalId: waits, Kind: sidecar.SidecarApprovalAdmission, SafetyNumber: number, SignatureCount: 1, SignaturesNeeded: 2,
			Decisions: []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny},
		},
		{ApprovalId: signed, Kind: sidecar.SidecarApprovalAdmission, SafetyNumber: number, SignatureCount: 1, SignaturesNeeded: 3},
	}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "approve"}); code != urExitOk ||
		!strings.Contains(stdout.String(), "approve|deny, 1 of 2 admins signed") || !strings.Contains(stdout.String(), "1 of 3 admins signed") {
		t.Fatalf("the list: exit %d: %s", code, stdout.String())
	}
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "approve", waits.String()}); code != urExitOk || !strings.Contains(tty.written.String(), "it takes 2 admins, 1 signed so far") {
		t.Fatalf("before it asks: exit %d: %q", code, tty.written.String())
	}
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), []string{"ur", "approve", signed.String()}); code == urExitOk || len(target.decisions) != 1 {
		t.Fatalf("one signed already: exit %d, %v", code, target.decisions)
	}
}

// A target whose waiting devices say something of themselves.
type testUrClaimsTarget struct {
	testUrApprovalsTarget
	claims map[sidecar.Id]sidecar.SidecarAdmissionClaims
}

func (self *testUrClaimsTarget) admissionClaims(ctx context.Context, items []*sidecar.SidecarApprovalItem) map[sidecar.Id]sidecar.SidecarAdmissionClaims {
	return self.claims
}

// approvals.list carries what a waiting device says of itself for the app that asks, and nothing for a device of which
// nothing is known.
func TestApprovalsListCarriesWhatAWaitingDeviceSays(t *testing.T) {
	named, mine, unknown := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	target := &testUrClaimsTarget{
		claims: map[sidecar.Id]sidecar.SidecarAdmissionClaims{
			named: {DeviceName: "Studio Mac", MemberEmail: "colleague@example.invalid"},
			mine:  {MemberMine: true},
		},
	}
	for _, approvalId := range []sidecar.Id{named, mine, unknown} {
		target.items = append(target.items, &sidecar.SidecarApprovalItem{ApprovalId: approvalId, Kind: sidecar.SidecarApprovalAdmission})
	}
	daemon := startTestControlDaemon(t, target, nil)
	client, err := sidecar.DialDaemon(context.Background(), daemon.socketPath, &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, Version: sidecar.Version})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	reply := struct {
		Items []map[string]any `json:"items"`
	}{}
	if err := client.Call(context.Background(), urMethodApprovalsList, nil, false, &reply); err != nil || len(reply.Items) != 3 {
		t.Fatalf("the list: %v %+v", err, reply)
	}
	for i, want := range []map[string]any{
		{"claimed_device_name": "Studio Mac", "claimed_member_email": "colleague@example.invalid"},
		{"claimed_member_mine": true},
		{},
	} {
		said := map[string]any{}
		for name, value := range reply.Items[i] {
			if strings.HasPrefix(name, "claimed_") {
				said[name] = value
			}
		}
		if !maps.Equal(said, want) {
			t.Errorf("item %d says %v, want %v", i, said, want)
		}
	}
}

// An invited person's first device says before it asks whom a yes also lets in, as what, and what a no ends; the address
// prints with its control characters dropped, and goes to a control call alone.
func TestApproveNamesTheInvitedPerson(t *testing.T) {
	number := strings.Repeat("0123456789", 6)
	made := time.UnixMilli(1_700_000_000_000)
	item := func(email string, role bridge.MemberRole, admitRole bridge.MemberRole, stands bool) *sidecar.SidecarApprovalItem {
		return &sidecar.SidecarApprovalItem{
			ApprovalId: sidecar.NewId(), Kind: sidecar.SidecarApprovalAdmission, SafetyNumber: number, SignaturesNeeded: 1,
			Decisions: []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny},
			Invite: &sidecar.SidecarApprovalInvite{MemberStands: stands, SidecarMemberInvite: sidecar.SidecarMemberInvite{
				InviteId: sidecar.NewId(), Email: email, Role: role, AdmitRole: admitRole, MadeAt: made, ExpireAt: made.Add(24 * time.Hour)}},
		}
	}
	member, admin := bridge.MemberRole_MEMBER_ROLE_MEMBER, bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN
	target := &testUrApprovalsTarget{items: []*sidecar.SidecarApprovalItem{
		item("lin@team.example", member, member, false), item("kim\x1b[2J@team.example", admin, member, false), item("ada@team.example", member, member, true),
	}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	for i, c := range []struct {
		argument string
		want     string
	}{
		{want: "It is the first device of lin@team.example, whom you invited. Approving also lets them into the network as member."},
		{argument: "--deny", want: "It is the first device of lin@team.example, whom you invited. Refusing ends the invite."},
		{want: "Approving also lets them into the network as member. You invited them as network admin: that role is given afterwards."},
		{want: "It is the first device of ada@team.example, who is in the network already. Approving lets the device in."},
	} {
		tty := &testTty{lines: []string{"n"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		args := []string{"ur", "approve", target.items[max(0, i-1)].ApprovalId.String()}
		if c.argument != "" {
			args = append(args, c.argument)
		}
		if code := cli.main(context.Background(), args); code != urExitOk || !strings.Contains(tty.written.String(), c.want) || strings.Contains(tty.written.String(), "\x1b") {
			t.Errorf("exit %d, no %q in %q", code, c.want, tty.written.String())
		}
	}
	if len(target.decisions) != 0 {
		t.Fatalf("a no decided %v", target.decisions)
	}

	for mode, shown := range map[string]bool{sidecar.DaemonModeControl: true, sidecar.DaemonModeMcp: false} {
		for _, method := range urApproveMethods(target) {
			if method.Name != urMethodApprovalsList {
				continue
			}
			reply, err := method.Handler(context.Background(), &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{Mode: mode}})
			if err != nil {
				t.Fatal(err)
			}
			if invite := reply.(*urApprovalsReply).Items[0].Invite; (invite != nil) != shown {
				t.Errorf("in %s mode the invite is %+v", mode, invite)
			}
		}
	}
}

// A device this one may let nobody in for says why, and asks nothing; it can still be refused.
func TestApproveSaysWhyADeviceIsNotLetIn(t *testing.T) {
	target := &testUrApprovalsTarget{items: []*sidecar.SidecarApprovalItem{{
		ApprovalId: sidecar.NewId(), Kind: sidecar.SidecarApprovalAdmission, SafetyNumber: strings.Repeat("0123456789", 6),
		Decisions: []string{sidecar.SidecarDecisionDeny}, Refusal: sidecar.ErrSidecarMemberNoConsent,
	}}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	approvalId := target.items[0].ApprovalId.String()
	if code := cli.main(context.Background(), []string{"ur", "approve", approvalId}); code == urExitOk || len(target.decisions) != 0 ||
		!strings.Contains(stderr.String(), "remove them and invite them again. Their old vault and mailbox can't be opened again") || tty.written.String() != "" {
		t.Fatalf("exit %d, %v, %s, asked %q", code, target.decisions, stderr.String(), tty.written.String())
	}
	if code := cli.main(context.Background(), []string{"ur", "approve", approvalId, "--deny"}); code != urExitOk || len(target.decisions) != 1 {
		t.Errorf("--deny: exit %d, %v", code, target.decisions)
	}
	for id, text := range urApprovalRefusalTexts {
		if text == "" || id == "" {
			t.Errorf("%q says %q", id, text)
		}
	}
}
