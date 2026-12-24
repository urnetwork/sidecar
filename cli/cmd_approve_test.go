// ur approve: the list, a decision confirmed on /dev/tty with the safety number shown first, a no that decides
// nothing, and the decide method a Confirm one, so nothing but a confirmed control call reaches it (D-CORE-13).

package main

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon target that runs a Sidecar's approvals, as a test sets them.
type testUrApprovalsTarget struct {
	testUrDaemonTarget
	items     []*sidecar.SidecarApprovalItem
	decisions []string
	// the plan a revoke answer signs, nil for a device that may sign none
	revokePlan *sidecar.DeviceRevokePlan
}

func (self *testUrApprovalsTarget) pendingApprovals() ([]*sidecar.SidecarApprovalItem, error) {
	return self.items, nil
}

func (self *testUrApprovalsTarget) decideApproval(ctx context.Context, approvalId sidecar.Id, decision string) error {
	self.decisions = append(self.decisions, approvalId.String()+" "+decision)
	return nil
}

func (self *testUrApprovalsTarget) approvalRevokePlan(approvalId sidecar.Id) (*sidecar.DeviceRevokePlan, error) {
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
// number and what it says its name is, and lets it in on a yes alone. A browser is refused, with the command that names
// its access, and nothing opens for one, nor without a terminal to ask on.
func TestApproveDeviceOpensAndAsks(t *testing.T) {
	number := strings.Repeat("0123456789", 6)
	for _, test := range []struct {
		name string
		// what the person answers, "" for a command with no terminal
		answer  string
		browser bool
		gone    bool
		code    int
		opens   bool
		decides bool
		says    string
	}{
		{name: "yes", answer: "yes", code: urExitOk, opens: true, decides: true, says: ": approve"},
		{name: "no", answer: "n", code: urExitOk, opens: true, says: "nothing changed"},
		{name: "no terminal", code: urExitFailed, says: "terminal"},
		{name: "a browser", answer: "yes", browser: true, code: urExitFailed, says: "ur approve browser "},
		{name: "another device was faster", answer: "yes", gone: true, code: urExitFailed, opens: true, says: "waits no more"},
	} {
		sidecarId, approvalId := sidecar.NewId(), sidecar.NewId()
		target := &testUrDeviceTarget{claims: map[sidecar.Id]sidecar.SidecarAdmissionClaims{approvalId: {DeviceName: "Pocket phone"}}}
		target.approvalId = approvalId
		if !test.gone {
			target.items = []*sidecar.SidecarApprovalItem{{
				ApprovalId: approvalId, Kind: sidecar.SidecarApprovalAdmission, SidecarId: &sidecarId, SafetyNumber: number,
				Decisions: []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny},
			}}
		}
		daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
			if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
				t.Fatal(err)
			}
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: urMethodBrowserPreview, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if !test.browser {
					return nil, errors.New("a synthetic refusal")
				}
				return &sidecar.BrowserAdmissionPreview{SafetyNumber: number}, nil
			}}); err != nil {
				t.Fatal(err)
			}
		})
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
		if asked := test.opens && !test.gone; asked != strings.Contains(tty.written.String(), sidecar.FormatSafetyNumber(number)) ||
			asked != strings.Contains(tty.written.String(), "It says its name is Pocket phone") {
			t.Errorf("%s: the terminal showed %q", test.name, tty.written.String())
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
