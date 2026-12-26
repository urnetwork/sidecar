// ur approve: the list, a decision confirmed on /dev/tty with the safety number shown first, a no that decides
// nothing, and the decide method a Confirm one, so nothing but a confirmed control call reaches it (D-CORE-13).

package main

import (
	"bytes"
	"context"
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
	// the network each call named, after its method
	networks []string
}

func (self *testUrApprovalsTarget) pendingApprovals(network string) ([]*sidecar.SidecarApprovalItem, error) {
	self.networks = append(self.networks, urMethodApprovalsList+" "+network)
	return self.items, nil
}

func (self *testUrApprovalsTarget) decideApproval(ctx context.Context, network string, approvalId sidecar.Id, decision string) error {
	self.networks = append(self.networks, urMethodApprovalsDecide+" "+network)
	self.decisions = append(self.decisions, approvalId.String()+" "+decision)
	return nil
}

func (self *testUrApprovalsTarget) approvalRevokePlan(network string, approvalId sidecar.Id) (*sidecar.DeviceRevokePlan, error) {
	self.networks = append(self.networks, urMethodApprovalsRevokePlan+" "+network)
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
		JoinsAs:      "billing_admin",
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
	if !strings.Contains(tty.written.String(), "signs them in to the Team as billing_admin") {
		t.Errorf("the terminal says nothing of the role the approval signs: %q", tty.written.String())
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

// A recovery this device refuses is listed with what ends the refusal: the recovered device's revocation, or for one that
// admitted no device the undoing of what it changed. One it applied has no such line.
func TestApproveListsWhatEndsARefusedRecovery(t *testing.T) {
	recovered := sidecar.NewId()
	for _, row := range []struct {
		name      string
		refused   bool
		sidecarId *sidecar.Id
		until     string
	}{
		{name: "of a device", refused: true, sidecarId: &recovered, until: "no further until the recovered device is revoked\n"},
		{name: "of no device", refused: true, until: "no further until what it changed is undone\n"},
		{name: "applied", sidecarId: &recovered},
	} {
		target := &testUrApprovalsTarget{items: []*sidecar.SidecarApprovalItem{{
			ApprovalId: sidecar.NewId(), Kind: sidecar.SidecarApprovalRecoveryUnseen, SidecarId: row.sidecarId, Position: 41, Refused: row.refused,
			Decisions: []string{sidecar.SidecarDecisionRevoke, sidecar.SidecarDecisionDeny},
		}}}
		cli, stdout, _ := newTestUrCli(startTestControlDaemon(t, target, nil).socketPath)
		if code := cli.main(t.Context(), []string{"ur", "approve"}); code != urExitOk {
			t.Fatalf("%s: exit %d", row.name, code)
		}
		screen := stdout.String()
		if strings.Contains(screen, "this device refuses that recovery") != row.refused || !strings.Contains(screen, row.until) {
			t.Errorf("a refused recovery %s reads %q", row.name, screen)
		}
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

// An act this device's person signed that waits for others is told in words, under the command that signed it and in the
// list, and takes no decision; once it ended the notice is taken away on a yes.
func TestUrTellsWhomAnActWaitsFor(t *testing.T) {
	approvalId, proposalId, subject, alarmId := sidecar.NewId(), bytes.Repeat([]byte{0x9a}, 32), sidecar.NewId(), sidecar.NewId()
	waits := "The revocation of device phone has not taken effect: it waits for one more Owner's or Admin's signature (ada@team.example)."
	waiting := &sidecar.SidecarApprovalItem{
		ApprovalId: approvalId, Kind: sidecar.SidecarApprovalProposal, SidecarId: &subject, ProposalId: proposalId, Decisions: []string{},
		Proposal: &sidecar.SidecarProposalStanding{Outcome: sidecar.SidecarProposalWaiting, Text: waits},
	}
	target := &testUrApprovalsTarget{
		items: []*sidecar.SidecarApprovalItem{waiting, {
			ApprovalId: alarmId, Kind: sidecar.SidecarApprovalAdmissionAlarm, SidecarId: &subject, Decisions: []string{sidecar.SidecarDecisionRevoke},
		}},
		revokePlan: &sidecar.DeviceRevokePlan{SidecarId: subject, Reason: sidecar.DeviceRevokeCompromise, Signatures: 2},
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	for _, args := range [][]string{{"ur", "approve"}, {"ur", "approve", approvalId.String()}, {"ur", "approve", alarmId.String(), "--revoke"}} {
		stdout.Reset()
		if code := cli.main(context.Background(), args); code != urExitOk || !strings.Contains(stdout.String(), waits) {
			t.Fatalf("%v: exit %d: %q %q", args, code, stdout.String(), stderr.String())
		}
	}
	if len(target.decisions) != 1 || target.decisions[0] != alarmId.String()+" revoke" || strings.Contains(stdout.String(), ": revoke\n") {
		t.Fatalf("decided %v and said %q", target.decisions, stdout.String())
	}

	waiting.Decisions = []string{sidecar.SidecarDecisionDeny}
	waiting.Proposal = &sidecar.SidecarProposalStanding{Outcome: sidecar.SidecarProposalLapsed, Text: "It lapsed. The device is not revoked."}
	tty = &testTty{lines: []string{"yes"}}
	stdout.Reset()
	if code := cli.main(context.Background(), []string{"ur", "approve", approvalId.String()}); code != urExitOk || !strings.Contains(stdout.String(), "is not revoked") ||
		len(target.decisions) != 2 || target.decisions[1] != approvalId.String()+" deny" {
		t.Fatalf("the end: exit %d, %v: %q", code, target.decisions, stdout.String())
	}
}

// A listed act that no proposal stands for, whose post's answer was lost until its time ended, waits for nobody's
// signature: after a revocation of the same device was signed, it is not what this device says it waits for.
func TestUrTellsNoWaitOfAnActWithoutAProposal(t *testing.T) {
	subject, alarmId := sidecar.NewId(), sidecar.NewId()
	lost := "The revocation of device phone was signed, and its time ended before the network's answer came."
	waits := "The revocation of device phone has not taken effect: it waits for one more Owner's or Admin's signature."
	act := func(proposalId []byte, text string) *sidecar.SidecarApprovalItem {
		return &sidecar.SidecarApprovalItem{
			ApprovalId: sidecar.NewId(), Kind: sidecar.SidecarApprovalProposal, SidecarId: &subject, ProposalId: proposalId, Decisions: []string{},
			Proposal: &sidecar.SidecarProposalStanding{Outcome: sidecar.SidecarProposalWaiting, Text: text},
		}
	}
	alarm := &sidecar.SidecarApprovalItem{
		ApprovalId: alarmId, Kind: sidecar.SidecarApprovalAdmissionAlarm, SidecarId: &subject, Decisions: []string{sidecar.SidecarDecisionRevoke},
	}
	for _, row := range []struct {
		name  string
		items []*sidecar.SidecarApprovalItem
		waits bool
	}{
		{name: "the lost act alone", items: []*sidecar.SidecarApprovalItem{act(nil, lost), alarm}},
		{name: "a proposal behind it", items: []*sidecar.SidecarApprovalItem{act(nil, lost), act(bytes.Repeat([]byte{0x9a}, 32), waits), alarm}, waits: true},
	} {
		target := &testUrApprovalsTarget{items: row.items, revokePlan: &sidecar.DeviceRevokePlan{SidecarId: subject, Reason: sidecar.DeviceRevokeCompromise, Signatures: 2}}
		cli, stdout, stderr := newTestUrCli(startTestControlDaemon(t, target, nil).socketPath)
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		if code := cli.main(t.Context(), []string{"ur", "approve", alarmId.String(), "--revoke"}); code != urExitOk || !strings.Contains(stdout.String(), "is suspended until another Owner or Admin signs too") {
			t.Fatalf("%s: exit %d: %q %q", row.name, code, stdout.String(), stderr.String())
		}
		if strings.Contains(stdout.String(), lost) || strings.Contains(stdout.String(), waits) != row.waits {
			t.Errorf("%s: the revocation waits for %q", row.name, stdout.String())
		}
	}
}
