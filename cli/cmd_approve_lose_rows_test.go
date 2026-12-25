package main

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// ur approve says what an inbox's row and a moved repo's mean before the person confirms the revocation, an alarm's and a
// proposal's, as ur devices revoke does; and that a proposal's start is older than what this device keeps.
func TestApproveSaysWhatARevocationTakesAlong(t *testing.T) {
	approvalId, subject := sidecar.NewId(), sidecar.NewId()
	inboxId, repoId := sidecar.NewId().Bytes(), sidecar.NewId().Bytes()
	const inboxName, repoName = "group nobody", "nobody plans"
	says := func(tty *testTty, words ...string) {
		t.Helper()
		for _, said := range append(words, "its mail becomes unreadable for everyone", "nobody who stays can sign for what this device moved") {
			if !strings.Contains(tty.written.String(), said) {
				t.Errorf("the terminal says nothing of %q: %q", said, tty.written.String())
			}
		}
	}

	target := &testUrApprovalsTarget{
		items: []*sidecar.SidecarApprovalItem{{
			ApprovalId: approvalId, Kind: sidecar.SidecarApprovalAdmissionAlarm, SidecarId: &subject, Decisions: []string{sidecar.SidecarDecisionRevoke},
		}},
		revokePlan: &sidecar.DeviceRevokePlan{
			PlanId: sidecar.NewId(), SidecarId: subject, Reason: sidecar.DeviceRevokeCompromise, SinceN: 14, Signatures: 1,
			Items: []sidecar.DeviceRevokeItem{
				{Effect: sidecar.DeviceRevokeEffectLose, Kind: sidecar.DeviceRevokeKindInbox, Id: inboxId, Name: inboxName},
				{Effect: sidecar.DeviceRevokeEffectLose, Kind: sidecar.DeviceRevokeKindMoved, Id: repoId, Name: repoName},
			},
		},
	}
	cli, _, stderr := newTestUrCli(startTestControlDaemon(t, target, nil).socketPath)
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "approve", approvalId.String(), "--revoke"}); code != urExitOk {
		t.Fatalf("an alarm: exit %d: %q", code, stderr.String())
	}
	says(tty)

	proposalId := strings.Repeat("9a", 32)
	devices := &testUrDevices{proposal: &sidecar.DaemonDevicesProposalReply{Proposal: &sidecar.DaemonDeviceRevokeProposal{
		ProposalId: proposalId, SidecarId: subject, MemberId: sidecar.NewId(), Reason: sidecar.DeviceRevokeCompromise, SinceN: 14,
		Items: []*sidecar.DaemonDeviceRevokeItem{
			{Effect: sidecar.DeviceRevokeEffectLose, Kind: sidecar.DeviceRevokeKindInbox, Id: hex.EncodeToString(inboxId), Name: inboxName},
			{Effect: sidecar.DeviceRevokeEffectLose, Kind: sidecar.DeviceRevokeKindMoved, Id: hex.EncodeToString(repoId), Name: repoName},
		},
		ProposedAt: 31, NotAfterMs: 1_800_000_000_000, Signers: []string{hex.EncodeToString(sidecar.NewId().Bytes())},
	}}}
	cli, _, stderr = newTestUrCli(startTestDevicesDaemon(t, devices).socketPath)
	tty = &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "approve", proposalId}); code != urExitOk {
		t.Fatalf("a proposal: exit %d: %q", code, stderr.String())
	}
	says(tty, "from entry 14 (older than the entries this device keeps, so its time is not known)")
}
