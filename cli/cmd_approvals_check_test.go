package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// One sentence for each place the check can stand at, and one for each reason: a person who reads it knows whether they are asked.
func TestUrApprovalsCheckSaysWhereItStands(t *testing.T) {
	for _, stands := range []struct {
		check *sidecar.SafetyCheck
		says  string
	}{
		{check: &sidecar.SafetyCheck{State: sidecar.SafetyCheckReady}, says: "The check is on this device."},
		{check: &sidecar.SafetyCheck{State: sidecar.SafetyCheckNeeded, ByteCount: 645500000}, says: "645.5 MB to download, with ur approvals check get"},
		{check: &sidecar.SafetyCheck{State: sidecar.SafetyCheckGetting, ByteCount: 645500000, DoneByteCount: 1500000}, says: "The check is coming: 1.5 MB of 645.5 MB."},
		{check: &sidecar.SafetyCheck{State: sidecar.SafetyCheckFailed, Reason: sidecar.SafetyCheckReasonOffline}, says: "Until it is, every request comes to you."},
		{check: &sidecar.SafetyCheck{State: sidecar.SafetyCheckNone, Reason: sidecar.SafetyCheckReasonMemory}, says: "The check can't run on this device: "},
	} {
		if line := urSafetyCheckLine(stands.check); !strings.Contains(line, stands.says) {
			t.Errorf("%s says %q", stands.check.State, line)
		}
	}
	for _, reason := range []sidecar.SafetyCheckReason{
		sidecar.SafetyCheckReasonMemory, sidecar.SafetyCheckReasonDevice, sidecar.SafetyCheckReasonNoApprovals, sidecar.SafetyCheckReasonOff,
		sidecar.SafetyCheckReasonOffline, sidecar.SafetyCheckReasonSpace, sidecar.SafetyCheckReasonChanged, sidecar.SafetyCheckReasonAbsent,
		sidecar.SafetyCheckReasonEngine,
	} {
		if urSafetyCheckReasons[reason] == "" {
			t.Errorf("%s has no words", reason)
		}
	}
}

// ur approvals check brings the check or stops it by the method of that name, unconfirmed. ur approvals mark shows the act and
// what follows, and sends it confirmed only after a yes; never for an act that no check approved.
func TestUrApprovalsCheckAndMark(t *testing.T) {
	approved := &sidecar.SafetyHistoryItem{ApprovalId: sidecar.NewId(), Kind: "fetch_unlisted_url", Place: "cakes.example", Note: &sidecar.SafetyDecisionNote{}}
	asked := &sidecar.SafetyHistoryItem{ApprovalId: sidecar.NewId(), Kind: "fetch_unlisted_url", Asked: true, Note: &sidecar.SafetyDecisionNote{}}
	marked := &sidecar.SafetyHistoryItem{ApprovalId: sidecar.NewId(), Kind: "fetch_unlisted_url", MarkedMillis: 1, Note: &sidecar.SafetyDecisionNote{}}
	calls := make(chan string, 8)
	answers := map[string]any{
		sidecar.DaemonMethodApprovalsCheck:       &sidecar.SafetyCheck{State: sidecar.SafetyCheckReady, Model: "guard", Publisher: "Its makers", License: "Apache-2.0"},
		sidecar.DaemonMethodApprovalsCheckGet:    &sidecar.SafetyCheck{State: sidecar.SafetyCheckGetting},
		sidecar.DaemonMethodApprovalsCheckCancel: &sidecar.SafetyCheck{State: sidecar.SafetyCheckNeeded},
		sidecar.DaemonMethodApprovalsHistory:     &sidecar.SafetyHistory{Items: []*sidecar.SafetyHistoryItem{approved, asked, marked}, Complete: true},
		sidecar.DaemonMethodApprovalsMark:        &sidecar.DaemonApprovalsMarkReply{ApprovalId: approved.ApprovalId},
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for name, answer := range answers {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{
				Name:    name,
				Confirm: name == sidecar.DaemonMethodApprovalsMark,
				Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
					if call.Confirmed != (name == sidecar.DaemonMethodApprovalsMark) {
						return nil, errors.New("another confirmation than the method's")
					}
					calls <- name + " " + string(call.Params)
					return answer, nil
				},
			}); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	runs := func(want int, says string, sent string, args ...string) {
		t.Helper()
		stdout.Reset()
		stderr.Reset()
		code := cli.main(t.Context(), append([]string{"ur", "approvals"}, args...))
		if code != want || !strings.Contains(stdout.String()+stderr.String(), says) {
			t.Fatalf("%v exited %d with stdout %q and stderr %q", args, code, stdout, stderr)
		}
		heard := []string{}
		for 0 < len(calls) {
			heard = append(heard, <-calls)
		}
		if got := strings.Join(heard, "; "); got != sent {
			t.Fatalf("%v sent %q, not %q", args, got, sent)
		}
	}
	runs(urExitOk, "guard by Its makers, Apache-2.0", `approvals.check {"network":"synthetic-net"}`, "check", "--network=synthetic-net")
	runs(urExitOk, `"state":"ready"`, `approvals.check {}`, "check", "--json")
	runs(urExitOk, "The check is coming", `approvals.check_get {}`, "check", "get")
	runs(urExitOk, "The check is not on this device", `approvals.check_cancel {}`, "check", "cancel")

	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	runs(urExitOk, "requests like this one come to you", `approvals.history {}; approvals.mark {"approval_id":"`+approved.ApprovalId.String()+`"}`, "mark", approved.ApprovalId.String())
	if shown := tty.written.String(); !strings.Contains(shown, "fetch_unlisted_url to cakes.example") || !strings.Contains(shown, "should this have been asked? [y/N]") {
		t.Fatalf("the terminal showed %q", shown)
	}
	tty = &testTty{lines: []string{"no"}}
	runs(urExitOk, "nothing changed", `approvals.history {}`, "mark", approved.ApprovalId.String())
	runs(urExitOk, "you said that already", `approvals.history {}`, "mark", marked.ApprovalId.String())
	for _, id := range []sidecar.Id{asked.ApprovalId, sidecar.NewId()} {
		runs(urExitFailed, sidecar.ErrSafetyMarkUnknown.Error(), `approvals.history {}`, "mark", id.String())
	}
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
	runs(urExitFailed, errUrNoTty.Error(), `approvals.history {}`, "mark", approved.ApprovalId.String())
}
