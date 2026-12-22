//go:build !ios_extension && !sidecar_http && !js

// §27.8's run_flagged across a continuation or fork (session_continue_flag.go), on session_continue_test.go's worlds.

package sidecar_test

import (
	"crypto/sha256"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Journals the source device's verdict on an action of the run: reason's ask, or an allow where reason is clean.
func testSessionContinueVerdict(t *testing.T, world *testSessionJournalWorld, runId sidecar.Id, reason sidecar.SafetyReason, rules ...sidecar.SafetyRule) {
	t.Helper()
	verdict := testSafetyAllowVerdict()
	if reason != sidecar.SafetyReasonClean {
		verdict.Verdict, verdict.Reason, verdict.Rules = sidecar.SafetyVerdictAsk, reason, rules
	}
	actionId := sha256.Sum256([]byte("action"))
	entry, err := sidecar.NewSafetyVerdictEntry(verdict, sidecar.NewId(), actionId[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.record.Approvals().FileVerdict(entry, &runId); err != nil {
		t.Fatal(err)
	}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// Forks the run at its first prompt, before anything its verdicts were about, and answers whether the fork starts with
// automatic approvals ended.
func testSessionContinueForkFlagged(t *testing.T, host *testSessionHarnessHost, runId sidecar.Id, at sidecar.Id) (sidecar.Id, bool) {
	t.Helper()
	forked, err := host.continues.Continue(t.Context(), &sidecar.SessionContinueSpec{RunId: runId, Act: sidecar.SessionContinueActFork, At: at.String()})
	if err != nil {
		t.Fatal(err)
	}
	flagged, err := host.runs.AutoFlagged(forked.NewRunId)
	if err != nil {
		t.Fatal(err)
	}
	if forked.Plan.Tainted {
		t.Fatal("the fork took a flagged node: the test forks before the run read anything untrusted")
	}
	return forked.NewRunId, flagged
}

// The first prompt's node.
func testSessionContinuePromptNode(t *testing.T, source *testSessionRecorder) sidecar.Id {
	t.Helper()
	for _, recorded := range source.nodes {
		if message := recorded.entry.Message(); message != nil && message.Role() == sidecar.HarnessPiRoleUser {
			return recorded.journaled.NodeId
		}
	}
	t.Fatal("the run has no prompt")
	return sidecar.Id{}
}

// An ask on one device ends automatic approvals in a fork another device starts from the vault, and in a fork of that
// fork, though it takes only the node before the run read anything untrusted.
func TestSessionForkKeepsAutoFlagOnSecondDevice(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	source, _ := testSessionContinueSource(t, world, "List the caterers.", "Three answered.")
	testSessionContinueVerdict(t, world, source.run.RunId, sidecar.SafetyReasonInjection)
	desktop := newTestSessionHarnessHost(t, world.world, false)
	at := testSessionContinuePromptNode(t, source)
	forkId, flagged := testSessionContinueForkFlagged(t, desktop, source.run.RunId, at)
	if !flagged {
		t.Fatal("a fork won back the automatic approvals an ask had ended")
	}
	if run, err := desktop.runs.Get(forkId); err != nil || !run.AutoFlagged {
		t.Fatalf("the flag is not in the fork's run file: %+v, %v", run, err)
	}
	if err := desktop.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	again, err := desktop.continues.Continue(t.Context(), &sidecar.SessionContinueSpec{RunId: forkId, Act: sidecar.SessionContinueActClone})
	if err != nil {
		t.Fatal(err)
	}
	if flagged, err := desktop.runs.AutoFlagged(again.NewRunId); err != nil || !flagged {
		t.Fatalf("a fork's clone is flagged %v, %v", flagged, err)
	}
}

// A rule held at the decision flags the fork; an allow, and an ask that says only that the check could not decide then,
// leave it unflagged (QD-1465).
func TestSessionForkUnflaggedAfterAsksThatFlagNothing(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	source, _ := testSessionContinueSource(t, world, "List the caterers.", "Three answered.")
	desktop := newTestSessionHarnessHost(t, world.world, false)
	at := testSessionContinuePromptNode(t, source)
	runId := source.run.RunId
	testSessionContinueVerdict(t, world, runId, sidecar.SafetyReasonClean)
	testSessionContinueVerdict(t, world, runId, sidecar.SafetyReasonLimit)
	testSessionContinueVerdict(t, world, runId, sidecar.SafetyReasonUnavailable)
	if _, flagged := testSessionContinueForkFlagged(t, desktop, runId, at); flagged {
		t.Fatal("a fork is flagged after asks that end nothing")
	}
	testSessionContinueVerdict(t, world, runId, sidecar.SafetyReasonRule, sidecar.SafetyRuleNewDestination)
	if _, flagged := testSessionContinueForkFlagged(t, desktop, runId, at); !flagged {
		t.Fatal("a rule held at the decision left the fork unflagged")
	}
}
