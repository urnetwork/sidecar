//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

// Opens one sealed local store without bringing a Sidecar client online.
func newTestProgramFinishNotifications(t *testing.T, instance *SidecarInstance, memberId Id) *programFinishNotifications {
	t.Helper()
	local, err := newProgramFinishNotifications(instance.Store(&testNetworkId), memberId)
	if err != nil {
		t.Fatal(err)
	}
	return local
}

// Applies a synthetic report through the existing Work Plan validation and revision logic.
func testProgramFinishGoal(t *testing.T, work *agentWorkRun, runId Id, callId string, report string) *HarnessWorkUpdate {
	t.Helper()
	settings := DefaultAgentWorkSettings()
	update, err := decodeAgentWorkUpdate(AgentToolWorkPlan, []byte(report), settings)
	if err != nil {
		t.Fatal(err)
	}
	revision, err := work.apply(t.Context(), callId, update, testHarnessTime, settings)
	if err != nil {
		t.Fatal(err)
	}
	return &HarnessWorkUpdate{RunId: runId, Revision: revision, Work: work.snapshot(testHarnessTime, settings)}
}

// Starts with a private synthetic goal and step whose words may never appear in a wake.
const testProgramFinishDone = `{"goal":"private-fixture-goal","steps":[{"id":"private-fixture-step-id","title":"private-fixture-step","note":"private-fixture-note","state":"done"}]}`

// Tests one program's private preference and the retained identities after reopening the sealed disk store.
func TestProgramFinishOptInAndReceiptsSurviveRestart(t *testing.T) {
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	keyStore := newFakeKeyStore()
	instance, _ := scratchTestEnrolledInstance(t, backend, keyStore)
	run := programFinishRun{memberId: NewId(), programId: NewId(), runId: NewId(), entryAgentId: NewId()}
	local := newTestProgramFinishNotifications(t, instance, run.memberId)
	if enabled, err := local.enabled(run.programId); err != nil || enabled {
		t.Fatalf("a fresh program preference is enabled: %t, %v", enabled, err)
	}
	var work agentWorkRun
	first := testProgramFinishGoal(t, &work, run.runId, "first", testProgramFinishDone)
	if notice, err := local.observeGoal(run, run.entryAgentId, first); err != nil || notice != nil {
		t.Fatalf("a default-off program admitted a finish: %+v, %v", notice, err)
	}
	if err := local.setEnabled(run.programId, true); err != nil {
		t.Fatal(err)
	}
	if notice, err := local.observeGoal(run, run.entryAgentId, first); err != nil || notice != nil {
		t.Fatalf("enabling replayed a finish seen while off: %+v, %v", notice, err)
	}
	if enabled, err := local.enabled(NewId()); err != nil || enabled {
		t.Fatalf("the opt-in changed another program: %t, %v", enabled, err)
	}
	otherMember := newTestProgramFinishNotifications(t, instance, NewId())
	if enabled, err := otherMember.enabled(run.programId); err != nil || enabled {
		t.Fatalf("the opt-in changed another member: %t, %v", enabled, err)
	}
	testProgramFinishGoal(t, &work, run.runId, "clear", `{"goal":null}`)
	second := testProgramFinishGoal(t, &work, run.runId, "second", testProgramFinishDone)
	if notice, err := local.observeGoal(run, run.entryAgentId, second); err != nil || notice == nil ||
		notice.kind != programFinishGoalDone || notice.goalRevision != second.Work.GoalRevision {
		t.Fatalf("a new goal with the same text was missed: %+v, %v", notice, err)
	}
	if notice, err := local.observeTerminal(run, AgentWorkOutcomeStopped); err != nil || notice == nil || notice.kind != programFinishStopped {
		t.Fatalf("missing stopped notice: %+v, %v", notice, err)
	}
	instance.Close()

	reopened := newInstanceOn(t, backend, keyStore)
	if err := reopened.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	local = newTestProgramFinishNotifications(t, reopened, run.memberId)
	if enabled, err := local.enabled(run.programId); err != nil || !enabled {
		t.Fatalf("reopen lost the preference: %t, %v", enabled, err)
	}
	revised := testProgramFinishGoal(t, &work, run.runId, "revised", `{"goal":"private-fixture-goal","steps":[{"id":"private-fixture-step-id","title":"private-fixture-step-edited","state":"done"}]}`)
	if revised.Revision <= second.Revision || revised.Work.GoalRevision != second.Work.GoalRevision {
		t.Fatal("the edited report must share only the goal revision")
	}
	if notice, err := local.observeGoal(run, run.entryAgentId, revised); err != nil || notice != nil {
		t.Fatalf("reopen admitted another finish for the same goal: %+v, %v", notice, err)
	}
	if notice, err := local.observeTerminal(run, AgentWorkOutcomeStopped); err != nil || notice != nil {
		t.Fatalf("reopen admitted the same terminal outcome: %+v, %v", notice, err)
	}
	if notice, err := local.observeTerminal(run, AgentWorkOutcomeFailed); err != nil || notice == nil || notice.kind != programFinishFailed {
		t.Fatalf("a distinct outcome lost its receipt: %+v, %v", notice, err)
	}
	otherRun := run
	otherRun.runId = NewId()
	if notice, err := local.observeTerminal(otherRun, AgentWorkOutcomeStopped); err != nil || notice == nil {
		t.Fatalf("a different run lost its receipt: %+v, %v", notice, err)
	}
	earlierRun := run
	earlierRun.runId = NewId()
	earlier := programFinishNotice{programId: earlierRun.programId, runId: earlierRun.runId,
		entryAgentId: earlierRun.entryAgentId, kind: programFinishStopped}
	writeStoreFile(t, local.store, earlier.earlierPath(), []byte{programFinishMarker})
	if notice, err := local.observeTerminal(earlierRun, AgentWorkOutcomeStopped); err != nil || notice != nil {
		t.Fatalf("a receipt from the previous format was admitted again: %+v, %v", notice, err)
	}
	writeStoreFile(t, local.store, earlier.path(), []byte{programFinishMarker})
	if err := local.acknowledge(earlierRun, earlier); !errors.Is(err, errProgramFinishScope) {
		t.Fatalf("a one-byte receipt authorized an acknowledgement: %v", err)
	}
	if notice, err := local.observeTerminal(earlierRun, AgentWorkOutcomeStopped); err != nil || notice != nil {
		t.Fatalf("a one-byte receipt from the pending format was admitted again: %+v, %v", notice, err)
	}
	if err := local.setEnabled(run.programId, false); err != nil {
		t.Fatal(err)
	}
	if enabled, err := local.enabled(run.programId); err != nil || enabled {
		t.Fatalf("the program remained opted in: %t, %v", enabled, err)
	}
}

// Checks the local source binding and the exact set of qualifying goal and terminal states.
func TestProgramFinishRequiresBoundRunAndEntry(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	run := programFinishRun{memberId: NewId(), programId: NewId(), runId: NewId(), entryAgentId: NewId()}
	local := newTestProgramFinishNotifications(t, instance, run.memberId)
	if err := local.setEnabled(run.programId, true); err != nil {
		t.Fatal(err)
	}
	if notice, err := local.observeGoal(run, run.entryAgentId, nil); err != nil || notice != nil {
		t.Fatalf("a run without work admitted a finish: %+v, %v", notice, err)
	}
	var work agentWorkRun
	finished := testProgramFinishGoal(t, &work, run.runId, "done", testProgramFinishDone)
	wrongMember := run
	wrongMember.memberId = NewId()
	wrongRun := *finished
	wrongRun.RunId = NewId()
	wrongProgram := *finished
	wrongProgramId := NewId()
	wrongProgram.ProgramId = &wrongProgramId
	for _, test := range []struct {
		name    string
		run     programFinishRun
		agentId Id
		update  *HarnessWorkUpdate
	}{
		{name: "wrong member", run: wrongMember, agentId: run.entryAgentId, update: finished},
		{name: "helper", run: run, agentId: NewId(), update: finished},
		{name: "wrong run", run: run, agentId: run.entryAgentId, update: &wrongRun},
		{name: "wrong program", run: run, agentId: run.entryAgentId, update: &wrongProgram},
	} {
		if notice, err := local.observeGoal(test.run, test.agentId, test.update); notice != nil || !errors.Is(err, errProgramFinishScope) {
			t.Errorf("%s: %+v, %v", test.name, notice, err)
		}
	}
	for _, report := range []struct{ callId, args string }{
		{callId: "open", args: `{"goal":"some open work","steps":[{"id":"a","title":"a task","state":"todo"}]}`},
		{callId: "indefinite", args: `{"goal":"some open-ended work","open_ended":true,"steps":[{"id":"a","title":"a task","state":"done"}]}`},
		{callId: "cleared", args: `{"goal":null}`},
	} {
		update := testProgramFinishGoal(t, &work, run.runId, report.callId, report.args)
		if notice, err := local.observeGoal(run, run.entryAgentId, update); err != nil || notice != nil {
			t.Errorf("%s admitted a finish: %+v, %v", report.callId, notice, err)
		}
	}
	for _, outcome := range []AgentWorkOutcome{"", AgentWorkOutcomeDone, AgentWorkOutcomeEnded} {
		if notice, err := local.observeTerminal(run, outcome); err != nil || notice != nil {
			t.Errorf("%q admitted a terminal finish: %+v, %v", outcome, notice, err)
		}
	}
	if notice, err := local.observeGoal(run, run.entryAgentId, finished); err != nil || notice == nil {
		t.Fatalf("the exact finish was refused: %+v, %v", notice, err)
	}
}

// A failed write leaves the finish retryable. Parallel retries share one receipt.
func TestProgramFinishRetriesShareOneReceipt(t *testing.T) {
	backend := &scratchTestCountingBackend{SidecarStoreBackend: NewSidecarMemoryBackend()}
	instance, _ := scratchTestEnrolledInstance(t, backend, newFakeKeyStore())
	run := programFinishRun{memberId: NewId(), programId: NewId(), runId: NewId(), entryAgentId: NewId()}
	local := newTestProgramFinishNotifications(t, instance, run.memberId)
	if err := local.setEnabled(run.programId, true); err != nil {
		t.Fatal(err)
	}
	backend.rejectFileSync.Store(true)
	if notice, err := local.observeTerminal(run, AgentWorkOutcomeFailed); err == nil || notice != nil {
		t.Fatalf("the failed commit admitted a finish: %+v, %v", notice, err)
	}
	backend.rejectFileSync.Store(false)
	var admitted atomic.Int64
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			notice, err := local.observeTerminal(run, AgentWorkOutcomeFailed)
			if err != nil {
				t.Error(err)
			}
			if notice != nil {
				admitted.Add(1)
			}
		})
	}
	group.Wait()
	if count := admitted.Load(); count != 1 {
		t.Fatalf("admitted %d times after retry", count)
	}
}

// Reopens the encrypted state without re-enrolling the network.
func reopenTestProgramFinishNotifications(t *testing.T, backend SidecarStoreBackend, keyStore SidecarKeyStore,
	memberId Id) (*SidecarInstance, *programFinishNotifications) {
	t.Helper()
	instance := newInstanceOn(t, backend, keyStore)
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	return instance, newTestProgramFinishNotifications(t, instance, memberId)
}

// Finds the backend path for a deterministic fault at its final directory sync.
func testProgramFinishReceiptBackendPath(t *testing.T, local *programFinishNotifications, notice programFinishNotice) string {
	t.Helper()
	path, err := local.store.(*sealedStore).networkPath(notice.path())
	if err != nil {
		t.Fatal(err)
	}
	return networkFilePath(testNetworkId, path)
}

// A post-rename error can leave a readable receipt. A reopened owner must
// make that same receipt durable before returning it for dispatch.
func TestProgramFinishRecoversPendingAfterDirectorySyncFailure(t *testing.T) {
	world := newCrashWorld(t)
	backend := &syncFaultBackend{SidecarStoreBackend: &crashBackend{world: world}}
	keyStore := world.keyStore()
	instance, _ := scratchTestEnrolledInstance(t, backend, keyStore)
	run := programFinishRun{memberId: NewId(), programId: NewId(), runId: NewId(), entryAgentId: NewId()}
	local := newTestProgramFinishNotifications(t, instance, run.memberId)
	if err := local.setEnabled(run.programId, true); err != nil {
		t.Fatal(err)
	}
	want := programFinishNotice{programId: run.programId, runId: run.runId, entryAgentId: run.entryAgentId, kind: programFinishFailed}
	path := testProgramFinishReceiptBackendPath(t, local, want)
	backend.failNextSync(path)
	if notice, err := local.observeTerminal(run, AgentWorkOutcomeFailed); notice != nil || !errors.Is(err, errMediumFault) {
		t.Fatalf("unexpected admission after failed directory sync: %+v, %v", notice, err)
	}
	requireStoreFile(t, local.store, want.path(), want.receiptBytes(programFinishPendingMarker))
	instance.Close()

	instance, local = reopenTestProgramFinishNotifications(t, backend, keyStore, run.memberId)
	backend.failNextSync(path)
	if notice, err := local.nextPending(run); notice != nil || !errors.Is(err, errMediumFault) {
		t.Fatalf("the dispatcher received a receipt before it was durable: %+v, %v", notice, err)
	}
	if notice, err := local.nextPending(run); err != nil || notice == nil || *notice != want {
		t.Fatalf("the durable handoff lost its exact identity: %+v, %v", notice, err)
	}
	instance.Close()
	world.reboot(true)
	instance, local = reopenTestProgramFinishNotifications(t, backend, keyStore, run.memberId)
	defer instance.Close()
	if notice, err := local.nextPending(run); err != nil || notice == nil || *notice != want {
		t.Fatalf("the durably re-committed receipt did not survive power loss: %+v, %v", notice, err)
	}
}

// A producer may retire an observation before any dispatcher reads it. A
// successful replay must make a visible but unsynced pending receipt durable.
func TestProgramFinishObservationRetryKeepsPendingAcrossPowerLoss(t *testing.T) {
	world := newCrashWorld(t)
	backend := &syncFaultBackend{SidecarStoreBackend: &crashBackend{world: world}}
	keyStore := world.keyStore()
	instance, _ := scratchTestEnrolledInstance(t, backend, keyStore)
	run := programFinishRun{memberId: NewId(), programId: NewId(), runId: NewId(), entryAgentId: NewId()}
	local := newTestProgramFinishNotifications(t, instance, run.memberId)
	if err := local.setEnabled(run.programId, true); err != nil {
		t.Fatal(err)
	}
	var work agentWorkRun
	finished := testProgramFinishGoal(t, &work, run.runId, "done", testProgramFinishDone)
	want := programFinishNotice{programId: run.programId, runId: run.runId, entryAgentId: run.entryAgentId,
		goalRevision: finished.Work.GoalRevision, kind: programFinishGoalDone}
	path := testProgramFinishReceiptBackendPath(t, local, want)
	backend.failNextSync(path)
	if notice, err := local.observeGoal(run, run.entryAgentId, finished); notice != nil || !errors.Is(err, errMediumFault) {
		t.Fatalf("unexpected first observation after rename: %+v, %v", notice, err)
	}
	requireStoreFile(t, local.store, want.path(), want.receiptBytes(programFinishPendingMarker))
	instance.Close()
	instance, local = reopenTestProgramFinishNotifications(t, backend, keyStore, run.memberId)
	backend.failNextSync(path)
	if notice, err := local.observeGoal(run, run.entryAgentId, finished); notice != nil || !errors.Is(err, errMediumFault) {
		t.Fatalf("an unsynced pending receipt allowed the source to retire: %+v, %v", notice, err)
	}
	if notice, err := local.observeGoal(run, run.entryAgentId, finished); err != nil || notice != nil {
		t.Fatalf("retry failed to settle the same observation: %+v, %v", notice, err)
	}
	instance.Close()
	world.reboot(true)
	instance, local = reopenTestProgramFinishNotifications(t, backend, keyStore, run.memberId)
	defer instance.Close()
	if pending, err := local.nextPending(run); err != nil || pending == nil || *pending != want {
		t.Fatalf("the source retired before the pending receipt could survive: %+v, %v", pending, err)
	}
}

// An opt-out seen before a post-rename failure stays suppressed after the
// preference changes, the producer retries, and the machine loses power.
func TestProgramFinishObservationRetryKeepsOptOutAcrossPowerLoss(t *testing.T) {
	world := newCrashWorld(t)
	backend := &syncFaultBackend{SidecarStoreBackend: &crashBackend{world: world}}
	keyStore := world.keyStore()
	instance, _ := scratchTestEnrolledInstance(t, backend, keyStore)
	run := programFinishRun{memberId: NewId(), programId: NewId(), runId: NewId(), entryAgentId: NewId()}
	local := newTestProgramFinishNotifications(t, instance, run.memberId)
	want := programFinishNotice{programId: run.programId, runId: run.runId, entryAgentId: run.entryAgentId, kind: programFinishStopped}
	path := testProgramFinishReceiptBackendPath(t, local, want)
	backend.failNextSync(path)
	if notice, err := local.observeTerminal(run, AgentWorkOutcomeStopped); notice != nil || !errors.Is(err, errMediumFault) {
		t.Fatalf("unexpected opted-out observation after rename: %+v, %v", notice, err)
	}
	requireStoreFile(t, local.store, want.path(), want.receiptBytes(programFinishOptedOutMarker))
	if err := local.setEnabled(run.programId, true); err != nil {
		t.Fatal(err)
	}
	backend.failNextSync(path)
	if notice, err := local.observeTerminal(run, AgentWorkOutcomeStopped); notice != nil || !errors.Is(err, errMediumFault) {
		t.Fatalf("an unsynced opt-out allowed the source to retire: %+v, %v", notice, err)
	}
	if notice, err := local.observeTerminal(run, AgentWorkOutcomeStopped); err != nil || notice != nil {
		t.Fatalf("retry changed the original opt-out decision: %+v, %v", notice, err)
	}
	instance.Close()
	world.reboot(true)
	instance, local = reopenTestProgramFinishNotifications(t, backend, keyStore, run.memberId)
	defer instance.Close()
	requireStoreFile(t, local.store, want.path(), want.receiptBytes(programFinishOptedOutMarker))
	if err := local.acknowledge(run, want); !errors.Is(err, errProgramFinishScope) {
		t.Fatalf("an opted-out receipt authorized an acknowledgement: %v", err)
	}
	if notice, err := local.observeTerminal(run, AgentWorkOutcomeStopped); err != nil || notice != nil {
		t.Fatalf("a restarted owner admitted a previously opted-out outcome: %+v, %v", notice, err)
	}
	if pending, err := local.nextPending(run); err != nil || pending != nil {
		t.Fatalf("a previously opted-out outcome became pending: %+v, %v", pending, err)
	}
}

// A lost acknowledgement retains the same delivery identity through power
// loss. A durable acknowledgement suppresses both replay and redispatch.
func TestProgramFinishPendingRetriesUntilDurableAcknowledgement(t *testing.T) {
	world := newCrashWorld(t)
	backend := &syncFaultBackend{SidecarStoreBackend: &crashBackend{world: world}}
	keyStore := world.keyStore()
	instance, _ := scratchTestEnrolledInstance(t, backend, keyStore)
	run := programFinishRun{memberId: NewId(), programId: NewId(), runId: NewId(), entryAgentId: NewId()}
	local := newTestProgramFinishNotifications(t, instance, run.memberId)
	if err := local.setEnabled(run.programId, true); err != nil {
		t.Fatal(err)
	}
	if notice, err := local.observeTerminal(run, AgentWorkOutcomeStopped); err != nil || notice == nil {
		t.Fatalf("the stopped run was not queued: %+v, %v", notice, err)
	}
	first, err := local.nextPending(run)
	if err != nil || first == nil {
		t.Fatalf("the first local handoff is missing: %+v, %v", first, err)
	}
	// Power loss before the dispatcher can acknowledge acceptance.
	instance.Close()
	world.reboot(true)
	instance, local = reopenTestProgramFinishNotifications(t, backend, keyStore, run.memberId)
	if err := local.setEnabled(run.programId, false); err != nil {
		t.Fatal(err)
	}
	if notice, err := local.nextPending(run); err != nil || notice != nil {
		t.Fatalf("the program was delivered while opted out: %+v, %v", notice, err)
	}
	if err := local.setEnabled(run.programId, true); err != nil {
		t.Fatal(err)
	}
	otherEntry := run
	otherEntry.entryAgentId = NewId()
	if notice, err := local.nextPending(otherEntry); notice != nil || !errors.Is(err, errProgramFinishScope) {
		t.Fatalf("another entry agent read the pending notice: %+v, %v", notice, err)
	}
	if err := local.acknowledge(otherEntry, *first); !errors.Is(err, errProgramFinishScope) {
		t.Fatalf("another entry agent acknowledged the pending notice: %v", err)
	}
	retried, err := local.nextPending(run)
	if err != nil || retried == nil || *retried != *first {
		t.Fatalf("lost acknowledgement changed the delivery identity: %+v, %v", retried, err)
	}
	path := testProgramFinishReceiptBackendPath(t, local, *retried)
	backend.failNextSync(path)
	if err := local.acknowledge(run, *retried); !errors.Is(err, errMediumFault) {
		t.Fatalf("the failed acknowledgement sync was reported as durable: %v", err)
	}
	backend.failNextSync(path)
	if err := local.acknowledge(run, *retried); !errors.Is(err, errMediumFault) {
		t.Fatalf("a visible but unsynced acknowledgement was reported as durable: %v", err)
	}
	instance.Close()
	world.reboot(true)
	instance, local = reopenTestProgramFinishNotifications(t, backend, keyStore, run.memberId)
	if notice, err := local.nextPending(run); err != nil || notice == nil || *notice != *first {
		t.Fatalf("the failed acknowledgement did not recover the same pending identity: %+v, %v", notice, err)
	}
	if err := local.acknowledge(run, *retried); err != nil {
		t.Fatal(err)
	}
	instance.Close()
	world.reboot(true)
	instance, local = reopenTestProgramFinishNotifications(t, backend, keyStore, run.memberId)
	defer instance.Close()
	if notice, err := local.nextPending(run); err != nil || notice != nil {
		t.Fatalf("an acknowledged notice was dispatched again: %+v, %v", notice, err)
	}
	if notice, err := local.observeTerminal(run, AgentWorkOutcomeStopped); err != nil || notice != nil {
		t.Fatalf("an acknowledged outcome was admitted again: %+v, %v", notice, err)
	}
	forged := *retried
	forged.entryAgentId = otherEntry.entryAgentId
	if err := local.acknowledge(otherEntry, forged); !errors.Is(err, errProgramFinishScope) {
		t.Fatalf("an alternate entry obtained an acknowledged receipt after reopening: %v", err)
	}
	if err := local.acknowledge(run, *retried); err != nil {
		t.Fatalf("repeated acknowledgement failed: %v", err)
	}
}

// Submits a synthetic local finish for an external test of the existing EVS wake encoders.
func ObserveProgramFinishForWakeTest(t *testing.T) Id {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	run := programFinishRun{memberId: NewId(), programId: NewId(), runId: NewId(), entryAgentId: NewId()}
	local := newTestProgramFinishNotifications(t, instance, run.memberId)
	if err := local.setEnabled(run.programId, true); err != nil {
		t.Fatal(err)
	}
	var work agentWorkRun
	finished := testProgramFinishGoal(t, &work, run.runId, "done", testProgramFinishDone)
	notice, err := local.observeGoal(run, run.entryAgentId, finished)
	if err != nil || notice == nil || notice.programId != run.programId || notice.runId != run.runId || notice.kind != programFinishGoalDone {
		t.Fatalf("missing local finish: %+v, %v", notice, err)
	}
	requireStoreFile(t, local.store, notice.path(), notice.receiptBytes(programFinishPendingMarker))
	if pending, err := local.nextPending(run); err != nil || pending == nil || *pending != *notice {
		t.Fatalf("missing durable finish handoff: %+v, %v", pending, err)
	}
	return NewId()
}
