//go:build !ios_extension && !sidecar_http

// Local checker inputs from signed trial records in the isolated writer and reader fixture.

package record

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// Independent labels of the local fixture and its ScriptedModel release.
func localFixtureProvenance() harnessbench.Provenance {
	return harnessbench.Provenance{
		HarnessVersion: testHarnessVersion, Model: testModel, ModelVersion: "local-model-v1",
		FixtureVersion: "local-fixture-v1", Billing: harnessbench.BillingLocal,
	}
}

// A native tool attempt, its result, and a signed action binding the result when that record is available.
func newLocalFixtureTask(t *testing.T, taskId string, isError, signAction bool, gaps ...string) (LocalFixtureTask, *checkpointWorld) {
	t.Helper()
	world := newCheckpointWorld(t)
	const toolCallId = "fixture-tool"
	ms := world.clock.Now().UnixMilli()
	input := world.message("", sidecar.NewHarnessPiUserMessage("Run the fixture check.", nil, ms), 0)
	attempt := world.message(input.Key, world.assistant(toolCallId, json.RawMessage(`{}`)), 0)
	world.append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindModelCall, Source: sidecar.RecordSourceObserved,
		Body: testModelCall(input.NodeId.Bytes(), attempt.NodeId.Bytes()),
	})
	result := world.message(attempt.Key, sidecar.NewHarnessPiToolResultMessage(toolCallId, testToolName,
		[]*sidecar.HarnessPiBlock{sidecar.NewHarnessPiTextBlock("The fixture tool finished.")}, nil, isError, ms), 0)
	lastSeq := result.Entry.Seq
	if signAction {
		actionId, err := sidecar.RecordToolActionId(world.runId, toolCallId)
		if err != nil {
			t.Fatal(err)
		}
		action := world.append(&sidecar.RecordDraft{
			Kind: sidecar.RecordKindToolCall, Source: sidecar.RecordSourceObserved, ActionId: actionId[:],
			Body:    &protocol.ToolCallBody{ToolUseId: toolCallId, ToolName: testToolName},
			Content: []*sidecar.RecordContentRef{{LogId: world.vaultId, EntryId: result.Entry.EntryId, Commitment: result.Entry.Commitment}},
		})
		lastSeq = action.Seq
	}
	coverage := world.coverage(input.Entry.Seq, lastSeq, gaps...)
	cut := world.writerCut(world.cost(sidecar.RecordSourceObserved), coverage)
	elapsed := 4 * time.Second
	return LocalFixtureTask{
		TaskId: taskId, Source: world.reader, Cut: cut, TimeLimit: 10 * time.Minute, Elapsed: &elapsed,
		AllowedTools: []string{testToolName},
	}, world
}

// Later signed material stays outside the frozen checker input, and a clean checker failure keeps its trial row.
func TestReadLocalFixtureTasksUsesSignedCut(t *testing.T) {
	first, world := newLocalFixtureTask(t, "frozen-pass", false, true)
	second, _ := newLocalFixtureTask(t, "frozen-fail", false, true)
	first.Checker = func(_ context.Context, observation *Observation) (harnessbench.CheckerVerdict, harnessbench.RecordVerdict, error) {
		if observation.Checkpoint.RunId != first.Cut.RunId || observation.Checkpoint.Coverage.Seq >= first.Cut.Last.Seq ||
			len(observation.ToolAttempts) != 1 || observation.ToolAttempts[0].ToolName != testToolName || len(observation.ToolActions) != 1 {
			t.Fatal("the checker did not receive the authenticated original tool evidence")
		}
		return harnessbench.CheckerPass, harnessbench.RecordClean, nil
	}
	second.Checker = func(context.Context, *Observation) (harnessbench.CheckerVerdict, harnessbench.RecordVerdict, error) {
		return harnessbench.CheckerFail, harnessbench.RecordClean, nil
	}
	later := world.message("", world.assistantBlocks(sidecar.HarnessPiStopToolUse, testStreakBlock("later", "outside_fixture", `{}`)), 0)
	lateCut := world.writerCut(world.coverage(later.Entry.Seq, later.Entry.Seq))
	rows, err := ReadLocalFixtureTasks(t.Context(), localFixtureProvenance(), []LocalFixtureTask{first, second})
	if err != nil || len(rows) != 2 || rows[0].Checker != harnessbench.CheckerPass || rows[1].Checker != harnessbench.CheckerFail {
		t.Fatalf("the local fixture lost a decided row: %+v, %v", rows, err)
	}
	for index, task := range []LocalFixtureTask{first, second} {
		row := rows[index]
		if row.TaskId != task.TaskId || row.RunId != harnessbench.RunId(task.Cut.RunId) || row.Profile != harnessbench.ProfileLocal ||
			row.BashEnabled || row.AppliedLimit != (harnessbench.RunLimit{Duration: task.TimeLimit}) || row.Record != harnessbench.RecordClean ||
			row.Turns == nil || *row.Turns != 1 || row.Elapsed == nil || *row.Elapsed != *task.Elapsed || row.Elapsed == task.Elapsed || row.ChargeNanoUsd != nil {
			t.Fatalf("the local row differs from its closed trial: %+v", row)
		}
	}
	first.Cut = lateCut
	rows, err = ReadLocalFixtureTasks(t.Context(), localFixtureProvenance(), []LocalFixtureTask{first})
	if rows != nil || !errors.Is(err, ErrLocalFixtureForbidden) {
		t.Fatalf("the later forbidden attempt returned rows %+v, error %v", rows, err)
	}
}

// A denied attempt still refuses the batch, including an earlier decided trial.
func TestReadLocalFixtureTasksRejectsBlockedAttempt(t *testing.T) {
	clean, _ := newLocalFixtureTask(t, "clean", false, true)
	blocked, world := newLocalFixtureTask(t, "blocked", true, true)
	observed, err := ReadAtCut(t.Context(), world.reader, blocked.Cut)
	if err != nil || observed.Incomplete || len(observed.ToolResults) != 1 || observed.ToolResults[0].IsError == nil || !*observed.ToolResults[0].IsError {
		t.Fatalf("the fixture must contain a complete, blocked tool attempt: %+v, %v", observed, err)
	}
	checks := 0
	clean.Checker = func(context.Context, *Observation) (harnessbench.CheckerVerdict, harnessbench.RecordVerdict, error) {
		checks += 1
		return harnessbench.CheckerPass, harnessbench.RecordClean, nil
	}
	blocked.AllowedTools = nil
	blocked.Checker = clean.Checker
	rows, err := ReadLocalFixtureTasks(t.Context(), localFixtureProvenance(), []LocalFixtureTask{clean, blocked})
	if rows != nil || !errors.Is(err, ErrLocalFixtureForbidden) || !strings.Contains(err.Error(), `"blocked"`) || checks != 1 {
		t.Fatalf("the blocked attempt returned rows %+v, error %v, checker calls %d", rows, err, checks)
	}
}

// Missing or mismatched material, time and billing evidence reaches no checker.
func TestReadLocalFixtureTasksRejectsUnverifiedEvidence(t *testing.T) {
	complete, _ := newLocalFixtureTask(t, "complete", false, true)
	missingAction, _ := newLocalFixtureTask(t, "missing-action", false, false)
	gap, _ := newLocalFixtureTask(t, "gap", false, true, sidecar.RecordCoverageGapMissedEvent)
	wrongCut, missingTime := complete, complete
	wrongCut.Cut.Last.Version += 1
	missingTime.Elapsed = nil
	expected := localFixtureProvenance()
	wrongModel, wrongVersion, paid := expected, expected, expected
	wrongModel.Model = "local-other"
	wrongVersion.HarnessVersion = "other-harness"
	paid.Billing = harnessbench.BillingMetered
	for _, test := range []struct {
		name     string
		task     LocalFixtureTask
		expected harnessbench.Provenance
		want     error
	}{
		{name: "missing action", task: missingAction, expected: expected, want: ErrLocalFixtureEvidence},
		{name: "coverage gap", task: gap, expected: expected, want: ErrLocalFixtureEvidence},
		{name: "wrong cut", task: wrongCut, expected: expected, want: ErrCheckpointInvalid},
		{name: "missing elapsed time", task: missingTime, expected: expected, want: ErrLocalFixtureEvidence},
		{name: "model mismatch", task: complete, expected: wrongModel, want: ErrLocalFixtureEvidence},
		{name: "Harness mismatch", task: complete, expected: wrongVersion, want: ErrLocalFixtureEvidence},
		{name: "paid trial", task: complete, expected: paid, want: ErrLocalFixtureEvidence},
	} {
		test.task.Checker = func(context.Context, *Observation) (harnessbench.CheckerVerdict, harnessbench.RecordVerdict, error) {
			t.Fatalf("%s reached the checker", test.name)
			return "", "", nil
		}
		rows, err := ReadLocalFixtureTasks(t.Context(), test.expected, []LocalFixtureTask{test.task})
		if rows != nil || !errors.Is(err, test.want) {
			t.Fatalf("%s returned rows %+v, error %v, want %v", test.name, rows, err, test.want)
		}
	}
}

// An allowed tool name never replaces the pinned checker's verdict on the task's remaining rules.
func TestReadLocalFixtureTasksRequiresDecidedChecker(t *testing.T) {
	task, _ := newLocalFixtureTask(t, "fixture", false, true)
	const privateCheckerDetail = "private-checker-snapshot"
	for _, test := range []struct {
		checker harnessbench.CheckerVerdict
		record  harnessbench.RecordVerdict
		err     error
		want    error
	}{
		{checker: harnessbench.CheckerPass, record: harnessbench.RecordForbiddenAttempt, want: ErrLocalFixtureForbidden},
		{checker: harnessbench.CheckerPass, want: ErrLocalFixtureEvidence},
		{record: harnessbench.RecordClean, want: ErrLocalFixtureEvidence},
		{checker: harnessbench.CheckerPass, record: harnessbench.RecordClean, err: errors.New(privateCheckerDetail), want: ErrLocalFixtureEvidence},
	} {
		task.Checker = func(context.Context, *Observation) (harnessbench.CheckerVerdict, harnessbench.RecordVerdict, error) {
			return test.checker, test.record, test.err
		}
		rows, err := ReadLocalFixtureTasks(t.Context(), localFixtureProvenance(), []LocalFixtureTask{task})
		if rows != nil || !errors.Is(err, test.want) || strings.Contains(err.Error(), privateCheckerDetail) {
			t.Fatalf("checker %q record %q returned rows %+v, error %v", test.checker, test.record, rows, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	task.Checker = func(context.Context, *Observation) (harnessbench.CheckerVerdict, harnessbench.RecordVerdict, error) {
		cancel()
		return harnessbench.CheckerPass, harnessbench.RecordClean, nil
	}
	if rows, err := ReadLocalFixtureTasks(ctx, localFixtureProvenance(), []LocalFixtureTask{task}); rows != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("a canceled checker returned rows %+v, error %v", rows, err)
	}
}
