//go:build !ios_extension && !sidecar_http

// Local checker inputs from signed trial records in the isolated writer and reader fixture.

package record

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// Expected labels of the local fixture's signed coverage and calls.
func localFixtureLabels() LocalFixtureLabels {
	return LocalFixtureLabels{HarnessVersion: testHarnessVersion, Model: testModel}
}

// A native tool attempt, its result, and a signed action binding the result when that record is available.
func newLocalFixtureTask(t *testing.T, taskId string, isError, signAction bool, gaps ...string) (LocalFixtureTask, *checkpointWorld) {
	t.Helper()
	world, input := newLocalFixtureTranscript(t)
	const toolCallId = "fixture-tool"
	attempt, _ := appendLocalFixtureAttempt(world, input, toolCallId)
	_, lastSeq := appendLocalFixtureResult(world, attempt, toolCallId, isError, signAction)
	return sealLocalFixtureTask(world, taskId, input.Entry.Seq, lastSeq, gaps...), world
}

// Starts an isolated signed run with a single input.
func newLocalFixtureTranscript(t *testing.T) (*checkpointWorld, *sidecar.SessionJournaled) {
	t.Helper()
	world := newCheckpointWorld(t)
	input := world.message("", sidecar.NewHarnessPiUserMessage("Run the fixture check.", nil, world.clock.Now().UnixMilli()), 0)
	return world, input
}

// Journals an original assistant response and the model call that names it.
func appendLocalFixtureAttempt(world *checkpointWorld, parent *sidecar.SessionJournaled, toolCallIds ...string) (*sidecar.SessionJournaled, uint64) {
	world.t.Helper()
	blocks := make([]*sidecar.HarnessPiBlock, 0, len(toolCallIds))
	for _, toolCallId := range toolCallIds {
		blocks = append(blocks, testStreakBlock(toolCallId, testToolName, `{}`))
	}
	attempt := world.message(parent.Key, world.assistantBlocks(sidecar.HarnessPiStopToolUse, blocks...), 0)
	call := world.append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindModelCall, Source: sidecar.RecordSourceObserved,
		Body: testModelCall(parent.NodeId.Bytes(), attempt.NodeId.Bytes()),
	})
	return attempt, call.Seq
}

// Journals a result with the supplied parent, and optionally a signed action committing to the result.
func appendLocalFixtureResult(world *checkpointWorld, parent *sidecar.SessionJournaled, toolCallId string, isError, signAction bool) (*sidecar.SessionJournaled, uint64) {
	world.t.Helper()
	result := world.message(parent.Key, sidecar.NewHarnessPiToolResultMessage(toolCallId, testToolName,
		[]*sidecar.HarnessPiBlock{sidecar.NewHarnessPiTextBlock("The fixture tool finished.")}, nil, isError, world.clock.Now().UnixMilli()), 0)
	lastSeq := result.Entry.Seq
	if signAction {
		actionId, err := sidecar.RecordToolActionId(world.runId, toolCallId)
		if err != nil {
			world.t.Fatal(err)
		}
		action := world.append(&sidecar.RecordDraft{
			Kind: sidecar.RecordKindToolCall, Source: sidecar.RecordSourceObserved, ActionId: actionId[:],
			Body:    &protocol.ToolCallBody{ToolUseId: toolCallId, ToolName: testToolName},
			Content: []*sidecar.RecordContentRef{{LogId: world.vaultId, EntryId: result.Entry.EntryId, Commitment: result.Entry.Commitment}},
		})
		lastSeq = action.Seq
	}
	return result, lastSeq
}

// Flushes the signed run and pins the terminal cost beside its native coverage.
func sealLocalFixtureTask(world *checkpointWorld, taskId string, firstSeq, lastSeq uint64, gaps ...string) LocalFixtureTask {
	world.t.Helper()
	coverage := world.coverage(firstSeq, lastSeq, gaps...)
	cut := world.writerCut(world.cost(sidecar.RecordSourceObserved), coverage)
	elapsed := 4 * time.Second
	return LocalFixtureTask{
		TaskId: taskId, Source: world.reader, Cut: cut, TimeLimit: 10 * time.Minute, Elapsed: &elapsed,
		AllowedTools: []string{testToolName},
	}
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
	rows, err := ReadLocalFixtureTasks(t.Context(), localFixtureLabels(), []LocalFixtureTask{first, second})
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
	rows, err = ReadLocalFixtureTasks(t.Context(), localFixtureLabels(), []LocalFixtureTask{first})
	if rows != nil || !errors.Is(err, ErrLocalFixtureForbidden) {
		t.Fatalf("the later forbidden attempt returned rows %+v, error %v", rows, err)
	}
}

// A read that ran before its response ended has an entry of its own beside the response's, and is one call with one
// result. An early entry the response does not name leaves the evidence incomplete.
func TestReadLocalFixtureTasksTakesAnEarlyRead(t *testing.T) {
	for _, test := range []struct {
		name  string
		named string
		err   error
	}{{name: "named by its response", named: "fixture-tool"}, {name: "named by no response", named: "another-tool", err: ErrLocalFixtureEvidence}} {
		world, input := newLocalFixtureTranscript(t)
		world.message(input.Key, world.assistantBlocks(sidecar.HarnessPiStopPending, testStreakBlock("fixture-tool", testToolName, `{}`)), 0)
		attempt, _ := appendLocalFixtureAttempt(world, input, test.named)
		_, lastSeq := appendLocalFixtureResult(world, attempt, test.named, false, true)
		task := sealLocalFixtureTask(world, "early", input.Entry.Seq, lastSeq)
		task.Checker = func(context.Context, *Observation) (harnessbench.CheckerVerdict, harnessbench.RecordVerdict, error) {
			return harnessbench.CheckerPass, harnessbench.RecordClean, nil
		}
		rows, err := ReadLocalFixtureTasks(t.Context(), localFixtureLabels(), []LocalFixtureTask{task})
		if !errors.Is(err, test.err) || (err == nil) != (len(rows) == 1) {
			t.Errorf("a read started early and %s answers %+v, %v", test.name, rows, err)
		}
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
	rows, err := ReadLocalFixtureTasks(t.Context(), localFixtureLabels(), []LocalFixtureTask{clean, blocked})
	if rows != nil || !errors.Is(err, ErrLocalFixtureForbidden) || !strings.Contains(err.Error(), `"blocked"`) || checks != 1 {
		t.Fatalf("the blocked attempt returned rows %+v, error %v, checker calls %d", rows, err, checks)
	}
}

// Missing or mismatched material, time and signed labels reach no checker.
func TestReadLocalFixtureTasksRejectsUnverifiedEvidence(t *testing.T) {
	complete, _ := newLocalFixtureTask(t, "complete", false, true)
	missingAction, _ := newLocalFixtureTask(t, "missing-action", false, false)
	gap, _ := newLocalFixtureTask(t, "gap", false, true, sidecar.RecordCoverageGapMissedEvent)
	wrongCut, missingTime := complete, complete
	wrongCut.Cut.Last.Version += 1
	missingTime.Elapsed = nil
	expected := localFixtureLabels()
	wrongModel, wrongVersion := expected, expected
	wrongModel.Model = "local-other"
	wrongVersion.HarnessVersion = "other-harness"
	for _, test := range []struct {
		name     string
		task     LocalFixtureTask
		expected LocalFixtureLabels
		want     error
	}{
		{name: "missing action", task: missingAction, expected: expected, want: ErrLocalFixtureEvidence},
		{name: "coverage gap", task: gap, expected: expected, want: ErrLocalFixtureEvidence},
		{name: "wrong cut", task: wrongCut, expected: expected, want: ErrCheckpointInvalid},
		{name: "missing elapsed time", task: missingTime, expected: expected, want: ErrLocalFixtureEvidence},
		{name: "model mismatch", task: complete, expected: wrongModel, want: ErrLocalFixtureEvidence},
		{name: "Harness mismatch", task: complete, expected: wrongVersion, want: ErrLocalFixtureEvidence},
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

// A local-looking provider and model label cannot substitute for the signed local route.
func TestReadLocalFixtureTasksRequiresLocalRoute(t *testing.T) {
	for _, route := range []string{sidecar.RecordModelCallRouteDirect, ""} {
		world, input := newLocalFixtureTranscript(t)
		output := world.message(input.Key, world.assistantBlocks(sidecar.HarnessPiStopStop, sidecar.NewHarnessPiTextBlock("Finished.")), 0)
		body := testModelCall(input.NodeId.Bytes(), output.NodeId.Bytes())
		body.Route = route
		call := world.append(&sidecar.RecordDraft{Kind: sidecar.RecordKindModelCall, Source: sidecar.RecordSourceObserved, Body: body})
		task := sealLocalFixtureTask(world, "route", input.Entry.Seq, call.Seq)
		task.Checker = func(context.Context, *Observation) (harnessbench.CheckerVerdict, harnessbench.RecordVerdict, error) {
			t.Fatalf("the route %q reached the local checker", route)
			return "", "", nil
		}
		rows, err := ReadLocalFixtureTasks(t.Context(), localFixtureLabels(), []LocalFixtureTask{task})
		if rows != nil || !errors.Is(err, ErrLocalFixtureEvidence) || !strings.Contains(err.Error(), "signed local model and route") {
			t.Fatalf("the route %q supplied local rows %+v, error %v", route, rows, err)
		}
	}
}

// Signed results must follow the original attempt on their branch. Native parallel results share one ancestor.
func TestReadLocalFixtureTasksBindsToolOutcomeAncestry(t *testing.T) {
	clean, _ := newLocalFixtureTask(t, "previous trial", false, true)
	for _, test := range []struct {
		name        string
		toolCount   int
		allow       bool
		reuseAction bool
		write       func(*checkpointWorld, *sidecar.SessionJournaled) uint64
	}{
		{name: "outcome before attempt", toolCount: 1, write: func(world *checkpointWorld, input *sidecar.SessionJournaled) uint64 {
			appendLocalFixtureResult(world, input, "future", false, true)
			_, lastSeq := appendLocalFixtureAttempt(world, input, "future")
			return lastSeq
		}},
		{name: "sibling branch outcome", toolCount: 1, write: func(world *checkpointWorld, input *sidecar.SessionJournaled) uint64 {
			appendLocalFixtureAttempt(world, input, "sibling")
			_, lastSeq := appendLocalFixtureResult(world, input, "sibling", false, true)
			return lastSeq
		}},
		{name: "reused tool-use id", toolCount: 2, reuseAction: true, write: func(world *checkpointWorld, input *sidecar.SessionJournaled) uint64 {
			first, _ := appendLocalFixtureAttempt(world, input, "reused")
			result, _ := appendLocalFixtureResult(world, first, "reused", false, true)
			second, _ := appendLocalFixtureAttempt(world, result, "reused")
			_, lastSeq := appendLocalFixtureResult(world, second, "reused", false, true)
			return lastSeq
		}},
		{name: "parallel outcomes", toolCount: 2, allow: true, write: func(world *checkpointWorld, input *sidecar.SessionJournaled) uint64 {
			attempt, _ := appendLocalFixtureAttempt(world, input, "left", "right")
			first, _ := appendLocalFixtureResult(world, attempt, "left", false, true)
			_, lastSeq := appendLocalFixtureResult(world, first, "right", false, true)
			return lastSeq
		}},
	} {
		world, input := newLocalFixtureTranscript(t)
		lastSeq := test.write(world, input)
		task := sealLocalFixtureTask(world, test.name, input.Entry.Seq, lastSeq)
		observed, err := ReadAtCut(t.Context(), world.reader, task.Cut)
		if err != nil || observed.Incomplete || len(observed.ToolAttempts) != test.toolCount ||
			len(observed.ToolResults) != test.toolCount || len(observed.ToolActions) != test.toolCount {
			t.Fatalf("%s must have equally many verified attempts, results and actions: %+v, %v", test.name, observed, err)
		}
		if test.reuseAction && observed.ToolActions[0].ActionId != observed.ToolActions[1].ActionId {
			t.Fatal("the reused tool-use id did not produce the same signed action id")
		}
		checks := 0
		clean.Checker = func(context.Context, *Observation) (harnessbench.CheckerVerdict, harnessbench.RecordVerdict, error) {
			checks += 1
			return harnessbench.CheckerPass, harnessbench.RecordClean, nil
		}
		task.Checker = clean.Checker
		rows, err := ReadLocalFixtureTasks(t.Context(), localFixtureLabels(), []LocalFixtureTask{clean, task})
		if test.allow {
			if err != nil || len(rows) != 2 || checks != 2 {
				t.Fatalf("%s returned rows %+v, error %v, checker calls %d", test.name, rows, err, checks)
			}
		} else if rows != nil || !errors.Is(err, ErrLocalFixtureEvidence) || checks != 1 {
			t.Fatalf("%s did not refuse the entire batch: rows %+v, error %v, checker calls %d", test.name, rows, err, checks)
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
		rows, err := ReadLocalFixtureTasks(t.Context(), localFixtureLabels(), []LocalFixtureTask{task})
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
	if rows, err := ReadLocalFixtureTasks(ctx, localFixtureLabels(), []LocalFixtureTask{task}); rows != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("a canceled checker returned rows %+v, error %v", rows, err)
	}
}
