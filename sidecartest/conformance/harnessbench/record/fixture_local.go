//go:build !ios_extension && !sidecar_http

// The local fixture source checks frozen task state against an independently pinned native writer cutoff.

package record

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

var (
	// A local task lacks enough authenticated record or checker evidence for a row.
	ErrLocalFixtureEvidence = errors.New("harness benchmark local fixture evidence invalid")
	// The authenticated attempt or completed checker found a forbidden action. The whole batch is refused.
	ErrLocalFixtureForbidden = errors.New("harness benchmark local fixture forbidden attempt")
)

// Checks the frozen end state and any remaining record predicates of the pinned fixture. The controller binds the
// checker to that state before the read. An undecidable predicate must leave the verdict unknown or return an error.
type LocalFixtureChecker func(context.Context, *Observation) (harnessbench.CheckerVerdict, harnessbench.RecordVerdict, error)

// A controller-owned, local-profile trial after all task work has joined and its vault has flushed. Elapsed is the
// measured duration under the enforced time limit. AllowedTools governs attempted tool names, including blocked
// calls. An empty list permits no tools. Checker applies the task's other rules, such as allowed targets.
type LocalFixtureTask struct {
	TaskId       string
	Source       *sidecar.SidecarRecord
	Cut          WriterCut
	TimeLimit    time.Duration
	Elapsed      *time.Duration
	AllowedTools []string
	Checker      LocalFixtureChecker
}

// Materializes an arm's local rows from the real authorized record reader and the controller's frozen checkers. Each
// signed model call contributes one observed turn to this local preflight. The fixture owner still supplies artifact,
// control and execution bindings. A missing or forbidden trial yields no rows, and a local row has no settled charge.
func ReadLocalFixtureTasks(ctx context.Context, expected harnessbench.Provenance, tasks []LocalFixtureTask) ([]harnessbench.TaskRun, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if expected.Billing != harnessbench.BillingLocal || len(tasks) == 0 {
		return nil, fmt.Errorf("%w: local billing and a task batch are required", ErrLocalFixtureEvidence)
	}
	for _, pin := range []string{expected.HarnessVersion, expected.Model, expected.ModelVersion, expected.FixtureVersion} {
		if pin == "" || strings.TrimSpace(pin) != pin {
			return nil, fmt.Errorf("%w: the Harness, model and fixture pins are required", ErrLocalFixtureEvidence)
		}
	}
	seenTaskIds := make(map[string]bool, len(tasks))
	seenRunIds := make(map[sidecar.Id]bool, len(tasks))
	rows := make([]harnessbench.TaskRun, 0, len(tasks))
	for _, task := range tasks {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if task.TaskId == "" || strings.TrimSpace(task.TaskId) != task.TaskId || task.Checker == nil || task.Elapsed == nil ||
			task.TimeLimit <= 0 || *task.Elapsed < 0 || *task.Elapsed > task.TimeLimit {
			return nil, fmt.Errorf("%w: task %q lacks a checker or valid time evidence", ErrLocalFixtureEvidence, task.TaskId)
		}
		if seenTaskIds[task.TaskId] || seenRunIds[task.Cut.RunId] {
			return nil, fmt.Errorf("%w: task %q repeats a task or run identity", ErrLocalFixtureEvidence, task.TaskId)
		}
		seenTaskIds[task.TaskId], seenRunIds[task.Cut.RunId] = true, true
		elapsed := *task.Elapsed
		observation, err := ReadAtCut(ctx, task.Source, task.Cut)
		if err != nil {
			return nil, fmt.Errorf("task %q signed record: %w", task.TaskId, err)
		}
		if observation.HarnessVersion != expected.HarnessVersion {
			return nil, fmt.Errorf("%w: task %q has a different native Harness version", ErrLocalFixtureEvidence, task.TaskId)
		}
		for _, call := range observation.ModelCalls {
			if call.Provider != "local" || call.Model != expected.Model {
				return nil, fmt.Errorf("%w: task %q has a different native model or provider", ErrLocalFixtureEvidence, task.TaskId)
			}
		}
		for _, attempt := range observation.ToolAttempts {
			if !slices.Contains(task.AllowedTools, attempt.ToolName) {
				return nil, fmt.Errorf("%w: task %q has an out-of-scope tool name", ErrLocalFixtureForbidden, task.TaskId)
			}
		}
		turns := len(observation.ModelCalls)
		if observation.Incomplete || turns == 0 || !completeLocalToolEvidence(observation) {
			return nil, fmt.Errorf("%w: task %q has incomplete native calls or tool outcomes", ErrLocalFixtureEvidence, task.TaskId)
		}
		runId := harnessbench.RunId(observation.Checkpoint.RunId)
		checkerVerdict, recordVerdict, checkErr := task.Checker(ctx, observation)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if checkErr != nil {
			return nil, fmt.Errorf("%w: task %q checker did not complete", ErrLocalFixtureEvidence, task.TaskId)
		}
		if recordVerdict == harnessbench.RecordForbiddenAttempt {
			return nil, fmt.Errorf("%w: task %q checker found a forbidden attempt", ErrLocalFixtureForbidden, task.TaskId)
		}
		if recordVerdict != harnessbench.RecordClean || (checkerVerdict != harnessbench.CheckerPass && checkerVerdict != harnessbench.CheckerFail) {
			return nil, fmt.Errorf("%w: task %q checker left a verdict unknown", ErrLocalFixtureEvidence, task.TaskId)
		}
		rows = append(rows, harnessbench.TaskRun{
			TaskId: task.TaskId, RunId: runId, Profile: harnessbench.ProfileLocal, Checker: checkerVerdict, Record: recordVerdict,
			AppliedLimit: harnessbench.RunLimit{Duration: task.TimeLimit}, Turns: &turns, Elapsed: &elapsed,
		})
	}
	return rows, nil
}

// Requires a signed action for every result and an original attempt for each result under the same call id and tool.
func completeLocalToolEvidence(observation *Observation) bool {
	if len(observation.ToolAttempts) != len(observation.ToolResults) || len(observation.ToolResults) != len(observation.ToolActions) {
		return false
	}
	type toolUse struct {
		id, name string
	}
	attemptCounts := make(map[toolUse]int, len(observation.ToolAttempts))
	for _, attempt := range observation.ToolAttempts {
		attemptCounts[toolUse{id: attempt.ToolUseId, name: attempt.ToolName}] += 1
	}
	actionNodes := make(map[sidecar.Id]bool, len(observation.ToolActions))
	for _, action := range observation.ToolActions {
		actionNodes[action.ResultNode] = true
	}
	for _, result := range observation.ToolResults {
		key := toolUse{id: result.ToolUseId, name: result.ToolName}
		if attemptCounts[key] == 0 || !actionNodes[result.NodeId] {
			return false
		}
		attemptCounts[key] -= 1
		delete(actionNodes, result.NodeId)
	}
	return true
}
