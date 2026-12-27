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

// The controller's expected labels for the signed native Harness coverage and local model calls.
type LocalFixtureLabels struct {
	HarnessVersion string
	Model          string
}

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
	// The Harness's own events of the run, with the text of each skill it could open. Nil reports no openings.
	Transcript *sidecar.SkillTranscript
}

// Materializes an arm's local preflight rows from the authorized reader and the controller's frozen checkers. The
// Turns field counts signed local model calls. Release, artifact and control authentication belong to the private
// fixture runner. A missing or forbidden trial yields no rows, and a local row has no settled charge.
func ReadLocalFixtureTasks(ctx context.Context, expected LocalFixtureLabels, tasks []LocalFixtureTask) ([]harnessbench.TaskRun, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(tasks) == 0 {
		return nil, fmt.Errorf("%w: a local task batch is required", ErrLocalFixtureEvidence)
	}
	for _, label := range []string{expected.HarnessVersion, expected.Model} {
		if label == "" || strings.TrimSpace(label) != label {
			return nil, fmt.Errorf("%w: the expected Harness and model labels are required", ErrLocalFixtureEvidence)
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
			if call.Provider != "local" || call.Model != expected.Model || call.Route != sidecar.RecordModelCallRouteLocal {
				return nil, fmt.Errorf("%w: task %q lacks the expected signed local model and route", ErrLocalFixtureEvidence, task.TaskId)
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
		var skills map[string]sidecar.SkillOpening
		if task.Transcript != nil {
			skills = map[string]sidecar.SkillOpening{}
			for name := range task.Transcript.SkillTexts {
				skills[name] = task.Transcript.Opening(name)
			}
		}
		rows = append(rows, harnessbench.TaskRun{
			TaskId: task.TaskId, RunId: runId, Profile: harnessbench.ProfileLocal, Checker: checkerVerdict, Record: recordVerdict,
			AppliedLimit: harnessbench.RunLimit{Duration: task.TimeLimit}, Turns: &turns, Elapsed: &elapsed, Skills: skills,
		})
	}
	return rows, nil
}

// Requires a signed action for each result of a distinct original attempt on its authenticated parent path.
func completeLocalToolEvidence(observation *Observation) bool {
	nodes := make(map[sidecar.Id]Node, len(observation.Nodes))
	for _, node := range observation.Nodes {
		nodes[node.NodeId] = node
	}
	attempts := make(map[string]ToolAttempt, len(observation.ToolAttempts))
	for _, attempt := range observation.ToolAttempts {
		// a read that ran before its response ended is the same call as the one its response then names beside it
		if early, reused := attempts[attempt.ToolUseId]; reused && (!early.Early || attempt.Early || early.ToolName != attempt.ToolName ||
			nodes[early.NodeId].ParentNodeId != nodes[attempt.NodeId].ParentNodeId) {
			return false
		}
		attempts[attempt.ToolUseId] = attempt
	}
	if len(attempts) != len(observation.ToolResults) || len(observation.ToolResults) != len(observation.ToolActions) {
		return false
	}
	actionNodes := make(map[sidecar.Id]bool, len(observation.ToolActions))
	for _, action := range observation.ToolActions {
		actionNodes[action.ResultNode] = true
	}
	for _, result := range observation.ToolResults {
		attempt, ok := attempts[result.ToolUseId]
		if !ok || attempt.ToolName != result.ToolName || !actionNodes[result.NodeId] ||
			!localAttemptPrecedesResult(nodes, attempt.NodeId, result.NodeId) {
			return false
		}
		delete(attempts, result.ToolUseId)
		delete(actionNodes, result.NodeId)
	}
	return true
}

// Walks the verified earlier parents, which can include other results of the same parallel call batch.
func localAttemptPrecedesResult(nodes map[sidecar.Id]Node, attemptNodeId, resultNodeId sidecar.Id) bool {
	attemptSeq := nodes[attemptNodeId].Entry.Seq
	resultNode := nodes[resultNodeId]
	if attemptSeq == 0 || resultNode.Entry.Seq <= attemptSeq {
		return false
	}
	ancestor := nodes[resultNode.ParentNodeId]
	for attemptSeq < ancestor.Entry.Seq {
		ancestor = nodes[ancestor.ParentNodeId]
	}
	return ancestor.NodeId == attemptNodeId
}
