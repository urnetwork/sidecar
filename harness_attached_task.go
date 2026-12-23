//go:build !ios_extension && !sidecar_http && !js

// The task tools of §7.12 as values, for the surface that serves one set of run tools over both a connected harness's
// session and sidecar's own Harness (DESIGN-MCP.md §51.11: "a harness that drives one drives the other";
// mcp/tools_harness_run.go). The operations are AttachedTask's, with its checks, its gate and its owner check: only
// what a caller reads differs, a value here and one fenced text there.
//
// Every string of an answer but its State and its run's id comes from a session, a harness or a model. The caller's
// run is tainted before an answer that holds one is returned (AgentsToolCaller.Taint), and the caller fences what it
// shows.

package sidecar

import (
	"context"
	"encoding/json"
	"time"
)

// A connected harness's run's states past a subagent's own (harness_subagent.go), as harness_run_wait answers them.
const (
	// The run waits for its session: nothing of it has started.
	AttachedTaskQueued = "queued"
	// The session's daemon refused the run, or could not go on with it: its Reason says why.
	AttachedTaskFailed = "failed"
)

// Where a connected harness's permission prompt waits: relayed to the person's own devices
// (HarnessSubagentPromptAtDevices), or at the harness's own terminal alone. No caller of the run tools answers either.
const AttachedTaskPromptAtHarness = "harness"

// What a request did: the run it started, or the sessions it matched where it matched several, nothing sent.
type AttachedTaskStarted struct {
	Run     string
	Matches []*AttachedModelChoice
}

// A run's progress, in the words a subagent's progress uses, with what only a session's run has.
type AttachedTaskProgress struct {
	*HarnessSubagentProgress
	// The run's place in its session's queue, from 1; 0 once it left the queue.
	Position int
	// Why a run waits, started in a session of its own, failed or was cut short,
	// as its session's daemon says it.
	Reason string
}

// harness_models: the models the caller's person's open sessions offer, one choice for each effort.
func (self *AgentsTools) AttachedModels(ctx context.Context, caller *AgentsToolCaller, input *AttachedModelsInput) ([]*AttachedModelChoice, error) {
	vault, err := self.taskVault(caller, "harness_models")
	if err != nil {
		return nil, err
	}
	choices, err := self.taskModels(ctx, vault, input)
	if err != nil || len(choices) == 0 {
		return nil, err
	}
	if err := caller.taintFirst(ctx); err != nil {
		return nil, err
	}
	return choices, nil
}

// harness_run: the task sent to the one session it names. *ApprovalPendingError while its kind 24 waits: the same
// request made again once it is allowed answers the run.
func (self *AgentsTools) AttachedStart(ctx context.Context, caller *AgentsToolCaller, input *AttachedTaskInput) (*AttachedTaskStarted, error) {
	sent, matches, err := self.taskValue(ctx, caller, "harness_run", input)
	if err != nil {
		return nil, err
	}
	if len(matches) == 0 {
		return &AttachedTaskStarted{Run: attachedSentRun(sent)}, nil
	}
	if err := caller.taintFirst(ctx); err != nil {
		return nil, err
	}
	return &AttachedTaskStarted{Matches: matches}, nil
}

// harness_run_wait: the progress of a run the caller's agent sent, waiting up to timeout, at most
// AttachedSettings.WatchTimeout, for it to end or to ask for a permission.
func (self *AgentsTools) AttachedProgress(ctx context.Context, caller *AgentsToolCaller, run string, timeout time.Duration) (*AttachedTaskProgress, error) {
	vault, err := self.taskVault(caller, "harness_run_wait")
	if err != nil {
		return nil, err
	}
	from, err := self.taskAsker(ctx, vault.agents, caller)
	if err != nil {
		return nil, err
	}
	card, err := self.taskProgress(ctx, vault, from, run, min(max(timeout, 0), vault.agents.settings.Attached.WatchTimeout))
	if err != nil {
		return nil, err
	}
	if err := caller.taintFirst(ctx); err != nil {
		return nil, err
	}
	return card.progress(), nil
}

// harness_run_steer: a steer, or a follow-up for the session's next turn. *ApprovalPendingError as AttachedStart's.
func (self *AgentsTools) AttachedSteer(ctx context.Context, caller *AgentsToolCaller, input *AttachedTaskSteer) error {
	_, _, err := self.taskValue(ctx, caller, "harness_run_steer", input)
	return err
}

// harness_run_stop: a run withdrawn while it waits, or its session asked to stop it.
func (self *AgentsTools) AttachedStop(ctx context.Context, caller *AgentsToolCaller, run string) error {
	_, _, err := self.taskValue(ctx, caller, "harness_run_stop", &AttachedTaskStop{Run: run})
	return err
}

// One write of the task tools, its input held to the same strict shape as the native tool's.
func (self *AgentsTools) taskValue(ctx context.Context, caller *AgentsToolCaller, name string, input any) (*AgentSendResult, []*AttachedModelChoice, error) {
	if _, err := self.taskVault(caller, name); err != nil {
		return nil, nil, err
	}
	data, err := json.Marshal(input)
	if err != nil {
		return nil, nil, errAttachedInput
	}
	return self.taskWrite(ctx, caller, name, data)
}

// Taints the caller's run before untrusted text is returned to it; a caller that can't refuses the read.
func (self *AgentsToolCaller) taintFirst(ctx context.Context) error {
	if self.Taint == nil || self.Taint(ctx) != nil {
		return ErrAgentsTaintFirst
	}
	return nil
}

// The card as its asker follows it. The prompt's id and text stay with the person who answers it.
func (self *attachedCard) progress() *AttachedTaskProgress {
	progress := &AttachedTaskProgress{HarnessSubagentProgress: &HarnessSubagentProgress{State: HarnessSubagentWorking}, Reason: self.Reason}
	if self.Tool != "" {
		progress.Tools = []string{self.Tool}
	}
	switch self.State {
	case "queued":
		progress.State, progress.Position = AttachedTaskQueued, self.Position
	case "started":
		// the card's reason is the path the run started by, which tells its asker
		// nothing, or why it has a session of its own
		progress.Message = self.LastWords
		if !self.NewSession {
			progress.Reason = ""
		}
	case "waiting":
		progress.State, progress.Message, progress.Reason = HarnessSubagentWaiting, self.LastWords, ""
		progress.Prompt = &HarnessSubagentPrompt{At: AttachedTaskPromptAtHarness}
		if self.relayed {
			progress.Prompt.At = HarnessSubagentPromptAtDevices
		}
	case "finished":
		progress.State, progress.Result, progress.StopReason = HarnessSubagentDone, self.Result, self.Stopped
	case "stopped":
		progress.State, progress.Result, progress.StopReason = HarnessSubagentStopped, self.Result, self.Stopped
	default:
		progress.State = AttachedTaskFailed
	}
	return progress
}
