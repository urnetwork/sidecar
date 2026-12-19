//go:build !ios_extension && !sidecar_http && !js

// Sidecar's Harness as a subagent of a connected harness, on this device (DESIGN-MCP.md §51.11; CO-160; D-AG-24,
// R-AG-18; AGENT-28, AGENT-30): a connected harness hands a task to this daemon's Harness through its local `ur mcp`,
// harness_run with harness "ur" (mcp/tools_harness_run.go), as it would to a subagent of its own. Harness.StartSubagent
// starts it and answers a HarnessSubagent, which harness_run_wait, harness_run_steer and harness_run_stop drive:
//
//	start     a new agent of the Harness's own profile on the model named, its run tainted from its start
//	          (RunTaintMcpSubagent), whatever the asker's own taint, so its outward actions ask under §7.8, §16.3 and
//	          §27; its run file names the asking session (RunFile.Asker): the session's agent, its harness and its run
//	budget    the run's calls are charged to the asking session's agent (HarnessAgentSpec.BillingAgentId): its budget
//	          gates them and its balance lines carry them (§16.4), and they stop when it is spent
//	task      the task is its first prompt, from an origin that is not trusted, so it reaches the model between the
//	          untrusted-data markers naming the connected harness that sent it
//	wait      progress (the tools it started, by name, never their output), an outward step waiting for a decision and
//	          where it waits, and once the run settles its final answer and stop reason; the asker reads all of it as
//	          untrusted (§15.2)
//	steer     a steer or a follow-up, from the same untrusted origin
//	stop      ends the turn and the agent: nothing it had not done happens
//
// Nothing here is a model call: a subagent runs a whole task in the Harness's own loop (§15.2: "never a model call").
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Why a subagent's run is tainted from its start: its task came over MCP, whose every request counts as a tainted
// run's (§15.2; entry 29 item 6).
const RunTaintMcpSubagent RunTaintReason = "mcp_subagent"

// The session that asked a subagent's run (§51.11's record): what its run file names.
type RunAsker struct {
	// The asking session's agent, by label, and its durable id in this network where the session has one.
	Agent   string `json:"agent,omitempty"`
	AgentId *Id    `json:"agent_id,omitempty"`
	// The asking session's harness, as its hello names it: claude, codex, grok.
	Harness string `json:"harness,omitempty"`
	// The asking session's run.
	RunId *Id `json:"run_id,omitempty"`
	// How deep the run is in subagents: 1 for a connected harness's own call (Harness.SubagentDepthMax).
	Depth int `json:"depth"`
}

// A deep copy.
func (self *RunAsker) clone() *RunAsker {
	cloned := *self
	if self.AgentId != nil {
		agentId := *self.AgentId
		cloned.AgentId = &agentId
	}
	if self.RunId != nil {
		runId := *self.RunId
		cloned.RunId = &runId
	}
	return &cloned
}

// What a subagent's start names: who asked, the model, the task.
type HarnessSubagentStart struct {
	Asker *RunAsker
	Model string
	Task  string
}

// A subagent's states, as harness_run_wait answers them.
const (
	// The run works on its task.
	HarnessSubagentWorking = "working"
	// An outward step waits for a decision.
	HarnessSubagentWaiting = "waiting"
	// The run settled: its result is final.
	HarnessSubagentDone = "done"
	// harness_run_stop ended it.
	HarnessSubagentStopped = "stopped"
)

// Where a subagent's outward step waits (§51.11's "its progress says where a prompt waits"): the person's
// approval-capable devices, or in an agent-only network the asking session, which answers it with approval_answer
// (§51.6).
const (
	HarnessSubagentPromptAtDevices = "devices"
	HarnessSubagentPromptAtSession = "session"
)

// An outward step of a subagent's run that waits for a decision.
type HarnessSubagentPrompt struct {
	ApprovalId string `json:"approval_id"`
	// record.proto's name for the action's kind
	Kind string `json:"kind"`
	// the action's canonical text, as an approver's device renders it
	Text string `json:"text"`
	At   string `json:"at"`
}

// What a wait reads of a subagent's run.
type HarnessSubagentProgress struct {
	State string `json:"state"`
	// The tools the run started since the last wait, by name, never their arguments or output.
	Tools []string `json:"tools,omitempty"`
	// The outward step that waits now, nil for none.
	Prompt *HarnessSubagentPrompt `json:"prompt,omitempty"`
	// Once done or stopped: the run's last answer, and why it ended.
	Result     string `json:"result,omitempty"`
	StopReason string `json:"stop_reason,omitempty"`
}

// A subagent asked with no task or model, or no asker.
var ErrHarnessSubagentInvalid = errors.New("a subagent's run names its asker, a model and a task")

// The sender the untrusted-data markers name for a subagent's task and steers, which the run's journal keeps with them:
// the connected harness and its session's agent.
func harnessSubagentSender(asker *RunAsker) string {
	sender := "a connected harness"
	if asker.Harness != "" {
		sender = "the connected harness " + asker.Harness
	}
	if asker.Agent != "" {
		sender += ", agent " + asker.Agent
	}
	return sender
}

// One subagent's run on this device, as its asker drives it.
type HarnessSubagent struct {
	agent  HarnessAgent
	asker  *RunAsker
	origin *HarnessOrigin

	stateLock sync.Mutex
	// closed and remade on every change, so a wait wakes on each
	changed     chan struct{}
	tools       []string
	prompt      *HarnessSubagentPrompt
	result      string
	stop        string
	settled     bool
	stopped     bool
	unsubscribe func()
}

// Starts a subagent's run on this Harness, as the file header says: answered once its task is its run's first prompt,
// or refused before anything starts with the Harness's own reason (an unusable model, a closed Harness). The asker's
// agent id, where it has one, is the agent the run's calls are charged to.
func (self *Harness) StartSubagent(ctx context.Context, start *HarnessSubagentStart) (*HarnessSubagent, error) {
	if start == nil || start.Asker == nil || start.Model == "" || start.Task == "" {
		return nil, ErrHarnessSubagentInvalid
	}
	asker := start.Asker.clone()
	// the Harness's own profile: local on a device, enclave in the MCP enclave's Harness
	spec := &HarnessAgentSpec{Model: start.Model, Asker: asker, BillingAgentId: asker.AgentId}
	agent, err := self.NewAgent(ctx, spec)
	if err != nil {
		return nil, err
	}
	subagent := &HarnessSubagent{
		agent:   agent,
		asker:   asker,
		origin:  HarnessUnknownOrigin(harnessSubagentSender(asker)),
		changed: make(chan struct{}),
	}
	subagent.unsubscribe = agent.Subscribe(subagent.observe)
	if err := agent.PromptAs(ctx, subagent.origin, start.Task, nil); err != nil {
		subagent.unsubscribe()
		agent.Close()
		return nil, err
	}
	return subagent, nil
}

// The subagent's run's id, which harness_run answers.
func (self *HarnessSubagent) RunId() Id {
	return self.agent.Run().Id()
}

// The session that asked.
func (self *HarnessSubagent) Asker() *RunAsker {
	return self.asker.clone()
}

// Takes one of the run's events into what a wait reads.
func (self *HarnessSubagent) observe(event *HarnessEvent) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch event.Type {
	case HarnessEventToolExecutionStart:
		toolName := ""
		if event.Decode("toolName", &toolName) && toolName != "" {
			self.tools = append(self.tools, toolName)
		}
	case HarnessEventApprovalPending:
		prompt := &HarnessSubagentPrompt{At: HarnessSubagentPromptAtDevices}
		event.Decode("approvalId", &prompt.ApprovalId)
		event.Decode("kind", &prompt.Kind)
		event.Decode("text", &prompt.Text)
		self.prompt = prompt
	case HarnessEventApprovalResolved:
		approvalId := ""
		if event.Decode("approvalId", &approvalId) && self.prompt != nil && self.prompt.ApprovalId == approvalId {
			self.prompt = nil
		}
	case HarnessEventMessageEnd:
		message := &HarnessPiMessage{}
		if event.Decode("message", message) && message.Role() == HarnessPiRoleAssistant {
			if text := message.Text(); text != "" {
				self.result = text
			}
		}
	case HarnessEventAgentSettled:
		self.settled = true
		self.prompt = nil
		stopReason := ""
		if event.Decode("stopReason", &stopReason) {
			self.stop = stopReason
		}
	default:
		return
	}
	close(self.changed)
	self.changed = make(chan struct{})
}

// The run's progress now, the tools taken from it so the next read names only newer ones.
func (self *HarnessSubagent) progressWithLock() *HarnessSubagentProgress {
	progress := &HarnessSubagentProgress{State: HarnessSubagentWorking, Tools: self.tools}
	self.tools = nil
	switch {
	case self.stopped:
		progress.State = HarnessSubagentStopped
		progress.Result, progress.StopReason = self.result, HarnessStopAborted
	case self.settled:
		progress.State = HarnessSubagentDone
		progress.Result, progress.StopReason = self.result, self.stop
	case self.prompt != nil:
		progress.State = HarnessSubagentWaiting
		prompt := *self.prompt
		progress.Prompt = &prompt
	}
	return progress
}

// Waits up to timeout for something past what the last wait read, then answers the progress: at once where the run
// has news or has ended, else at the timeout with whatever it has; ctx's error where ctx ended first.
func (self *HarnessSubagent) Wait(ctx context.Context, timeout time.Duration) (*HarnessSubagentProgress, error) {
	self.stateLock.Lock()
	if 0 < len(self.tools) || self.settled || self.stopped || timeout <= 0 {
		defer self.stateLock.Unlock()
		return self.progressWithLock(), nil
	}
	changed := self.changed
	self.stateLock.Unlock()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-changed:
	case <-timer.C:
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.progressWithLock(), nil
}

// Steers the run, or with followUp follows up once it has no more work, from the asker's untrusted origin.
func (self *HarnessSubagent) Steer(ctx context.Context, text string, followUp bool) error {
	if text == "" {
		return fmt.Errorf("%w: a steer names its text", ErrHarnessSubagentInvalid)
	}
	if func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.stopped
	}() {
		return fmt.Errorf("%w: the run was stopped", ErrHarnessSubagentInvalid)
	}
	if followUp {
		return self.agent.FollowUpAs(ctx, self.origin, text)
	}
	return self.agent.SteerAs(ctx, self.origin, text)
}

// Stops the run: the turn ends and the agent closes, so nothing it had not done happens. A second stop does nothing.
func (self *HarnessSubagent) Stop() {
	stop := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.stopped {
			return false
		}
		self.stopped = true
		close(self.changed)
		self.changed = make(chan struct{})
		return true
	}()
	if !stop {
		return
	}
	self.agent.Abort()
	self.unsubscribe()
	self.agent.Close()
}

// The model check a subagent's start makes before anything starts (§51.11: a model the network can't use is refused
// before the run starts, naming why): the router's Check under the asking session's run, whose marks the subagent's
// run answers to (a limited_use run's plan models among them), charged to the asker's agent. A refusing rule or an
// unacknowledged none model's disclosure is a *HarnessLaunchError, model_refused or disclosure_required; anything else
// the run's own calls meet again, so it does not refuse the start.
func (self *Harness) SubagentModelCheck(ctx context.Context, asker *RunAsker, model string) error {
	if asker == nil || model == "" {
		return ErrHarnessSubagentInvalid
	}
	request := &InferRequest{Model: model}
	if asker.RunId != nil {
		runId := *asker.RunId
		request.RunId = &runId
	}
	if asker.AgentId != nil {
		agentId := *asker.AgentId
		request.AgentId = &agentId
		request.billingAgentId = &agentId
	}
	err := self.router.Check(ctx, request)
	inferError := &InferError{}
	if err == nil || !errors.As(err, &inferError) {
		return nil
	}
	switch inferError.Code {
	case InferErrorModelRefused, InferErrorServiceModel, InferErrorTeeUnverified:
		return &HarnessLaunchError{Code: HarnessLaunchModelRefused, Message: inferError.Message, Model: model, Err: err}
	case InferErrorDisclosureRequired:
		return &HarnessLaunchError{Code: HarnessLaunchDisclosureRequired, Model: model, DisclosureId: inferError.DisclosureId,
			DisclosureVersion: inferError.DisclosureVersion, Err: err,
			Message: "the model's disclosure is not acknowledged: pick another model, or ask the person to acknowledge it"}
	}
	return nil
}

// Harness.SubagentDepthMax: how deep a connected harness's subagents nest (§51.11), the default where the setting is
// not positive.
func (self *Harness) SubagentDepthMax() int {
	if self.settings == nil || self.settings.SubagentDepthMax <= 0 {
		return DefaultHarnessSubagentDepthMax
	}
	return self.settings.SubagentDepthMax
}

// Harness.SubagentDepthMax's default.
const DefaultHarnessSubagentDepthMax = 2

// Whether harness_models may answer in a session on this sidecar (§15.2: only on one of the person's own untagged
// devices): this sidecar is a member's consented, untagged device under its verified config, as compute_spend asks
// (compute_tools.go). An enclave's MCP serves it through its own wiring.
func (self *Sidecar) HarnessModelsDevice() error {
	_, err := self.captureComputeSpendPermission()
	return err
}
