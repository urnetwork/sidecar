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
//	marks     the run starts with the asking run's marks and takes them again with each steer, as a child does its
//	          parent's (§7.8, §25.10); a wait names the run's own, which its asker takes before it reads the rest
//	wait      progress (the tools it started, by name, never their output, and its last words), an outward step waiting
//	          for a decision and where it waits, and once the run ends its final answer and stop reason; the asker reads
//	          all of it as untrusted (§15.2)
//	steer     a steer or a follow-up, from the same untrusted origin
//	stop      ends the turn, the agent and the agents it launched: nothing they had not done happens
//	end       the run ends when none of its work is left (harness_agent_rest.go): a turn that ended while a call waits for
//	          the person's approval, a job runs or a child works is not its end, since each of those wakes it. Its agent
//	          then closes, as a program run's does, so it keeps no workspace and no daemon open
//
// Nothing here is a model call: a subagent runs a whole task in the Harness's own loop (§15.2: "never a model call").
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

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
	// "" for a prompt of a connected harness's own, which no approval of sidecar's answers
	ApprovalId string `json:"approval_id,omitempty"`
	// record.proto's name for the action's kind
	Kind string `json:"kind,omitempty"`
	// the action's canonical text, as an approver's device renders it
	Text string `json:"text,omitempty"`
	At   string `json:"at"`
}

// What a wait reads of a subagent's run.
type HarnessSubagentProgress struct {
	State string `json:"state"`
	// The tools the run started since the last wait, by name, never their arguments or output.
	Tools []string `json:"tools,omitempty"`
	// The outward step that waits now, the oldest where several do, nil for none.
	Prompt *HarnessSubagentPrompt `json:"prompt,omitempty"`
	// The run's last words while it works.
	Message string `json:"message,omitempty"`
	// Once done or stopped: the run's last answer, and why it ended.
	Result     string `json:"result,omitempty"`
	StopReason string `json:"stop_reason,omitempty"`
	// Why a run that did not end by itself was cut short, as by a failure, a plan's limit or a disclosure that nobody
	// acknowledged, in the words its person is shown. Empty where its stop reason says it all, as at a turn cap.
	Failure string `json:"failure,omitempty"`
	// What the run read that restricts whoever reads the rest (§25.10), every mark where its marks do not read: its
	// asker's run takes them first, and a caller that cannot carry them is not given the rest.
	Marks HarnessMark `json:"-"`
}

// A subagent asked with no task or model, or no asker.
var ErrHarnessSubagentInvalid = errors.New("a subagent's run names its asker, a model and a task")

// A steer of a run that ended or was stopped, which no turn would read.
var errHarnessSubagentEnded = fmt.Errorf("%w: the run was stopped or has ended", ErrHarnessSubagentInvalid)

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

// A steer of a subagent's run: the asking session's run it comes from, its text, and whether it follows up once the run
// has no more work.
type HarnessSubagentSteer struct {
	RunId    *Id
	Text     string
	FollowUp bool
}

// A prompt of a subagent's run, by the approval or the parked call that waits.
type harnessSubagentPrompt struct {
	id     string
	prompt *HarnessSubagentPrompt
}

// One subagent's run on this device, as its asker drives it.
type HarnessSubagent struct {
	agent  *harnessAgent
	asker  *RunAsker
	origin *HarnessOrigin
	// the Harness's clock, which a wait's timeout reads
	clock Clock

	// held while the run is found at rest and while a steer reaches it, so a run that ended takes no steer
	endLock sync.Mutex

	stateLock sync.Mutex
	// closed and remade on every change, so a wait wakes on each
	changed chan struct{}
	// a change no wait has answered yet
	news  bool
	tools []string
	// the outward steps that wait, the run's own and its children's, oldest first
	prompts []*harnessSubagentPrompt
	words   string
	stop    string
	failure string
	// the seq of the run's last event taken in, and its last one when it came to rest: what a wait says of the end is
	// whole once the first reaches the second
	seenSeq uint64
	restSeq uint64
	resting bool
	ended   bool
	stopped bool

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
	runs := []Id{}
	if asker.RunId != nil {
		runs = append(runs, *asker.RunId)
	}
	if err := self.outsideRefusal(runs...); err != nil {
		return nil, err
	}
	// the Harness's own profile: local on a device, enclave in the MCP enclave's Harness
	spec := &HarnessAgentSpec{Model: start.Model, Asker: asker, BillingAgentId: asker.AgentId}
	agent, err := self.startAgent(ctx, spec, &harnessAgentStart{marks: self.askerMarks(asker.RunId)})
	if err != nil {
		return nil, err
	}
	subagent := &HarnessSubagent{
		agent:   agent,
		asker:   asker,
		origin:  HarnessUnknownOrigin(harnessSubagentSender(asker)),
		clock:   self.clock,
		changed: make(chan struct{}),
	}
	subagent.unsubscribe = agent.Subscribe(subagent.observe)
	agent.followWork(subagent.workEnded)
	if err := agent.PromptAs(ctx, subagent.origin, harnessQuoteOwnLines(start.Task), nil); err != nil {
		subagent.unsubscribe()
		agent.Close()
		return nil, err
	}
	return subagent, nil
}

// The marks of the asking session's run, which its subagent's run takes: every mark where they do not read or no run is
// named, as a launched child's are (§7.8).
func (self *Harness) askerMarks(runId *Id) HarnessMark {
	if runId == nil {
		return harnessMarkAll
	}
	marks, err := self.runs.Marks(*runId)
	if err != nil {
		return harnessMarkAll
	}
	return HarnessMarkOf(marks)
}

// The subagent's run's id, which harness_run answers.
func (self *HarnessSubagent) RunId() Id {
	return self.agent.run.Id()
}

// The session that asked.
func (self *HarnessSubagent) Asker() *RunAsker {
	return self.asker.clone()
}

// Takes one of the run's events, or of an agent's it launched, into what a wait reads. Only an outward step that waits
// is taken from a launched agent: its words and its end are its own, which its parent hears as messages.
func (self *HarnessSubagent) observe(event *HarnessEvent) {
	own := event.Agent == self.agent.id.String()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch event.Type {
	case HarnessEventToolExecutionStart:
		toolName := ""
		if own && event.Decode("toolName", &toolName) && toolName != "" {
			self.tools = append(self.tools, toolName)
			self.changedWithLock()
		}
	case HarnessEventApprovalPending:
		approvalId := ""
		prompt := &HarnessSubagentPrompt{At: HarnessSubagentPromptAtDevices}
		event.Decode("approvalId", &approvalId)
		event.Decode("kind", &prompt.Kind)
		event.Decode("text", &prompt.Text)
		prompt.ApprovalId = approvalId
		self.waitsWithLock(approvalId, prompt)
	case HarnessEventApprovalResolved:
		approvalId := ""
		if event.Decode("approvalId", &approvalId) {
			self.resolvedWithLock(approvalId)
		}
	case HarnessEventCallParked:
		// a call that waits for an approval said so already, and one that waits for anything else has only its own words
		if call := event.ParkedCall(); call != nil && call.ApprovalId == (Id{}) {
			self.waitsWithLock(call.Id.String(), &HarnessSubagentPrompt{Text: call.WaitingOn, At: HarnessSubagentPromptAtDevices})
		}
	case HarnessEventCallResumed:
		if call := event.ParkedCall(); call != nil {
			self.resolvedWithLock(call.Id.String())
			self.resolvedWithLock(call.ApprovalId.String())
		}
	case HarnessEventMessageEnd:
		// an ended run's last answer is its result, which an earlier message still queued at the close never replaces
		message := &HarnessPiMessage{}
		if own && !self.ended && event.Decode("message", message) && message.Role() == HarnessPiRoleAssistant {
			if text := message.Text(); text != "" {
				self.words = text
			}
		}
	}
	if own {
		self.seenSeq = event.Seq
		self.endWithLock(false)
	}
}

// Wakes the waits, or the next one where none waits.
func (self *HarnessSubagent) changedWithLock() {
	self.news = true
	close(self.changed)
	self.changed = make(chan struct{})
}

// Adds an outward step that waits, once by its id.
func (self *HarnessSubagent) waitsWithLock(id string, prompt *HarnessSubagentPrompt) {
	if self.ended || self.stopped || slices.ContainsFunc(self.prompts, func(waiting *harnessSubagentPrompt) bool { return waiting.id == id }) {
		return
	}
	self.prompts = append(self.prompts, &harnessSubagentPrompt{id: id, prompt: prompt})
	self.changedWithLock()
}

// Drops the outward step of id, decided or given up.
func (self *HarnessSubagent) resolvedWithLock(id string) {
	i := slices.IndexFunc(self.prompts, func(waiting *harnessSubagentPrompt) bool { return waiting.id == id })
	if 0 <= i {
		self.prompts = slices.Delete(self.prompts, i, i+1)
		self.changedWithLock()
	}
}

// Some work of the run's ended: the run is over where none is left, once its last event is taken in.
func (self *HarnessSubagent) workEnded() {
	self.endLock.Lock()
	defer self.endLock.Unlock()
	closed := self.agent.isClosed()
	resting := closed || self.agent.treeAtRest()
	restSeq := self.agent.harness.stamper.seqOf(self.agent.id)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.resting, self.restSeq = resting, restSeq
	// a closed agent emits no more, and the end does not wait for what is still queued of its events
	self.endWithLock(closed)
}

// Ends a run at rest, its last answer its result, and closes its agent. late ends one whose last events have not come.
func (self *HarnessSubagent) endWithLock(late bool) {
	if self.ended || self.stopped || !self.resting || !late && self.seenSeq < self.restSeq {
		return
	}
	self.ended = true
	self.prompts = nil
	func() {
		self.agent.stateLock.Lock()
		defer self.agent.stateLock.Unlock()
		self.stop, self.failure = self.agent.lastStopReason, ""
		if self.stop != HarnessStopEnded {
			self.failure = self.agent.lastError
		}
		if message := self.agent.lastMessage; message != nil && message.Text() != "" {
			self.words = message.Text()
		}
	}()
	self.changedWithLock()
	go self.close()
}

// Closes the run's agent and those it launched.
func (self *HarnessSubagent) close() {
	self.unsubscribe()
	self.agent.closeTree()
}

// Whether the run ended or was stopped: its place may be taken, its result kept while its asker holds it.
func (self *HarnessSubagent) Ended() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ended || self.stopped
}

// The run's progress now, the tools taken from it so the next read names only newer ones.
func (self *HarnessSubagent) progress() *HarnessSubagentProgress {
	progress := func() *HarnessSubagentProgress {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		progress := &HarnessSubagentProgress{State: HarnessSubagentWorking, Tools: self.tools}
		self.tools, self.news = nil, false
		switch {
		case self.stopped:
			progress.State, progress.Result, progress.StopReason = HarnessSubagentStopped, self.words, HarnessStopAborted
		case self.ended:
			progress.State, progress.Result, progress.StopReason, progress.Failure = HarnessSubagentDone, self.words, self.stop, self.failure
		default:
			progress.Message = self.words
			if 0 < len(self.prompts) {
				progress.State = HarnessSubagentWaiting
				prompt := *self.prompts[0].prompt
				progress.Prompt = &prompt
			}
		}
		return progress
	}()
	// a run is marked before it reads what marks it, so marks read after its words cover them
	marks, err := self.agent.run.Marks()
	if err != nil {
		marks = harnessMarkAll
	}
	progress.Marks = marks
	return progress
}

// What a wait answers at once: news no wait has answered, or the run's end; and what the next change closes.
func (self *HarnessSubagent) waited() (bool, <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.news || self.ended || self.stopped, self.changed
}

// Waits up to timeout for something past what the last wait read, then answers the progress: at once where the run
// has news or has ended, else at the timeout with whatever it has; ctx's error where ctx ended first.
func (self *HarnessSubagent) Wait(ctx context.Context, timeout time.Duration) (*HarnessSubagentProgress, error) {
	news, changed := self.waited()
	if !news && 0 < timeout {
		// Appendix K's K-40, whose default at the timeout is the progress so far. The asker is a connected harness's
		// session, whose waits no run of this Harness meters, so the wait has no run's meter either (waitAttached).
		clock := clockOrReal(self.clock)
		wait := &HarnessWait{Row: "K-40", Cause: HarnessWaitSession, Holds: HarnessWaitHoldsAgent, On: "the subagent's progress",
			Deadline: clock.Now().Add(timeout)}
		if err := (&Harness{clock: clock}).Wait(ctx, wait, changed, func() error { return nil }); err != nil {
			return nil, err
		}
		news, _ = self.waited()
	}
	if !news {
		// a run whose last events never came, its listener dropped for falling behind, is over all the same
		self.workEnded()
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.endWithLock(true)
		}()
	}
	return self.progress(), nil
}

// Steers the run, or with FollowUp follows up once it has no more work, from the asker's untrusted origin. A turn always
// reads it: one that comes as the run's turn ends, or while the run waits with no turn, starts the next.
func (self *HarnessSubagent) Steer(ctx context.Context, steer *HarnessSubagentSteer) error {
	if steer == nil || steer.Text == "" {
		return fmt.Errorf("%w: a steer names its text", ErrHarnessSubagentInvalid)
	}
	self.endLock.Lock()
	defer self.endLock.Unlock()
	ended, resting := func() (bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.ended || self.stopped {
			return true, false
		}
		resting := self.resting
		self.resting = false
		return false, resting
	}()
	if ended {
		return errHarnessSubagentEnded
	}
	if err := self.steer(ctx, steer); err != nil {
		// no turn reads it, so a run that was at rest ends as it would have
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.resting = resting
		self.endWithLock(false)
		return err
	}
	return nil
}

// Hands the text to the run's agent with the asking run's marks on it. A run whose agent has closed has ended.
func (self *HarnessSubagent) steer(ctx context.Context, steer *HarnessSubagentSteer) error {
	// marks follow the work as taint does (§7.8): the text carries the asking run's into its receiver
	if marks := self.agent.harness.askerMarks(steer.RunId); marks != 0 {
		if err := self.agent.run.Mark(ctx, marks); err != nil {
			return err
		}
	}
	err := self.agent.deliverWake(ctx, &harnessQueued{wake: true, followUp: steer.FollowUp, origin: self.origin, text: harnessQuoteOwnLines(steer.Text)})
	if errors.Is(err, ErrHarnessAgentClosed) {
		return errHarnessSubagentEnded
	}
	return err
}

// Stops the run: the turn ends and its agent closes with every agent it launched, so nothing they had not done happens.
// A stop of a run that ended or was stopped does nothing.
func (self *HarnessSubagent) Stop() {
	stop := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.ended || self.stopped {
			return false
		}
		self.stopped = true
		self.prompts = nil
		self.changedWithLock()
		return true
	}()
	if stop {
		self.close()
	}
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
	if refused := harnessLaunchTaskRefusal(model); refused != nil {
		return refused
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
// devices, or in their own enclave): this sidecar is a member's consented, untagged device under its verified config, as
// compute_spend asks (compute_tools.go), or the live enclave of the member whose offers it reads
// (agentsPlace.attachedWriter), which compute_spend refuses.
func (self *Sidecar) HarnessModelsDevice() error {
	_, err := self.captureComputeSpendPermission()
	if err == nil || self == nil {
		return err
	}
	if _, vaultErr := self.attachedVault(); vaultErr == nil {
		return nil
	}
	return err
}
