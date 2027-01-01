//go:build !ios_extension && !sidecar_http

// Agents launching agents, locally (DESIGN-COMPUTE §7.9, R-HARN-3, D-HARN-8; HARN-M11-07): Harness.Launch starts a child
// agent of a parent in this Harness, the path agent_launch, the sdk and the app all take.
//
//   - where is local; enclave:<name> is the attach link's management mode (HARN-M14-04) and is refused here.
//   - The model is checked as the router will check the child's calls, before the child starts, by the rules of this
//     Harness, under the parent's run, whose marks the child takes: a model the floor, the provider list, the person's
//     allow or the parent's limited_use mark refuses fails the launch with model_refused; a none model whose disclosure
//     is not acknowledged raises the disclosure request in the launching run while the person is attached to it, and
//     otherwise fails with disclosure_required, so the launching agent can pick another model or tell the person (§2.8).
//     The child's own calls pass the router again.
//   - Limits: AgentDepthCount levels counted along the parent chain the Harness holds, never from a child's word; a
//     child's budget comes out of its parent's, each period at most what the parent has, the run's at most what the
//     parent's run has left, the parent's budget's id carried so the child's spending is counted against it; and a
//     spec past the tool budget is refused before the child starts. AgentConcurrentCount agents of one run are at
//     work at once, AgentDesktopConcurrentCount on a desktop (§53.7), each running prompt holding a work slot, and a
//     woken one past them waits its turn (§20.7); an agent waiting in agent_wait gives its slot up while it waits, so
//     parents waiting on children never hold the children out.
//   - A refused launch leaves no card: nothing is registered, no run is opened, no event is emitted.
//   - Taint follows the work (D-HARN-8): a child launched by a tainted run starts tainted, its instructions being that
//     run's text, which reach its model between untrusted-data markers as its first prompt; a prompt, steer or follow-up
//     from a tainted run taints its receiver (HarnessOrigin); a child's answer taints the parent that reads it when the
//     child's run is tainted (agent_wait, harness_tool_agents.go); marks follow the same way. DESIGN §16.6's rule for
//     every run of one harness process does not apply, since the Harness tells its runs apart.
//   - The child's first node is a link back, a root naming the parent's run and the node it launched from, so its
//     context never takes in the parent's (§24.4); once the child starts, the parent journals a link naming the
//     child's agent, run and place, and emits agent_spawned, under which the child's events reach the parent's
//     subscribers; agent_exited follows when the child closes.
//   - The cache (DESIGN-SECOND-PASS.md entry 25 §50.4 rule 9, §50.6; harness_cache_affinity.go): the child takes its
//     parent's salt line and root run, names its tools in its parent's order, and on its parent's model declares its
//     parent's head where it can, so its calls read what its parent's wrote. A quick question to another model is a
//     child with a short brief, never the run's whole context.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"time"
)

// Where a child runs: this Harness. enclave:<name> is HARN-M14-04's.
const (
	HarnessLaunchWhereLocal         = "local"
	harnessLaunchWhereEnclavePrefix = "enclave:"
)

// A launch's refusal codes (§7.9).
const (
	// The model may not be called by the child: a floor, the provider list, the person's allow or a limited_use mark.
	HarnessLaunchModelRefused = "model_refused"
	// A session takes the task through harness_run.
	HarnessLaunchHarnessModel = string(InferErrorHarnessModel)
	// A none model's disclosure is not acknowledged and no person acknowledged it in the launching run.
	HarnessLaunchDisclosureRequired = "disclosure_required"
	// The parent chain is AgentDepthCount levels deep already.
	HarnessLaunchDepthLimit = "depth_limit"
	// The child asks more budget than its parent has.
	HarnessLaunchBudgetLimit = "budget_limit"
	// The child names more tools than its model's tool budget holds, or one its profile does not serve.
	HarnessLaunchToolBudget = "tool_budget"
	// where names a place this Harness does not launch into.
	HarnessLaunchWhereRefused = "where_refused"
)

// A launch's refusal: its code, why, and for disclosure_required the disclosure's id and version. Nothing was
// registered, opened or emitted.
type HarnessLaunchError struct {
	Code    string
	Message string
	Model   string
	// disclosure_required's disclosure and version.
	DisclosureId      string
	DisclosureVersion uint32
	// The refusal under it, where one is: the router's *InferError, the tool budget's error.
	Err error
}

// The code and why.
func (self *HarnessLaunchError) Error() string {
	if self.Model == "" {
		return fmt.Sprintf("launch %s: %s", self.Code, self.Message)
	}
	return fmt.Sprintf("launch %s: %s: %s", self.Code, self.Model, self.Message)
}

// The refusal under it.
func (self *HarnessLaunchError) Unwrap() error {
	return self.Err
}

var (
	// No agent of that id or name is open in this Harness (the daemon's methods and the agent tools answer it).
	ErrHarnessAgentUnknown = errors.New("no such agent is open in this harness")
	// No agent may work in this Harness: its AgentConcurrentCount is not positive.
	ErrHarnessNoWorkSlots = errors.New("this Harness starts no agent's work")
)

// Parent stop applies immediately to every linked child.
type harnessRemoteReference interface {
	Cancel()
	Done() <-chan struct{}
	readAnswer(context.Context, bool) (*HarnessOrigin, string, error)
	agentResult(string) *harnessAgentOut
	// Takes back the message of the child's end, which the parent read by agent_wait.
	takeBack(parent *harnessAgent)
}

// What an agent stands for whose work is done on another device (harness_subagent_remote.go): a connected harness's
// subagent there. It makes no model call, takes no text of its own, and is over with what it stands for.
type harnessCarried interface {
	// The run that asked, the zero Id for none.
	askerRun() Id
	// AgentRegisterArgs.TakeName for the agent that stands for it.
	takeName(name AgentName) bool
}

// Text for an agent that stands for one on another device.
var ErrHarnessWorksElsewhere = errors.New("this agent works on another device, and takes text only from the session that asked for it")

// Harness.SubagentRemoteBudgetPercent's default.
const DefaultHarnessSubagentRemoteBudgetPercent = 40

// A model that this device's catalog doesn't have, for the agent that stands for one on a device that may. No call is
// ever made on it here.
func harnessCarriedModel(name string) *InferCatalogResolution {
	provider := "other-device"
	if parsed, err := InferParseModelName(name, DefaultInferSettings()); err == nil {
		provider = parsed.Provider
	}
	return &InferCatalogResolution{Name: name, Entry: &InferCatalogEntry{Provider: provider, Model: name, Kind: InferCatalogKindLocal}}
}

// The agents here that stand for a subagent on another device which the run asked for.
func (self *Harness) carriedFor(runId Id) []*harnessAgent {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	agents := []*harnessAgent{}
	for _, agent := range self.agents {
		if agent.carries != nil && runId != (Id{}) && agent.carries.askerRun() == runId {
			agents = append(agents, agent)
		}
	}
	return agents
}

// What a launch asks (§7.9's agent_launch).
type HarnessLaunchSpec struct {
	Deadline time.Time
	// Internal only, set by the parent after creating an enclave copy.
	attemptDir  string
	attemptTest string
	// Internal only, the plan's step this launch is of.
	place *harnessStepPlace
	// Internal only, an attempt that may take only what the first pass leaves of the hosts and of the budget.
	helps bool
	// Internal only, a later item's own copy of the run's checkpoint: its clone's folder, or a device's files.
	itemDir   string
	itemFiles *harnessWorkspaceRef
	// A closed answer schema from the parent. Empty requests ordinary text.
	AnswerSchema json.RawMessage
	Intent       json.RawMessage
	Paths        []string
	Workspace    string
	// auto (the default) hedges only while a person attends the run.
	Hedge HarnessHedge
	// Registered at start (§20.5).
	Name string
	// A canonical name, or an alias, from models_list.
	Model string
	// The child's task: its first prompt, from the launching run.
	Instructions string
	// A subset of the profile's tools; empty takes the profile's set within the tool budget.
	Tools []string
	// local; empty reads local.
	Where string
	// Out of the parent's: nil takes the parent's whole.
	Budget *HarnessBudget
	// The turns one prompt runs; 0 takes HarnessSettings.MaxTurnCount.
	MaxTurnCount int
}

// A queued or busy run cannot occupy another root's backstop. A host
// configured with a smaller global capacity retains that narrower limit.
func (self *harnessAgent) workCapacity() chan struct{} {
	root := self.workEntryAgent()
	root.runSlotsOnce.Do(func() {
		count := cap(self.harness.workSlots)
		if count < harnessHostBackstop() {
			root.runSlots = self.harness.workSlots
		} else {
			root.runSlots = make(chan struct{}, max(count, self.harness.hostPool().logicalCores()/2, self.harness.desktopBackstop()))
		}
	})
	return root.runSlots
}

// The agents one run may have at work on a desktop, 0 on a phone, in a browser and in an enclave.
func (self *Harness) desktopBackstop() int {
	if sidecarPhoneLeg || runtime.GOOS == "js" || self.profile() == HarnessProfileEnclave {
		return 0
	}
	return self.settings.AgentDesktopConcurrentCount
}

// Takes one of the Harness's work slots for the agent's prompt, waiting its turn past AgentConcurrentCount, until ctx
// ends. ErrHarnessNoWorkSlots where none may work, ctx's error where it ended first. Each agent holds at most one.
func (self *harnessAgent) takeWorkSlot(ctx context.Context) error {
	return self.waitForWork(ctx, false)
}

// Publish a wait only if the prompt does not start at once.
func (self *harnessAgent) takeWorkSlotObserved(ctx context.Context) error {
	return self.waitForWork(ctx, true)
}

// Gives the agent's work slot back, where it holds one.
func (self *harnessAgent) releaseWorkSlot() {
	held := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		held := self.workSlotHeld
		self.workSlotHeld = false
		return held
	}()
	if held {
		slots := self.workCapacity()
		self.harness.stateLock.Lock()
		defer self.harness.stateLock.Unlock()
		<-slots
		self.countAtWorkWithLock(-1)
		if self.harness.workSlotChanged != nil {
			close(self.harness.workSlotChanged)
			self.harness.workSlotChanged = nil
		}
	}
}

// Gives the agent's work slot up while wait runs, where it holds one, and takes one back after, waiting its turn until
// ctx ends: what agent_wait does, so a parent waiting on its child never holds the child out. Where ctx ended first the
// agent holds none, and its prompt's release gives nothing back.
func (self *harnessAgent) yieldWorkSlot(ctx context.Context, wait func()) {
	held := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.workSlotHeld
	}()
	if !held {
		wait()
		return
	}
	self.releaseWorkSlot()
	wait()
	self.takeWorkSlot(ctx)
}

// The run's end where a prompt got no work slot: aborted where its context ended, its deadline's where its time ran out
// first, else the error.
func (self *harnessAgent) slotEnd(ctx context.Context, err error) *harnessRunEnd {
	if ctx.Err() != nil || errors.Is(err, errHarnessWaitRunLimit) {
		if end := self.cutEnd(ctx); end != nil {
			return end
		}
	}
	return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
}

// The agent of id, as this file holds agents.
func (self *Harness) agentOf(id Id) (*harnessAgent, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	agent, ok := self.agents[id]
	return agent, ok
}

// The open agent named by its id or its registered name: ErrHarnessAgentUnknown for none, and for a name two open
// agents hold.
func (self *Harness) agentByIdOrName(name string) (*harnessAgent, error) {
	if id, err := ParseId(name); err == nil {
		if agent, ok := self.agentOf(id); ok && !agent.isClosed() {
			return agent, nil
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var found *harnessAgent
	for _, agent := range self.agents {
		if agent.cardName() != name || agent.closed {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("%w: two agents hold that name; name one by its id", ErrHarnessAgentUnknown)
		}
		found = agent
	}
	if found == nil {
		return nil, ErrHarnessAgentUnknown
	}
	return found, nil
}

// The child's budget out of the parent's (§7.9): each period at most the parent's, a period the child leaves unset
// taking the parent's, and the run's at most what the parent's run has left: its cap less its own charges, or the
// device's ledger's room for it where that is less, since the ledger also counts what the runs it launched spent and
// hold (harness_run_budget.go); the parent's budget's id carried, so the child's spending counts against it. A parent
// with no budget leaves the child's as asked.
func harnessChildBudget(parent *harnessAgent, asked *HarnessBudget) (*HarnessBudget, error) {
	parentBudget := parent.currentBudget()
	if parentBudget == nil {
		return asked, nil
	}
	if asked == nil {
		asked = &HarnessBudget{}
	}
	runCap := uint64(0)
	if 0 < parentBudget.RunNanoUsd {
		runCap = parentBudget.RunNanoUsd - min(parentBudget.RunNanoUsd, parent.runCharge())
		if room, observed := parent.observedRunBudgetRoom(); observed {
			runCap = min(runCap, room)
		}
		if runCap == 0 {
			return nil, &HarnessLaunchError{Code: HarnessLaunchBudgetLimit, Message: "the parent's run budget is spent"}
		}
	}
	// a period's budget out of the parent's cap on it, 0 meaning none
	out := func(askedNanoUsd uint64, capNanoUsd uint64) (uint64, bool) {
		switch {
		case askedNanoUsd == 0:
			return capNanoUsd, true
		case capNanoUsd != 0 && capNanoUsd < askedNanoUsd:
			return 0, false
		}
		return askedNanoUsd, true
	}
	child := &HarnessBudget{Id: parentBudget.Id}
	var okDay, okMonth, okRun bool
	child.DayNanoUsd, okDay = out(asked.DayNanoUsd, parentBudget.DayNanoUsd)
	child.MonthNanoUsd, okMonth = out(asked.MonthNanoUsd, parentBudget.MonthNanoUsd)
	child.RunNanoUsd, okRun = out(asked.RunNanoUsd, runCap)
	if !okDay || !okMonth || !okRun {
		return nil, &HarnessLaunchError{Code: HarnessLaunchBudgetLimit, Message: "the child asks more budget than its parent has"}
	}
	return child, nil
}

// Refuse a task destination before checking a model or looking up a remote device.
func harnessLaunchTaskRefusal(model string) *HarnessLaunchError {
	if refused := inferHarnessModelRefusal(model); refused != nil {
		return &HarnessLaunchError{Code: HarnessLaunchHarnessModel, Message: refused.Message, Err: refused}
	}
	return nil
}

// The model check a launch makes before the child starts (§7.9): the router's Check under the parent's run, whose marks
// the child takes. A refusing rule is model_refused; a none model's unacknowledged disclosure is asked in the parent's
// run while the person is attached to it, and otherwise is disclosure_required; anything else the child's own calls
// meet again, so it does not refuse the launch.
func (self *Harness) launchModelCheck(ctx context.Context, parent *harnessAgent, model string) error {
	if refused := harnessLaunchTaskRefusal(model); refused != nil {
		return refused
	}
	runId, agentId := parent.run.Id(), parent.id
	request := &InferRequest{Model: model}
	parent.bindRun(request)
	ctx = parent.run.schedule.modelContext(ctx, model)
	err := self.router.Check(ctx, request)
	inferError := &InferError{}
	if err == nil || !errors.As(err, &inferError) {
		return nil
	}
	if inferCanFailOver(inferError) {
		if router := self.turnRouter(); router != nil {
			if primary := router.refusedPrimary(ctx, model); primary != nil {
				if next := router.nextAlternate(ctx, primary, nil); next != nil {
					request.alternate = &inferAlternate{name: next.Name}
					if router.Check(ctx, request) == nil {
						return nil
					}
				}
			}
		}
	}
	switch inferError.Code {
	case InferErrorModelRefused, InferErrorServiceModel, InferErrorTeeUnverified:
		return &HarnessLaunchError{Code: HarnessLaunchModelRefused, Message: inferError.Message, Model: model, Err: err}
	case InferErrorDisclosureRequired:
		refused := &HarnessLaunchError{Code: HarnessLaunchDisclosureRequired, Model: model, DisclosureId: inferError.DisclosureId,
			DisclosureVersion: inferError.DisclosureVersion, Err: err,
			Message: "the model's disclosure is not acknowledged: pick another model, or ask the person to acknowledge it"}
		declined := &HarnessLaunchError{Code: HarnessLaunchModelRefused, Message: limitedUseRefusedText, Model: model, Err: err}
		if self.limitedUseDeclined(inferError.DisclosureId) {
			return declined
		}
		if parent.run.schedule != nil || !self.ui.Attached(runId) && !harnessDisclosureWaits(inferError.DisclosureId) {
			return refused
		}
		disclosure := &HarnessUiRequest{Method: HarnessUiDisclosure,
			DisclosureId: inferError.DisclosureId, DisclosureVersion: inferError.DisclosureVersion}
		var askErr error
		if call, ok := HarnessCallFromContext(ctx); ok && call.agent == parent {
			_, askErr = call.Ask(ctx, disclosure)
		} else {
			_, askErr = self.ui.Ask(ctx, runId, agentId, disclosure)
		}
		if answered := (&InferError{}); limitedUseYes(inferError.DisclosureId) && errors.As(askErr, &answered) &&
			answered.Reason == InferDisclosureReasonDeclined {
			self.declineLimitedUse(inferError.DisclosureId)
			return declined
		}
		if askErr != nil {
			refused.Err = askErr
			return refused
		}
		return nil
	}
	return nil
}

// Launches a child of parentId on spec, as the file header says: the child, started and registered, its first prompt
// its instructions from the parent's run, its run tainted and marked as the parent's is; or a *HarnessLaunchError, or
// the start's own error, with nothing registered, opened or emitted.
func (self *Harness) Launch(ctx context.Context, parentId Id, spec *HarnessLaunchSpec) (HarnessAgent, error) {
	child, err := self.launch(ctx, parentId, spec)
	if err != nil {
		return nil, err
	}
	return child, nil
}

// Launch, answering the child as this file holds agents.
func (self *Harness) launch(ctx context.Context, parentId Id, spec *HarnessLaunchSpec) (*harnessAgent, error) {
	return self.launchStep(ctx, parentId, spec, nil)
}

// A plan launches through the same checks as a direct agent_launch.
func (self *Harness) launchStep(ctx context.Context, parentId Id, spec *HarnessLaunchSpec, step *harnessStepReceipt) (*harnessAgent, error) {
	if spec == nil || spec.Model == "" {
		return nil, fmt.Errorf("%w: a launch names a model", ErrHarnessSpecInvalid)
	}
	switch spec.Workspace {
	case "", "branch", "shared":
	default:
		return nil, fmt.Errorf("%w: workspace must be branch or shared", ErrHarnessSpecInvalid)
	}
	switch {
	case spec.Where == "" || spec.Where == HarnessLaunchWhereLocal:
	case strings.HasPrefix(spec.Where, harnessLaunchWhereEnclavePrefix):
		// This method returns a local agent. A remote launch has a separate scoped handle.
		return nil, &HarnessLaunchError{Code: HarnessLaunchWhereRefused, Message: "an enclave launch requires the native agent tool or scheduler"}
	default:
		return nil, &HarnessLaunchError{Code: HarnessLaunchWhereRefused, Message: "where is local"}
	}
	reader, err := harnessCompileReader(spec.AnswerSchema, self.settings.ReaderValueCount)
	if err != nil {
		return nil, err
	}
	parent, ok := self.agentOf(parentId)
	if !ok || parent.isClosed() {
		return nil, ErrHarnessAgentUnknown
	}
	if parent.worksForGuest() {
		return nil, ErrHarnessGuestTool
	}
	now := self.clock.Now()
	parentDue := parent.deadlineSnapshot(now)
	if !parentDue.WrapAt.IsZero() && (!now.Before(parentDue.WrapAt) || !spec.Deadline.IsZero() && spec.Deadline.After(parentDue.WrapAt)) ||
		!spec.Deadline.IsZero() && !now.Before(spec.Deadline) {
		return nil, fmt.Errorf("%w: a child must finish before its parent wraps up", ErrHarnessSpecInvalid)
	}
	later, err := parent.childPass(spec.Paths, step, parentDue, now)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHarnessSpecInvalid, err)
	}
	depth := parent.depth + 1
	if self.settings.AgentDepthCount < depth {
		return nil, &HarnessLaunchError{Code: HarnessLaunchDepthLimit,
			Message: fmt.Sprintf("agents may launch agents %d levels deep", max(self.settings.AgentDepthCount, 0))}
	}
	info, err := parent.launchContext(spec)
	if err != nil {
		return nil, err
	}
	budget, err := harnessChildBudget(parent, spec.Budget)
	if err != nil {
		return nil, err
	}
	if err := self.launchModelCheck(ctx, parent, spec.Model); err != nil {
		return nil, err
	}
	// the child takes the parent's taint and marks, read now: a mark that does not read is every mark
	taintReasons := []RunTaintReason{}
	parentTainted := parent.run.Tainted()
	if parentTainted {
		taintReasons = append(taintReasons, RunTaintUntrustedData)
	}
	marks, err := parent.run.Marks()
	if err != nil {
		marks = harnessMarkAll
	}
	leaf := func() string {
		parent.stateLock.Lock()
		defer parent.stateLock.Unlock()
		return parent.leafNodeId
	}()
	// the child's salt, root run, model, mode and tools as its parent holds them now, its tools named in its parent's
	// order (harness_cache_affinity.go)
	parentHead := parent.parentHead()
	tools := spec.Tools
	if parentHead.tools != nil {
		tools = harnessParentOrder(parentHead.tools.names, spec.Tools)
	}
	// the child takes its parent's program and no other: a launch names none (§29.5)
	paths := info.Paths
	if spec.itemDir != "" || spec.itemFiles != nil {
		// nobody else writes in its copy, so there is no sibling to coordinate with
		paths = nil
	}
	childSpec := &HarnessAgentSpec{laterStep: later || spec.helps, helps: spec.helps, itemDir: spec.itemDir, attemptDir: spec.attemptDir, Test: spec.attemptTest, Deadline: spec.Deadline, Hedge: spec.Hedge, Name: spec.Name, Model: spec.Model, Profile: parent.profile, Tools: tools,
		Parent: &parent.id, Budget: budget, MaxTurnCount: spec.MaxTurnCount, Program: parent.spec.Program}
	child, err := self.startAgent(ctx, childSpec, &harnessAgentStart{
		reader: reader, step: step, place: spec.place, paths: paths, workspace: spec.Workspace, files: spec.itemFiles, parent: parent, depth: depth, taintReasons: taintReasons, marks: marks,
		link:       &HarnessPiLink{To: "parent", AgentId: parent.id, RunId: parent.run.Id(), Place: HarnessLaunchWhereLocal, NodeId: leaf},
		parentHead: parentHead,
	})
	if err != nil {
		if errors.Is(err, ErrHarnessToolBudget) || errors.Is(err, ErrHarnessToolOutsideProfile) {
			return nil, &HarnessLaunchError{Code: HarnessLaunchToolBudget, Message: err.Error(), Model: spec.Model, Err: err}
		}
		return nil, err
	}
	func() {
		parent.stateLock.Lock()
		defer parent.stateLock.Unlock()
		if parent.childIds == nil {
			parent.childIds = map[Id]bool{}
		}
		parent.childIds[child.id] = true
	}()
	// the parent's tree names the child; the child's context never takes in the parent's
	parentLink := NewHarnessPiLinkEntry(parent.entryIds.next(), leaf, self.clock.Now(), &HarnessPiLink{To: "child",
		AgentId: child.id, RunId: child.run.Id(), Place: HarnessLaunchWhereLocal})
	if err := parent.journalChild(ctx, parentLink, spec); err != nil {
		child.Close()
		return nil, err
	}
	parent.emit(NewHarnessAgentSpawnedEvent(child.link()))
	if spec.itemDir != "" && child.workspaceRef != parent.workspaceRef {
		// its file tools start where its commands do
		child.enterFolder(spec.itemDir)
	}
	if err := parent.startChildPrompt(ctx, spec, child, info, parentTainted); err != nil {
		child.Close()
		return nil, err
	}
	return child, nil
}

// Names a launched child in the tree. A step that moves and an attempt on idle
// cores start beside the parent's turn, whose path goes on from its own last node.
func (self *harnessAgent) journalChild(ctx context.Context, entry *HarnessPiEntry, spec *HarnessLaunchSpec) error {
	if spec.helps || spec.place != nil && len(spec.place.left) != 0 {
		return self.appendJournalNode(ctx, entry, nil, false, "", nil)
	}
	return self.journalWith(ctx, entry, nil, false, "")
}

// The child as agent_spawned and agent_exited name it.
func (self *harnessAgent) link() *HarnessAgentLink {
	return &HarnessAgentLink{ChildId: self.id, Name: self.cardName(), Model: self.currentModel(), Where: HarnessLaunchWhereLocal,
		RunId: self.run.Id()}
}

// A closed child's parent hears it exited, with its last run's stop reason.
func (self *Harness) childClosed(child *harnessAgent) {
	parent := child.parent
	if parent == nil || parent.isClosed() {
		return
	}
	stopReason := func() string {
		child.stateLock.Lock()
		defer child.stateLock.Unlock()
		return child.lastStopReason
	}()
	parent.emit(NewHarnessAgentExitedEvent(child.link(), stopReason))
}

// The open agents that ancestor launched, at any depth.
func (self *Harness) launchedBy(ancestor *harnessAgent) []*harnessAgent {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var launched []*harnessAgent
	for _, agent := range self.agents {
		if agent.launchedBy(ancestor) {
			launched = append(launched, agent)
		}
	}
	return launched
}

// The end of a run gives back the copies of its writers that have ended,
// merged or not, since EVS holds their branches (§35.15). A writer still at
// work, or with anything EVS doesn't have, stays open for the person.
func (self *harnessAgent) closePushedChildren() {
	self.stateLock.Lock()
	ids := slices.Collect(maps.Keys(self.childIds))
	self.stateLock.Unlock()
	for _, id := range ids {
		if child, open := self.harness.agentOf(id); open {
			child.closeCopy()
		}
	}
}

// Whether nothing needs this writer child's copy any more: its parent merged
// every branch, or its parent's run ended and EVS holds them all. A call that
// is parked for the person outlives the turn that made it (Q-PAR-8), as do a
// question, a job and a child, and closing the agent would drop them. So a
// child with any of them keeps its copy until the last one ends (workEnded).
func (self *harnessAgent) copyDone() bool {
	parent := self.parent
	if parent == nil || len(self.branches) == 0 || self.isClosed() || !self.treeAtRest() || !self.pushedWriter() {
		return false
	}
	if parent.isClosed() {
		return true
	}
	parent.stateLock.Lock()
	defer parent.stateLock.Unlock()
	return !slices.ContainsFunc(self.branches, func(branch harnessChildBranch) bool { _, waits := parent.childTips[branch]; return waits })
}

// Closes this writer child if nothing needs its copy any more. A message can
// start a turn after copyDone has looked, so what makes the agent at rest and
// its work pushed is read again under the lock that a turn starts under.
func (self *harnessAgent) closeCopy() {
	if !self.copyDone() {
		return
	}
	testHookBarrier("harness.child.copy_done", self.id.String())
	self.closeAgentWhere(self.pushedWriterWithLock)
}

// closeCopy for a caller the agent's close may have to wait for, such as one of
// its workers. The Harness's own close waits for it, so that a copy half
// removed is not left on the disk.
func (self *Harness) freeCopy(child *harnessAgent) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// a closing Harness closes every agent itself
	if !self.closed {
		self.copyCloses.Go(child.closeCopy)
	}
}

// Whether this is a writer child between turns whose every branch is on EVS.
func (self *harnessAgent) pushedWriter() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.pushedWriterWithLock()
}

// pushedWriter with stateLock held.
func (self *harnessAgent) pushedWriterWithLock() bool {
	return len(self.branches) > 0 && self.restsWithLock() && len(self.lastBranches) == len(self.branches) &&
		!slices.ContainsFunc(self.lastBranches, func(report harnessChildReport) bool { return report.Status != "pushed" })
}

// Whether ancestor launched agent, at any depth.
func (self *harnessAgent) launchedBy(ancestor *harnessAgent) bool {
	for parent := self.parent; parent != nil; parent = parent.parent {
		if parent == ancestor {
			return true
		}
	}
	return false
}
