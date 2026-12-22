//go:build !ios_extension && !sidecar_http

// A Harness run (DESIGN-COMPUTE §7.8, R-HARN-8, IC-12, I-8, I-9): one agent's run, kept as a RunStore run of harness
// ur with no harness process, so every gate, the router and record_query read one taint and one set of marks for it.
//
// Taint is write-ahead (DESIGN §16.6, D-MCP-16): Taint fsyncs through RunStore.Taint before the data that tainted the
// run reaches the model or a tool's result returns, and a failed taint fails the call. Marks are kept the same way
// (RunStore.Mark, §8.9's rule): limited_use (§25.10) and private (§7.8, CO-43), each fsynced before the data that gave
// it leaves the daemon. Both only accumulate, and a run whose file is missing or unreadable reads tainted and marked,
// so a restart never reopens egress.
//
// Authorize (harness_approval.go) is the outward-action gate a tool's before-hook calls, Untrusted
// (harness_untrusted.go) fences untrusted text, and SendIsOutward (harness_send.go) is kind 24's rule.
//
// Safe for concurrent use: the run's state is the store's, which is.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// The name sidecar's own Harness writes to new run files and records.
const HarnessRunHarnessName = "ur"

// The name carried by older run files and signed coverage.
const legacyHarnessRunName = "ur-harness"

// Matches the two names sidecar's own Harness has written to records. Callers verify provenance separately.
func IsNativeHarnessRunName(name string) bool {
	return name == HarnessRunHarnessName || name == legacyHarnessRunName
}

// A run's marks, as §24.5's SessionEntryBody.marks writes them: bit 0 limited_use (§25.10), bit 1 private (§7.8).
type HarnessMark uint32

const (
	HarnessMarkLimitedUse HarnessMark = 1 << 0
	HarnessMarkPrivate    HarnessMark = 1 << 1
)

// Each mark's name in the run file, in bit order, as INFER's router and GW's run handle read them.
var harnessMarkNames = []struct {
	mark HarnessMark
	name string
}{
	{mark: HarnessMarkLimitedUse, name: "limited_use"},
	{mark: HarnessMarkPrivate, name: "private"},
}

// Every mark this build knows.
const harnessMarkAll = HarnessMarkLimitedUse | HarnessMarkPrivate

// The run file's names of the marks set, in bit order.
func (self HarnessMark) Names() []string {
	names := []string{}
	for _, entry := range harnessMarkNames {
		if self&entry.mark != 0 {
			names = append(names, entry.name)
		}
	}
	return names
}

// The marks names give. A name this build does not know is kept by the store and read here as every mark, since a
// newer build's mark restricts something this one cannot tell.
func HarnessMarkOf(names []string) HarnessMark {
	marks := HarnessMark(0)
	for _, name := range names {
		index := slices.IndexFunc(harnessMarkNames, func(entry struct {
			mark HarnessMark
			name string
		}) bool {
			return entry.name == name
		})
		if index < 0 {
			return harnessMarkAll
		}
		marks |= harnessMarkNames[index].mark
	}
	return marks
}

var (
	// The run has no id or no store.
	ErrHarnessRunInvalid = errors.New("harness run is malformed")
)

// The run store as a Harness run uses it: Sidecar.Runs, or a test's.
type HarnessRunStore interface {
	Create(ctx context.Context, run *RunFile) error
	Get(runId Id) (*RunFile, error)
	Taint(ctx context.Context, runId Id, reason RunTaintReason) error
	Tainted(runId Id) bool
	TaintReasons(runId Id) []RunTaintReason
	Mark(ctx context.Context, runId Id, mark string) error
	Marks(runId Id) ([]string, error)
	FlagAuto(ctx context.Context, runId Id) error
	AutoFlagged(runId Id) (bool, error)
}

var _ HarnessRunStore = (*RunStore)(nil)

// What a run is built on.
type HarnessRunArgs struct {
	harness *Harness
	RunId   Id
	AgentId Id
	// The program the run is of and its agent's name in the definition, which its run file keeps. Nil for none.
	Program   *Id
	AgentName string
	// How another agent launched this one, which its run file keeps. Nil for an agent of no launch.
	Launch *RunLaunch
	// The signed registration this run spends against, when the skill holds one.
	billingAgentId *Id
	// Required: the network's run store.
	Runs HarnessRunStore
	// §5.4's gate: the Sidecar's Authorize. Nil refuses every outward action.
	Gate HarnessGate
	// The requester's approvals, which a waiting action watches. Nil refuses an action that waits for a person.
	Approvals HarnessApprovals
	// SAFE's verdict of an automatic decision (§27.9), for the note a run shows. Nil shows the note without one.
	AutoVerdicts HarnessAutoVerdicts
	// Emits approval_pending and approval_resolved as the run's agent's. Nil emits nothing.
	Emit func(agentId Id, event *HarnessEvent) error
	// A run started tainted (§7.9's child of a tainted run, a continuation of a flagged node), with its reasons.
	TaintReasons []RunTaintReason
	// Marks a run starts with (§7.9, §24.7).
	Marks HarnessMark
	// The run starts with automatic approvals ended (§27.8's run_flagged): a continuation or fork of a flagged run.
	AutoFlagged bool
	// The root run whose calls the run's share a prefix with (DESIGN-SECOND-PASS.md entry 25 §50.6, D-CACHE-8,
	// D-CACHE-9): a launched child's root, a continuation's continued run; zero for the run's own.
	AffinityRunId Id
	// The connected harness's session a subagent's run was asked by, which its run file names (harness_subagent.go).
	Asker *RunAsker
}

// One agent's run.
type HarnessRun struct {
	readerTargets harnessReaderTargets
	// Serialize the private and container transitions on a measured guest.
	crossingLock harnessCrossingLock
	harness      *Harness
	// Set only from the local scheduler after a durable claim.
	schedule *programScheduledRun
	// A resumed file can retain the restriction without authority to proceed.
	scheduleRestricted bool
	runId              Id
	agentId            Id
	billingAgentId     *Id
	runs               HarnessRunStore
	gate               HarnessGate
	approvals          HarnessApprovals
	autoVerdicts       HarnessAutoVerdicts
	emit               func(agentId Id, event *HarnessEvent) error
	// the prompts the agent has started on in the run on this device
	promptCount atomic.Uint64
	// when this device opened the run, Unix milliseconds: a thread open before then is not its work's
	openedMillis int64
	// lazily populated by work_plan and work_items for this agent and run
	work agentWorkRun
	// the root run its calls name as their affinity: the run's own where it has no root
	affinityRunId Id
	// the markers the live check wrote in the run, with their values, in memory alone (DESIGN-COMPUTE §37.8)
	fills ScrubRunFills
	// Revoked on close, after all of this run's tool calls have settled.
	humanInput atomic.Pointer[HumanInput]
	// the row and deadline its parked calls wait under, nil for their kinds' (harness_wait_park.go)
	parkPolicy atomic.Pointer[harnessParkPolicy]
	// The person's own messages to the run as they entered its context, each kept as the URLs it holds, one a line:
	// what §22.5's listed-URL rule reads of them (fetch_listed.go).
	personLock   sync.Mutex
	personInputs []string
}

// A run over args. It creates a native run file if needed and persists its starting taint and marks before returning.
func NewHarnessRun(ctx context.Context, args *HarnessRunArgs) (*HarnessRun, error) {
	if args == nil || args.Runs == nil || args.RunId == (Id{}) || args.AgentId == (Id{}) {
		return nil, ErrHarnessRunInvalid
	}
	run := &HarnessRun{
		harness:        args.harness,
		runId:          args.RunId,
		agentId:        args.AgentId,
		billingAgentId: args.billingAgentId,
		affinityRunId:  args.RunId,
		runs:           args.Runs,
		gate:           args.Gate,
		approvals:      args.Approvals,
		autoVerdicts:   args.AutoVerdicts,
		emit:           args.Emit,
	}
	if args.AffinityRunId != (Id{}) {
		run.affinityRunId = args.AffinityRunId
	}
	if args.harness != nil {
		run.openedMillis = clockOrReal(args.harness.clock).Now().UnixMilli()
	}
	run.schedule, _ = ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
	scheduled := ctx.Value(approvalScheduleContextKey{}) != nil
	err := args.Runs.Create(ctx, &RunFile{RunId: args.RunId, Harness: HarnessRunHarnessName, NativeHarness: true, Program: harnessProgramCopy(args.Program),
		AgentName: args.AgentName, Launch: args.Launch, Scheduled: scheduled, Asker: args.Asker})
	run.scheduleRestricted = scheduled
	if errors.Is(err, ErrRunExists) {
		previous, readErr := args.Runs.Get(args.RunId)
		if readErr != nil || previous == nil || scheduled && !previous.Scheduled {
			return nil, ErrHarnessRunInvalid
		}
		run.scheduleRestricted = previous.Scheduled
	}
	if err != nil && !errors.Is(err, ErrRunExists) {
		return nil, err
	}
	for _, reason := range args.TaintReasons {
		if err := run.Taint(ctx, reason); err != nil {
			return nil, err
		}
	}
	if args.Marks != 0 {
		if err := run.Mark(ctx, args.Marks); err != nil {
			return nil, err
		}
	}
	if args.AutoFlagged {
		if err := args.Runs.FlagAuto(ctx, args.RunId); err != nil {
			return nil, err
		}
	}
	return run, nil
}

// The markers the live check wrote in the run, with their values (DESIGN-COMPUTE §37.8's fills row).
func (self *HarnessRun) ScrubFills() *ScrubRunFills {
	return &self.fills
}

// The run's id.
func (self *HarnessRun) Id() Id {
	return self.runId
}

// The agent whose run it is.
func (self *HarnessRun) AgentId() Id {
	return self.agentId
}

// The signed agent that owns the run's charges, or live, the Harness's own id for the agent, where it has none.
func (self *HarnessRun) agentForBilling(live Id) Id {
	if self != nil && self.billingAgentId != nil && *self.billingAgentId != (Id{}) {
		return *self.billingAgentId
	}
	return live
}

// The root run the run's calls share a prefix with: its own where it has no root (entry 25 §50.6).
func (self *HarnessRun) AffinityRunId() Id {
	return self.affinityRunId
}

// Gives the router the live run and agent handles, the run's billing subject, and where its prefix is warm: every
// call of the run, a retry and a compaction's summary call among them, names the run's root, so the router keeps it
// where its prefix was written (entry 25 §50.6, D-CACHE-8).
func (self *HarnessRun) bindInferRequest(request *InferRequest) {
	runId, agentId := self.runId, self.agentId
	request.RunId = &runId
	request.AgentId = &agentId
	request.billingAgentId = self.billingAgentId
	request.affinity = &InferAffinity{RunId: self.affinityRunId}
}

// Counts a prompt the agent starts on: one sent while it was idle, or a follow-up taken up once no work remained.
func (self *HarnessRun) startPrompt() {
	self.promptCount.Add(1)
}

// How many prompts the agent has started on in the run on this device, which tells one prompt's calls from the next's: a
// summary's cap is one prompt's (§23.4).
func (self *HarnessRun) PromptCount() uint64 {
	return self.promptCount.Load()
}

// Takes the person's own message text, a prompt, steer or follow-up of theirs, as it enters the run's context or is
// read back from its journal. One naming no URL counts too: each is new input (§22.5).
func (self *HarnessRun) addPersonInput(text string) {
	urls := strings.Join(FetchTextUrls(text), "\n")
	if inputs := self.safetyInputs(); inputs != nil {
		// what the person names is known to them, and what an action copies of it is not scored (§27.6)
		inputs.PersonWords(self.runId, text)
	}
	self.personLock.Lock()
	defer self.personLock.Unlock()
	self.personInputs = append(self.personInputs, urls)
}

// The person's own messages to the run so far, in order, each as the URLs it holds, one a line.
func (self *HarnessRun) personInputUrls() []string {
	self.personLock.Lock()
	defer self.personLock.Unlock()
	return slices.Clone(self.personInputs)
}

// Taints the run for good, write-ahead: fsynced before this returns, so the caller lets the data that tainted it
// reach the model or return only after. An error fails the caller's call; the run reads tainted all the same.
func (self *HarnessRun) Taint(ctx context.Context, reason RunTaintReason) error {
	if role := self.crossingRole(); role != nil && reason == harnessContainerTaint {
		return self.enterContainer(ctx, role)
	}
	if call, ok := HarnessCallFromContext(ctx); ok && reason == RunTaintUntrustedData && call.run == self && call.beginRead() {
		return self.taintCovered(ctx)
	}
	return self.runs.Taint(ctx, self.runId, reason)
}

// The safety classifier's inputs of this device's runs, nil where it keeps none.
func (self *HarnessRun) safetyInputs() *SafetyInputs {
	if self.harness == nil || self.harness.questions == nil {
		return nil
	}
	return self.harness.questions.safetyInputs()
}

// Taints the run for untrusted text its model reads next, and registers text as one of the inputs the safety classifier
// scores (§27.6).
func (self *HarnessRun) taintReading(ctx context.Context, text string) error {
	if err := self.taintCovered(ctx); err != nil {
		return err
	}
	self.registerRead(text)
	return nil
}

// Taints the run for a read its caller registers with registerRead before the model has it. The read counts as covered
// before the taint counts it: no action decided meanwhile can come of a text no model has read, and one that found the
// run a read short would end the run's automatic approvals.
func (self *HarnessRun) taintCovered(ctx context.Context) error {
	inputs := self.safetyInputs()
	if inputs != nil {
		inputs.Cover(self.runId, 1)
	}
	err := self.runs.Taint(ctx, self.runId, RunTaintUntrustedData)
	if err != nil && inputs != nil {
		inputs.MarkUnknown(self.runId, "the taint of an untrusted read did not persist")
	}
	return err
}

// Registers text, as the model reads it, for the classifier to score. Its session entry is written later, so a review
// knows the input by its hash.
func (self *HarnessRun) registerRead(text string) {
	if inputs := self.safetyInputs(); inputs != nil {
		inputs.Register(self.runId, &SafetyInputItem{Text: text, Held: SafetyInputHeldHash})
	}
}

// Whether the run is tainted: true too where its file is missing or unreadable.
func (self *HarnessRun) Tainted() bool {
	return self.runs.Tainted(self.runId)
}

// Why the run is tainted, each reason once.
func (self *HarnessRun) TaintReasons() []RunTaintReason {
	return self.runs.TaintReasons(self.runId)
}

// Marks the run for good with each mark set in marks, write-ahead: fsynced before this returns, so the caller lets the
// data that gave them leave only after. An error fails the caller's call.
func (self *HarnessRun) Mark(ctx context.Context, marks HarnessMark) error {
	if role := self.crossingRole(); role != nil && marks&HarnessMarkPrivate != 0 {
		release, err := self.takeCrossing(ctx)
		if err != nil {
			return err
		}
		defer release()
		if err := self.crossing(ctx, role, true); err != nil {
			return err
		}
	}
	for _, name := range marks.Names() {
		if err := self.runs.Mark(ctx, self.runId, name); err != nil {
			return fmt.Errorf("the run's %s mark did not persist: %w", name, err)
		}
	}
	return nil
}

// The run's marks. Where they do not read, every mark with the error, so a caller that ignores the error still fails
// closed.
func (self *HarnessRun) Marks() (HarnessMark, error) {
	names, err := self.runs.Marks(self.runId)
	if err != nil {
		return harnessMarkAll, err
	}
	return HarnessMarkOf(names), nil
}

// Only the outward request carries a clean schedule's reason to ask.
// The run and any other message retain the actual taint state.
func (self *HarnessRun) scheduledRequestReasons() []RunTaintReason {
	reasons := self.TaintReasons()
	if self.scheduleRestricted && len(reasons) == 0 && !self.Tainted() {
		return []RunTaintReason{RunTaintReason(approvalScheduledScopeReason)}
	}
	return reasons
}
