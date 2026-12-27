//go:build !ios_extension && !sidecar_http

// An agent of the Harness (DESIGN-COMPUTE §7.4): §7.4's HarnessAgent, the interface value NewAgent returns (the design
// writes *HarnessAgent, a pointer to an interface, whose intended reading is the interface itself). An agent is one
// run: NewAgent registers it (§20.5), opens its run (harness_run.go), makes its workspace in the local profile,
// picks its tools within the tool budget (harness_tool_set.go), and journals Pi's versioned
// system message: the run's cache salt as its first line (§6.6, infer_cache_salt.go), then the sidecar skill, before any
// other instruction (R-SKILL-1, R-HARN-7), then the person's standing instructions (§33.7, harness_instructions.go) and
// the spec's instructions, then each tool's schema. A run that continues or forks another keeps that run's salt, and a
// launched child takes its parent's, its root's (DESIGN-SECOND-PASS.md entry 25 §50.6, D-CACHE-9); any other draws its
// own. A launched child on its parent's model may declare its parent's head (harness_cache_affinity.go).
//
//   - Prompt starts a run of turns and returns once it is accepted, refused while the agent runs (use Steer or
//     FollowUp); WaitForIdle waits for the run to settle.
//   - Steer queues text delivered after the current turn, before the next model request; FollowUp queues text
//     delivered once no tool call or steer remains, before the run ends; each change of the queues emits
//     queue_update.
//   - Abort ends the turn; the run settles with stop reason aborted.
//   - SetModel takes effect at the next call, which passes the router's checks, and journals a model_change naming
//     who changed it; ModelSwitchCost says first what the change costs the run's cache, and ChangeModelForPrice takes
//     a cheaper model only where that pays (harness_cache_affinity.go).
//   - Compact compacts the context now, with instructions, while the agent is idle.
//   - Close ends the run for good, removing its workspace; its card stays (§20.7).
//
// Safe for concurrent use: the agent's state is under stateLock, and its loop runs on one goroutine at a time.

package sidecar

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// §7.4's spec of an agent.
type HarnessAgentSpec struct {
	// A person's explicit delivery check. Nil inherits the member default
	// for a program or unattended run, and leaves an attended agent off.
	Reviewer *HarnessReviewer
	// A person's acknowledgment of the exact named reviewer's disclosure.
	ReviewerDisclosure *HarnessReviewDisclosure
	// Inherited from a later step by the native launch path only.
	laterStep bool
	// Signed duration from the program manifest. Only the entry agent
	// receives these settings, children inherit their own bounded clocks.
	programWindow     time.Duration
	programItemWindow time.Duration
	continuousProgram bool
	programStart      bool
	// A default absolute bound below the person's and the program's deadline.
	Deadline time.Time
	// The type is chosen by the person or the program, never inferred from a prompt.
	Task   string
	picked bool
	// The folder a person's session was started in, as threadSessionFolder resolves it: its open threads are the
	// agent's context (§36.14). It names no place the agent may write, and only the person's own command sets it.
	Folder string
	// A single advisory upon opening an allowed row below the recommendation threshold.
	pickWarning string
	// Restricts a prompt to reads until the person accepts the plan.
	PlanFirst bool
	// Keep a single workspace when the bench suggests concurrent attempts.
	SingleAttempt bool
	// Set only by a native launch, never taken from an agent or user command.
	attemptDir string
	// Whether the agent only helps on idle cores, set the same way (harness_deadline_idle.go).
	helps bool
	// The clone a later item's child works in, set the same way (harness_deadline_beside.go).
	itemDir string
	// auto (the default) hedges only while a person attends the run.
	Hedge HarnessHedge
	// Registered at start (§20.5); empty takes the harness config's default.
	Name string
	// A canonical name (§6.3), or an alias.
	Model string
	// Only the person can pair a mentor or choose a fallback. Neither is accepted on agent_launch.
	Mentor                  string
	MentorLabelAcknowledged bool
	Fallback                string
	// A person-supplied command, run only inside the enclave profile.
	Test string
	// local or enclave; empty reads the Harness's own, local on a device and enclave in an enclave's Harness.
	Profile HarnessProfile
	// A subset of the profile's tools; empty takes the profile's whole set within the tool budget.
	Tools []string
	// The launching agent, for sub-agents (§7.9).
	Parent *Id
	// USD per day, per month and per run (§16.4); nil spends from no agent budget.
	Budget *HarnessBudget
	// After the sidecar skill and the person's standing instructions, before the person's prompt.
	Instructions string
	// The turns one prompt runs; 0 takes HarnessSettings.MaxTurnCount.
	MaxTurnCount int
	// The program the agent belongs to (DESIGN-COMPUTE §29.5), which its run's root and its card name: nil for a new
	// session's first agent, which takes a new prompt program's id where the Harness records programs; a run of an
	// imported or scheduled program names that program; a launched child takes its parent's, and no other.
	Program *Id
	// A subagent of a connected harness (harness_subagent.go): the session that asked, which the run file names, and
	// whose agent's budget the run's calls are charged to (BillingAgentId). Nil for every other agent.
	Asker *RunAsker
	// The agent whose budget and charges the run's calls use, in place of the registration's: a subagent's asking
	// session agent (DESIGN-MCP.md §51.11; §16.4). Nil keeps the registration's.
	BillingAgentId *Id
	// Files the RepoCreates of the repos the agent registers with (§20.5), for a person's confirmed command alone: a
	// daemon's evs client files none by itself. Nil leaves them to the client.
	fileStatement EvsFileStatementFunction
}

// An agent's budget (§16.4), in nano-USD a day, a month and a run; 0 for none on that period. Its id is what a call's
// InferBudgetRef names.
type HarnessBudget struct {
	Id           Id
	DayNanoUsd   uint64
	MonthNanoUsd uint64
	RunNanoUsd   uint64
}

// §7.4's agent.
type HarnessAgent interface {
	// Starts a run of turns on text and images, refused while running: use Steer or FollowUp. The text is trusted, as
	// the person's; PromptAs takes it from another origin.
	Prompt(ctx context.Context, text string, images [][]byte) error
	// Delivered after the current turn, before the next model request, as the person's.
	Steer(text string)
	// Delivered when the agent has no more work, before the run ends, as the person's.
	FollowUp(text string)
	// Prompt, Steer and FollowUp from origin (§7.10's origins, D-HARN-8): text from an origin that is not trusted
	// taints the run first, write-ahead, and reaches the model between untrusted-data markers naming its sender, so a
	// failed taint refuses the text. A prompt refused while running delivers nothing and taints nothing.
	PromptAs(ctx context.Context, origin *HarnessOrigin, text string, images [][]byte) error
	SteerAs(ctx context.Context, origin *HarnessOrigin, text string) error
	FollowUpAs(ctx context.Context, origin *HarnessOrigin, text string) error
	// Whether the agent's run is working on a prompt now, so a new one is refused.
	Running() bool
	// Ends the turn; the stop reason is aborted.
	Abort()
	// Returns once the agent is idle, or ctx ends.
	WaitForIdle(ctx context.Context) error
	// Adds a listener of the agent's events, in order, on its own goroutine; the answer removes it.
	Subscribe(listener func(*HarnessEvent)) (unsubscribe func())
	// Takes effect at the next call, which passes the router's checks.
	SetModel(model string) error
	// What switching the run to model would cost its cache now, which a person's switch shows before it applies
	// (DESIGN-SECOND-PASS.md entry 25 §50.6, D-CACHE-29).
	ModelSwitchCost(ctx context.Context, model string) (*HarnessModelSwitchCost, error)
	// Takes model at the next call only where the change pays for its cache over remainingInputTokens, the run's
	// expected input still to come (D-CACHE-29): the cost, and whether it changed.
	ChangeModelForPrice(ctx context.Context, model string, remainingInputTokens int64) (*HarnessModelSwitchCost, bool, error)
	// Compacts the context now, with instructions, while idle.
	Compact(ctx context.Context, instructions string) error

	// The agent's id, its registered name, and its run.
	Id() Id
	Name() string
	Run() *HarnessRun
	// Takes up a run paused at an item boundary when the app left the foreground (§6.5, §20.7).
	Resume(ctx context.Context) error
	// Ends the run for good: the loop stops, the workspace is removed.
	Close()
}

// One node of the agent's context, as the loop holds it for compaction: its entry and its estimated tokens.
type harnessContextNode struct {
	entry  *HarnessPiEntry
	tokens int64
	// The node predates the salt patch of a reopened run.
	needsCacheSaltPatch bool
	// The node predates the system message of the run's newest strength change (harness_strength_dispatch.go).
	needsStrengthPatch bool
	// The node predates the run's newest tools_load patch (harness_tools_load_run.go).
	needsToolsLoadPatch bool
}

// One agent.
type harnessAgent struct {
	cacheBurst *harnessCacheBurst
	lease      *harnessSessionLease
	// A verified short-lived head, retired by another call or the end of this run.
	warmHead *harnessCacheHead
	// Open while an answer still comes, closed once the head its call leaves is kept or given up.
	answering  chan struct{}
	cacheWaits map[HarnessWaitCause][]time.Duration
	// Accessed only by the serialized turn loop.
	pickWarningShown bool
	// Exact personal choices, inherited by a program’s children.
	programPlans map[string]string
	// The program's own Program.QuestionTimeout, inherited by its children: zero where it names none.
	programQuestionTimeout time.Duration
	// Pending person edits, guarded by stateLock.
	fileNotices map[fileIdentity]*fileAgentNotice
	// The person's saves on their other devices (file_open_notice_device.go), guarded by stateLock.
	fileDeviceSaves fileDeviceSaves
	// Active in the program's entry agent alone. Never copied into a manifest or a continuation.
	refinement        *InferCatalogResolution
	refinementStarted bool
	refinedText       string
	// The cap a person raised this run to; 0 before a raise.
	raisedRunNanoUsd atomic.Uint64
	// The caps a person raised the agent's own day's and month's budgets to, each until its period ends; the map is
	// replaced whole. Nil before a raise.
	raisedPeriods atomic.Pointer[map[ComputeBudgetPeriod]harnessPeriodRaise]
	// The registry of open runs names the agent's own workspace, so a restart takes the run up with its files.
	workspaceRecorded atomic.Bool
	// The run was cut off by its host's stop and is taken up again, so its workspace is not removed.
	workspaceStays atomic.Bool
	// Everything the closed agent's own workspace held is on EVS, and the workspace is gone or about to go.
	workspaceSaved    atomic.Bool
	restrictedProgram bool
	deadline          harnessDeadlineState
	delivery          harnessDelivery
	// What helps the open first pass on idle cores, nil where nothing does.
	idleHelp      atomic.Pointer[harnessIdleHelp]
	reader        *harnessReaderSchema
	parkedWorkers sync.WaitGroup
	paths         []string
	harness       *Harness
	id            Id
	statusCardId  Id
	name          string
	spec          *HarnessAgentSpec
	profile       HarnessProfile
	run           *HarnessRun
	workspace     *harnessWorkspace
	workspaceRef  *harnessWorkspaceRef
	// What a helper read of the workspace while the agent waited for its model (harness_host_help.go).
	readAhead    harnessReadAhead
	branches     []harnessChildBranch
	lastBranches []harnessChildReport
	// The files of a reviewed prompt from before the run changed them, which its write tools add to. Nil where the
	// prompt has no delivery reviewer.
	reviewBase atomic.Pointer[harnessReviewBase]
	// the end check's state for the prompt in progress (harness_thread_check.go), touched only on the run's goroutine
	threadCheck harnessThreadCheck
	// what its children's end checks left for its own, and whether that check is still to come (harness_thread_children.go),
	// both under stateLock and both a root's alone
	childThreads     []*harnessChildThreads
	childThreadsOpen bool
	toolSet          *harnessToolSet
	subscribers      *harnessSubscribers
	workEvents       harnessWorkEvents
	maxTurns         int
	// what works its prompts in place of the Harness's own loop, nil for the loop
	driver harnessAgentDriver
	// ends with the agent
	lifeCtx    context.Context
	lifeCancel context.CancelFunc

	// Only the owning turn changes the pending summary. Close joins its
	// last worker after canceling the agent lifetime and settling the turn.
	ahead     *harnessAheadSummary
	summaries sync.WaitGroup
	jobs      harnessJobs

	stateLock sync.Mutex
	model     string
	// the strength the context was built for (harness_strength_dispatch.go)
	strength HarnessStrength
	// whether the model's calls spend the compute balance, as a local model's and a plan's don't
	spends bool
	// Immutable for the lifetime of this run.
	controls         HarnessModelSettings
	deadlineDefaults HarnessDeadlineDefaults
	// the run's cache salt line, which a change in strength's skill section starts with
	saltLine string
	// the sections the run's strength changes gave, which a branch from before the newest carries
	strengthPatchSections []*HarnessPiSection
	// the tools tools_load declared and accepted (harness_tools_load.go)
	toolsLoad harnessToolsLoadState
	// the edit context_edit accepted and the evidence of the run's results (harness_context_edit.go)
	contextEdit harnessContextEditState
	// a SetModel waiting for the next call, and who asked
	providerChoice   *harnessProviderChoice
	pendingModel     string
	pendingChangedBy string
	// The model a scheduled run's calls are held to, as its approval names it, once the run moved to its fallback;
	// empty while it runs on its own.
	scheduledModel string
	running        bool
	closed         bool
	// closed as its host stops, so that the next daemon takes its run up
	leftByHost    bool
	closeWorkDone chan struct{}
	idle          chan struct{}
	// agent_settled is out and the run is only leaving, its last record with it, so a prompt waits instead of being
	// refused (startPromptRun)
	leaving bool
	// the compaction a person asked for, while it works
	pressed   *harnessPressedCompaction
	cancelRun context.CancelFunc
	steering  []*harnessQueued
	followUps []*harnessQueued
	// the session tree: the system node in force, and the leaf the next node hangs from
	systemNodeId string
	leafNodeId   string
	// The salted skill to record on summaries that branch before a reopened run's patch.
	reopenedSaltedSkill string
	// the context the next request carries, for compaction: the nodes after the system message, oldest first
	contextNodes []*harnessContextNode
	// an item the loop paused before, when the app left the foreground
	paused *harnessPause
	// Work plan reminders, restored before the agent opens and then owned by its turn loop.
	workPlanReminder agentWorkPlanReminder
	// What a mechanical summary says of the run (harness_summary_facts.go), restored and owned the same way.
	summaryFacts harnessSummaryFacts
	// Owned by the active prompt, including while it is parked.
	reviewStart harnessReviewStart
	reviewer    *harnessDeliveryReviewer
	amplifier   harnessAmplifier
	// The files refused to the agents under this one, beside its own in the amplifier (harness_deadline_refused_kept.go).
	childRefusals harnessChildRefusals
	// How many commands of its own the agent has ended, over all its prompts. Its amplifier holds a prompt's by digest.
	commandCount int
	// The immutable teacher pack whose lines this prompt actually advertised.
	taught   HarnessTeacherPack
	guidance harnessRepositoryGuidance
	// Set by the first enclave prompt and retained for subsequent checks.
	environmentRead bool
	repositoryTest  string
	// Set for a template's run alone, before its first prompt: the facts its situation note opens with. The runner
	// checks its finished work, so the Harness's own check of an answer is off (DESIGN-COMPUTE §41.8).
	template   *harnessTemplateTask
	enclaveDir string
	// Authenticated person messages, protected by stateLock.
	memory         harnessMemoryPrompt
	planning       harnessPlanning
	planCard       *harnessPlanCard
	personMessages []harnessPersonMessage
	personBytes    int
	mentor         harnessMentor
	// The pairing follows the agent's card. A launched child's and a named program's run keep their definition's.
	cardMentor        bool
	lastGraphReminder string
	// The journaled original prompt, updated by the turn loop and restored before the agent opens.
	questionPrompt harnessQuestionPromptPosition
	// Read before publication and handed to the broker once reopening succeeds.
	reopenedQuestions []*harnessQuestionWait
	// The parked calls a restart takes up, watched once the agent is open (harness_wait_reopen.go).
	reopenedParks []*harnessParkedCall
	// Whether the reopened run's record holds a parked call, one that still waits or not.
	parkedBefore bool
	// The run's aggregate usage and the meter's elapsed-time clock.
	meter harnessMeterAccounting
	// The worker's last response and its turn in the prompt, for a meter with no tool call after it. The turn loop's own.
	lastResponse *harnessResponseUsage
	lastTurn     int
	// Owned by the prompt's turn worker.
	progress harnessProgress
	// The labeler of the agent's calls' cache misses and the planned breaks noted since its last call (entry 25 §50.5,
	// D-CACHE-23; harness_cache_miss.go).
	cacheMiss harnessCacheMissState
	// the agent that launched this one, nil for a root agent; its depth along that chain, 1 at a root (§7.9)
	parent *harnessAgent
	step   *harnessStepReceipt
	// The plan's step this agent was launched for, nil for any other agent.
	place *harnessStepPlace
	// How often the agent was told to stop, and what ends the moves of its
	// plan's steps that are under way (harness_host_move.go).
	stopCount int
	moves     map[*harnessStepPlace]context.CancelFunc
	// What a later child has written in its parent's folder, for its undo.
	changes harnessChildChanges
	depth   int
	// the tools the run's head declares that its set does not hold: a child's parent's, on a form whose tools lead the
	// prefix (harness_cache_affinity.go), which a change in strength never declares again
	headExtra []string
	// The entry agent owns the observed working clock of its tree.
	workActivity agentWorkActivity
	// The final numbers kept by a closing agent while its last private views drain.
	closedWorkProgress *agentWorkTerminal
	// The final report requested by an admitted local Work observer.
	workCloseReport *harnessWorkCloseReport
	// Pending published tips, removed once a merge contains them.
	childTips map[harnessChildBranch]string
	// The tip of each child's branch that a merge last took.
	mergedTips map[harnessChildBranch]string
	// the children this agent launched, by id
	childIds map[Id]bool
	// who had this child stopped, for what its parent hears of it (tellParent)
	stoppedBy harnessStopper
	// whether the agent's prompt holds one of the Harness's work slots (harness_launch.go)
	workSlotHeld bool
	runSlotsOnce sync.Once
	runSlots     chan struct{}
	// parkedWorkers whose outcome will wake the agent, and who hears that some of its work ended (harness_agent_rest.go)
	wakingCount int
	onWorkEnded func()
	// the last run's final assistant message and its stop reason, which agent_wait answers
	lastMessage    *HarnessPiMessage
	lastLeftOpen   []*HarnessThreadView
	lastStopReason string
	// The disclosure the last stop named, empty for any other stop.
	lastDisclosureStop string
	// The model call's refusal the last stop came from, nil for any other stop.
	lastFailure *InferError
	// What the last run's error said, for this device alone.
	lastError string
	// A scheduled failed delivery remains failed while the person decides.
	failedDelivery *HarnessReview
	// The instant the isolated prompt became idle, under stateLock.
	attemptIdleAt time.Time
	// The completed prompt's independent check. Never read another agent's live amplifier.
	lastCheckPassed bool
	// What the last prompt's check found, for the agent's card, under stateLock; its status is empty while a prompt runs.
	lastCheck       harnessOutcome
	lastTypedPassed bool
	// A new session's prompt program this Harness drew, until its first version is recorded (program_session.go).
	remoteChildren map[Id]harnessRemoteReference
	ordinaryPrompt bool
	promptProgram  *harnessPromptProgram
	// The run's program is the one its own first prompt, or its parent's, was filed as.
	filedProgram bool
	// the plan the program declares, until the first prompt starts from it, and the one the person approved, until the
	// run settles (program_kept_work.go)
	programWork         *AgentWorkPlan
	programWorkApproved bool
	approvedWork        *AgentWorkPlan
}

// Starts an agent on spec: registered, its run opened, its workspace made, its tools picked within the tool budget and
// Pi's versioned system message journaled. Refused without the skill, the journal or the store, for a profile this
// Harness does not serve, and for a spec naming tools past the budget or outside the profile.
func (self *Harness) NewAgent(ctx context.Context, spec *HarnessAgentSpec) (HarnessAgent, error) {
	agent, err := self.startAgent(ctx, spec, &harnessAgentStart{})
	if err != nil {
		return nil, err
	}
	return agent, nil
}

// A continuation's starting context (§24.7, CTXH's continue and fork): the run and node the new run hangs from, the
// rebuilt context's nodes in order, and the taint and marks the nodes it takes give it.
type HarnessContinuation struct {
	// Measured successor only, never populated by a continuation request.
	reopen *sessionEnclaveTransfer
	// Exact continuation use, never parsed from model or app arguments.
	effect       []byte
	ParentRunId  Id
	ParentNodeId string
	Nodes        []*HarnessPiEntry
	// The system messages in force at the node, oldest first, which the new run's own patch: what it declares beside its
	// own tools, and takes back where its model holds less (harness_continue_tools.go).
	Systems      []*HarnessPiEntry
	TaintReasons []RunTaintReason
	Marks        HarnessMark
	// Automatic approvals ended in the continued run, so they start ended in this one (§27.8's run_flagged).
	AutoFlagged bool
	// The continued run's model where the new run takes another: its first model_change names it as the one it
	// replaced (§24.7, CTXH-M11-05). Empty where the model is the same.
	PreviousModel string
	// The cache salt's line the continued run's system text starts with, which the new run keeps (§6.6). Empty where the
	// text taken over starts with none: the new run draws its own.
	CacheSaltLine string
	// The continued run is the person's own session, which only its first prompt made a program (promptSession). They
	// have it open, so it stays an attended agent and takes no program's reviewer (§49.10).
	attended bool
}

// Starts an agent's run on a context the journal rebuilt (CTXH's continue and fork): its first node hangs from the
// continued run's node, and it starts tainted and marked as the nodes it takes are.
func (self *Harness) Continue(ctx context.Context, spec *HarnessAgentSpec, continuation *HarnessContinuation) (HarnessAgent, error) {
	if continuation == nil || continuation.ParentRunId == (Id{}) || continuation.ParentNodeId == "" {
		return nil, fmt.Errorf("%w: a continuation names the run and node it continues", ErrHarnessSpecInvalid)
	}
	if journal, native := self.journal.(*harnessSessionJournal); native &&
		journal.hasInterruptedStrengthTransition(continuation.ParentRunId, continuation.ParentNodeId) {
		return nil, fmt.Errorf("%w: the parent path has an interrupted Harness strength transition", ErrSessionContinueRefused)
	}
	agent, err := self.startAgent(ctx, spec, &harnessAgentStart{continuation: continuation})
	if err != nil {
		return nil, err
	}
	return agent, nil
}

// Works a driven agent's prompts (harness_driven.go): one prompt to its end, and whatever came for the agent meanwhile.
// It settles the run. A driven agent's model and context are its own harness's, so neither is changed from here.
type harnessAgentDriver interface {
	prompt(ctx context.Context, agent *harnessAgent, input *harnessInput)
}

// The agent's loop is another harness's, which keeps its own model and context.
var ErrHarnessDriven = errors.New("this agent runs in its own harness, which keeps the model and the context it was started with")

// How an agent starts beside its spec: a continuation's rebuilt context, or a launch's parent (harness_launch.go),
// which the agent is the child of, its depth along the parent chain the Harness holds, the taint and marks it starts
// with, and its first node, a link back to the parent's run and node, a root, so its context never takes in the
// parent's (§24.4).
type harnessAgentStart struct {
	// What works the agent's prompts in place of the Harness's own loop, nil for the loop (harness_driven.go).
	driver         harnessAgentDriver
	review         harnessReviewStart
	programVersion Id
	// The plan the program declares, which its entry agent's run starts from, and whether the person approved it: a
	// trusted prompt program's, which only their Go or their edit writes.
	programWork         *AgentWorkPlan
	programWorkApproved bool
	cacheBurst          *harnessCacheBurst
	remoteParent        AgentName
	remoteGroup         *Id
	// Present only on a program’s checked entry.
	programPlans           map[string]string
	programQuestionTimeout time.Duration
	// Set by the program runner only after checking consent against the live catalog.
	refinement        *InferCatalogResolution
	restrictedProgram bool
	reader            *harnessReaderSchema
	step              *harnessStepReceipt
	place             *harnessStepPlace
	paths             []string
	workspace         string
	// A later item's own copy of the files on a device, which the agent takes as its workspace.
	files        *harnessWorkspaceRef
	continuation *HarnessContinuation
	parent       *harnessAgent
	depth        int
	taintReasons []RunTaintReason
	marks        HarnessMark
	// A template's run, whose own checks decide it (program_template_agent.go).
	template *harnessTemplateTask
	// Declares no tool, whatever the approval and the spec allow.
	toolless bool
	// the child's root link, its parent's run and the node it launched from
	link *HarnessPiLink
	// what the child takes from its parent's head, read at the launch (harness_cache_affinity.go)
	parentHead *harnessParentHead
}

// The tool budget for model: the catalog's entry for it, resolved.
func (self *Harness) modelEntry(ctx context.Context, model string) (*InferCatalogResolution, error) {
	catalog, err := inferCatalogForModel(ctx, self.router, model)
	if err != nil {
		return nil, err
	}
	selection, err := catalog.Resolve(model, "")
	if err != nil {
		return nil, err
	}
	return selection, nil
}

// NewAgent, Continue and Launch.
func (self *Harness) startAgent(ctx context.Context, spec *HarnessAgentSpec, start *harnessAgentStart) (*harnessAgent, error) {
	continuation := start.continuation
	spec, err := self.resolveTask(ctx, spec)
	if err != nil {
		return nil, err
	}
	if spec == nil || spec.Model == "" {
		return nil, fmt.Errorf("%w: no model", ErrHarnessSpecInvalid)
	}
	switch spec.Hedge {
	case "", HarnessHedgeAuto, HarnessHedgeOn, HarnessHedgeOff:
	default:
		return nil, fmt.Errorf("%w: hedge must be auto, on or off", ErrHarnessSpecInvalid)
	}
	personal, questionTimeout := start.programPlans, start.programQuestionTimeout
	if start.parent != nil {
		personal, questionTimeout = start.parent.programPlans, start.parent.programQuestionTimeout
	}
	if ProgramPlanModel(spec.Model) && (personal != nil || start.parent != nil || spec.Program != nil) && personal[spec.Name] != spec.Model {
		return nil, ErrProgramPlanChoice
	}
	if list := self.liveCheck.activeList(); list != nil && list.settings.Environment != nil {
		if err := list.NoteVariables(list.settings.Environment()); err != nil {
			return nil, err
		}
	}
	// Own the initial tool ceiling before startup callbacks.
	scheduled, err := start.scheduled(ctx, spec)
	if err != nil {
		return nil, err
	}
	ctx = scheduled.modelContext(ctx, spec.Model)
	toolCeiling := scheduled.ceiling(spec.Tools)
	if start.toolless {
		if scheduled == nil {
			return nil, ErrProgramScheduleRefused
		}
		toolCeiling = []string{}
	}
	// the enclave profile runs only in an enclave's Harness, outside the agents' container (harness_container.go)
	profile, err := self.agentProfile(spec.Profile)
	if err != nil {
		return nil, err
	}
	if self.skill == nil {
		return nil, ErrHarnessSkillUnavailable
	}
	if self.journal == nil {
		return nil, ErrHarnessJournalUnavailable
	}
	if self.runs == nil {
		return nil, fmt.Errorf("%w: no run store", ErrHarnessRunInvalid)
	}
	if func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.closed
	}() || self.sessionClaims.stopping() {
		return nil, ErrHarnessClosed
	}
	skillText, err := self.skill.Text(profile)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHarnessSkillUnavailable, err)
	}
	snapshot, err := self.runInstructions(ctx)
	if err != nil {
		return nil, err
	}
	spec, err = snapshot.withHedge(spec)
	if err != nil {
		return nil, err
	}
	var deadlineDefaults HarnessDeadlineDefaults
	if snapshot.Deadline != nil {
		if !snapshot.Deadline.valid() {
			return nil, errHarnessDeadlineDefaults
		}
		deadlineDefaults = *snapshot.Deadline
	}
	resolution, err := self.turnModelEntry(ctx, spec.Model)
	if err != nil {
		return nil, err
	}
	standingInstructions := snapshot.Text
	spec = self.mentorForStart(ctx, spec, resolution, snapshot.mentors)
	// the selected model's verified record picks the strength, and the strength the prompt and the tools (harness_strength_prompt.go)
	strength := self.selectionStrength(resolution)
	controls := self.selectedSettings(resolution)
	if start.template.isMeasured() {
		// how busy the host is decides which command becomes a job, and it must change nothing an arm reads (§41.19)
		controls.Jobs = HarnessSwitchOff
	}
	skillText = self.withThreadGuidance(strength, controls, skillText)
	toolSet, err := scheduled.toolSet(self.settings.parallelFor(controls), self.tools, strength, controls.TypedTools.enabled(false), profile, toolCeiling, skillText,
		harnessToolBudget(self.settings, resolution.Entry))
	if err != nil {
		return nil, err
	}
	toolSet.editFormat(resolution.Entry.Amplifiers.EditFormat)
	if err := self.addMentor(ctx, spec, resolution, toolSet, harnessStrengthSkillText(strength, skillText)); err != nil {
		return nil, err
	}
	// a launched child on its parent's model declares its parent's head where it can (harness_cache_affinity.go)
	head := harnessOwnHead(toolSet)
	if start.parentHead != nil && continuation == nil {
		head = self.childHead(start.parentHead, resolution, strength, toolSet)
	}

	program, newPromptProgram, err := self.agentProgram(spec, start)
	if err != nil {
		return nil, err
	}
	agentId, runId := NewId(), NewId()
	if continuation != nil && continuation.reopen != nil {
		agentId = continuation.reopen.held.Agent
		start.depth = continuation.reopen.held.Depth
	}
	if scheduled != nil && start.parent == nil {
		runId = scheduled.root
	}
	lease, err := self.sessionClaims.acquire(ctx, runId)
	if err != nil {
		return nil, err
	}
	published := false
	defer func() {
		if !published {
			lease.release()
		}
	}()
	if start.programVersion != (Id{}) && spec.Program != nil && continuation == nil && start.parentHead == nil {
		start.cacheBurst = self.cacheBursts.begin(self.clock.Now(), *spec.Program, start.programVersion, runId, resolution)
	}
	registration := &HarnessAgentRegistration{AgentId: agentId, RunId: runId, Name: spec.Name,
		Model: resolution.Name, Profile: profile, Parent: spec.Parent, Program: program, remoteParent: start.remoteParent,
		scheduled: scheduled != nil && program != nil, fileStatement: spec.fileStatement}
	var name string
	if continuation != nil && continuation.reopen != nil {
		name, err = continuation.reopen.register(ctx, self, registration)
	} else {
		name, err = self.skill.Register(ctx, registration)
	}
	if err != nil {
		return nil, err
	}
	// a prompt program's definition names its agents as they registered, and any other names the agent its caller asked for
	definedName := spec.Name
	if newPromptProgram || definedName == "" {
		definedName = name
	}
	runArgs := &HarnessRunArgs{harness: self, RunId: runId, AgentId: agentId, Program: program, AgentName: definedName, Runs: self.runs, Gate: self.gate, Approvals: self.approvals,
		AutoVerdicts: self.autoVerdicts, Emit: self.Emit, TaintReasons: start.taintReasons, Marks: start.marks,
		billingAgentId: registration.billingAgentId, AffinityRunId: self.affinityRunIdOf(start, start.parentHead)}
	if start.parent != nil {
		runArgs.Launch = &RunLaunch{ParentRunId: start.parent.run.Id(), Name: name, Model: resolution.Name, Profile: string(profile), Tools: toolCeiling}
	}
	if spec.Asker != nil {
		// a subagent starts tainted, whatever its asker's own taint, and its file names who asked (§51.11)
		runArgs.Asker = spec.Asker.clone()
		runArgs.TaintReasons = append(runArgs.TaintReasons, RunTaintMcpSubagent)
	}
	if spec.BillingAgentId != nil && *spec.BillingAgentId != (Id{}) {
		billingAgentId := *spec.BillingAgentId
		runArgs.billingAgentId = &billingAgentId
	}
	if continuation != nil {
		runArgs.TaintReasons = append(runArgs.TaintReasons, continuation.TaintReasons...)
		runArgs.Marks |= continuation.Marks
		runArgs.AutoFlagged = continuation.AutoFlagged
	}
	run, err := NewHarnessRun(ctx, runArgs)
	if err != nil {
		return nil, err
	}
	workspaceRef, err := self.workspaceFor(ctx, start, toolSet, toolCeiling)
	if err != nil {
		return nil, err
	}
	maxTurns := spec.MaxTurnCount
	if maxTurns == 0 {
		maxTurns = self.settings.MaxTurnCount
	}
	specCopy := *spec
	specCopy.Tools = toolCeiling
	specCopy.Program = program
	specCopy.fileStatement = nil // the command's yes ends with the start
	start.review.program = spec.Program != nil && spec.Parent == nil && (continuation == nil || !continuation.attended)
	lifeCtx, lifeCancel := lease.lifetime()
	lifeCtx = scheduled.modelContext(lifeCtx, spec.Model)
	agent := &harnessAgent{
		driver:       start.driver,
		refinement:   start.refinement,
		reviewStart:  start.review,
		reader:       start.reader,
		enclaveDir:   cmp.Or(spec.attemptDir, spec.itemDir),
		lease:        lease,
		cacheBurst:   start.cacheBurst,
		harness:      self,
		id:           agentId,
		statusCardId: registration.statusCardId,
		cardMentor:   spec.Parent == nil && spec.Program == nil,
		name:         name,
		spec:         &specCopy,
		programPlans: personal, programQuestionTimeout: questionTimeout,
		programWork: start.programWork, programWorkApproved: start.programWorkApproved,
		profile:   profile,
		run:       run,
		workspace: workspaceRef.workspace, workspaceRef: workspaceRef,
		toolSet:          toolSet,
		subscribers:      newHarnessSubscribers(self.settings, self.log),
		maxTurns:         maxTurns,
		lifeCtx:          lifeCtx,
		lifeCancel:       lifeCancel,
		model:            resolution.Name,
		strength:         strength,
		spends:           harnessRunBudgetBinds(resolution.Entry),
		controls:         controls,
		deadlineDefaults: deadlineDefaults,
		summaryFacts:     harnessSummaryFacts{count: self.skillSettings.SummaryFactCount},
		idle:             make(chan struct{}),
		parent:           start.parent, step: start.step, place: start.place, paths: slices.Clone(start.paths),
		restrictedProgram: start.restrictedProgram,
		depth:             max(start.depth, 1),
		filedProgram:      newPromptProgram || start.parent != nil && start.parent.filedProgram,
	}
	agent.template = start.template
	for _, name := range head.tools.names {
		if _, _, held := toolSet.tool(name); !held {
			agent.headExtra = append(agent.headExtra, name)
		}
	}
	if newPromptProgram {
		agent.ordinaryPrompt = true
		agent.promptProgram = &harnessPromptProgram{}
	}
	close(agent.idle)
	if start.parent != nil && workspaceRef != start.parent.workspaceRef {
		if err := agent.admitParentBranches(ctx, start.parent); err != nil {
			workspaceRef.release()
			lifeCancel()
			return nil, err
		}
	}
	if err := agent.journalStart(ctx, skillText, standingInstructions, resolution, continuation, start, head); err != nil {
		workspaceRef.release()
		lifeCancel()
		return nil, err
	}
	if start.parent == nil || workspaceRef != start.parent.workspaceRef {
		workspaceRef.finish = agent.closeThreadWorkspace
	}
	if err := self.publishClaimedAgent(ctx, agent, continuation); err != nil {
		workspaceRef.release()
		lifeCancel()
		return nil, err
	}
	published = true
	if start.driver == nil {
		// a restart takes the run up again (harness_reopen.go). A driven agent's harness is gone with its process, and
		// whoever started it starts it again
		self.openRunStarted(agent)
	}
	if err := scheduled.register(agent); err != nil {
		agent.Close()
		return nil, err
	}
	agent.closeOnLeaseLoss()
	if scheduled != nil {
		if err := agent.openProgramThreads(ctx, resolution); err != nil {
			agent.Close()
			return nil, err
		}
	}
	// support_update reaches its agents once the client can be reached (harness_support.go)
	self.listenSupport()
	// and the messages in its inbox (agents_harness_inbox.go)
	if inboxes := self.inboxes(); inboxes != nil {
		inboxes.opened(agent)
	}
	return agent, nil
}

// Journals the agent's first nodes: Pi's versioned system message (the run's cache salt as its first line, the skill,
// the person's standing instructions, each tool's schema of head), a root, or for a continuation hanging from the
// continued run's node, or for a launched child hanging from its root link back to the parent (§24.4); the system
// messages adding the tools past HarnessSettings.SystemToolByteCount, each hanging from the one before; the run's first
// model_change; and the opening that carries the spec's instructions into the first message (harness_prefix.go).
func (self *harnessAgent) journalStart(ctx context.Context, skillText, standingInstructions string, resolution *InferCatalogResolution, continuation *HarnessContinuation, start *harnessAgentStart, head *harnessAgentHead) error {
	link := start.link
	parentSaltLine := ""
	if start.parentHead != nil {
		parentSaltLine = start.parentHead.saltLine
	}
	if start.cacheBurst != nil {
		parentSaltLine = start.cacheBurst.salt
	}
	saltLine, err := harnessCacheSaltLine(continuation, parentSaltLine)
	if err != nil {
		return err
	}
	self.saltLine = saltLine
	if self.cacheBurst != nil {
		self.cacheBurst.salt = saltLine
	}
	// the skill's section renders first, so the salt is the system text's first line; then the skills the head's
	// tools come with, after the sidecar skill (§28.4's support), and the person's standing instructions. A
	// continuation's system message patches the original, so its person's section is always written: an empty one
	// clears the instructions the continued run started with.
	sections := harnessStrengthSections(self.strength, saltLine, skillText, head.skills, standingInstructions, continuation != nil)
	// the tools past what one system message carries go in system messages right after it, before the model_change
	toolRuns := harnessPiToolRuns(harnessPiToolsOf(head.tools), self.harness.settings.SystemToolByteCount)
	now := self.harness.clock.Now()
	parentId := ""
	var parentRunId *Id
	if continuation != nil {
		parentId = continuation.ParentNodeId
		continuedRunId := continuation.ParentRunId
		parentRunId = &continuedRunId
		for _, entry := range continuation.Nodes {
			self.contextNodes = append(self.contextNodes, &harnessContextNode{entry: entry, tokens: self.entryTokens(entry)})
		}
	}
	// the child's first node: a root naming its parent's run and node in its item, never as its parent
	var linkEntry *HarnessPiEntry
	if link != nil && continuation == nil {
		linkEntry = NewHarnessPiLinkEntry(NewHarnessPiEntryId(), "", now, link)
		parentId = linkEntry.Id()
	}
	// the whole start is prepared and its system messages checked before even the link is written: a last declaration
	// that cannot fit in a redacted item leaves no child root without its system
	entries := harnessPiSystemEntries(parentId, sections, toolRuns, now)
	if continuation != nil {
		removed, emptied := harnessContinuedTakeBack(self.harness.settings, continuation.Systems, entries, head.tools, sections,
			harnessToolBudget(self.harness.settings, resolution.Entry))
		if 0 < len(removed)+len(emptied) {
			entries = harnessPiSystemEntries(parentId, append(sections, emptied...), toolRuns, now, removed...)
		}
	}
	if continuation != nil && continuation.effect != nil {
		if self.spec.Profile != HarnessProfileEnclave || len(entries) == 0 || !validContinuationEffectKey(continuation.effect) ||
			entries[0].object.set("continuationEffectKey", hex.EncodeToString(continuation.effect)) != nil {
			return ErrSessionContinueRefused
		}
	}
	if err := self.checkSystemEntries(entries, parentRunId != nil); err != nil {
		return err
	}
	systemNodeId := entries[len(entries)-1].Id()
	modelChange := &HarnessPiModelChange{Provider: resolution.Entry.Provider, ModelId: resolution.Name, ChangedBy: HarnessModelChangedByPerson}
	if continuation != nil && continuation.PreviousModel != resolution.Name {
		// a continuation on another model than the continued run's: the change names the old one (§24.7)
		modelChange.PreviousModelId = continuation.PreviousModel
	}
	// the run's first model_change records the strength it starts in, hanging from the last system message; prepared at the
	// start's instant, so no timestamp depends on an earlier append
	change := newHarnessStrengthChangeEntry(systemNodeId, now, modelChange, self.strength)
	source := "default"
	if _, bound := self.harness.router.(harnessSelectionRouter); bound {
		if resolution.Entry.Measured {
			source = "measurement"
			if resolution.Entry.MeasuredOn != "" {
				change.object.set("harnessMeasuredOn", resolution.Entry.MeasuredOn)
			}
		} else if resolution.Entry.Frontier {
			source = "frontier"
		}
	}
	change.object.set("harnessSource", source)
	if placement := self.placement(ctx, resolution, continuation); placement != nil {
		if err := change.object.set(harnessPlacementMember, placement); err != nil {
			return err
		}
	}
	if self.controls.MeasuredOn != "" {
		if err := change.object.set("harnessSettings", self.controls); err != nil {
			return err
		}
	}
	// each append is still its own; only the first system message can name a node of another run
	if linkEntry != nil {
		if err := self.journalWith(ctx, linkEntry, nil, false, ""); err != nil {
			return err
		}
	}
	for _, entry := range entries {
		if err := self.journalWith(ctx, entry, parentRunId, false, ""); err != nil {
			return err
		}
		parentRunId = nil
	}
	self.systemNodeId = systemNodeId
	if err := self.journalWith(ctx, change, nil, false, ""); err != nil {
		return err
	}
	if err := self.journalOpening(ctx, continuation != nil); err != nil {
		return err
	}
	if continuation == nil {
		if err := self.journalProgramProblems(ctx); err != nil {
			return err
		}
	}
	return self.journalThreadOpening(ctx, resolution)
}

// Checks every system message against the journal's item format before any is written, so a declaration that cannot
// fit on its own leaves no partial system. A journal that cannot check takes them as they are written.
func (self *harnessAgent) checkSystemEntries(entries []*HarnessPiEntry, continued bool) error {
	checker, canCheck := self.harness.journal.(interface {
		checkSystemItem(runId Id, entry *HarnessPiEntry, continued bool) error
	})
	if !canCheck {
		return nil
	}
	for _, entry := range entries {
		if err := checker.checkSystemItem(self.run.Id(), entry, continued); err != nil {
			return err
		}
		continued = false
	}
	return nil
}

// Builds the system message with sections, the names of the tools it takes back and the first tool run, followed by
// messages that add the remaining tools.
func harnessPiSystemEntries(parentId string, sections []*HarnessPiSection, runs [][]*HarnessPiTool, now time.Time, removed ...string) []*HarnessPiEntry {
	entries := make([]*HarnessPiEntry, 0, len(runs))
	for _, tools := range runs {
		message := NewHarnessPiSystemMessage(sections, tools, now.UnixMilli())
		if 0 < len(removed) {
			message.object.set(harnessPiToolsRemovedMember, removed)
		}
		entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), parentId, now, message)
		entries = append(entries, entry)
		parentId = entry.Id()
		sections, removed = nil, nil
	}
	return entries
}

// The cache salt's line of a run that starts on continuation, nil for none, or is launched by a parent whose salt line
// is parentSaltLine, empty for none: the continued run's where it has one, else the parent's, which is its root's
// (D-CACHE-9), else a fresh one.
func harnessCacheSaltLine(continuation *HarnessContinuation, parentSaltLine string) (string, error) {
	if continuation != nil {
		if line, rest := InferCacheSaltCut(continuation.CacheSaltLine); line != "" && rest == "" {
			return line, nil
		}
	}
	if line, rest := InferCacheSaltCut(parentSaltLine); line != "" && rest == "" {
		return line, nil
	}
	return NewInferCacheSalt(nil)
}

// Reads the lead section from a system message that sets it.
func harnessSystemSkillText(message *HarnessPiMessage) (string, bool) {
	sections := map[string]string{}
	if raw := message.Field("sections"); raw == nil || json.Unmarshal(raw, &sections) != nil {
		return "", false
	}
	text, ok := sections[sessionHarnessSectionFirst]
	return text, ok
}

// The tokens an entry's context takes, estimated as Pi does.
func (self *harnessAgent) entryTokens(entry *HarnessPiEntry) int64 {
	var meterBytes int
	if message := entry.Message(); message != nil && (message.Field(harnessResponseUsageMember) != nil ||
		message.Field(harnessTurnMeterMember) != nil || message.Details() != nil) {
		entry = entry.Clone()
		if meter := message.TurnMeter(); meter != nil {
			meterBytes = 1 + len(meter.Text())
		}
		message.object.remove(harnessResponseUsageMember)
		message.object.remove(harnessTurnMeterMember)
		// the record and the apps read a result's details, which for a command repeat its output; no request carries them
		message.object.remove("details")
		entry.object.set("message", message)
	}
	encoded, err := entry.Json()
	if err != nil {
		return 0
	}
	// a result past the model's cap takes its view's bytes, not its whole text's (harness_tool_result.go)
	viewBytes := 0
	if message := entry.Message(); message != nil {
		if cut := harnessResultCapRead(message); cut != nil {
			text := message.Text()
			if shown, notice, ok := cut.view(text, entry.Id()); ok {
				viewBytes = len(shown) + 1 + len(notice) - len(text)
			}
		}
	}
	return harnessEstimateTokens(self.harness.settings, max(len(encoded)+meterBytes+viewBytes, 0))
}

// Journals entry as the run's next node, hanging from the leaf (its parent set at its build), and makes it the leaf.
func (self *harnessAgent) journalWith(ctx context.Context, entry *HarnessPiEntry, parentRunId *Id, untrusted bool, sender string) error {
	return self.journalNode(ctx, entry, parentRunId, untrusted, sender, nil)
}

// journalWith, for a tool result naming its tool.
func (self *harnessAgent) journalNode(ctx context.Context, entry *HarnessPiEntry, parentRunId *Id, untrusted bool, sender string, tool *HarnessJournalTool) error {
	if err := self.appendJournalNode(ctx, entry, parentRunId, untrusted, sender, tool); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.leafNodeId = entry.Id()
	return nil
}

// Writes a node while leaving the active path at its current leaf.
func (self *harnessAgent) appendJournalNode(ctx context.Context, entry *HarnessPiEntry, parentRunId *Id, untrusted bool, sender string, tool *HarnessJournalTool) error {
	self.rememberMentions(ctx, entry)
	marks, err := self.run.Marks()
	if err != nil {
		// a run whose marks do not read journals every mark
		marks = harnessMarkAll
	}
	node := &HarnessJournalNode{names: self.workspaceNames(), session: self.name,
		RunId:       self.run.Id(),
		AgentId:     self.id,
		Entry:       entry,
		ParentRunId: parentRunId,
		Tainted:     self.run.Tainted(),
		Marks:       marks,
		Untrusted:   untrusted,
		Sender:      sender,
		Tool:        tool,
	}
	if program := self.spec.Program; program != nil && func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.leafNodeId == ""
	}() {
		// the run's program rides its first node alone: the system message, a child's link back, or a continuation's
		// first node (§24.4, §29.5)
		programId := *program
		node.ProgramId = &programId
		if self.run != nil && self.run.schedule != nil {
			schedule := self.run.schedule
			if schedule.program != programId {
				return ErrProgramScheduleRefused
			}
			node.scheduleId = &schedule.schedule
		}
	}
	if err := self.harness.journal.Journal(ctx, node); err != nil {
		return fmt.Errorf("the context did not journal, so nothing is sent: %w", err)
	}
	return nil
}

// Journals a message as the next node and puts it in the context.
func (self *harnessAgent) journalMessage(ctx context.Context, message *HarnessPiMessage, untrusted bool, sender string) (*HarnessPiEntry, error) {
	return self.journalMessageOf(ctx, message, untrusted, sender, nil)
}

// journalMessage, for a tool result naming its tool, which the record's exceptions read (§24.9).
func (self *harnessAgent) journalMessageOf(ctx context.Context, message *HarnessPiMessage, untrusted bool, sender string, tool *HarnessJournalTool) (*HarnessPiEntry, error) {
	leaf := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.leafNodeId
	}()
	entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), leaf, self.harness.clock.Now(), message)
	if err := self.journalNode(ctx, entry, nil, untrusted, sender, tool); err != nil {
		return nil, err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.contextNodes = append(self.contextNodes, &harnessContextNode{entry: entry, tokens: self.entryTokens(entry)})
	}()
	return entry, nil
}

// The agent's id.
func (self *harnessAgent) Id() Id {
	return self.id
}

// Its registered name.
func (self *harnessAgent) Name() string {
	return self.name
}

// Its run.
func (self *harnessAgent) Run() *HarnessRun {
	return self.run
}

// Whether the agent was closed.
func (self *harnessAgent) isClosed() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.closed
}

// Emits event as the agent's.
func (self *harnessAgent) emit(event *HarnessEvent) {
	if event.Type == HarnessEventQueueUpdate {
		self.stateLock.Lock()
		self.workEntryAgent().workActivity.setQueued(self.id, len(self.steering)+len(self.followUps) != 0)
		self.stateLock.Unlock()
		self.workActivityChanged()
	}
	if err := self.harness.Emit(self.id, event); err != nil {
		self.harness.log.Warningf("[harness]an event did not emit: %v", err)
	}
}

// One queued steer or follow-up: its text and where it came from.
type harnessQueued struct {
	calendar *calendarParkedDelivery
	job      string
	step     *harnessStepReceipt
	// The child's prompt this item answers for, nil for anything else. A wait that returns the same prompt's answer
	// takes the item back (harness_child_delivery.go).
	answers *harnessAgentWaitTarget
	// the child on another host whose end this item tells
	remote harnessRemoteReference
	// what the Harness decided for the person in text, which the prompt that hears it lists at its end
	decisions []HarnessQuestionDecision
	// The decided call whose result text tells, for the check of the prompt that hears it (§31.7); nil for a call that
	// never ran.
	decided *harnessCallResult
	wake    bool
	// the person's own words, their answer to a question, which start the run's clock again once its time is up
	person bool
	// a wake that opens a prompt of its own once no work remains, rather than joining the turn that runs
	followUp bool
	// When a steer or follow-up came for a running agent, zero for any other item. The run may have read its queues for
	// the last time by then, and nobody else would start a turn for it (claimRunMessageWithLock).
	requested time.Time
	text      string
	origin    *HarnessOrigin
	// The inbox message's receipt: taken as the text is journaled, given back where the run ends without it. Nil for
	// anything else.
	inbox *agentInboxReceipt
}

// Whether it asks for something new, where a wake, a job's receipt or a step's end tells of what is under way.
func (self *harnessQueued) isPrompt() bool {
	return self != nil && self.job == "" && self.step == nil && !self.wake
}

// The words of the new prompts among queued, which one turn takes together, in order, each told apart where its origin is
// not trusted (harnessAskedText), or it would pass for the person's beside it.
func harnessQueuedPrompts(queued []*harnessQueued) []string {
	prompts := []string{}
	for _, item := range queued {
		if !item.isPrompt() {
			continue
		}
		prompts = append(prompts, harnessAskedText(item.origin, item.text))
	}
	return prompts
}

// The words of a prompt from origin as the reviewer's task holds them: between the markers the model reads them in
// (HarnessUntrustedText) where the origin is not trusted, since the person's follow-ups may join them there. No words stay
// none, which no reviewer judges by.
func harnessAskedText(origin *HarnessOrigin, text string) string {
	if origin.Trusted() || strings.TrimSpace(text) == "" {
		return text
	}
	return HarnessUntrustedText(origin.SenderLabel(), text)
}

// What a run that ends does with the inbox messages of undelivered its journal does not have. A stopped run keeps them
// queued, as it keeps every wake (claimRunMessageWithLock): given back, the next pass would start again what was just
// stopped. Its close, which waits for the run, then gives them back. Any other run gives them back now.
func (self *harnessAgent) leaveInbox(ctx context.Context, undelivered []*harnessQueued) {
	unheard := []*harnessQueued{}
	for _, item := range undelivered {
		if item.inbox.isUnheard() {
			unheard = append(unheard, item)
		}
	}
	if len(unheard) == 0 {
		return
	}
	if ctx.Err() == nil {
		harnessGiveBackInbox(unheard)
		return
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.steering = append(unheard, self.steering...)
	}()
	steering, followUps := self.queues()
	self.emit(NewHarnessQueueUpdateEvent(steering, followUps))
}

// Gives back to the inbox the messages of queued no journal has.
func harnessGiveBackInbox(queued []*harnessQueued) {
	for _, item := range queued {
		item.inbox.giveBack()
	}
}

// The texts of queued, in order.
func harnessQueuedTexts(queued []*harnessQueued) []string {
	texts := make([]string, len(queued))
	for i, item := range queued {
		texts[i] = item.text
	}
	return texts
}

// The queues, for queue_update.
func (self *harnessAgent) queues() ([]string, []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return harnessQueuedTexts(self.steering), harnessQueuedTexts(self.followUps)
}

// Starts a run on text and images as the person's, refused while running.
func (self *harnessAgent) Prompt(ctx context.Context, text string, images [][]byte) error {
	return self.PromptAs(ctx, HarnessPersonOrigin(), text, images)
}

// Starts a run on text and images from origin, refused while running. Text from an origin that is not trusted taints
// the run before the run starts, so a failed taint refuses the prompt.
func (self *harnessAgent) PromptAs(ctx context.Context, origin *HarnessOrigin, text string, images [][]byte) error {
	_, err := self.startPrompt(ctx, origin, text, images)
	return err
}

// Bind a caller waiting for this particular prompt to its completion,
// even if another prompt is admitted before the caller resumes.
func (self *harnessAgent) promptWithIdle(ctx context.Context, origin *HarnessOrigin, text string, images [][]byte) (<-chan struct{}, error) {
	start, err := self.startPrompt(ctx, origin, text, images)
	if err != nil {
		return nil, err
	}
	return start.idle, nil
}

// A prompt the agent took.
type harnessPromptStart struct {
	// closed once this prompt's run ended
	idle <-chan struct{}
	// the seq of the agent's last event before this prompt's own: every earlier prompt settled at or before it
	after uint64
}

// Starts a run of turns on text and images from origin.
func (self *harnessAgent) startPrompt(ctx context.Context, origin *HarnessOrigin, text string, images [][]byte) (*harnessPromptStart, error) {
	runCtx, err := self.startPromptRun(ctx)
	if err != nil {
		return nil, err
	}
	if err := self.admit(ctx, origin, text, images); err != nil {
		self.endRun()
		return nil, err
	}
	requested := self.harness.clock.Now()
	// No run can finish and replace this channel before its owner is launched.
	self.stateLock.Lock()
	start := &harnessPromptStart{idle: self.idle}
	self.stateLock.Unlock()
	start.after = self.harness.stamper.seqOf(self.id)
	self.heardPerson(origin)
	record := self.promptProgramStart(origin, text)
	go func() {
		// a new session's prompt program is recorded before its run journals anything more, so the record's write
		// never meets the run's own appends; the reply to the prompt never waits on the vault (QD-1647)
		self.recordPromptProgram(runCtx, record)
		self.runPrompt(runCtx, &harnessInput{requested: requested, text: text, images: images, origin: origin})
	}()
	return start, nil
}

// Taints the run, write-ahead, for text from an origin that is not trusted, before the text can reach the model. Images
// are nothing the safety classifier reads, so a run given one asks the person from then on.
func (self *harnessAgent) admit(ctx context.Context, origin *HarnessOrigin, text string, images [][]byte) error {
	if origin != nil && origin.Kind == HarnessOriginSchedule && (origin.schedule == nil || self.run == nil || self.run.schedule != origin.schedule) {
		return ErrProgramScheduleRefused
	}
	if self.harness != nil && origin != nil && origin.Kind == HarnessOriginPerson && !origin.away && ctx.Err() == nil {
		self.harness.hostPool().personActive()
	}
	if origin.Trusted() {
		return nil
	}
	taint := func() error { return self.run.taintReading(ctx, text) }
	if 0 < len(images) {
		taint = func() error { return self.run.Taint(ctx, RunTaintUntrustedData) }
	}
	if err := taint(); err != nil {
		return fmt.Errorf("the run's taint did not persist, so the text is refused: %w", err)
	}
	return nil
}

// Whether a prompt runs now.
func (self *harnessAgent) Running() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.running
}

// Marks the agent running, answering the run's context; refused while running or closed.
func (self *harnessAgent) startRun() (context.Context, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.startRunWithLock()
}

// Marks the agent running for a prompt. The views read the agent idle from its agent_settled on, while the run's last
// record may still be leaving for a slow store, so a prompt of that moment waits for the run to be gone, or for ctx.
func (self *harnessAgent) startPromptRun(ctx context.Context) (context.Context, error) {
	for {
		runCtx, leaving, err := func() (context.Context, <-chan struct{}, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			runCtx, err := self.startRunWithLock()
			if errors.Is(err, ErrHarnessAgentRunning) && self.leaving {
				return nil, self.idle, nil
			}
			return runCtx, nil, err
		}()
		if leaving == nil {
			return runCtx, err
		}
		select {
		case <-leaving:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Marks the agent running with stateLock held, so Resume can claim its pause in the same operation.
func (self *harnessAgent) startRunWithLock() (context.Context, error) {
	switch {
	case self.closed:
		return nil, ErrHarnessAgentClosed
	case !self.lease.admitsWork():
		return nil, ErrSessionClaimUnavailable
	case self.running:
		return nil, ErrHarnessAgentRunning
	case self.failedDelivery != nil:
		return nil, ErrProgramScheduledStopped
	}
	if self.run != nil {
		if err := self.run.schedule.enter(); err != nil {
			return nil, err
		}
	}
	self.running = true
	self.workEntryAgent().workActivity.setRunning(self.id, true)
	self.idle = make(chan struct{})
	runCtx, cancel := context.WithCancel(self.lifeCtx)
	self.cancelRun = cancel
	return self.workContext(runCtx), nil
}

// Marks the agent idle once its run settled.
func (self *harnessAgent) endRun() {
	waits, until := self.settledWait()
	self.stateLock.Lock()
	if head := self.keepParkedHeadWithLock(waits != ""); head != nil {
		// before idle closes, which a close of the agent waits for ahead of these workers
		self.parkedWorkers.Go(func() { self.harness.renewWhileParked(self, head, waits, until) })
	}
	if self.cancelRun != nil {
		self.cancelRun()
		self.cancelRun = nil
	}
	self.running, self.leaving = false, false
	self.workEntryAgent().workActivity.setRunning(self.id, self.paused != nil)
	if self.spec != nil && self.spec.attemptDir != "" {
		self.attemptIdleAt = self.harness.clock.Now()
	}
	idle := self.idle
	stopped, failed := self.lastStopReason, self.failedDelivery
	paused := self.paused != nil && stopped == HarnessStopBackgrounded
	self.providerChoice = nil
	next, input := self.claimRunMessageWithLock()
	self.stateLock.Unlock()
	// The app came back while the run was still settling, when Resume finds it running and nobody asks again. Asked
	// before the agent reads idle: whoever waited for that finds it paused, and only a later return's report resumes it.
	returned := paused && self.foreground()
	close(idle)
	if input != nil {
		steering, followUps := self.queues()
		self.emit(NewHarnessQueueUpdateEvent(steering, followUps))
		go self.runPrompt(next, input)
	}
	if self.run != nil && self.run.schedule != nil {
		var outcome error
		switch {
		case self.template.isMeasured():
			// the evaluation reads why it stopped, and no end of one is the schedule's (§41.19)
		case stopped == HarnessStopCheckFailed && failed != nil:
			outcome = self.run.schedule.failedDelivery(self, failed)
		case stopped == HarnessStopDisclosureRequired && self.parent != nil:
			// a child stopped by its own model's disclosure is its parent's to report, and the run goes on (§2.8, §34.13)
		case stopped != HarnessStopEnded:
			outcome = ErrProgramScheduledStopped
		}
		self.run.schedule.leave(outcome)
	}
	self.refreshEntryWorkProgress()
	self.workActivityChanged()
	self.workEnded()
	if returned {
		if err := self.Resume(self.lifeCtx); err != nil && !errors.Is(err, ErrHarnessAgentRunning) && self.lifeCtx.Err() == nil {
			self.harness.log.Warningf("[harness]an agent did not resume in the foreground: %v", err)
		}
	}
}

// Queues text for after the current turn, as the person's.
func (self *harnessAgent) Steer(text string) {
	self.SteerAs(context.Background(), HarnessPersonOrigin(), text)
}

// Queues text for when no work remains, as the person's.
func (self *harnessAgent) FollowUp(text string) {
	self.FollowUpAs(context.Background(), HarnessPersonOrigin(), text)
}

// Queues text from origin for after the current turn, the run tainted first where origin is not trusted.
func (self *harnessAgent) SteerAs(ctx context.Context, origin *HarnessOrigin, text string) error {
	if !self.lease.admitsWork() {
		return ErrSessionClaimUnavailable
	}
	if err := self.admit(ctx, origin, text, nil); err != nil {
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.steering = append(self.steering, self.queuedTextWithLock(origin, text))
	}()
	steering, followUps := self.queues()
	self.emit(NewHarnessQueueUpdateEvent(steering, followUps))
	self.heardPerson(origin)
	return nil
}

// Queues text from origin for when no work remains, the run tainted first where origin is not trusted.
func (self *harnessAgent) FollowUpAs(ctx context.Context, origin *HarnessOrigin, text string) error {
	if !self.lease.admitsWork() {
		return ErrSessionClaimUnavailable
	}
	if err := self.admit(ctx, origin, text, nil); err != nil {
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.followUps = append(self.followUps, self.queuedTextWithLock(origin, text))
	}()
	steering, followUps := self.queues()
	self.emit(NewHarnessQueueUpdateEvent(steering, followUps))
	self.heardPerson(origin)
	return nil
}

// One text for a queue. One queued while the agent runs is that run's to answer, or a run's after it.
func (self *harnessAgent) queuedTextWithLock(origin *HarnessOrigin, text string) *harnessQueued {
	item := &harnessQueued{text: text, origin: origin}
	if self.running {
		item.requested = self.harness.clock.Now()
	}
	return item
}

// Takes the steering queue.
func (self *harnessAgent) takeSteering() []*harnessQueued {
	taken := func() []*harnessQueued {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		taken := self.steering
		self.steering = nil
		return taken
	}()
	if 0 < len(taken) {
		steering, followUps := self.queues()
		self.emit(NewHarnessQueueUpdateEvent(steering, followUps))
	}
	return taken
}

// Takes the follow-up queue.
func (self *harnessAgent) takeFollowUps() []*harnessQueued {
	taken := func() []*harnessQueued {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		taken := self.followUps
		self.followUps = nil
		return taken
	}()
	if 0 < len(taken) {
		steering, followUps := self.queues()
		self.emit(NewHarnessQueueUpdateEvent(steering, followUps))
	}
	return taken
}

// Takes the queue's next message alone, steering before follow-ups, nil for none: for a loop that starts one turn for
// each message, whose others stay in the queue until their turn.
func (self *harnessAgent) takeNext() *harnessQueued {
	taken := func() *harnessQueued {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, queue := range []*[]*harnessQueued{&self.steering, &self.followUps} {
			if 0 < len(*queue) {
				taken := (*queue)[0]
				*queue = slices.Clone((*queue)[1:])
				return taken
			}
		}
		return nil
	}()
	if taken != nil {
		steering, followUps := self.queues()
		self.emit(NewHarnessQueueUpdateEvent(steering, followUps))
	}
	return taken
}

// Puts a message takeNext took back at the queue's head, where no journal has it: what the person typed is never lost
// with a turn. One from the inbox goes where a turn's others go (leaveInbox). Nil puts back nothing.
func (self *harnessAgent) putBack(ctx context.Context, item *harnessQueued) {
	if item == nil {
		return
	}
	if item.inbox != nil {
		self.leaveInbox(ctx, []*harnessQueued{item})
		return
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.steering = append([]*harnessQueued{item}, self.steering...)
	}()
	steering, followUps := self.queues()
	self.emit(NewHarnessQueueUpdateEvent(steering, followUps))
}

// Ends the turn: the run settles with stop reason aborted.
func (self *harnessAgent) Abort() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, child := range self.remoteChildren {
		child.Cancel()
	}
	self.stopCount++
	for _, cancel := range self.moves {
		cancel()
	}
	if self.cancelRun != nil {
		self.cancelRun()
	}
}

// Returns once the agent is idle, or ctx ends.
func (self *harnessAgent) WaitForIdle(ctx context.Context) error {
	idle := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.idle
	}()
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Adds a listener of the agent's events.
func (self *harnessAgent) Subscribe(listener func(*HarnessEvent)) (unsubscribe func()) {
	return self.subscribers.add(listener)
}

// Takes model at the next call. A model the router refuses outright (model_refused, harness_model, service_model) or the catalog does
// not name is refused here; one that waits for a disclosure or a balance is taken, and its call asks.
func (self *harnessAgent) SetModel(model string) error {
	return self.setModel(model, HarnessModelChangedByPerson)
}

// SetModel, naming who changed the model.
func (self *harnessAgent) setModel(model string, changedBy string) error {
	if self.driver != nil {
		return ErrHarnessDriven
	}
	if ProgramPlanModel(model) && (self.programPlans != nil || self.parent != nil) && self.programPlans[self.spec.Name] != model {
		return ErrProgramPlanChoice
	}
	var schedule *programScheduledRun
	if self.run != nil {
		schedule = self.run.schedule
	}
	if schedule != nil && !schedule.covers(self.spec.Name, model) {
		return ErrProgramScheduleRefused
	}
	ctx := schedule.modelContext(self.lifeCtx, model)
	resolution, err := self.harness.modelEntry(ctx, model)
	if err != nil {
		return err
	}
	if schedule != nil && schedule.models[self.spec.Name] != model && schedule.fallbacks[self.spec.Name].Label != string(resolution.Entry.Label) {
		// the person approved the fallback under another label than it has now
		return ErrProgramScheduleRefused
	}
	request := &InferRequest{Model: resolution.Name}
	self.run.bindInferRequest(request)
	checkErr := self.harness.router.Check(ctx, request)
	switch InferErrorCodeOf(checkErr) {
	case InferErrorModelRefused, InferErrorHarnessModel, InferErrorServiceModel, InferErrorTeeUnverified:
		return checkErr
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pendingModel = resolution.Name
	self.pendingChangedBy = changedBy
	if schedule != nil {
		self.scheduledModel = model
	}
	return nil
}

// ctx for a call on the run's model. A scheduled run that moved to its fallback calls under that model's own terms, not
// those of the model it began on.
func (self *harnessAgent) scheduledContext(ctx context.Context) context.Context {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.scheduledModel == "" {
		return ctx
	}
	return self.run.schedule.modelContext(ctx, self.scheduledModel)
}

// The refusal of a call on model, which the catalog did not resolve for err. A model the catalog lists but this device
// may not use says why, the rule or the missing piece, as the router's own refusal does (§6.6).
func harnessModelUnresolved(model string, err error) *InferError {
	refused := &InferError{Code: InferErrorModelRefused, Model: model, Message: "the model does not resolve in the catalog"}
	if errors.Is(err, ErrInferModelUnavailable) {
		refused.Message = err.Error()
	}
	return refused
}

// Takes a pending model change before a call, journaling its model_change. Answers an *InferError where the catalog
// stopped naming the model after SetModel took it or the run's tools and skill do not fit it, the call's failure for
// the failure choice, and any other error where the model_change did not journal, which ends the run.
func (self *harnessAgent) applyPendingModel(ctx context.Context) error {
	model, changedBy, previous := func() (string, string, string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		model, changedBy := self.pendingModel, self.pendingChangedBy
		self.pendingModel, self.pendingChangedBy = "", ""
		return model, changedBy, self.model
	}()
	if model == "" || model == previous {
		return nil
	}
	resolution, err := self.harness.modelEntry(ctx, model)
	if err != nil {
		return harnessModelUnresolved(model, err)
	}
	// the run keeps the strength, prompt and tools it started with
	return self.changeSelection(ctx, resolution, previous, changedBy)
}

// The model the next call runs on.
func (self *harnessAgent) currentModel() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.model
}

// Compacts the context now, while idle. The summary works for as long as its model does: Abort stops it, and the end of
// ctx, as when the app or the terminal that asked is gone, does not. A press while one works joins it and answers as it
// does, whatever it asked the summary to keep, so one summary is paid for.
func (self *harnessAgent) Compact(ctx context.Context, instructions string) error {
	if self.driver != nil {
		return ErrHarnessDriven
	}
	if !self.lease.holds() {
		return ErrSessionClaimUnavailable
	}
	pressed, runCtx, err := self.pressCompaction()
	if err != nil {
		return err
	}
	if runCtx == nil {
		select {
		case <-pressed.done:
			return pressed.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	defer func() {
		self.endRun()
		self.stateLock.Lock()
		self.pressed = nil
		self.stateLock.Unlock()
		close(pressed.done)
	}()
	self.workActivityChanged()
	pressed.err = self.compact(runCtx, HarnessCompactionManual, instructions)
	return pressed.err
}

// The compaction a press of the person's belongs to: the one that works, with no context, or a new one with its run's.
func (self *harnessAgent) pressCompaction() (*harnessPressedCompaction, context.Context, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.pressed != nil {
		return self.pressed, nil, nil
	}
	runCtx, err := self.startRunWithLock()
	if err != nil {
		return nil, nil, err
	}
	self.pressed = &harnessPressedCompaction{done: make(chan struct{})}
	return self.pressed, runCtx, nil
}

// Ends the run for good: its loop stops and its workspace is removed. The card stays (§20.7).
func (self *harnessAgent) Close() {
	self.closeAgent()
}

// A closed run reads its queues no more: the inbox messages in them wait for the next run.
func (self *harnessAgent) giveBackQueuedInbox() {
	steering, followUps := func() ([]*harnessQueued, []*harnessQueued) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.steering, self.followUps
	}()
	harnessGiveBackInbox(steering)
	harnessGiveBackInbox(followUps)
}

// Reports whether this caller took ownership of teardown. An isolated
// checkout already closed elsewhere is never eligible for selection.
func (self *harnessAgent) closeAgent() bool {
	return self.closeAgentWhere(nil)
}

// closeAgent, unless still, asked under stateLock, says that the agent is needed after all.
func (self *harnessAgent) closeAgentWhere(still func() bool) bool {
	// read before the work is waited for, so a run its person closed is closed whatever stops meanwhile
	hostStops := self.harness.closesWithHost()
	done := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || still != nil && !still() {
			return nil
		}
		// A confirmed close can still select this agent while its cleanup runs.
		self.workCloseReportLocked()
		self.closed, self.leftByHost = true, hostStops
		self.closeWorkDone = make(chan struct{})
		return self.closeWorkDone
	}()
	if done == nil {
		return false
	}
	self.lifeCancel()
	idle := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.idle
	}()
	<-idle
	// a run that ended while children still worked on its later items leaves their copies
	self.dropLaterItems(self.lifeCtx)
	self.parkedWorkers.Wait()
	self.summaries.Wait()
	self.jobs.workers.Wait()
	self.retainUnreadJobs()
	self.giveBackQueuedInbox()
	self.fileParallelThreads()
	if self.run != nil {
		self.run.ScrubFills().Clear()
		self.run.humanInput.Swap(nil).EndRun(self.run.Id())
	}
	self.freezeWorkProgress("", true)
	self.stateLock.Lock()
	self.closedWorkProgress = self.workEntryAgent().workActivity.forget(self.id)
	self.stateLock.Unlock()
	self.captureClosedWork()
	self.refreshEntryWorkProgress()
	self.workEvents.wait()
	close(done)
	self.releaseWorkStatus()
	if hostStops && self.lease.live() && self.workspaceRecorded.Load() {
		self.workspaceStays.Store(true)
	}
	if err := self.workspaceRef.release(); err != nil {
		self.harness.log.Warningf("[harness]a workspace did not remove: %v", err)
	}
	self.subscribers.close()
	func() {
		self.harness.stateLock.Lock()
		defer self.harness.stateLock.Unlock()
		delete(self.harness.agents, self.id)
	}()
	// a view waiting on the agent's events hears that no more come (harness_daemon.go)
	self.harness.viewClosed(self.id)
	// a launched child's parent hears it exited (harness_launch.go)
	self.harness.childClosed(self)
	self.closePushedChildren()
	// a closed run is not reopened, and one its host leaves as it stops is (harness_reopen.go)
	if !hostStops && self.lease.live() {
		self.harness.openRunClosed(self)
	}
	self.lease.release()
	self.workEnded()
	return true
}

// Whether the next daemon takes the agent's run up as this one stops. A run its person closed is closed, though its host
// began to stop before its work ended.
func (self *harnessAgent) leftToNextDaemon() bool {
	closed, left := func() (bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.closed, self.leftByHost
	}()
	if closed {
		return left
	}
	return self.harness.closesWithHost()
}

// Keeps the Harness's global views alive if this agent is already closing.
func (self *harnessAgent) waitWorkClosed() {
	self.stateLock.Lock()
	done := self.closeWorkDone
	self.stateLock.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	default:
		testHookBarrier("harness.shutdown.waiting_agent", self.id.String())
		<-done
	}
}

// What a run was started on, and where it came from.
type harnessInput struct {
	calendar  *calendarParkedDelivery
	requested time.Time
	wake      bool
	person    bool
	job       string
	step      *harnessStepReceipt
	decisions []HarnessQuestionDecision
	decided   *harnessCallResult
	text      string
	images    [][]byte
	origin    *HarnessOrigin
	inbox     *agentInboxReceipt
}

// A prompt paused before a model call or with part of an admitted turn's tool batch left.
type harnessPause struct {
	foreground        chan struct{}
	turnCount         int
	message           *HarnessPiMessage
	remaining         []*HarnessPiToolCall
	results           []*HarnessPiMessage
	recoveredQuestion *harnessQuestionRecord

	// Already announced, in call order. A nil slot still needs the key.
	// A settled call after such a gap must never execute or emit its end twice.
	announced []*harnessCallResult

	// Only the pending calls of this turn can use their original review.
	reviewer *harnessDeliveryReviewer
	reviewed harnessReviewBatch
}

// Whether the loop may start an item now: always on a desktop, on a phone only in the foreground.
func (self *harnessAgent) foreground() bool {
	return self.harness.inForeground()
}

var errHarnessBackgrounded = errors.New("the app left the foreground")
