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
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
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
	// A single advisory upon opening an allowed row below the recommendation threshold.
	pickWarning string
	// Restricts a prompt to reads until the person accepts the plan.
	PlanFirst bool
	// Keep a single workspace when the bench suggests concurrent attempts.
	SingleAttempt bool
	// Set only by a native launch, never taken from an agent or user command.
	attemptDir string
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
	// The outside git repositories the person chose where they started the session, by name (harness_git_host.go). Set
	// from their own choice alone, never from a prompt, a tool's arguments or a file. A scheduled program's are in its
	// standing approval (ProgramStandingScope.GitRepositories).
	GitHostRepositories []string
	// A subagent of a connected harness (harness_subagent.go): the session that asked, which the run file names, and
	// whose agent's budget the run's calls are charged to (BillingAgentId). Nil for every other agent.
	Asker *RunAsker
	// The agent whose budget and charges the run's calls use, in place of the registration's: a subagent's asking
	// session agent (DESIGN-MCP.md §51.11; §16.4). Nil keeps the registration's.
	BillingAgentId *Id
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
	// Abort from origin: only a person's own stop also tells the approvers that what the agent asked for is taken back.
	AbortAs(origin *HarnessOrigin)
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
	warmHead   *harnessCacheHead
	cacheWaits map[HarnessWaitCause][]time.Duration
	// Accessed only by the serialized turn loop.
	pickWarningShown bool
	// Exact personal choices, inherited by a program’s children.
	programPlans map[string]string
	// Pending person edits, guarded by stateLock.
	fileNotices map[fileIdentity]*fileAgentNotice
	// Active in the program's entry agent alone. Never copied into a manifest or a continuation.
	refinement        *InferCatalogResolution
	refinementStarted bool
	refinedText       string
	restrictedProgram bool
	deadline          harnessDeadlineState
	delivery          harnessDelivery
	reader            *harnessReaderSchema
	parkedWorkers     sync.WaitGroup
	paths             []string
	harness           *Harness
	id                Id
	statusCardId      Id
	name              string
	spec              *HarnessAgentSpec
	profile           HarnessProfile
	run               *HarnessRun
	workspace         *harnessWorkspace
	workspaceRef      *harnessWorkspaceRef
	// What a reopened agent hears of its workspace before its next model call (harness_workspace_reopen.go), "" once said.
	workspaceNote string
	branches      []harnessChildBranch
	lastBranches  []harnessChildReport
	// the end check's state for the prompt in progress (harness_thread_check.go), touched only on the run's goroutine
	threadCheck harnessThreadCheck
	toolSet     *harnessToolSet
	subscribers *harnessSubscribers
	workEvents  harnessWorkEvents
	maxTurns    int
	// ends with the agent
	lifeCtx    context.Context
	lifeCancel context.CancelFunc

	// Only the owning turn changes the pending summary. Close joins its
	// last worker after canceling the agent lifetime and settling the turn.
	ahead *harnessAheadSummary
	// why the last summary was lost, where it may have been paid: none is asked for again until the person says so
	lostSummary *InferError
	summaries   sync.WaitGroup
	jobs        harnessJobs

	stateLock sync.Mutex
	model     string
	// the strength the context was built for (harness_strength_dispatch.go)
	strength HarnessStrength
	// Immutable for the lifetime of this run.
	controls HarnessModelSettings
	// The fields of controls that are the person's own, nil for none (harness_tuned_settings.go). Immutable too.
	personal         *HarnessTunedSettings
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
	providerChoice *harnessProviderChoice
	// whom it works for beside its person, whose limits its priced calls spend (harness_guest_budget.go)
	guests []harnessGuest
	// why it does nothing more for them in this turn, a TeamAgentHeld* value (harness_guest_answer.go)
	guestsHeld       string
	pendingModel     string
	pendingChangedBy string
	running          bool
	closed           bool
	closeWorkDone    chan struct{}
	runForgotten     bool // the closed run's memory was freed (harness_run_forget.go)
	idle             chan struct{}
	cancelRun        context.CancelFunc
	// agent_settled was said and endRun is still to come: a person's text is kept for the run that endRun starts
	settled bool
	// the running run was stopped: a person's text is refused until it has ended, and endRun starts nothing
	stopping bool
	// the agent was stopped, itself or with one that launched it: what its own work still sends waits for a prompt, after
	// a restart of the process too (harness_cut_off.go)
	stopped bool
	// the process ended under its last prompt, and no other ran since (harness_cut_off.go)
	cutOff bool
	// and a person did it
	stoppedByPerson bool
	// the idle of that next run, for who already waits on it
	nextIdle  chan struct{}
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
	// Owned by the active prompt, including while it is parked.
	reviewStart harnessReviewStart
	reviewer    *harnessDeliveryReviewer
	amplifier   harnessAmplifier
	// The immutable teacher pack whose lines this prompt actually advertised.
	taught   HarnessTeacherPack
	guidance harnessRepositoryGuidance
	// Set by the first enclave prompt and retained for subsequent checks.
	environmentRead bool
	repositoryTest  string
	enclaveDir      string
	// What the run touched and ran, for a mechanical summary (agents_summary.go). The turn loop's alone.
	summaryFacts AgentSummaryFactSet
	// Authenticated person messages, protected by stateLock.
	memory            harnessMemoryPrompt
	memoryWaiting     harnessMemoryWaiting
	planning          harnessPlanning
	personMessages    []harnessPersonMessage
	personBytes       int
	mentor            harnessMentor
	lastGraphReminder string
	// The journaled original prompt, updated by the turn loop and restored before the agent opens.
	questionPrompt harnessQuestionPromptPosition
	// Read before publication and handed to the broker once reopening succeeds.
	reopenedQuestions []*harnessQuestionWait
	// The run's aggregate usage and the meter's elapsed-time clock.
	meter harnessMeterAccounting
	// Owned by the prompt's turn worker.
	progress harnessProgress
	// The labeler of the agent's calls' cache misses and the planned breaks noted since its last call (entry 25 §50.5,
	// D-CACHE-23; harness_cache_miss.go).
	cacheMiss harnessCacheMissState
	// the agent that launched this one, nil for a root agent; its depth along that chain, 1 at a root (§7.9)
	parent *harnessAgent
	// the root agent of the chain, which keeps its place after a parent closed; the zero Id for a root agent (harness_act_mark.go)
	rootId Id
	// for a helper, the run of the agent that started it, here or elsewhere; the zero Id for an agent that leads its session
	helperOf Id
	// the session it works in is open elsewhere: in a connected harness, or in another device's
	sessionElsewhere bool
	step             *harnessStepReceipt
	depth            int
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
	// the children this agent launched, by id
	childIds map[Id]bool
	// whether the agent's prompt holds one of the Harness's work slots (harness_launch.go)
	workSlotHeld bool
	// a root agent's: how many agents of its run are at work, and the most there were at once (harness_run_allowance.go),
	// under the harness's lock
	atWorkCount    int
	atWorkMaxCount int
	runSlotsOnce   sync.Once
	runSlots       chan struct{}
	// the last run's final assistant message and its stop reason, which agent_wait answers
	lastMessage    *HarnessPiMessage
	lastLeftOpen   []*HarnessThreadView
	lastStopReason string
	// what ended the last run, where its stop reason is an error a schedule can tell apart
	lastStopCause error
	// A scheduled failed delivery remains failed while the person decides.
	failedDelivery *HarnessReview
	// The instant the isolated prompt became idle, under stateLock.
	attemptIdleAt time.Time
	// The completed prompt's independent check. Never read another agent's live amplifier.
	lastCheckPassed bool
	lastTypedPassed bool
	// A new session's prompt program this Harness drew, until its first version is recorded (program_session.go).
	remoteChildren map[Id]harnessRemoteReference
	// The subagent on another device that the agent stands for, nil for an agent that works here.
	carries        harnessCarried
	ordinaryPrompt bool
	promptProgram  *harnessPromptProgram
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
	effect []byte
	// The outward acts of the continued run that may already have been done, whoever did them.
	acts         []*harnessOpenAct
	ParentRunId  Id
	ParentNodeId string
	Nodes        []*HarnessPiEntry
	TaintReasons []RunTaintReason
	Marks        HarnessMark
	// The continued run's model where the new run takes another: its first model_change names it as the one it
	// replaced (§24.7, CTXH-M11-05). Empty where the model is the same.
	PreviousModel string
	// The cache salt's line the continued run's system text starts with, which the new run keeps (§6.6). Empty where the
	// text taken over starts with none: the new run draws its own.
	CacheSaltLine string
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
	agent.followAway()
	return agent, nil
}

// Whose helper the agent is as it starts, by that one's run, the zero Id for no one's, and whether the session of the two
// is open elsewhere. asker is a connected harness's session, whose subagent the agent is.
func (self *harnessAgentStart) helps(asker *RunAsker) (Id, bool) {
	switch {
	case self.link != nil:
		return self.link.RunId, self.parent == nil || self.parent.sessionElsewhere
	case asker != nil && asker.RunId != nil:
		return *asker.RunId, true
	}
	return Id{}, asker != nil
}

// How an agent starts beside its spec: a continuation's rebuilt context, or a launch's parent (harness_launch.go),
// which the agent is the child of, its depth along the parent chain the Harness holds, the taint and marks it starts
// with, and its first node, a link back to the parent's run and node, a root, so its context never takes in the
// parent's (§24.4).
type harnessAgentStart struct {
	review         harnessReviewStart
	programVersion Id
	cacheBurst     *harnessCacheBurst
	remoteParent   AgentName
	remoteGroup    *Id
	// The subagent on another device that the agent stands for (harness_subagent_remote.go).
	carries harnessCarried
	// Present only on a program’s checked entry.
	programPlans map[string]string
	// Set by the program runner only after checking consent against the live catalog.
	refinement        *InferCatalogResolution
	restrictedProgram bool
	reader            *harnessReaderSchema
	step              *harnessStepReceipt
	paths             []string
	workspace         string
	continuation      *HarnessContinuation
	parent            *harnessAgent
	depth             int
	taintReasons      []RunTaintReason
	marks             HarnessMark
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
	if !harnessGitHostsHold(spec) {
		return nil, fmt.Errorf("%w: a git repository that is none", ErrHarnessSpecInvalid)
	}
	personal := start.programPlans
	if start.parent != nil {
		personal = start.parent.programPlans
	}
	if ProgramPlanModel(spec.Model) && (personal != nil || start.parent != nil || spec.Program != nil) && personal[spec.Name] != spec.Model &&
		!self.childMayUseKey(ctx, start.parent, spec.Model) {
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
	if err != nil && start.carries != nil && errors.Is(err, ErrInferModelUnknown) {
		// a model that only the other device has: the Harness there checks it before anything starts
		resolution, err = harnessCarriedModel(spec.Model), nil
	}
	if err != nil {
		return nil, err
	}
	standingInstructions := snapshot.Text
	spec = self.mentorForStart(ctx, spec, resolution, snapshot.mentors)
	// the selected model's verified record picks the strength, and the strength the prompt and the tools (harness_strength_prompt.go)
	strength := self.selectionStrength(resolution)
	controls, personalFields := self.personalSettings(resolution, self.selectedSettings(resolution), snapshot.tuned)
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
	acquire := self.sessionClaims.acquire
	if profile != HarnessProfileEnclave && scheduled == nil && start.remoteParent == "" && start.parent.ownSession() {
		acquire = self.sessionClaims.acquireOwn
	}
	lease, err := acquire(ctx, runId)
	if err != nil {
		return nil, err
	}
	self.askSent(lease)
	published := false
	defer func() {
		if !published {
			self.forgetRun(runId)
			lease.release()
		}
	}()
	if start.programVersion != (Id{}) && spec.Program != nil && continuation == nil && start.parentHead == nil {
		start.cacheBurst = self.cacheBursts.begin(self.clock.Now(), *spec.Program, start.programVersion, runId, resolution)
	}
	registration := &HarnessAgentRegistration{AgentId: agentId, RunId: runId, Name: spec.Name,
		Model: resolution.Name, Profile: profile, Parent: spec.Parent, Program: program, remoteParent: start.remoteParent}
	var name string
	if continuation != nil && continuation.reopen != nil {
		name, err = continuation.reopen.register(ctx, self, registration)
	} else {
		name, err = self.skill.Register(ctx, registration)
	}
	if err != nil {
		return nil, err
	}
	runArgs := &HarnessRunArgs{harness: self, lease: lease, RunId: runId, AgentId: agentId, Runs: self.runs, Gate: self.gate, Approvals: self.approvals,
		AutoVerdicts: self.autoVerdicts, Emit: self.Emit, TaintReasons: start.taintReasons, Marks: start.marks,
		billingAgentId: registration.billingAgentId, AffinityRunId: self.affinityRunIdOf(start, start.parentHead), gitHosts: start.gitHosts(spec, scheduled)}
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
	start.review.program = spec.Program != nil && spec.Parent == nil
	lifeCtx, lifeCancel := lease.lifetime()
	lifeCtx = scheduled.modelContext(lifeCtx, spec.Model)
	agent := &harnessAgent{
		refinement:   start.refinement,
		reviewStart:  start.review,
		reader:       start.reader,
		enclaveDir:   spec.attemptDir,
		lease:        lease,
		cacheBurst:   start.cacheBurst,
		harness:      self,
		id:           agentId,
		statusCardId: registration.statusCardId,
		name:         name,
		spec:         &specCopy,
		programPlans: personal,
		profile:      profile,
		run:          run,
		workspace:    workspaceRef.workspace, workspaceRef: workspaceRef,
		toolSet:          toolSet,
		subscribers:      newHarnessSubscribers(self.settings, self.log),
		maxTurns:         maxTurns,
		lifeCtx:          lifeCtx,
		lifeCancel:       lifeCancel,
		model:            resolution.Name,
		strength:         strength,
		controls:         controls,
		personal:         personalFields,
		deadlineDefaults: deadlineDefaults,
		idle:             make(chan struct{}),
		parent:           start.parent, step: start.step, paths: slices.Clone(start.paths),
		guests:            start.parent.currentWork().guests,
		restrictedProgram: start.restrictedProgram,
		carries:           start.carries,
		depth:             max(start.depth, 1),
	}
	for _, name := range head.tools.names {
		if _, _, held := toolSet.tool(name); !held {
			agent.headExtra = append(agent.headExtra, name)
		}
	}
	if start.parent != nil {
		agent.rootId = start.parent.treeId()
	}
	agent.helperOf, agent.sessionElsewhere = start.helps(spec.Asker)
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
		agent.nameWorkspace()
	}
	if err := self.publishClaimedAgent(ctx, agent, continuation); err != nil {
		workspaceRef.release()
		lifeCancel()
		return nil, err
	}
	published = true
	// a restart takes the run up again (harness_reopen.go)
	self.openRunStarted(agent)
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
	if self.controls.MeasuredOn != "" {
		if err := change.object.set("harnessSettings", self.controls); err != nil {
			return err
		}
	}
	if self.personal != nil {
		if err := change.object.set(harnessPersonalMember, self.personal); err != nil {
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
	if continuation != nil {
		if err := self.carryActs(ctx, continuation.acts); err != nil {
			return err
		}
	} else if err := self.journalProgramProblems(ctx); err != nil {
		return err
	}
	return self.journalThreadOpening(ctx, resolution)
}

// Checks every system message against the journal's item format before any is written, so a declaration that cannot
// fit on its own leaves no partial system. A journal that cannot check takes them as they are written.
func (self *harnessAgent) checkSystemEntries(entries []*HarnessPiEntry, continued bool) error {
	checker, canCheck := self.harness.journal.(interface {
		checkSystemItem(entry *HarnessPiEntry, continued bool) error
	})
	if !canCheck {
		return nil
	}
	for _, entry := range entries {
		if err := checker.checkSystemItem(entry, continued); err != nil {
			return err
		}
		continued = false
	}
	return nil
}

// Builds the system message with sections and the first tool run, followed by messages that add the remaining tools.
func harnessPiSystemEntries(parentId string, sections []*HarnessPiSection, runs [][]*HarnessPiTool, now time.Time) []*HarnessPiEntry {
	entries := make([]*HarnessPiEntry, 0, len(runs))
	for _, tools := range runs {
		entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), parentId, now, NewHarnessPiSystemMessage(sections, tools, now.UnixMilli()))
		entries = append(entries, entry)
		parentId = entry.Id()
		sections = nil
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
		message.Field(harnessTurnMeterMember) != nil) {
		entry = entry.Clone()
		if meter := message.TurnMeter(); meter != nil {
			meterBytes = 1 + len(meter.Text())
		}
		message.object.remove(harnessResponseUsageMember)
		message.object.remove(harnessTurnMeterMember)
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
	marks, err := self.run.Marks()
	if err != nil {
		// a run whose marks do not read journals every mark
		marks = harnessMarkAll
	}
	node := &HarnessJournalNode{names: self.workspaceNames(),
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
	if err := self.appendNode(ctx, node); err != nil {
		return fmt.Errorf("the context did not journal, so nothing is sent: %w", err)
	}
	if message := entry.Message(); message != nil && self.run != nil {
		self.run.openActs.recorded(message)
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
	if err := self.stampGuests(message); err != nil {
		return nil, err
	}
	entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), leaf, self.harness.clock.Now(), message)
	if err := self.journalNode(ctx, entry, nil, untrusted, sender, tool); err != nil {
		return nil, err
	}
	message.journaledAs(entry, untrusted)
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
		self.workEntryAgent().workActivity.setQueued(self.id, len(self.shownSteeringWithLock())+len(self.followUps) != 0)
		self.stateLock.Unlock()
		self.workActivityChanged()
	}
	if event.Type == HarnessEventTurnStart || event.Type == HarnessEventAgentSettled {
		// every node to here had its events before this one, and those that follow have theirs after it
		event.leafNodeId = func() string {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.leafNodeId
		}()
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
	wake     bool
	// the calls whose results it brings (harness_act_mark.go)
	resultOf []string
	text     string
	origin   *HarnessOrigin
	// a person wrote it, as the caller that verified it said, so it needs no other prompt to be answered
	person bool
	// came after agent_settled, so how the settled run ended doesn't hold it back
	late bool
	// a prompt's own: its images and when it was asked for
	images    [][]byte
	requested time.Time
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
	return harnessQueuedTexts(self.shownSteeringWithLock()), harnessQueuedTexts(self.followUps)
}

// The steering queue as a person sees it, with stateLock held: after a stop, without the results of the agent's own work,
// which wait for the next prompt.
func (self *harnessAgent) shownSteeringWithLock() []*harnessQueued {
	if !self.stopped {
		return self.steering
	}
	return slices.DeleteFunc(slices.Clone(self.steering), func(item *harnessQueued) bool { return item.wake })
}

// Starts a run on text and images as the person's, refused while running.
func (self *harnessAgent) Prompt(ctx context.Context, text string, images [][]byte) error {
	return self.PromptAs(ctx, HarnessPersonOrigin(), text, images)
}

// Starts a run on text and images from origin, refused while running. Once the run has settled, a person's prompt is
// taken at once and starts the next one (endRun). Text from an origin that is not trusted taints the run before the run
// starts, so a failed taint refuses the prompt.
func (self *harnessAgent) PromptAs(ctx context.Context, origin *HarnessOrigin, text string, images [][]byte) error {
	_, err := self.promptWithIdle(ctx, origin, text, images)
	return err
}

// Bind a caller waiting for this particular prompt to its completion,
// even if another prompt is admitted before the caller resumes.
func (self *harnessAgent) promptWithIdle(ctx context.Context, origin *HarnessOrigin, text string, images [][]byte) (<-chan struct{}, error) {
	runCtx, err := self.startRun()
	for errors.Is(err, ErrHarnessAgentRunning) {
		idle, keepErr := self.keepPrompt(ctx, origin, text, images)
		if keepErr != nil || idle != nil {
			return idle, keepErr
		}
		// the settled run ended meanwhile
		runCtx, err = self.startRun()
	}
	if err != nil {
		return nil, err
	}
	if err := self.admit(ctx, origin); err != nil {
		self.endRun()
		return nil, err
	}
	requested := self.harness.clock.Now()
	// No run can finish and replace this channel before its owner is launched.
	self.stateLock.Lock()
	idle := self.idle
	self.stateLock.Unlock()
	program := self.promptProgramStart(origin, text)
	go self.runPrompt(runCtx, &harnessInput{requested: requested, text: text, images: images, origin: origin, program: program})
	return idle, nil
}

// Keeps a person's prompt that comes while a settled run still ends, answering the idle of the run that takes it.
// Never waits for that run: a hook of the settled run may prompt, and the run's end can take as long as its review.
// Answers neither where the settled run has ended by now.
func (self *harnessAgent) keepPrompt(ctx context.Context, origin *HarnessOrigin, text string, images [][]byte) (<-chan struct{}, error) {
	if origin == nil || origin.Kind != HarnessOriginPerson {
		return nil, ErrHarnessAgentRunning
	}
	keeps, refused := func() (bool, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch {
		case self.keepsWithLock():
			return true, nil
		case self.running && self.stopping:
			return false, ErrHarnessAgentStopping
		case self.running:
			return false, ErrHarnessAgentRunning
		}
		return false, nil
	}()
	if !keeps {
		return nil, refused
	}
	if err := self.admit(ctx, origin); err != nil {
		return nil, err
	}
	idle := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.keepsWithLock() {
			return nil
		}
		if self.nextIdle == nil {
			self.nextIdle = make(chan struct{})
		}
		self.followUps = append(self.followUps, &harnessQueued{
			text: text, origin: origin, person: true, late: true, images: images, requested: self.harness.clock.Now(),
		})
		return self.nextIdle
	}()
	if idle == nil {
		return nil, nil
	}
	self.emitQueues()
	return idle, nil
}

// Whether a prompt is kept now for the next run, with stateLock held.
func (self *harnessAgent) keepsWithLock() bool {
	return self.running && self.settled && !self.stopping && !self.closed && self.paused == nil && self.lease.admitsWork() && !self.scheduleFailedWithLock()
}

// Whether a schedule's run didn't end well, with stateLock held: the schedule's outcome is set as that run ends, so no
// other may follow it.
func (self *harnessAgent) scheduleFailedWithLock() bool {
	return self.failedDelivery != nil || self.run != nil && self.run.schedule != nil && self.lastStopReason != HarnessStopEnded
}

// Opens the time in which a person's text starts the next run, before agent_settled says that this one is over.
func (self *harnessAgent) markSettled() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.settled = true
}

// Taints the run, write-ahead, for text from an origin that is not trusted, before the text can reach the model.
func (self *harnessAgent) admit(ctx context.Context, origin *HarnessOrigin) error {
	if self.carries != nil {
		return ErrHarnessWorksElsewhere
	}
	if origin != nil && origin.Kind == HarnessOriginSchedule && (origin.schedule == nil || self.run == nil || self.run.schedule != origin.schedule) {
		return ErrProgramScheduleRefused
	}
	if self.harness != nil && origin != nil && origin.Kind == HarnessOriginPerson && ctx.Err() == nil {
		self.harness.hosts.personActive()
		if self.harness.inbox != nil {
			self.harness.inbox.personInput(self)
		}
	}
	if origin.Trusted() {
		return nil
	}
	if err := self.run.Taint(ctx, RunTaintUntrustedData); err != nil {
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
	self.cutOff = false
	self.workEntryAgent().workActivity.setRunning(self.id, true)
	self.idle = self.nextIdle
	if self.idle == nil {
		self.idle = make(chan struct{})
	}
	self.nextIdle, self.settled, self.stopping, self.stopped = nil, false, false, false
	runCtx, cancel := context.WithCancel(self.lifeCtx)
	self.cancelRun = cancel
	return self.workContext(runCtx), nil
}

// Marks the agent idle once its run settled, and starts the next run where something waits for it: a queued text, or a
// pause whose app came back before the paused run had ended.
func (self *harnessAgent) endRun() {
	self.lease.touch()
	if self.isStopping() {
		// what the run's last calls had started when the stop came
		self.cancelAhead()
		self.stopLaunched()
	}
	// while it still counts as running, so that no other prompt has begun
	self.harness.openRunWorking(self, self.leavesWork())
	self.stateLock.Lock()
	self.clearCacheHeadWithLock()
	if self.cancelRun != nil {
		self.cancelRun()
		self.cancelRun = nil
	}
	self.running = false
	self.workEntryAgent().workActivity.setRunning(self.id, self.paused != nil)
	if self.spec != nil && self.spec.attemptDir != "" {
		self.attemptIdleAt = self.harness.clock.Now()
	}
	close(self.idle)
	stopped, cause, failed := self.lastStopReason, self.lastStopCause, self.failedDelivery
	self.providerChoice = nil
	next, input := self.claimRunMessageWithLock()
	var stopCtx context.Context
	var stoppedPause *harnessPause
	if self.stopping {
		// stopped while it settled as paused: under this lock, so that no return comes between
		stopCtx, stoppedPause = self.claimStopWithLock()
	}
	// Resume refuses a run that is still ending, so the return that came meanwhile is this run's to answer
	paused := self.paused != nil && !self.closed
	unclaimed := self.nextIdle
	if input == nil && stoppedPause == nil {
		self.nextIdle, self.settled, self.stopping = nil, false, false
	}
	self.stateLock.Unlock()
	if unclaimed != nil {
		// nothing runs for who waits on it
		close(unclaimed)
	}
	if input != nil {
		if !input.wake {
			self.emitQueues()
		}
		go self.runPrompt(next, input)
	}
	if stoppedPause != nil {
		go self.settleStopped(stopCtx, stoppedPause)
	}
	if self.run != nil && self.run.schedule != nil {
		var outcome error
		if stopped == HarnessStopCheckFailed && failed != nil {
			outcome = self.run.schedule.failedDelivery(self, failed)
		} else if stopped == HarnessStopLostCall {
			// nobody came within the pause limit
			outcome = ErrProgramSchedulePausedTimeout
		} else if stopped != HarnessStopEnded {
			if stopped == HarnessStopAborted && self.parent != nil {
				// another agent stopped it, and not a person the whole run
				stopped = HarnessStopError
			}
			outcome = &programScheduledEnd{stopReason: stopped, cause: cause}
		}
		self.run.schedule.leave(outcome)
	}
	self.refreshEntryWorkProgress()
	self.workActivityChanged()
	if paused && self.foreground() {
		if err := self.Resume(self.lifeCtx); err != nil && !errors.Is(err, ErrHarnessAgentRunning) && self.lifeCtx.Err() == nil {
			self.harness.log.Warningf("[harness]an agent did not resume in the foreground: %v", err)
		}
	}
	if input == nil && stoppedPause == nil && self.hearsInbox() {
		// what its person wrote to it as the run ended
		self.harness.inbox.startTurn(self)
	}
}

// Queues text for after the current turn, as trusted as the person's. A turn hook writes this way too, so the text
// starts no run by itself.
func (self *harnessAgent) Steer(text string) {
	self.queueText(context.Background(), HarnessPersonOrigin(), text, true)
}

// Queues text for when no work remains, as trusted as the person's. See Steer.
func (self *harnessAgent) FollowUp(text string) {
	self.queueText(context.Background(), HarnessPersonOrigin(), text, false)
}

// Queues text from origin for after the current turn, the run tainted first where origin is not trusted. See FollowUpAs
// for a person's text without a turn to steer.
func (self *harnessAgent) SteerAs(ctx context.Context, origin *HarnessOrigin, text string) error {
	return self.sendText(ctx, origin, text, true)
}

// Queues text from origin for when no work remains, the run tainted first where origin is not trusted. A person's text
// is a prompt where the agent is idle. Any other sender's waits for the next prompt.
func (self *harnessAgent) FollowUpAs(ctx context.Context, origin *HarnessOrigin, text string) error {
	return self.sendText(ctx, origin, text, false)
}

// Queues or steers the text; a person's text that finds no run to take it starts one.
func (self *harnessAgent) sendText(ctx context.Context, origin *HarnessOrigin, text string, steer bool) error {
	if origin == nil || origin.Kind != HarnessOriginPerson {
		return self.queueText(ctx, origin, text, steer)
	}
	for {
		queued, err := self.queuePersonText(ctx, origin, text, steer)
		if err != nil || queued {
			return err
		}
		// a run that another prompt started meanwhile takes it after all
		if err := self.PromptAs(ctx, origin, text, nil); !errors.Is(err, ErrHarnessAgentRunning) {
			return err
		}
	}
}

// Queues text until the agent's next read of the queue, however long that is.
func (self *harnessAgent) queueText(ctx context.Context, origin *HarnessOrigin, text string, steer bool) error {
	if !self.lease.admitsWork() {
		return ErrSessionClaimUnavailable
	}
	if err := self.admit(ctx, origin); err != nil {
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.queueWithLock(&harnessQueued{text: text, origin: origin}, steer)
	}()
	self.emitQueues()
	return nil
}

// Queues a person's text where a run, or a paused one's Resume, takes it. False where the agent is idle. After a stop
// it is refused as a prompt is, until the stopped run has ended.
func (self *harnessAgent) queuePersonText(ctx context.Context, origin *HarnessOrigin, text string, steer bool) (bool, error) {
	if !self.lease.admitsWork() {
		return false, ErrSessionClaimUnavailable
	}
	if err := self.admit(ctx, origin); err != nil {
		return false, err
	}
	queued, err := func() (bool, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch {
		case self.closed:
			return false, ErrHarnessAgentClosed
		case self.running && self.stopping:
			return false, ErrHarnessAgentStopping
		case !self.running && self.paused == nil:
			return false, nil
		}
		late := self.running && self.settled
		// no turn is left to steer once the run settled: the text comes after what was queued before it
		self.queueWithLock(&harnessQueued{text: text, origin: origin, person: true, late: late}, steer && !late)
		return true, nil
	}()
	if queued {
		self.emitQueues()
	}
	return queued, err
}

// Adds to what steers the current turn or to what follows it.
func (self *harnessAgent) queueWithLock(item *harnessQueued, steer bool) {
	if steer {
		self.steering = append(self.steering, item)
	} else {
		self.followUps = append(self.followUps, item)
	}
}

// Says what waits now.
func (self *harnessAgent) emitQueues() {
	steering, followUps := self.queues()
	self.emit(NewHarnessQueueUpdateEvent(steering, followUps))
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

// Ends the turn, and with it every agent it launched, at any depth: each run settles with stop reason aborted. A run
// that is paused because the app is away settles so at once, and no return takes it up. Jobs end, and calls that still
// wait, for an approval too, are withdrawn as by a person's Drop. What was under way starts no turn afterwards: its
// results wait for the next prompt.
func (self *harnessAgent) Abort() {
	self.AbortAs(nil)
}

// Abort from origin, nil for a program's or the Harness's own. What the stopped agents still ask approval for is taken
// back, so that no decision can be spent on it any more; a person's stop tells the approvers too.
func (self *harnessAgent) AbortAs(origin *HarnessOrigin) {
	person := origin != nil && origin.Kind == HarnessOriginPerson
	self.stop(person)
	self.stopLaunched()
}

// Ends this agent's own turn, or its pause.
func (self *harnessAgent) stop(person bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stoppedByPerson = person || self.stopped && self.stoppedByPerson
	for _, child := range self.remoteChildren {
		child.Cancel()
	}
	self.stopped = true
	if self.running {
		self.stopping = true
	} else {
		// a summary written ahead outlives the run that asked for it
		self.cancelAhead()
	}
	if self.cancelRun != nil {
		self.cancelRun()
	}
	if runCtx, paused := self.claimStopWithLock(); paused != nil {
		go self.settleStopped(runCtx, paused)
	}
}

// Stops what runs or waits beside the agent's own turn: its jobs, its parked calls, and the agents it launched with
// theirs.
func (self *harnessAgent) stopLaunched() {
	person := self.wasStoppedByPerson()
	self.stopWork(person)
	self.noteStopped()
	for _, agent := range self.harness.launchedBy(self) {
		agent.stop(person)
		agent.stopWork(person)
		agent.noteStopped()
	}
	if self.run != nil {
		// and what it asked another device for, as a connected harness's session does
		for _, agent := range self.harness.carriedFor(self.run.Id()) {
			agent.stop(person)
		}
	}
}

// Keeps that the agent was stopped, since nothing starts it now but a prompt, a restart of the process neither.
func (self *harnessAgent) noteStopped() {
	self.harness.openRunStopped(self)
	self.noteIdle()
}

// Has the status say how an idle agent stands, one that was stopped as stopped. A running one says so as it settles.
func (self *harnessAgent) noteIdle() {
	if self.Running() {
		return
	}
	self.hooks(func(hook HarnessTurnHook) {
		if settledHook, ok := hook.(harnessRunSettledHook); ok {
			settledHook.runSettled(self)
		}
	})
}

// Stops the agent's jobs and its parked calls, and takes back what it still asks approval for: what a parked call, a
// call of the turn or a message in the support outbox waits on.
func (self *harnessAgent) stopWork(person bool) {
	self.jobs.stop()
	asked := self.harness.parked.stop(self.id)
	if self.harness.approvals == nil || self.run == nil {
		return
	}
	runId, agentId := self.run.commandOrigin()
	if runId == nil || agentId == nil {
		return
	}
	if err := self.harness.approvals.WithdrawRun(*runId, *agentId, person); err != nil {
		self.harness.log.Warningf("[harness]what a stopped agent asks for was not all taken back: %v", err)
	}
	self.run.emitLeft(asked)
}

// Whether the agent was stopped since its last prompt.
func (self *harnessAgent) wasStopped() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stopped
}

// Whether a person stopped the agent, itself or with one that launched it.
func (self *harnessAgent) wasStoppedByPerson() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stopped && self.stoppedByPerson
}

// Whether the running run was stopped.
func (self *harnessAgent) isStopping() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.running && self.stopping
}

// Takes the pause of a run that is stopped, with stateLock held, so that no Resume can: the agent runs once more, under
// an ended context, to settle as stopped (settleStopped). Nil where the agent isn't paused, or still runs.
func (self *harnessAgent) claimStopWithLock() (context.Context, *harnessPause) {
	paused := self.paused
	if paused == nil || self.running || self.closed {
		return nil, nil
	}
	if paused.foreground != nil {
		close(paused.foreground)
	}
	self.paused = nil
	runCtx, err := self.startRunWithLock()
	if err != nil {
		// nothing may run here any more: only a question that a restart would take up again is left to end
		self.stopped = true
		self.workEntryAgent().workActivity.setRunning(self.id, false)
		ended, cancel := context.WithCancel(self.lifeCtx)
		cancel()
		questionCtx := self.workContext(ended)
		self.parkedWorkers.Go(func() { self.harness.questions.stopPaused(questionCtx, self.questionPrompt, paused) })
		return nil, nil
	}
	self.stopped, self.stopping = true, true
	self.cancelRun()
	return runCtx, paused
}

// Settles a paused run as stopped, once the stop of its open question is written: a restart reads that, and takes
// nothing up again.
func (self *harnessAgent) settleStopped(ctx context.Context, paused *harnessPause) {
	defer self.endRun()
	self.harness.questions.stopPaused(ctx, self.questionPrompt, paused)
	self.settle(ctx, nil, self.aborted())
}

// Abort for who asks from elsewhere: it hears that the run is stopped once it is, never because it asked. An error
// where that takes longer than AbortTimeout; the stop holds all the same.
func (self *harnessAgent) abortUntilStopped(ctx context.Context, origin *HarnessOrigin) error {
	self.AbortAs(origin)
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopWait := self.harness.clock.AfterFunc(self.harness.settings.AbortTimeout, cancel)
	defer stopWait()
	return self.waitUntilStopped(waitCtx)
}

// Aborts the agent, and for this package's own agent also waits until it has stopped.
func harnessAbortUntilStopped(ctx context.Context, agent HarnessAgent, origin *HarnessOrigin) error {
	if native, ok := agent.(*harnessAgent); ok {
		return native.abortUntilStopped(ctx, origin)
	}
	agent.AbortAs(origin)
	return nil
}

// Returns once a stop of the agent stands: its run, and that of each agent it launched, has settled.
func (self *harnessAgent) waitUntilStopped(ctx context.Context) error {
	for _, agent := range append([]*harnessAgent{self}, self.harness.launchedBy(self)...) {
		for agent.isStopping() {
			if err := agent.WaitForIdle(ctx); err != nil {
				return err
			}
		}
	}
	return nil
}

// Returns once the agent is idle, a prompt kept for the next run answered too, or ctx ends.
func (self *harnessAgent) WaitForIdle(ctx context.Context) error {
	idle := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.nextIdle != nil {
			return self.nextIdle
		}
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
	return self.subscribers.add(listener, nil)
}

// Takes model at the next call. A model the router refuses outright (model_refused, harness_model, service_model) or the catalog does
// not name is refused here; one that waits for a disclosure or a balance is taken, and its call asks.
func (self *harnessAgent) SetModel(model string) error {
	return self.setModel(model, HarnessModelChangedByPerson)
}

// SetModel, naming who changed the model.
func (self *harnessAgent) setModel(model string, changedBy string) error {
	// a child outside a program takes a key's model where its person picks it
	picked := programKeyModel(model) && self.programPlans == nil && self.spec.Program == nil &&
		(changedBy == HarnessModelChangedByPerson || changedBy == HarnessModelChangedByFailureChoice)
	if ProgramPlanModel(model) && (self.programPlans != nil || self.parent != nil) && self.programPlans[self.spec.Name] != model && !picked {
		return ErrProgramPlanChoice
	}
	if self.run != nil && self.run.schedule != nil && self.run.schedule.models[self.spec.Name] != model {
		return ErrProgramScheduleRefused
	}
	ctx := self.lifeCtx
	resolution, err := self.harness.modelEntry(ctx, model)
	if err != nil {
		return err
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
	return nil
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
		return &InferError{Code: InferErrorModelRefused, Model: model, Message: "the model does not resolve in the catalog"}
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

// Compacts the context now, while idle.
func (self *harnessAgent) Compact(ctx context.Context, instructions string) error {
	if err := self.lease.work(ctx); err != nil {
		return err
	}
	runCtx, err := self.startRun()
	if err != nil {
		return err
	}
	defer self.endRun()
	// it may have been given up between the look and the start
	if err := self.lease.wake(runCtx); err != nil {
		return err
	}
	self.workActivityChanged()
	return self.compact(runCtx, HarnessCompactionManual, instructions)
}

// Ends the run for good: its loop stops and its workspace is removed. The card stays (§20.7).
func (self *harnessAgent) Close() {
	self.closeAgent()
}

// Reports whether this caller took ownership of teardown. An isolated
// checkout already closed elsewhere is never eligible for selection.
func (self *harnessAgent) closeAgent() bool {
	stopping := self.harness.stopping()
	done := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil
		}
		// A confirmed close can still select this agent while its cleanup runs.
		self.workCloseReportLocked()
		self.closed = true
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
	self.parkedWorkers.Wait()
	self.summaries.Wait()
	self.jobs.workers.Wait()
	self.retainUnreadJobs()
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
	outcome := self.closeOutcome(stopping)
	left := self.workspaceRef.leave(outcome)
	if left != nil {
		self.harness.log.Warningf("[harness]a workspace did not remove: %v", left)
	}
	// a closed run is not reopened (harness_reopen.go), and neither is one whose session went on on another device
	takerId, isMoved := self.lease.loser()
	if takerId != (Id{}) {
		self.emit(NewHarnessSessionLeftEvent(takerId, isMoved))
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
	// a run that is over is not reopened (harness_reopen.go)
	isOver := outcome != harnessRunStays
	if isOver {
		if outcome == harnessRunEnds && !self.lease.live() && !self.lease.isResting() {
			// the claim can't be given up, so the record says that this device is done with the run
			if err := self.journalEnd(&harnessActMark{State: harnessActEnded}); err != nil {
				self.harness.log.Warningf("[harness]a closed run got no last entry: %v", err)
			}
		}
		self.harness.actsClosed(self)
		self.harness.openRunClosed(self)
	} else if isMoved {
		if err := self.endMoved(takerId); err != nil {
			self.harness.log.Warningf("[harness]a run that went on elsewhere could not be ended: %v", err)
		} else {
			self.harness.openRunClosed(self)
			isOver = true
		}
	}
	if isOver && (left != nil || isMoved) {
		// the device sees by itself to what the folder holds (harness_kept.go), and passes over an open run's
		self.harness.kept.wake(self.harness)
	}
	// before the lease, so a reopen elsewhere in this process never meets it half freed
	self.forgetRun()
	self.lease.release()
	if takerId != (Id{}) && !isMoved {
		self.harness.followLost(self.run.Id())
	}
	return true
}

// What becomes of the run as its agent closes, stopping where the Harness's own stop closes it (§20.7): only a close by
// somebody ends a run. A stop leaves it to the next start, but for one that a schedule or a candidate of a step runs,
// which nobody would take up again.
func (self *harnessAgent) closeOutcome(stopping bool) harnessCloseOutcome {
	if self.harness.leftNetwork() {
		if self.harness.workspaceErased(self.workspace) {
			return harnessRunGone
		}
		return harnessRunCut
	}
	if !self.lease.open() {
		return harnessRunStays
	}
	taken := self.harness.openRuns != nil && self.harness.runReader != nil && self.run != nil && self.run.schedule == nil &&
		self.spec != nil && self.spec.attemptDir == "" && self.carries == nil
	if stopping && taken {
		return harnessRunStays
	}
	return harnessRunEnds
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
	job       string
	step      *harnessStepReceipt
	resultOf  []string
	text      string
	images    [][]byte
	origin    *HarnessOrigin
	// the program that this prompt is of, nil for none that isn't recorded yet
	program *ProgramPromptStart
	// Told once the journal has the text, which came to the agent's inbox from its person (harness_inbox.go). Nil for
	// every other.
	delivered func()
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
