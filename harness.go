//go:build !ios_extension && !sidecar_http

// The Harness (DESIGN-COMPUTE §7.4, R-HARN-1, R-HARN-3, R-HARN-7, D-HARN-1, CF-1): sidecar's own agent harness,
// modeled on Pi's agent core and writing Pi's formats, one per sidecar host. It holds the host's agents, reaches every
// model through the router (§6.4), so the router's checks hold however a model was reached, and is the event sink
// every area emits through (HarnessEventSink).
//
// What it is built on are seams their owners fill: the router (INFER's), the context journal and its renderer (CTXH's
// SessionJournal and the Harness renderer, HarnessContextJournal, wired by HARN-M11-08), the sidecar skill and agent registration
// (SKILL's, HarnessSkill), the run store and the gate, the approvals a waiting action watches, CTRUST's acknowledgment
// store, BAL's purchase rights and kind 21's builder for the failure choice, and the host's foreground state on
// phones. A seam left nil fails closed: no skill, no agent; no journal, no call, since a context that cannot be
// journaled is not sent (IC-19); no store, no run.
//
// An agent's events go to its subscribers and to the Harness's, each through its own bounded queue (harness_event_queue.go),
// so a slow view never holds a loop: text joins what the view has waiting and is never lost, and a view whose queue fills
// is told, unsubscribed, and reads the session from the record from where it stopped. A close drops nothing: a view that
// is behind still gets what is queued.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// The sidecar skill is not wired into this Harness, so no agent starts (R-HARN-7).
	ErrHarnessSkillUnavailable = errors.New("the sidecar skill is not available, so no agent starts")
	// No context journal is wired, so no context can be journaled and no call is sent (IC-19).
	ErrHarnessJournalUnavailable = errors.New("no context journal is wired, so no call is sent")
	// The agent is running: Prompt is refused; use Steer or FollowUp.
	ErrHarnessAgentRunning = errors.New("the agent is running: steer or follow up instead")
	// The agent was stopped and its run hasn't ended yet: a steer and a follow-up are refused too. An ErrHarnessAgentRunning.
	ErrHarnessAgentStopping error = harnessAgentStopping{}
	// The agent was closed.
	ErrHarnessAgentClosed = errors.New("the agent is closed")
	// The agent has had no prompt, so it has no run, and no run card.
	ErrHarnessNotPrompted = errors.New("the agent has not started a prompt")
	// The Harness was closed.
	ErrHarnessClosed = errors.New("the harness is closed")
	// The spec asks what this Harness does not run: a profile it does not serve, no model.
	ErrHarnessSpecInvalid = errors.New("the agent's spec is not one this harness runs")
)

// The sidecar skill as the Harness uses it (§20.5, §20.9): SKILL's SkillText and agent registration.
type HarnessSkill interface {
	// The skill's text for profile, which every agent's system message holds first (R-SKILL-1).
	Text(profile HarnessProfile) (string, error)
	// Registers the agent's name at its start (§20.5), answering the name it got.
	Register(ctx context.Context, registration *HarnessAgentRegistration) (string, error)
}

// What an agent registers with.
type HarnessAgentRegistration struct {
	remoteParent AgentName
	AgentId      Id
	RunId        Id
	// The name asked for; empty to take the harness config's default or one from the task.
	Name string
	// The task's words where no name was asked for (HarnessAgentSpec.FirstWords).
	firstWords string
	Model      string
	Profile    HarnessProfile
	// The launching agent, for a sub-agent.
	Parent *Id
	// Set by the Agents skill after it holds the signed registration.
	billingAgentId *Id
	// The agent's program (DESIGN-COMPUTE §29.5), which its card names; nil for none.
	Program *Id
	// A schedule of that program started the agent.
	scheduled bool
	// The status card authenticated by the native registration, when present.
	statusCardId Id
	// The launching agent's name, where whoever registers knows it. Empty takes the one that the skill keeps.
	parentName AgentName
	// The spec's, for the agent's own repos.
	fileStatement EvsFileStatementFunction
	// AgentRegisterArgs.TakeName, nil for an agent that takes any name.
	takeName func(name AgentName) bool
}

// One node the loop journals (§24.4, §24.5): an entry of the run's session tree, which CTXH's journal records as a
// session_entry, with the run's taint and marks at capture, and, for text an untrusted writer wrote, its trust and
// sender, which the renderer reads to place the untrusted-data markers.
type HarnessJournalNode struct {
	fileEdit *fileAgentNotice
	// The owning workspace at journal time, outside the rendered item, and the name its session goes by.
	names   *workspaceNames
	session string
	RunId   Id
	AgentId Id
	// Pi's v3 entry; its id is the node's within the run, its parentId the previous node, empty at a root.
	Entry *HarnessPiEntry
	// A root whose parent is another run's node (§24.7's continuation): that run.
	ParentRunId *Id
	Tainted     bool
	Marks       HarnessMark
	// Text an untrusted writer wrote: a tool's untrusted result, a tainted run's prompt. Sender names the writer.
	Untrusted bool
	Sender    string
	// A tool result's tool, for the form the record keeps it in (§24.9); nil for any other node.
	Tool *HarnessJournalTool
	// The run's program, on the run's root alone (§24.4, §29.5): a root agent's system message, a child's link back
	// to its parent, or a continuation's first node. Nil on every other node and for a run of no program.
	ProgramId *Id
	// The matching native schedule, bound locally on a run's root only.
	scheduleId *Id
	// The verified record identity when this node is read back for a reopen.
	recorded *sessionRecordedNode
	// The original verified archive form, including references of restored parts.
	archived *SessionJournaled
	// The vault the archive form was read from.
	archivedLogId Id
	// The reader could not establish native Harness authorship for the node.
	// Tool-payload trust and a run's taint are independent of this decision.
	untrustedAccounting bool
	// The verified run writer's sequence. Vault delivery can arrive in a
	// different order. Meter restore uses this order independently of context.
	recordSequence uint64
	// The entry's text was released to the session: it names its calls and results, and holds no words
	// (harness_record_release.go).
	released bool
}

// The tool a journaled tool result came from, as the record's exceptions read it (§24.9): its name, whether it is built
// in, whether its details said keep: false, which only a built-in's honors, and SRCH's stub of a web search.
type HarnessJournalTool struct {
	// In-memory links for this execution only.
	files      *fileCallActivity
	Name       string
	BuiltIn    bool
	KeepFalse  bool
	SearchStub []byte
	// Paid search charges and unread spans use the same subject.
	billingAgentId *Id
}

// What a call's request is rendered from (§24.6): the context's last node and the system message in force, and the
// call's own parameters.
type HarnessRenderArgs struct {
	RunId        Id
	InputNodeId  string
	SystemNodeId string
	// The canonical name the call runs under.
	Model string
	// The most tokens the answer may hold; 0 for the model's own maximum.
	MaxOutput int
	// The agent the call is made for, and the budget it spends from, nil for none: what the loop sets on the request,
	// which the call's params carry so a rebuild equals what was sent (§24.6).
	AgentId *Id
	Budget  *InferBudgetRef
	// The call offers its model no tool, as a consult's and a judge's do.
	NoTools bool
}

// The context journal and the request renderer the loop writes through (§24.4-§24.6, IC-19): CTXH's SessionJournal and
// harness-1 renderer, wired into the Harness by HARN-M11-08. Safe for concurrent use.
type HarnessContextJournal interface {
	// Journals node, durable in the local fsynced journal when it returns; a node that cannot be journaled is an error,
	// and the loop sends nothing that would carry it.
	Journal(ctx context.Context, node *HarnessJournalNode) error
	// The request for a call, rendered from the run's journaled nodes: the path from the input node to its root, the
	// newest compaction on it, the system message and its patches, so a rebuild equals what was sent.
	Render(ctx context.Context, args *HarnessRenderArgs) (*InferRequest, error)
	// Lets the turn's session entries leave in the run's push.
	TurnEnd(ctx context.Context, runId Id) error
}

// BAL's purchase rights as the failure choice reads them (§9.10): whether the person may buy credit, and who may where
// they may not.
type HarnessPurchases interface {
	MayBuy(ctx context.Context) (bool, string, error)
}

// Purchase rights that also know the plans: what the next one adds, for the person's failure choice alone. An agent
// never reads it (§48.15).
type HarnessPlans interface {
	PlanLine(ctx context.Context) (string, error)
}

// What raising a budget asks (§16.3's kind 21).
type HarnessBudgetRaise struct {
	RunId   Id
	AgentId Id
	Budget  *HarnessBudget
	// day, month or run: the period the router said ran out.
	Period string
	// The signed registration for day and month budgets.
	billingAgentId *Id
	// The cap to ask for, zero for the settings' multiple of the one that ran out.
	amountNanoUsd uint64
}

// Kind 21's builder (BAL's, on CACL's version-5 rules): the compute_budget_raise action for the person to approve, its
// effect raising the budget, which the run presents to the gate.
type HarnessBudgetRaiser interface {
	BudgetRaise(ctx context.Context, raise *HarnessBudgetRaise) (*HarnessAuthorizeRequest, error)
}

// A raiser that knows the cap an agent is held to for raise's period, though the agent was opened with no budget of its
// own: the default every agent has (§16.4). 0 where the device holds none.
type HarnessBudgetCaps interface {
	BudgetCap(ctx context.Context, raise *HarnessBudgetRaise) (uint64, error)
}

// Whether the app is in the foreground (§6.5, §20.7): on a phone, agents answer only then, and pause at an item
// boundary when the app leaves. A desktop's is always.
type HarnessForeground interface {
	Foreground() bool
}

// Called at a turn's start and end and at a tool call past HarnessSettings.ToolCallSlowAfter (§20.6's status line and
// summary reminders), on the loop's goroutine: each must return promptly.
type HarnessTurnHook interface {
	TurnStart(agent HarnessAgent)
	TurnEnd(agent HarnessAgent)
	ToolCallSlow(agent HarnessAgent, toolCallId string, toolName string)
}

// An optional notification after ordinary settlement, once the prompt's work has
// ended and before another prompt can start. Like a turn hook, it returns promptly.
type harnessRunSettledHook interface {
	runSettled(agent HarnessAgent)
}

// The turn hooks, by name, written only during the package's init.
var harnessTurnHooks = map[string]HarnessTurnHook{}

// Registers a turn hook from an init function in its owner's file (SKILL's status writer and reminders). A name
// registered twice or a nil hook is a build error, which panics.
func RegisterHarnessTurnHook(name string, hook HarnessTurnHook) {
	if _, registered := harnessTurnHooks[name]; name == "" || registered || hook == nil {
		panic(fmt.Sprintf("harness turn hook %q registered twice or without a hook", name))
	}
	harnessTurnHooks[name] = hook
}

// What a Harness is built on.
type HarnessArgs struct {
	// An absent pool means this caller cannot place work on a separate host.
	Hosts *HarnessHostPool
	// A content-free notification after the first successful checkpoint.
	FirstPassWake func()
	// Nil takes DefaultHarnessSettings.
	Settings *HarnessSettings
	Log      Logger
	// The skill's reminder settings. Nil takes DefaultSkillSettings.
	SkillSettings *SkillSettings
	// The loop's clock, its retries' and held retries' waits among them; nil for real time.
	Clock Clock
	// How the file tools read and change files that aren't text (SidecarSettings.FileDocuments). Nil for not at all.
	Documents FileDocuments
	// Interpret local wall times in this zone. Nil keeps the clock's location.
	DeadlineZone *time.Location
	// Required: the router every call goes through.
	Router InferRouter
	// The context journal; nil sends no call.
	Journal HarnessContextJournal
	// The sidecar skill; nil starts no agent.
	Skill HarnessSkill
	// The run store; nil starts no run.
	Runs HarnessRunStore
	// The gate and the approvals an O tool waits on; nil refuses every outward action.
	Gate      HarnessGate
	Approvals HarnessApprovals
	// SAFE's verdicts, for an automatic decision's note.
	AutoVerdicts HarnessAutoVerdicts
	// SAFE's input provenance, resolved only for a committed person-typed question answer.
	QuestionSafetyInputs func() (*SafetyInputs, error)
	// CTRUST's acknowledgment store; nil answers every disclosure request disclosure_required.
	Acks HarnessDisclosureAcks
	// BAL's purchase rights; nil offers no "add credit".
	Purchases HarnessPurchases
	// Kind 21's builder; nil offers no "raise the budget".
	BudgetRaiser HarnessBudgetRaiser
	// The device's ledger of run budgets (harness_run_budget.go); nil admits no priced call of a run with a run cap.
	RunBudgets HarnessRunBudgets
	// The app's foreground state on a phone; nil for a desktop, always in the foreground.
	Foreground HarnessForeground
	// The tools' registrations; nil takes every registered tool.
	Tools map[string]*HarnessToolSpec
	// The turn hooks; nil takes every registered hook.
	TurnHooks map[string]HarnessTurnHook
	// Where the device keeps local agents' workspaces, in the instance's state: work in one that isn't saved goes only by
	// an act of the person's (owner decisions 1169, 1177), and a system empties its temp and cache directories by itself.
	// Empty where the instance has no directory of its own, as in a test.
	WorkspaceState string
	// Where workspaces are made without WorkspaceState and with no directory of an app's (HarnessHost); empty for the OS
	// temp directory.
	WorkspaceParent string
	// The workspace cap; 0 takes the settings' desktop cap.
	WorkspaceByteCount int64
	// Called with each event as it is emitted, on the emitting goroutine, before any subscriber has it: a recorder's or a
	// test's view in the loop's own order. Two agents' events may call it at once. The time it takes holds its agent's
	// events and no other's. Nil for none.
	Observer func(agentId Id, event *HarnessEvent)
	// The network's support client (DESIGN-COMPUTE §28.4), read at use: on a Sidecar its compute component, which
	// constructs after the Harness. Nil while the release's support switch is off, which leaves the support tools,
	// their skill and support_update out (§28.21; harness_support.go).
	Support func() (*SupportClient, error)
	// What answers the person's other devices for this device's tuning, read at use; nil, or answering nil, for a Harness
	// whose host runs none (harness_tune.go).
	Tune func() HarnessTuneHandler
	// What answers them for the public names of this device's ports, as Tune (harness_names.go).
	Names func() HarnessNamesHandler
	// The network the in-process DESIGN tools act on (harness_tool_design.go): on a Sidecar its own, read at each
	// call. Nil leaves evs_*, search, record_query and record_append out.
	Network harnessDesignNetwork
	// The registry of open runs and the record a restart reads them back from (harness_reopen.go); nil for none,
	// which reopens nothing.
	OpenRuns  HarnessOpenRuns
	RunReader HarnessRunReader
	// Whether the device left the network, signed out or removed from it, so that nothing of a run stays here; nil for
	// never.
	Left func() bool
	// Whose folders this Harness's workspaces are and whose it looks after (harness_workspace_folder.go); nil for
	// nobody's, which no start removes.
	WorkspaceOwners func() *harnessWorkspaceOwners
	// SKILL's delivery of a reopened agent's untaken messages, and of an open one's (harness_inbox.go); nil leaves them
	// waiting in its inbox.
	Untaken HarnessUntaken
	// What records a new session's prompt program (PROG's ProgramSession, program_session.go). Nil draws no program for
	// a new session, so no run names a program that could never be recorded.
	Programs HarnessPrograms
	// The person's open threads (DESIGN-COMPUTE §36, harness_thread.go): nil leaves thread_file and threads_list
	// failing closed and the end check filing nothing.
	Threads HarnessThreads
	// Trusted local work runner for Finish. A host without one leaves work open.
	ThreadRunner ThreadFinishRunner
	// The agents' container an enclave's Harness starts its enclave-profile tools' processes in (harness_container.go):
	// set, the Harness serves the enclave profile alone; nil, as on every device, the local profile alone.
	Container HarnessContainer
	// The person's redaction list where it applies, read at each model call (DESIGN-COMPUTE §37.8; scrub_live.go):
	// nil, or answering nil, keeps ur's own formats alone from the model.
	Redactions func() *RedactionList
}

// One subscriber: its queue and its goroutine.
type harnessSubscriber struct {
	queue    *HarnessEventQueue
	done     chan struct{}
	graceful chan struct{}
	listener func(event *HarnessEvent)
	// called once where the queue filled, after the listener's last event; nil for none
	fellBehind func()
	stopOnce   sync.Once
}

// A subscriber delivering to listener in order on its own goroutine, its queue bounded by settings.
func newHarnessSubscriber(settings *HarnessSettings, listener func(event *HarnessEvent), fellBehind func()) *harnessSubscriber {
	subscriber := &harnessSubscriber{
		queue:      NewHarnessEventQueue(settings),
		done:       make(chan struct{}),
		graceful:   make(chan struct{}),
		listener:   listener,
		fellBehind: fellBehind,
	}
	go subscriber.run()
	return subscriber
}

// Delivers queued events in order. Graceful close still delivers what is
// queued; unsubscribe or overflow stops without draining.
func (self *harnessSubscriber) run() {
	for {
		select {
		case <-self.done:
			return
		default:
		}
		select {
		case <-self.graceful:
			self.drain()
			return
		default:
		}
		if event := self.queue.Take(); event != nil {
			self.listener(event)
			continue
		}
		select {
		case <-self.queue.Wake():
		case <-self.done:
			return
		case <-self.graceful:
		}
	}
}

// Delivers the events still queued at a graceful close, no more than the
// queue holds: whoever waits for one of them, as for a parked call's
// call_resumed, hears it only here. The producer, the close and other
// subscribers never wait for a blocked callback.
func (self *harnessSubscriber) drain() {
	for {
		select {
		case <-self.done:
			return
		default:
		}
		event := self.queue.Take()
		if event == nil {
			return
		}
		self.listener(event)
	}
}

// Offers event without waiting: false where the queue is full.
func (self *harnessSubscriber) offer(event *HarnessEvent) bool {
	return self.queue.Offer(event)
}

// Stops the subscriber's goroutine.
func (self *harnessSubscriber) stop() {
	self.stopOnce.Do(func() {
		close(self.done)
	})
}

// A set of subscribers. Safe for concurrent use.
type harnessSubscribers struct {
	settings  *HarnessSettings
	log       Logger
	stateLock sync.Mutex
	nextId    int
	idSubs    map[int]*harnessSubscriber
}

// An empty set, each subscriber's queue bounded by settings.
func newHarnessSubscribers(settings *HarnessSettings, log Logger) *harnessSubscribers {
	return &harnessSubscribers{settings: settings, log: log, idSubs: map[int]*harnessSubscriber{}}
}

// Adds listener; the answer removes it. fellBehind, where given, is called once if the listener's queue fills, after which
// it hears no more.
func (self *harnessSubscribers) add(listener func(event *HarnessEvent), fellBehind func()) func() {
	subscriber := newHarnessSubscriber(self.settings, listener, fellBehind)
	id := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		id := self.nextId
		self.nextId += 1
		self.idSubs[id] = subscriber
		return id
	}()
	return func() {
		self.stateLock.Lock()
		delete(self.idSubs, id)
		self.stateLock.Unlock()
		subscriber.stop()
	}
}

// Whether this set currently contains a live view.
func (self *harnessSubscribers) hasListeners() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.idSubs) != 0
}

// Hands event to each subscriber without waiting. A delta joins the text a slow subscriber has waiting, so none is lost.
// A subscriber whose queue is full is told and removed: its owner reads the session from the record. Each subscriber owns
// its copy.
func (self *harnessSubscribers) deliver(event *HarnessEvent) {
	subscribers := func() []*harnessSubscriber {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if len(self.idSubs) == 0 {
			return nil
		}
		return slices.Collect(maps.Values(self.idSubs))
	}()
	for _, subscriber := range subscribers {
		if subscriber.offer(event.Clone()) {
			continue
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			maps.DeleteFunc(self.idSubs, func(_ int, other *harnessSubscriber) bool { return other == subscriber })
		}()
		subscriber.stop()
		if self.log != nil {
			self.log.Warningf("[harness]a subscriber fell behind and was removed")
		}
		if subscriber.fellBehind != nil {
			// never on the emitting goroutine, which holds the emit lock
			go subscriber.fellBehind()
		}
	}
}

// Closes each subscribed view after its queued events.
func (self *harnessSubscribers) close() {
	self.stateLock.Lock()
	subscribers := self.idSubs
	self.idSubs = map[int]*harnessSubscriber{}
	self.stateLock.Unlock()
	for _, subscriber := range subscribers {
		close(subscriber.graceful)
	}
}

// One sidecar host's Harness.
type Harness struct {
	// Where the device keeps the store of a remote's repo; a test's in place of the network's (git_tool.go).
	gitStoreOf func(remote string) string
	documents  FileDocuments

	tokens harnessJobTokens
	// The scheduler of a Harness that names its hosts itself. A daemon's is
	// opened from its identity by openHosts. Read both through hostPool.
	hostsLock sync.Mutex
	hosts     *HarnessHostPool
	openHosts func(current *HarnessHostPool) *HarnessHostPool
	// The enclaves its agents' commands may run in.
	commandHosts harnessCommandHosts
	// Writes of this device's status to the vault, joined at Close.
	hostSaves sync.WaitGroup
	// Writers' copies on their way out (freeCopy), joined at Close.
	copyCloses    sync.WaitGroup
	workspaceRate harnessVolumeRate
	// The clones it made in the agents' container (harness_container_copies.go).
	copies        harnessContainerCopies
	firstPassWake func()
	deadlineZone  *time.Location
	durations     harnessDurationHistory
	// A tuning's own Harness alone: the fields on trial, laid over the release's as a person's row would be
	// (harness_trial.go). Set before its first run.
	trialSettings *HarnessTunedSettings
	// Seams a test build sets before the first prompt (harness_outcome_testhooks.go): each check of finished work as it
	// starts and ends, each mentor finding once it is ready to deliver, and each call whose limit runs, before its tool
	// does.
	outcomeCheck  func(ctx context.Context, name string, ended bool)
	mentorFinding func(agentId Id, advice string)
	callBegan     func(ctx context.Context, tool string)
	// Shared claims are installed on every Sidecar before activation.
	sessionClaims *harnessSessionClaims
	// what a Harness without them is told of a session, nil for nothing (sessionAvailable)
	available       harnessSessionAvailable
	cacheBursts     harnessCacheBursts
	settings        *HarnessSettings
	skillSettings   *SkillSettings
	log             Logger
	clock           Clock
	router          InferRouter
	journal         HarnessContextJournal
	skill           HarnessSkill
	runs            HarnessRunStore
	gate            HarnessGate
	approvals       HarnessApprovals
	autoVerdicts    HarnessAutoVerdicts
	purchases       HarnessPurchases
	budgetRaiser    HarnessBudgetRaiser
	runBudgets      HarnessRunBudgets
	foreground      HarnessForeground
	tools           *HarnessToolRegistry
	turnHooks       []HarnessTurnHook
	workspaceState  string
	workspaceParent string
	workspaceCap    int64
	observer        func(agentId Id, event *HarnessEvent)
	ui              *HarnessUiBroker
	questions       *harnessQuestions
	waits           *harnessWaitMeter
	parked          *harnessParkedCalls
	stamper         *harnessEventStamper
	subscribers     *harnessSubscribers
	support         func() (*SupportClient, error)
	tune            func() HarnessTuneHandler
	names           func() HarnessNamesHandler
	network         harnessDesignNetwork
	// Counts the member's mailbox, nil where there is none (harness_unsearched.go).
	mailboxOf func(ctx context.Context) (*harnessMailbox, error)
	// Member preference for unattended runs, read again at every start and resume.
	reviewSettings func(context.Context) (*harnessReviewSettings, error)
	openRuns       HarnessOpenRuns
	left           func() bool
	owners         func() *harnessWorkspaceOwners
	runReader      HarnessRunReader
	untaken        HarnessUntaken
	// untaken's messages for the open runs, nil where it has none (harness_inbox.go)
	inbox    harnessInbox
	programs HarnessPrograms
	// Installed only by the agents' daemon outside the container. Protected by stateLock.
	programEntry func(context.Context, Id, *HarnessRpcCommand, func(context.Context) error) (*HarnessRpcResponse, error)
	// the person's open threads, nil for none (harness_thread.go)
	threads *harnessThreads
	// the agents' container, nil on a device (harness_container.go)
	container HarnessContainer
	// the app's host, nil for none (harness_host.go)
	host atomic.Pointer[harnessHostSlot]
	// what stays of sessions whose work isn't saved (harness_kept.go)
	kept harnessKept
	// closed when the app first sets its host
	hostSet  chan struct{}
	atWork   harnessAtWork
	hostOnce sync.Once
	// the check before every model call (DESIGN-COMPUTE §37.8; harness_scrub.go)
	liveCheck *ScrubLiveCheck
	// the list whose redactions the views follow (harness_shown.go)
	shown harnessShownWatch
	// the list whose answers write an idle run's coverage again (harness_private_counts.go)
	answers harnessShownWatch
	// the events a view reads after the fact (harness_view_log.go)
	view atomic.Pointer[harnessViewLog]
	// Serializes opening a registered run and appending its initial salt when needed.
	reopenLock sync.Mutex
	// A shared capacity where this host imposes a narrower limit than the per-run backstop.
	workSlots chan struct{}
	// Closed on a slot release, protected by stateLock.
	workSlotChanged chan struct{}
	// Eligible prompts by shared capacity, protected by stateLock.
	workQueue map[chan struct{}][]*harnessWorkRank

	// held across the support listener's add and removal, never with stateLock
	supportLock sync.Mutex
	// removes the support listener; nil until one is added
	supportUnlisten func()

	stateLock sync.Mutex
	// The current host link for confirmed continuations, nil until one is admitted.
	enclaveLink SessionEnclaveLink
	// Independent receiving connections share the durable confirmation registry.
	continuationLock sync.Mutex
	agents           map[Id]*harnessAgent
	// The names that starts under way have, and those of the subagents on other devices until each is over
	// (harness_agent_name.go).
	heldNames map[AgentName]any
	// the yeses for a session that the person said no to, by id (harness_limited_use.go); nil until the first
	limitedUseDeclinedIds map[string]bool
	// the runs that were open as the last process ended, until each is open again or is over
	waitingRuns map[Id]*HarnessWaitingRun
	closed      bool
	closeDone   chan struct{}
	// the sessions that other devices took, followed until followCtx ends with the Harness (harness_session_moved.go), and
	// the open questions whether a program keeps its approved plan (program_kept_work.go)
	followCtx    context.Context
	followCancel context.CancelFunc
	// how many follow each run (Harness.followLost)
	followedRuns map[Id]int
	followers    sync.WaitGroup
}

// A Harness over args. Its tools are built for it from their registrations.
func NewHarness(args *HarnessArgs) (*Harness, error) {
	if args == nil || args.Router == nil {
		return nil, fmt.Errorf("%w: a harness needs the router", ErrHarnessSpecInvalid)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultHarnessSettings()
	}
	skillSettings := args.SkillSettings
	if skillSettings == nil {
		skillSettings = DefaultSkillSettings()
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	workspaceCap := args.WorkspaceByteCount
	if workspaceCap == 0 {
		// the desktop's, or the browser's on the js legs (harness_workspace_js.go)
		workspaceCap = harnessLegWorkspaceByteCount(settings)
	}
	workspaceParent := args.WorkspaceParent
	if workspaceParent == "" {
		workspaceParent = os.TempDir()
	}
	harness := &Harness{
		hosts:           args.Hosts,
		firstPassWake:   args.FirstPassWake,
		deadlineZone:    args.DeadlineZone,
		settings:        settings,
		skillSettings:   skillSettings,
		log:             log,
		clock:           clockOrReal(args.Clock),
		documents:       args.Documents,
		router:          args.Router,
		journal:         args.Journal,
		skill:           args.Skill,
		runs:            args.Runs,
		gate:            args.Gate,
		approvals:       args.Approvals,
		autoVerdicts:    args.AutoVerdicts,
		purchases:       args.Purchases,
		budgetRaiser:    args.BudgetRaiser,
		runBudgets:      args.RunBudgets,
		foreground:      args.Foreground,
		workspaceState:  args.WorkspaceState,
		workspaceParent: workspaceParent,
		workspaceCap:    workspaceCap,
		observer:        args.Observer,
		support:         args.Support,
		tune:            args.Tune,
		names:           args.Names,
		network:         args.Network,
		openRuns:        args.OpenRuns,
		left:            args.Left,
		owners:          args.WorkspaceOwners,
		runReader:       args.RunReader,
		untaken:         args.Untaken,
		inbox:           harnessInboxOf(args.Untaken),
		programs:        args.Programs,
		container:       args.Container,
		workSlots:       make(chan struct{}, max(settings.AgentConcurrentCount, 0)),
		waits:           newHarnessWaitMeter(),
		stamper:         newHarnessEventStamper(),
		subscribers:     newHarnessSubscribers(settings, log),
		agents:          map[Id]*harnessAgent{},
		followedRuns:    map[Id]int{},
		hostSet:         make(chan struct{}),
	}
	harness.followCtx, harness.followCancel = context.WithCancel(context.Background())
	liveCheck, err := NewScrubLiveCheck(args.Redactions, nil, cryptorand.Reader)
	if err != nil {
		return nil, err
	}
	harness.liveCheck = liveCheck
	harness.view.Store(newHarnessViewLog(settings))
	harness.ui = NewHarnessUiBroker(&HarnessUiBrokerArgs{harness: harness, Emit: harness.Emit, Acks: args.Acks, Clock: harness.clock})
	harness.questions = newHarnessQuestions(harness, args.OpenRuns, args.QuestionSafetyInputs)
	harness.durations.log = newHarnessDurationLog(args.OpenRuns, settings.Deadline.HistoryByteCount, log)
	harness.parked = newHarnessParkedCalls(harness)
	if member, ok := harness.network.(*harnessSidecarNetwork); ok && member != nil && member.sidecar != nil {
		harness.reviewSettings = member.sidecar.deliveryReviewSettings
		harness.mailboxOf = harnessMailboxOf(member.sidecar)
	}
	harness.threads = newHarnessThreads(harness, args.Threads)
	if harness.threads != nil {
		harness.threads.work.runner = args.ThreadRunner
	}
	specs := args.Tools
	if specs == nil {
		specs = harnessToolSpecs
		if harness.network != nil && len(harnessNetworkSearchSpecs) > 0 {
			specs = maps.Clone(specs)
			maps.Copy(specs, harnessNetworkSearchSpecs)
		}
	}
	harness.tools = newHarnessToolRegistry(harness, specs)
	hooks := args.TurnHooks
	if hooks == nil {
		hooks = harnessTurnHooks
	}
	names := []string{}
	for name := range hooks {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		harness.turnHooks = append(harness.turnHooks, hooks[name])
	}
	return harness, nil
}

// The Harness's settings.
func (self *Harness) Settings() *HarnessSettings {
	return self.settings
}

// The ui broker every run's requests go through.
func (self *Harness) UiBroker() *HarnessUiBroker {
	return self.ui
}

// The tools built for this Harness.
func (self *Harness) Tools() *HarnessToolRegistry {
	return self.tools
}

// Emits event as agentId's (HarnessEventSink): stamped with its agent and next seq, refused where its type is not
// registered, and handed to the agent's subscribers and the Harness's.
func (self *Harness) Emit(agentId Id, event *HarnessEvent) error {
	_, err := self.publishEventByOrigin(agentId, event, nil, false, false)
	return err
}

// Returns the stamp assigned before any callback, or zero if the native Calendar source no longer stands.
func (self *Harness) publishEvent(agentId Id, event *HarnessEvent, calendar *calendarProposalProjection, local ...bool) (uint64, error) {
	return self.publishEventByOrigin(agentId, event, calendar, true, len(local) != 0 && local[0])
}

// Validate each member in isolation because the event writer joins the raw
// member bytes without parsing them again.
func harnessEventMembersValid(event *HarnessEvent) bool {
	for _, member := range event.fields {
		switch member.name {
		case "type", "agent", "seq", "enclave":
			return false
		}
		if !json.Valid(member.value) {
			return false
		}
	}
	return true
}

// The harness alone owns delivery reviews, questions, waits and parked calls.
func harnessOwnsRunEvent(event *HarnessEvent) bool {
	return harnessOwnsQuestionEvent(event) || event.Type == HarnessEventReview || event.Type == HarnessEventWait ||
		event.Type == HarnessEventHosts || event.Type == HarnessEventPlanCut || event.Type == HarnessEventProviderOnce || event.Type == HarnessEventDeadline || event.Type == HarnessEventFirstPass || event.Type == HarnessEventLaterStep ||
		event.Type == HarnessEventCallParked || event.Type == HarnessEventCallResumed || event.Type == HarnessEventHumanInput
}

// Checks the emitter's authority against the same snapshot that can be published. Only the observer's copy carries a
// local model call's evidence.
func (self *Harness) publishEventByOrigin(agentId Id, event *HarnessEvent, calendar *calendarProposalProjection, allowRunEvent bool, localModelCall bool) (uint64, error) {
	if event != nil && event.localModelCall {
		event = event.Clone()
	}
	// Give each queue the agent's events in stamp order, without waiting for its listeners or for another agent's.
	defer self.stamper.lockAgent(agentId)()
	if event == nil {
		return 0, ErrHarnessEventInvalid
	}
	published := event.Clone()
	if !harnessEventMembersValid(published) {
		return 0, fmt.Errorf("%w: invalid event members", ErrHarnessEventInvalid)
	}
	protected := harnessOwnsRunEvent(published)
	if protected && !allowRunEvent {
		return 0, fmt.Errorf("%w: review, question, wait, parked call and private input events are emitted by the Harness", ErrHarnessEventInvalid)
	}
	calendarNotice := calendar != nil
	if !calendarNotice && published.Type == harnessEventCalendarProposal {
		return 0, fmt.Errorf("%w: Calendar notices follow a journaled proposal", ErrHarnessEventInvalid)
	}
	if calendarNotice {
		core, err := calendar.host.CalendarTools()
		if err != nil || core != calendar.core {
			return 0, nil
		}
	}
	if err := self.stamper.stamp(agentId, published); err != nil {
		return 0, err
	}
	seq := published.Seq
	event.Agent, event.Seq = published.Agent, seq
	if self.observer != nil {
		if calendarNotice || protected {
			observed := published.Clone()
			observed.localModelCall = localModelCall
			self.observer(agentId, observed)
		} else {
			// The synchronous observer receives the stamped original and the
			// recorder consumes its private receipt there.
			observed := event
			if localModelCall && event.turnReceipt == nil {
				observed = event.Clone()
			}
			if localModelCall {
				observed.localModelCall = true
			}
			self.observer(agentId, observed)
			if observed == event {
				event.localModelCall = false
			}
			edited := observed.Clone()
			if harnessEventMembersValid(edited) && edited.Type != harnessEventCalendarProposal &&
				!harnessOwnsRunEvent(edited) && HarnessEventTypeRegistered(edited.Type) {
				edited.turnReceiptHandled = edited.turnReceiptHandled || published.turnReceiptHandled
				published = edited
			}
		}
	}
	// the observer had the event as written: the record masks its own copy as it seals
	published = self.shownEvent(published)
	if view := self.view.Load(); view != nil {
		// The retained view's cursor follows the Harness's own stamps.
		retained := *published
		retained.Seq = seq
		view.add(agentId, &retained)
	}
	agent := func() *harnessAgent {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.agents[agentId]
	}()
	if agent != nil {
		sourced := *published
		sourced.source = agent
		published = &sourced
		agent.subscribers.deliver(published)
		// a launched child's events reach its ancestors' subscribers too, nested under its agent_spawned (§7.9)
		for ancestor := agent.parent; ancestor != nil; ancestor = ancestor.parent {
			ancestor.subscribers.deliver(published)
		}
	}
	self.subscribers.deliver(published)
	return seq, nil
}

var _ HarnessEventSink = (*Harness)(nil)

// Adds a listener of every agent's events, in each agent's order; the answer removes it. The listener runs on its own
// goroutine. While it is held, text joins what waits for it and is never lost; one whose queue fills is removed.
func (self *Harness) Subscribe(listener func(event *HarnessEvent)) (unsubscribe func()) {
	return self.subscribers.add(listener, nil)
}

// Subscribe for a listener that says what follows when its queue filled: fellBehind is called once, on a goroutine of its
// own, and the listener hears no more. Its owner adds it again and reads what it missed from the record.
func (self *Harness) SubscribeUntilBehind(listener func(event *HarnessEvent), fellBehind func()) (unsubscribe func()) {
	return self.subscribers.add(listener, fellBehind)
}

// Whether the Harness holds an open run, which keeps its daemon from idling out (§20.7).
func (self *Harness) Active() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, agent := range self.agents {
		if !agent.isClosed() {
			return true
		}
	}
	return false
}

// Whether an agent works on a turn now. An open run that waits for its person doesn't.
func (self *Harness) Working() bool {
	agents := func() []HarnessAgent {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		agents := make([]HarnessAgent, 0, len(self.agents))
		for _, agent := range self.agents {
			agents = append(agents, agent)
		}
		return agents
	}()
	return slices.ContainsFunc(agents, func(agent HarnessAgent) bool { return agent.Running() })
}

// The agent of id, or false.
func (self *Harness) Agent(id Id) (HarnessAgent, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	agent, ok := self.agents[id]
	return agent, ok
}

// Whether this Harness is closing or closed, as its host stops.
func (self *Harness) closesWithHost() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.closed
}

// Whether the device left the network this Harness is of.
func (self *Harness) leftNetwork() bool {
	return self.left != nil && self.left()
}

// Closes every agent, the support listener and the subscribers, as its host stops. A stop is no close by anyone, so each
// run that was open stays registered with its workspace's files, and the host's next Harness takes it up
// (harness_reopen.go).
func (self *Harness) Close() {
	// The host and the component may both close this Harness. Join the
	// owner outside the lock so only one caller retires shared resources.
	self.stateLock.Lock()
	if self.closeDone != nil {
		done := self.closeDone
		self.stateLock.Unlock()
		<-done
		return
	}
	done := make(chan struct{})
	self.closeDone = done
	self.closed = true
	agents := []*harnessAgent{}
	for _, agent := range self.agents {
		agents = append(agents, agent)
	}
	self.stateLock.Unlock()
	defer close(done)
	self.followCancel()
	// after closed is set, so no agent's start listens again
	self.unlistenSupport()
	self.threads.close()
	// before the agents, so no message wakes one that is closing
	if inboxes := self.inboxes(); inboxes != nil {
		inboxes.close()
	}
	for _, agent := range agents {
		agent.Close()
		agent.waitWorkClosed()
	}
	self.followers.Wait()
	self.copyCloses.Wait()
	self.hostSaves.Wait()
	self.kept.close()
	if self.leftNetwork() {
		self.sweepWorkspaces(context.Background())
	}
	self.tokens.close()
	self.subscribers.close()
	self.shown.close()
	self.answers.close()
}

// The error type for a send to an agent that is stopping.
type harnessAgentStopping struct{}

// Asks for the send to be made again shortly.
func (harnessAgentStopping) Error() string {
	return "the agent is stopping: send it again in a moment"
}

// Matches ErrHarnessAgentRunning.
func (harnessAgentStopping) Unwrap() error { return ErrHarnessAgentRunning }
