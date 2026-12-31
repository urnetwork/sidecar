//go:build !ios_extension && !sidecar_http

// The Harness's tools (DESIGN-COMPUTE §7.5, R-HARN-4, D-HARN-2): §7.5's interface as written, the call a tool's Execute
// reads from its context, and how one call runs (harnessRunToolCall), which the loop calls for every tool call.
//
//   - R runs; W runs, and the recorder records it (HARN-M11-08); O runs only once HarnessRun.Authorize passes in the
//     before-hook, where the tool names the action the daemon built (HarnessOutwardTool), the gate runs the effect, and
//     Execute reads its outcome. A tool that is W in an untainted run and O in a tainted one (§7.5's table) asks its run
//     through HarnessRunTier. An O tool that names no action is refused, so nothing outward runs ungated.
//   - A result whose Trust is untrusted, or a Trust this build does not read, taints the run before it is returned,
//     write-ahead; a failed taint fails the call and the result never reaches the model.
//   - Only a built-in tool may mark its details keep: false (§24.9): another tool's keep member is dropped, so neither
//     the record nor an app's storage honors it.
//   - A tool registered for one profile never runs in the other's run (§7.5's two columns).
//
// Descriptions are constants of each tool's file, never a variable: the text a model reads is fixed by the build.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// §7.5's tool.
type HarnessTool interface {
	Name() string
	Description() string
	// The JSON schema of the arguments.
	Schema() []byte
	// parallel or sequential: a sequential tool makes its batch sequential (§7.4).
	Mode() string
	// R, W or O (DESIGN §16.5).
	Tier() string
	// Runs one call with the arguments the model wrote, reporting partial results through update. The call it runs in
	// is HarnessCallFromContext(ctx).
	Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error)
}

// A tool's modes, tiers and trusts.
const (
	HarnessToolParallel   = "parallel"
	HarnessToolSequential = "sequential"

	HarnessToolTierRead    = "R"
	HarnessToolTierWrite   = "W"
	HarnessToolTierOutward = "O"

	HarnessToolTrusted   = "trusted"
	HarnessToolUntrusted = "untrusted"
)

// What a call returns (§7.5).
type HarnessToolResult struct {
	// The local file actually changed by a native write, edit or patch.
	writtenPath string
	// What of the call the tool itself read another way than it was written, each in a few fixed words (harness_tool_read_call.go).
	readSo []string
	// The Harness's own words beside the result, "" for none.
	note string
	// A native command writes its untrusted-input witness before releasing
	// bytes. Count that same input only once.
	commandTainted *HarnessRun
	// The calls whose results a job tool's own result holds.
	resultOf []string
	// What this is of, where a model's own call gets it as text and others by its members (harness_read_text.go).
	answerKind string
	// What a terminal's rg prints on its standard error, apart from Text and checked as Text is.
	diagnostics string
	// What the tool says in the Harness's own words of a command that a script ran, apart from what the command printed: it
	// stands beside the script's output, where no line of a program can pass for it (harness_shell_text.go).
	said string
	// What is near a search that found nothing. It is checked by itself, and then stands last in Text too, after the status.
	near string
	// The lines of Text that are ours, each as it stands there. Any other that begins as ours do is quoted for the model, or all
	// of them where the tool gives none (harness_own_lines.go).
	own []string
	// The tool has quoted Text by itself, since it alone knows its parts.
	isQuoted bool
	// What the model reads.
	Text string
	// Structured JSON for the UI: a diff, a terminal transcript, a file listing.
	Details []byte
	// trusted or untrusted (§7.8).
	Trust string
	// A built-in tool's record stub where its details say keep: false: SRCH's web search stub (§21.6, §24.9), which the
	// journal keeps in place of the result. Nil for every other tool.
	SearchStub []byte
	// A Calendar Add's private display projection, consumed only by its native Harness.
	calendarProposals *calendarProposalProjection
}

// A call's partial result so far, which the loop emits as tool_execution_update.
type HarnessToolUpdate struct {
	Text    string
	Details []byte
}

// Beside HarnessTool: a tool offered only while what the device holds allows it, web_search while the signed policy
// carries a search line (§21.11): an agent's tool set leaves it out while Available answers false, whether the agent
// named it or took its profile's whole set. Read as the set is built, so it reads nothing remote.
type HarnessToolAvailable interface {
	Available(ctx context.Context) bool
}

// Beside HarnessTool: a tool whose tier turns on its run, W in an untainted run and O in a tainted one (§7.5's
// table): the tier this call runs at.
type HarnessRunTier interface {
	RunTier(call *HarnessCall, args []byte) string
}

// Beside HarnessTool: an O tool's before-hook, the outward action this call would take, built by the daemon from args
// with its effect, which the gate runs once its use is reserved.
type HarnessOutwardTool interface {
	Outward(ctx context.Context, call *HarnessCall, args []byte) (*HarnessAuthorizeRequest, error)
}

var (
	// The call names a tool its profile does not serve, or no tool of the name is registered.
	ErrHarnessToolOutsideProfile = errors.New("the tool is not in this run's profile")
	// An O tool names no action, so it is refused rather than run ungated.
	ErrHarnessToolUngated = errors.New("an outward tool names no action for the gate")
	// A tool answered a tier this build does not read.
	ErrHarnessToolTierInvalid = errors.New("the tool's tier is not R, W or O")
)

// One tool call as its tool sees it: the run (taint, marks, Authorize), the agent and its registered name, the profile,
// the call's id, Emit for the tool's cards and Ask for a ui_request, and whether a person watches. Built by the loop
// for each call; safe for concurrent use.
type HarnessCall struct {
	// A native agent command shares its progress and one-shot completion
	// with its own before-hook only. A parked call gets a fresh binding.
	commandUpdate func(*HarnessToolUpdate)
	commandResult func(context.Context, *SidecarOutcome) (*HarnessToolResult, error)
	// A parked mail action keeps its exact host scope and ordinary gate.
	mailOrigin  harnessMailOrigin
	mailPending bool
	mailResult  *MailSendResult
	// The original parked call may expire before the independent review.
	reviewUntil    time.Time
	reviewRequired bool
	review         *harnessReviewBinding
	// Only the exact successful tool execution transfers these links.
	files atomic.Pointer[fileCallActivity]
	// Only a native remake sets this id. The model may reuse its own call id.
	parkedInvocation Id
	timer            *harnessTimedAction
	job              *harnessJob
	// Where the scheduler placed this call's command, nil for its own host.
	commandPlace *harnessCommandPlace
	// Set by a command the kernel ended for memory, for its own lease.
	memoryKill harnessMemoryKill
	// Whether a process of the bash tool's has started for the call, however the call ends.
	commandStarted atomic.Bool
	readback       harnessReadback
	// A plan-first turn may execute only reads.
	planFirst     bool
	enclaveDir    string
	guidance      *harnessRepositoryGuidance
	guidanceBytes int64
	// how many of a repository's skills its guidance names
	guidanceSkillCount int
	// what the answer to an edit of a file of the network says beside its lines (harness_edit_heading.go), and the places that
	// the edit left (harness_whole_numbers.go)
	edited      *harnessEditSaid
	leftNumbers []*HarnessLeftNumber
	run         *HarnessRun
	// whom the agent worked for as the call began, nil for whom it works for now (harness_guest_tools.go)
	work      *harnessWork
	agentId   Id
	agentName string
	profile   HarnessProfile
	// The call's model arguments before any interactive reply, token or
	// credential substitution by the service.
	dispatchHash []byte
	// Whether the call asks for its crossing before it starts, and the enclave of the yes it then got, for the one
	// crossing its tool makes in each attempt (crossAhead, executeOnHost).
	crossingAhead bool
	crossed       *harnessCrossingView
	// The enclave of the last yes to a crossing into the container, whether the call asked before it started or its tool
	// did, for the attempts after it.
	agreed     *harnessCrossingView
	toolCallId string
	toolName   string
	emit       func(event *HarnessEvent) error
	ask        func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error)
	attached   func() bool
	workspace  *harnessWorkspace
	// Gates apply to calls from a turn, after tool admission.
	// The native loop observes the before-hook actually waiting for a device decision.
	approvalWait func(bool)
	// Whether the loop parks the call once its action waits for a person (harness_wait_park.go), nil for never.
	parkable func() bool
	// The native caller whose lifetime owns pending questions and approvals.
	agent *harnessAgent
	// The approvals a parked call made again already announced, which approval_pending does not show twice.
	announcedApprovals []Id
	// the request it waited for last, nil for none (harness_tool_repository.go)
	asked *harnessAskedRequest
	// The action a parked call made again asked its approval for, nil otherwise. A tool that seals part of its action
	// presents this one where it would do the same, since no seal repeats its bytes.
	parkedAction *StoredCanonicalAction
	// What the person's yes to that action rests on, and what of it changed since they were asked, where the call asks
	// again (harness_crossing_rights.go).
	parkedFacts  []harnessYesFact
	changedFacts []string
	// Only this parked native call may resume its sealed machine review.
	enclaveLaunch *EnclaveToolPending
	// What an agents tool's before-hook made for its own Execute: the gated send, and whether a stopped import's start was
	// asked for. The call holds them, so one that never executes leaves nothing behind.
	agentSend  *AgentTaintedSend
	importWake bool
	// A native dialog encountered during preflight, and a single answer to the identical preflight on replay.
	parkedDialog *harnessParkedError
	// A service or calendar batch can request an approval while preparing its one effect.
	parkedRequest *harnessParkedError
	// The secure worker hands the original response to only one checked call.
	human *harnessHumanPrompt
	// The run's private values, once this call was given one (harness_private_counts.go).
	private      atomic.Pointer[humanValues]
	resumingTier string
	dialogAnswer *harnessDialogAnswer
	// Frozen from this run's strength and per-model measurements before the call.
	taught        HarnessTeacherPack
	parseGates    bool
	commandSyntax bool
	// The Harness's own fixed command, run as a prompt opens (harnessOpeningKey).
	opening bool
	// the O tier's gate outcome, set by the before-hook before Execute
	outcome *SidecarOutcome
	// The tier the call resolved to, "" before it resolves; with gated, the native evidence context_edit reads of
	// whether its result records an approval (harness_context_edit.go).
	tier string
	// Whether the call presented an action to the gate: the O tier's before-hook, or the tool's own Authorize.
	gated atomic.Bool
	// Whether an approved action was done in this call, and when one it asked for was done before it, in Unix
	// milliseconds, 0 for none (noteUse).
	usedNow          atomic.Bool
	usedBeforeMillis atomic.Int64
	// orders the call's taints with its end
	readLock sync.Mutex
	// whether the call runs, so that what it returns is registered with the safety classifier's inputs as it ends
	reading bool
	// whether the running call tainted its run
	read bool
}

// Takes one untrusted read of the running call, whose result is registered as it ends: false once it ended, when
// nothing registers what it reads, so the run's inputs no longer read as whole.
func (self *HarnessCall) beginRead() bool {
	self.readLock.Lock()
	defer self.readLock.Unlock()
	self.read = self.read || self.reading
	return self.reading
}

// Starts the call's reads, or ends them, answering whether it had any.
func (self *HarnessCall) setReading(reading bool) bool {
	self.readLock.Lock()
	defer self.readLock.Unlock()
	read := self.read
	self.reading, self.read = reading, false
	return read
}

// What a call is built from.
type HarnessCallArgs struct {
	Run *HarnessRun
	// The agent's registered name (§20.5).
	AgentName  string
	Profile    HarnessProfile
	ToolCallId string
	ToolName   string
	// Emits one of the tool's events as the run's agent's. Nil emits nothing.
	Emit func(event *HarnessEvent) error
	// Raises a ui_request on the run. Nil answers unattached.
	Ask func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error)
	// Whether a person's view watches the run. Nil reads no.
	Attached func() bool
	// The agent's workspace (§7.5), nil for a profile or a leg with none.
	Workspace *harnessWorkspace
}

// A call over args.
func NewHarnessCall(args *HarnessCallArgs) *HarnessCall {
	call := &HarnessCall{
		run:        args.Run,
		agentName:  args.AgentName,
		profile:    args.Profile,
		toolCallId: args.ToolCallId,
		toolName:   args.ToolName,
		emit:       args.Emit,
		ask:        args.Ask,
		attached:   args.Attached,
		workspace:  args.Workspace,
	}
	if args.Run != nil {
		call.agentId = args.Run.AgentId()
	}
	return call
}

// The context key a call rides under.
type harnessCallContextKey struct{}

// ctx carrying call, for its tool's Execute.
func harnessCallContext(ctx context.Context, call *HarnessCall) context.Context {
	return context.WithValue(ctx, harnessCallContextKey{}, call)
}

// The call ctx carries, and false for none: a tool's Execute reads its run, agent and profile here.
func HarnessCallFromContext(ctx context.Context) (*HarnessCall, bool) {
	call, ok := ctx.Value(harnessCallContextKey{}).(*HarnessCall)
	return call, ok && call != nil
}

// The run the call belongs to: its taint, marks and Authorize.
func (self *HarnessCall) Run() *HarnessRun {
	return self.run
}

// The agent making the call.
func (self *HarnessCall) AgentId() Id {
	return self.agentId
}

// The signed agent that owns charges across runs, or this call's live agent
// on a Harness without an Agents registration.
func (self *HarnessCall) agentForBilling() Id {
	return self.run.agentForBilling(self.agentId)
}

// The agent's registered name (§20.5), which support's messages and SKILL's threads name it by.
func (self *HarnessCall) AgentName() string {
	return self.agentName
}

// The profile the run is in.
func (self *HarnessCall) Profile() HarnessProfile {
	return self.profile
}

// The model's id for the tool call.
func (self *HarnessCall) ToolCallId() string {
	return self.toolCallId
}

// The tool's name.
func (self *HarnessCall) ToolName() string {
	return self.toolName
}

// Emits one of the tool's events (a registered card) as the run's agent's.
func (self *HarnessCall) Emit(event *HarnessEvent) error {
	if self.emit == nil {
		return nil
	}
	return self.emit(event)
}

// Raises a ui_request on the run and waits for its answer (harness_ui.go).
func (self *HarnessCall) Ask(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error) {
	if self.ask == nil {
		if request != nil && request.Method == HarnessUiDisclosure {
			return nil, harnessDisclosureRequired(request, InferDisclosureReasonUnacknowledged, "no person is attached to the run")
		}
		return nil, ErrHarnessUiUnattached
	}
	if request != nil && self.agent != nil && self.outcome == nil && self.Attached() {
		if response, err := self.parkDialog(request); response != nil || err != nil {
			return response, err
		}
	}
	return self.ask(ctx, request)
}

// Where err is a disclosure the person hasn't acknowledged and they are at the run, asks them for it, which parks the
// call (Appendix K's K-1): nil once they acknowledged it, the answer's error otherwise. Any other err comes back as it is.
func (self *HarnessCall) askDisclosure(ctx context.Context, err error) error {
	var required *DisclosureRequiredError
	if !errors.As(err, &required) || required.Scope != ComputeDisclosureScopePerson || required.cause != nil || !self.Attached() {
		return err
	}
	answer, askErr := self.Ask(ctx, &HarnessUiRequest{Method: HarnessUiDisclosure, DisclosureId: required.Id, DisclosureVersion: required.Version})
	if askErr != nil {
		return askErr
	}
	if answer == nil || !answer.Acknowledged {
		return err
	}
	return nil
}

// Whether a person's view watches the run.
func (self *HarnessCall) Attached() bool {
	return self.attached != nil && self.attached()
}

// The agent's workspace, nil for a profile or a leg with none.
func (self *HarnessCall) Workspace() *harnessWorkspace {
	return self.workspace
}

// Keeps whether an action the gate passed for this call was done in it or before it.
func (self *HarnessCall) noteUse(outcome *SidecarOutcome) {
	if self == nil || outcome == nil || outcome.State != ApprovalOutcomeDone {
		return
	}
	if at, before := outcome.DoneBefore(); before {
		self.usedBeforeMillis.Store(at.UnixMilli())
		return
	}
	self.usedNow.Store(true)
}

// What the model reads before the result of a call with an action that was done before it and not again; "" for every
// other.
func (self *HarnessCall) usedBeforeNote() string {
	millis := self.usedBeforeMillis.Load()
	if millis == 0 {
		return ""
	}
	at := self.timeZone().MillisText(millis)
	if self.usedNow.Load() {
		return "Not all done now: one of this call's actions was already done at " + at + " and was not done again.\n"
	}
	return "Not done again: this same action was already done at " + at + ", and nothing was done now. Its answer from then:\n"
}

// What the gate's effect came to, for an O call; nil for the rest.
func (self *HarnessCall) Outcome() *SidecarOutcome {
	return self.outcome
}

// The tier this call runs at: the tool's, or the one its run gives it.
func harnessCallTier(call *HarnessCall, tool HarnessTool, args []byte) (string, error) {
	tier := tool.Tier()
	if runTier, ok := tool.(HarnessRunTier); ok {
		tier = runTier.RunTier(call, args)
	}
	switch tier {
	case HarnessToolTierRead, HarnessToolTierWrite, HarnessToolTierOutward:
		return tier, nil
	}
	return "", fmt.Errorf("%w: %q", ErrHarnessToolTierInvalid, tier)
}

// details with a non-built-in tool's keep member dropped, and whether the details are to be kept: false only for a
// built-in tool's details that say keep: false (§24.9), which the Harness holds in memory only.
func harnessToolDetails(spec *HarnessToolSpec, details []byte) ([]byte, bool) {
	if details == nil {
		return nil, true
	}
	object := harnessPiObject{}
	if err := object.UnmarshalJSON(details); err != nil || !object.has("keep") {
		return details, true
	}
	if spec == nil || !spec.BuiltIn {
		object.remove("keep")
		cleaned, err := object.MarshalJSON()
		if err != nil {
			return details, true
		}
		return cleaned, true
	}
	keep := true
	if !object.decode("keep", &keep) {
		// a keep that is no boolean keeps nothing back
		return details, true
	}
	return details, keep
}

// What one call came to: the result as the model reads it, whether its details are kept, and whether it failed.
type harnessToolCallResult struct {
	// The exact job whose run accepted this result’s untrusted read.
	taintJob *harnessJob
	files    *fileCallActivity
	result   *HarnessToolResult
	// false for a built-in's keep: false details, which are held in memory only
	keep bool
}

// Runs one tool call as the file header says: the profile checked, the tier read, an O call's action authorized in
// the before-hook, Execute run with the call in its context, and an untrusted result's run tainted before it returns.
// An error fails the call: the model reads it as the tool's error. What a call that tainted its run gives the model, its
// result or its error, is one of the safety classifier's inputs from then on (§27.6).
func harnessRunToolCall(ctx context.Context, call *HarnessCall, spec *HarnessToolSpec, tool HarnessTool, args []byte, update func(*HarnessToolUpdate)) (*harnessToolCallResult, error) {
	call.setReading(true)
	ran, err := harnessExecuteToolCall(ctx, call, spec, tool, args, update)
	if err == nil && harnessHidesFiles[spec.Name] {
		call.runCounts().hide()
	}
	ran, err = call.withoutPrivate(ctx, ran, err)
	if read := call.setReading(false); !read {
		return ran, err
	}
	// a parked call gave the model nothing yet
	if parked := (*harnessParkedError)(nil); err == nil {
		call.run.registerRead(ran.result.Text)
	} else if !errors.As(err, &parked) {
		call.run.registerRead(err.Error())
	}
	return ran, err
}

// See harnessRunToolCall.
func harnessExecuteToolCall(ctx context.Context, call *HarnessCall, spec *HarnessToolSpec, tool HarnessTool, args []byte, update func(*HarnessToolUpdate)) (*harnessToolCallResult, error) {
	// Refusals and failed executions leave no file activity behind.
	call.files.Store(nil)
	defer call.files.Store(nil)
	if spec == nil || tool == nil || !slices.Contains(spec.Profiles, call.profile) {
		return nil, fmt.Errorf("%w: %s in %s", ErrHarnessToolOutsideProfile, call.toolName, call.profile)
	}
	if err := call.guestRefusal(spec.Name, args); err != nil {
		call.agent.holdGuests(TeamAgentHeldTool)
		return nil, err
	}
	if err := CheckHumanInput(call.toolName, args); err != nil {
		return nil, err
	}
	// Persist taint before any tool classifies this run or its crossing.
	var importScope *ProgramImportWrites
	var importNetworkId Id
	if call.run != nil && call.run.harness != nil {
		if network, ok := call.run.harness.network.(*harnessSidecarNetwork); ok && network != nil {
			importScope = network.sidecar.ProgramImportWrites()
			if importScope != nil {
				identity := network.Identity()
				if identity == nil || call.profile != HarnessProfileEnclave || call.AgentId() != call.run.AgentId() ||
					call.run.crossingRole() == nil {
					return nil, ErrProgramImportHeld
				}
				// The model already runs inside the container. A private
				// read as the first tool must cross as well as a later read.
				hash := sha256.Sum256(args)
				call.dispatchHash = hash[:]
				ctx = harnessCallContext(ctx, call)
				file, err := call.run.runs.Get(call.run.Id())
				if err != nil || file == nil || !file.NativeHarness || file.RunId != call.run.Id() {
					return nil, ErrProgramImportHeld
				}
				if !file.Tainted || !slices.Contains(file.TaintReasons, harnessContainerTaint) {
					if err := call.run.Taint(ctx, harnessContainerTaint); err != nil {
						return nil, err
					}
				}
				if !call.run.Tainted() {
					return nil, ErrProgramImportHeld
				}
				importNetworkId = identity.NetworkId
			}
		}
	}
	tier, err := harnessCallTier(call, tool, args)
	if err != nil {
		return nil, err
	}
	// A native continuation determines outward reach and source trust
	// from the live local records, before the gate or a confirmation.
	if native, ok := tool.(interface {
		continuationTier(context.Context, *HarnessCall, []byte) (string, error)
	}); ok {
		tier, err = native.continuationTier(ctx, call, args)
		if err != nil {
			return nil, err
		}
		if tier != HarnessToolTierWrite && tier != HarnessToolTierOutward {
			return nil, ErrHarnessToolTierInvalid
		}
	}
	if call.planFirst && tier != HarnessToolTierRead {
		return nil, errHarnessPlanning
	}
	if ctx.Value(harnessReadOnlyKey{}) != nil && tier != HarnessToolTierRead {
		return nil, ErrHarnessToolTierInvalid
	}
	if call.resumingTier != "" && tier != call.resumingTier {
		return nil, ErrHarnessToolUngated
	}
	call.tier = tier
	if call.agent != nil && call.resumingTier == "" {
		err := call.agent.deadlineTool(tier, spec, tool)
		if errors.Is(err, errHarnessFirstPass) {
			// what the agent has to read before it can say what it understood (CO-249)
			if fetching, ok := tool.(harnessFetchingTool); ok && fetching.fetches(args) {
				err = nil
			}
		}
		if err != nil {
			return nil, err
		}
	}
	if importScope == nil && call.profile == HarnessProfileEnclave && call.run != nil && call.run.crossingRole() != nil {
		hash := sha256.Sum256(args)
		call.dispatchHash = hash[:]
		ctx = harnessCallContext(ctx, call)
	}
	if call.run != nil && call.run.scheduleRestricted {
		// The durable restriction survives a restart even when there is
		// no active claim. Then no caller can use a standing permission.
		if call.run.schedule != nil {
			ctx = call.run.schedule.bind(ctx)
		} else {
			ctx = context.WithValue(ctx, approvalScheduleContextKey{}, call.run.Id())
		}
		ctx = harnessCallContext(ctx, call)
	}
	if err := call.waitForFileEdit(ctx, tool, args); err != nil {
		return nil, err
	}
	if importScope != nil {
		// Local edits and pushes share a tool. Only the measured
		// worker can wait for the verified destination to decide.
		_, pipe := tool.(interface{ reviewsImportPush() })
		agentId := call.AgentId()
		ctx, err = importScope.AdmitTool(ctx, importNetworkId, call.run.Id(), &agentId, call.ToolName(), args, tier != HarnessToolTierRead && !pipe)
		if err != nil {
			return nil, err
		}
	}
	if tier == HarnessToolTierOutward {
		call.commandUpdate = update
		call.gated.Store(true)
		outward, ok := tool.(HarnessOutwardTool)
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrHarnessToolUngated, call.toolName)
		}
		prepare := func(told []string) (*HarnessAuthorizeRequest, error) {
			call.changedFacts = told
			request, err := outward.Outward(ctx, call, args)
			if call.parkedDialog != nil {
				return nil, call.parkedDialog
			}
			if err != nil {
				return nil, err
			}
			if call.run == nil {
				return nil, ErrSidecarGateDenied
			}
			if call.commandResult != nil {
				ctx = harnessCallContext(ctx, call)
			}
			if err := call.releaseDelivery(ctx, request); err != nil {
				return nil, err
			}
			call.heldToCard(request)
			return request, nil
		}
		request, err := prepare(nil)
		if err != nil {
			return nil, err
		}
		var outcome *SidecarOutcome
		if draft, ok := tool.(harnessMailGate); ok {
			// Delivery review is independent of the sender's ordinary
			// W authority. Only the native draft tool can claim it.
			outcome, err = draft.authorizeMail(ctx, call, request)
		} else {
			outcome, err = call.run.authorizeStanding(ctx, call, nil, func(told []string) (*HarnessAuthorizeRequest, error) {
				if first := request; first != nil {
					request = nil
					return first, nil
				}
				return prepare(told)
			})
		}
		if err != nil {
			return nil, err
		}
		call.outcome = outcome
	}
	if update == nil {
		update = func(*HarnessToolUpdate) {}
	}
	result, err := call.executeOnHost(ctx, tool, args, update)
	if call.parkedRequest != nil {
		return nil, call.parkedRequest
	}
	if err != nil && call.parkedDialog != nil {
		// Some tools replace the broker's error with their own refusal.
		return nil, call.parkedDialog
	}
	if err != nil {
		return nil, err
	}
	if result == nil {
		result = &HarnessToolResult{}
	}
	var taintJob *harnessJob
	if result.Trust != HarnessToolTrusted {
		// untrusted, or a trust this build does not read: the run is tainted before the result returns
		if call.run == nil {
			return nil, fmt.Errorf("%w: an untrusted result with no run to taint", ErrHarnessRunInvalid)
		}
		if result.commandTainted != call.run || !call.run.Tainted() {
			if err := call.run.Taint(harnessCallContext(ctx, call), RunTaintUntrustedData); err != nil {
				return nil, fmt.Errorf("the run's taint did not persist, so the result is withheld: %w", err)
			}
		}
		result.Trust = HarnessToolUntrusted
		if call.job != nil && call.job.agent != nil && call.job.agent.run == call.run {
			taintJob = call.job
		}
	}
	details, keep := harnessToolDetails(spec, result.Details)
	result.Details = details
	result.Text = call.usedBeforeNote() + result.Text
	if spec.observe != nil {
		spec.observe(call, args, result)
	}
	return &harnessToolCallResult{taintJob: taintJob, result: result, keep: keep, files: call.files.Swap(nil)}, nil
}

// args decoded into v, refusing what does not decode, for a tool's Execute.
func harnessToolArgs(args []byte, v any) error {
	if len(args) == 0 {
		args = []byte("{}")
	}
	if err := json.Unmarshal(args, v); err != nil {
		if issue := ToolArgumentsIssue(err, v); issue != "" {
			return fmt.Errorf("the arguments do not read: %s", issue)
		}
		return fmt.Errorf("the arguments do not read: %w", err)
	}
	return nil
}
