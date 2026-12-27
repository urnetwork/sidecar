//go:build !js && !ios && !android && !sdk_mobile_bind

// The run tools over MCP (DESIGN-COMPUTE §15.2's harness_models, harness_run, harness_run_wait, harness_run_steer and
// harness_run_stop; DESIGN-MCP.md §51.11; CO-155, CO-160; D-AG-16, D-AG-17, D-AG-24; HARN-M11-19): the attached-session
// tools of entry 29 items 6 and 7, and sidecar's own Harness as a connected harness's subagent.
//
//	harness_models     R: the models a run may name past this device's own catalog: the person's connected harnesses'
//	                   offers (§7.12) and those a Team member granted the session's agent (§51.11), each with its
//	                   harness, device, label, state and efforts, and for a grant the granting member and the login's
//	                   kind; labels and names between the untrusted-data markers. Only in a session on the person's
//	                   own untagged consented device (or their MCP enclave, whose wiring installs its own sources). The
//	                   sessions attached to this device that the session's own agent may send to come beside them, one
//	                   text between the markers (tools_attached.go)
//	harness_run        W, may act: harness "ur" (or on "enclave", which implies it) hands the task to sidecar's own
//	                   Harness as the session's subagent (AdmitMcpSubagent): on this device W, the run starting
//	                   tainted, its record naming the asking session, its calls charged to the session's agent; on
//	                   another of the person's devices, or on their agents' enclave, O, kind 24, through the target that
//	                   reaches it (McpSubagentTargets; tools_harness_run_remote.go), which files kind 24 and answers
//	                   approval_pending until a decision. No network serves an MCP enclave, so on "enclave" answers that
//	                   there is none. Any other harness, or none, names a connected harness's session, entry 29's run: the
//	                   attached session that model and on choose gets the task by a kind 24 (tools_attached.go)
//	harness_run_wait   R, its result untrusted and tainting: progress (tool names, never output), the outward step that
//	                   waits and where, and once done the result and its stop reason, waiting up to timeout_ms
//	harness_run_steer  W, may act: a steer, or a follow-up once the run has no more work; O through the target off
//	                   this device
//	harness_run_stop   W: ends the run, or withdraws it before it starts
//
// A run is its asker's: only the session agent that started it, in the same network, waits on, steers or stops it. An
// attached session's run is no run the daemon keeps: its id is its thread's, and the thread's signed opening says who
// asked.
// A subagent never runs on a model the asking session offers, and nests only to Harness.SubagentDepthMax. Nothing
// here is a model call or an inference endpoint: each run is a whole task (§15.2).

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/urnetwork/sidecar"
)

// The tools' names.
const (
	mcpToolHarnessModels    = "harness_models"
	mcpToolHarnessRun       = "harness_run"
	mcpToolHarnessRunWait   = "harness_run_wait"
	mcpToolHarnessRunSteer  = "harness_run_steer"
	mcpToolHarnessRunStop   = "harness_run_stop"
	mcpHarnessRunSourceName = "harness:ur"
)

// harness_run_wait's wait: the default, and the most a call names, each inside the call's own timeout
// (SidecarMcpSettings.CallTimeout, 30 s) by mcpHarnessRunWaitMargin, so the answer always goes out.
const (
	mcpHarnessRunWaitDefault = 20 * time.Second
	mcpHarnessRunWaitMax     = 25 * time.Second
	mcpHarnessRunWaitMargin  = 5 * time.Second
)

// The open runs the daemon keeps for their askers, at most; a finished run's place is taken first.
const mcpHarnessRunMaxCount = 256

// The milestone the run tools' not_available_yet answers name: a connected harness's session's run (entry 29) where
// the catalog serves no attached sessions, or on a Team member's granted model.
const mcpHarnessRunAttachedMilestone = "M11"

// A subagent's run off this device: on another of the person's devices (§7.10's remote Harness, on: <device>) or in
// the network's MCP enclave (on: "enclave"). Start files the run's kind 24 through start.Authorize before anything
// leaves (entry 29 item 6), answering *sidecar.ApprovalPendingError while it waits, and checks the model as the
// Harness that runs it can use it; the result Wait answers is read as untrusted here, whatever the target says.
type McpSubagentTarget interface {
	Start(ctx context.Context, start *McpSubagentStart) (runId string, err error)
	Wait(ctx context.Context, runId string, timeout time.Duration) (*sidecar.HarnessSubagentProgress, error)
	Steer(ctx context.Context, runId string, text string, followUp bool) error
	Stop(ctx context.Context, runId string) error
}

// Where the run tools reach past this device's Harness: another device's over the attach link (HARN-M14-02, with
// CACL-M14-02's own-device ssh rule), which every server has (newMcpDeviceTargets), and an MCP enclave's (§51.7: inside
// the enclave its HarnessHandoff, from a device the path to the enclave's address), nil where the network serves none.
type McpSubagentTargets struct {
	Device  func(call *McpCall, device string) (McpSubagentTarget, error)
	Enclave func(call *McpCall) (McpSubagentTarget, error)
}

// Installs where the run tools reach past this device's Harness. Call before serving.
func (self *McpServer) SetSubagentTargets(targets *McpSubagentTargets) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.subagentTargets = targets
}

func (self *McpServer) subagentTargetsOf() *McpSubagentTargets {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.subagentTargets
}

// One model harness_models lists.
type McpHarnessModel struct {
	// as harness_run names it: harness/<binary>/<model>, or a model server's
	Model   string   `json:"model"`
	Efforts []string `json:"efforts,omitempty"`
	Harness string   `json:"harness,omitempty"`
	// untrusted display text, fenced
	Device string `json:"device"`
	Label  string `json:"label"`
	// open, busy or closed, as the offer says it
	State string `json:"state,omitempty"`
	// for a Team member's grant
	Grant *McpHarnessModelGrant `json:"grant,omitempty"`
}

// A listed model's grant: the granting member (untrusted display text, fenced), what it shares, the login's kind and
// when the grant ends.
type McpHarnessModelGrant struct {
	GrantId       string `json:"grant_id"`
	Member        string `json:"member"`
	Kind          string `json:"kind"`
	LoginKind     string `json:"login_kind,omitempty"`
	ExpiresMillis int64  `json:"expires_millis"`
}

// The Team shares a session's agent may be reached by, and who it asks as: its member, and its network's Team, nil for
// a network in no Team.
type McpHarnessShareView struct {
	TeamId   *sidecar.Id
	MemberId sidecar.Id
	Shares   []*sidecar.HarnessShare
}

// What the run tools list and refuse past this device's own catalog, each installed by the work that builds it, nil
// for none: the person's connected harnesses' offers (entry 29 item 5's offers files), the models the asking session
// itself offers (which a subagent never runs on), the Team shares (DESIGN §8's grants to an offer or a model server's
// port), and the device check harness_models answers only after.
type McpHarnessModelSources struct {
	Offers        func(ctx context.Context, call *McpCall) ([]*McpHarnessModel, error)
	SessionOffers func(call *McpCall) []string
	Shares        func(ctx context.Context, call *McpCall) (*McpHarnessShareView, error)
	Device        func(call *McpCall) error
}

// Installs what the run tools list. Call before serving.
func (self *McpServer) SetHarnessModelSources(sources *McpHarnessModelSources) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.harnessModelSources = sources
}

func (self *McpServer) harnessModelSourcesOf() *McpHarnessModelSources {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.harnessModelSources == nil {
		return &McpHarnessModelSources{}
	}
	return self.harnessModelSources
}

// What the run tools reach this device's Harness through: *sidecar.Sidecar's.
type mcpHarnessNetwork interface {
	Harness() (*sidecar.Harness, error)
}

// This device's Harness as the run tools start a subagent on it: *sidecar.Harness's, through mcpSidecarHarness.
type mcpSubagentHarness interface {
	SubagentDepthMax() int
	SubagentModelCheck(ctx context.Context, asker *sidecar.RunAsker, model string) error
	startSubagent(ctx context.Context, start *sidecar.HarnessSubagentStart) (mcpLocalSubagent, error)
}

// One subagent's run on this device: *sidecar.HarnessSubagent.
type mcpLocalSubagent interface {
	RunId() sidecar.Id
	Wait(ctx context.Context, timeout time.Duration) (*sidecar.HarnessSubagentProgress, error)
	Steer(ctx context.Context, text string, followUp bool) error
	Stop()
}

// *sidecar.Harness as an mcpSubagentHarness.
type mcpSidecarHarness struct {
	*sidecar.Harness
}

func (self mcpSidecarHarness) startSubagent(ctx context.Context, start *sidecar.HarnessSubagentStart) (mcpLocalSubagent, error) {
	subagent, err := self.StartSubagent(ctx, start)
	if err != nil {
		return nil, err
	}
	return subagent, nil
}

// A network whose Harness a test stands in for.
type mcpSubagentHarnessNetwork interface {
	subagentHarness() (mcpSubagentHarness, error)
}

// The call's network's Harness, as the run tools start a subagent on it.
func mcpSubagentHarnessOf(call *McpCall) (mcpSubagentHarness, error) {
	if network, ok := call.Network.(mcpSubagentHarnessNetwork); ok {
		return network.subagentHarness()
	}
	network, ok := call.Network.(mcpHarnessNetwork)
	if !ok {
		return nil, errMcpHarnessUnavailable
	}
	harness, err := network.Harness()
	if err != nil || harness == nil {
		return nil, errMcpHarnessUnavailable
	}
	return mcpSidecarHarness{Harness: harness}, nil
}

// What harness_models' device check reads where no source installs one: *sidecar.Sidecar's.
type mcpHarnessModelsDevice interface {
	HarnessModelsDevice() error
}

// The tools' refusals.
var (
	errMcpHarnessUnavailable = NewMcpError(McpCodeUnavailable,
		"sidecar's Harness cannot be reached from this network now", true)
	errMcpHarnessNoAgent = NewMcpError(McpCodeRefused,
		"the run tools need the session's agent, whose budget a run is charged to: set it in the harness's hello (ur mcp --agent) or the project's .ur", false)
	errMcpHarnessRunArguments = NewMcpError(McpCodeInvalidArguments,
		"harness_run takes a task and a model; harness \"ur\" (or on \"enclave\") runs it in sidecar's Harness, on this device unless on names another device; any other harness is a connected harness's session's, whose model begins with harness/ and that harness; effort, when_busy, dir and read_only are a connected harness's session's", false)
	errMcpHarnessUnknownRun = NewMcpError(McpCodeRefused,
		"no run of this session's agent has that id: a run is waited on, steered and stopped only by the agent that started it", false)
	errMcpHarnessRunFull = NewMcpError(McpCodeRefused,
		"this daemon holds as many open subagent runs as it keeps: stop or finish one first", true)
	errMcpHarnessAskerOffers = NewMcpError(McpCodeRefused,
		"the asking session offers this model itself: a subagent never runs on its asker's models, so it can't call back into it; name another model", false)
	errMcpHarnessTooDeep = NewMcpError(McpCodeRefused,
		"the subagent depth limit (Harness.SubagentDepthMax) is reached: a subagent's own subagents nest no deeper", false)
	errMcpHarnessModelRefused = NewMcpError(McpCodeRefused,
		"the network can't use this model for this run (a floor, the provider list, your person's allow, a limited_use run, or no grant reaches it): name another, or ask your person", false)
	errMcpHarnessDisclosureRequired = NewMcpError(McpCodeRefused,
		"disclosure_required: the model's disclosure is not acknowledged; pick another model, or ask your person to acknowledge it (ur disclosures)", false)
	errMcpHarnessShareRefused = NewMcpError(McpCodeRefused,
		"no Team member's grant reaches this model for your agent: a member shares a model within their Team only, by their own grant, until it ends", false)
	errMcpHarnessModelsDevice = NewMcpError(McpCodeRefused,
		"harness_models answers only in a session on your person's own device: an untagged device of theirs, or their MCP enclave", false)
	errMcpHarnessStopped = NewMcpError(McpCodeRefused,
		"the run is over; start another with harness_run", false)
)

// harness_models' arguments.
type mcpHarnessModelsIn struct {
	// lists only this model; "" for all
	Model string `json:"model,omitempty"`
}

// harness_models' answer.
type mcpHarnessModelsOut struct {
	Models []*McpHarnessModel `json:"models"`
	// the attached sessions the session's agent may send a task to, as text between the untrusted-data markers
	Sessions string `json:"sessions,omitempty"`
}

// harness_run's arguments.
type mcpHarnessRunIn struct {
	// "ur" for sidecar's own Harness; another binary names a connected harness's session (entry 29)
	Harness string `json:"harness,omitempty"`
	Model   string `json:"model"`
	Task    string `json:"task"`
	// "" for this device; another of the person's devices by name or id, or "enclave:<name>" for a cloud computer of
	// theirs; "enclave" for the network's MCP enclave
	On string `json:"on,omitempty"`
	// a connected harness's session's (§34.11, entry 29 item 7)
	Effort   string `json:"effort,omitempty"`
	WhenBusy string `json:"when_busy,omitempty"`
	Dir      string `json:"dir,omitempty"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// harness_run's answer: the run's id at once, where it runs, and approval_pending while its kind 24 waits.
type mcpHarnessRunOut struct {
	Run        string `json:"run,omitempty"`
	On         string `json:"on"`
	Outcome    string `json:"outcome"`
	Tainted    bool   `json:"tainted"`
	ApprovalId string `json:"approval_id,omitempty"`
	// for outcome "read": the attached sessions that match, one of which on names, between the untrusted-data markers
	Untrusted string `json:"untrusted,omitempty"`
}

// harness_run's outcomes, and the state of an attached session's wait, whose card says its own ("read"): a run of sidecar's Harness started; its kind 24, or an attached session's, waits; an attached
// session's task was sent; and nothing was sent, since several attached sessions match and on must name one.
const (
	mcpHarnessRunStarted         = "started"
	mcpHarnessRunApprovalPending = "approval_pending"
	mcpHarnessRunSent            = "sent"
	mcpHarnessRunRead            = "read"
)

// Where an attached session's run is, for a call whose on names none.
const mcpHarnessRunOnSession = "session"

// harness_run_wait's arguments.
type mcpHarnessRunWaitIn struct {
	Run       string `json:"run"`
	TimeoutMs int64  `json:"timeout_ms,omitempty"`
	// §15.2's timeout, in seconds, read where timeout_ms is not given
	Timeout int `json:"timeout,omitempty"`
}

// harness_run_wait's answer: the progress, its texts fenced; or an attached session's, whole between the markers.
type mcpHarnessRunWaitOut struct {
	Run string `json:"run"`
	*sidecar.HarnessSubagentProgress
	Untrusted string `json:"untrusted,omitempty"`
}

// harness_run_steer's arguments.
type mcpHarnessRunSteerIn struct {
	Run  string `json:"run"`
	Text string `json:"text"`
	// steer (the default) or follow_up
	Mode string `json:"mode,omitempty"`
}

// harness_run_stop's arguments.
type mcpHarnessRunStopIn struct {
	Run string `json:"run"`
}

// What a steer or a stop answers.
type mcpHarnessRunActOut struct {
	Run        string `json:"run"`
	Outcome    string `json:"outcome"`
	ApprovalId string `json:"approval_id,omitempty"`
}

// One open run, as its asker drives it.
type mcpHarnessRun struct {
	networkId sidecar.Id
	agent     string
	agentId   *sidecar.Id
	// this device's, else the target's and its id there
	local       mcpLocalSubagent
	target      McpSubagentTarget
	targetRunId string
	finished    bool
}

// The daemon's open runs, by the id harness_run answered.
type mcpHarnessRuns struct {
	stateLock sync.Mutex
	runs      map[string]*mcpHarnessRun
}

// Keeps run under runId, taking a finished run's place where the daemon holds its most.
func (self *mcpHarnessRuns) add(runId string, run *mcpHarnessRun) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if mcpHarnessRunMaxCount <= len(self.runs) {
		for id, held := range self.runs {
			if held.finished {
				delete(self.runs, id)
			}
		}
	}
	if mcpHarnessRunMaxCount <= len(self.runs) {
		return errMcpHarnessRunFull
	}
	self.runs[runId] = run
	return nil
}

// The run of runId, refused unless the call's session agent started it in the call's network.
func (self *mcpHarnessRuns) of(call *McpCall, runId string) (*mcpHarnessRun, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run, ok := self.runs[runId]
	agent := mcpSupportAgentName(call)
	if !ok || run.networkId != call.NetworkId || agent == "" || run.agent != agent {
		return nil, errMcpHarnessUnknownRun
	}
	if agentId := mcpCallAgentId(call); run.agentId != nil && (agentId == nil || *agentId != *run.agentId) {
		return nil, errMcpHarnessUnknownRun
	}
	return run, nil
}

// Whether runId is an attached session's: a thread's id, which no run the daemon keeps has.
func (self *mcpHarnessRuns) attached(sessions *mcpAgentsSessions, runId string) bool {
	if sessions == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, held := self.runs[runId]; held {
		return false
	}
	_, err := sidecar.ParseAgentThreadId(runId)
	return err == nil
}

// Notes a run finished, so its place may be taken.
func (self *mcpHarnessRuns) finish(run *mcpHarnessRun) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run.finished = true
}

// A not_available_yet answer from a listed tool's handler, the catalog's wire (catalog_modes.go): the tool and the
// milestone, never an argument.
func mcpHarnessNotAvailableYet(tool string, milestone string) error {
	data, _ := json.Marshal(&McpCatalogAnswerData{Answer: McpAvailabilityNotAvailableYet, Tool: tool, Milestone: milestone})
	return &jsonrpc.Error{Code: McpCatalogAnswerCode, Message: mcpCatalogNotAvailableYetMessage, Data: data}
}

// The asking session as a subagent's record names it: its agent, harness and run, and how deep it is in subagents
// already, which a subagent run's file says (0 for a connected harness's own session).
func mcpHarnessAsker(call *McpCall) *sidecar.RunAsker {
	runId := call.RunId
	asker := &sidecar.RunAsker{Agent: mcpSupportAgentName(call), AgentId: mcpCallAgentId(call), RunId: &runId}
	if call.Session != nil {
		asker.Harness = call.Session.Hello().Harness
	}
	if file := mcpSupportRunFile(call); file != nil && file.Asker != nil {
		asker.Depth = file.Asker.Depth
	}
	return asker
}

// The models the asking session offers itself: its offers where a source reads them; else, since a connected harness's
// offers are its own binary's, every harness/<binary>/ model of its harness, which no subagent of it may name.
func mcpHarnessSessionOffers(sources *McpHarnessModelSources, call *McpCall, model string) []string {
	offered := []string{}
	if sources.SessionOffers != nil {
		offered = append(offered, sources.SessionOffers(call)...)
	}
	if call.Session != nil {
		if binary := call.Session.Hello().Harness; binary != "" && strings.HasPrefix(model, "harness/"+binary+"/") {
			offered = append(offered, model)
		}
	}
	return offered
}

// A subagent's admission's refusal as the tool answers it.
func mcpHarnessAdmitError(err error) error {
	var launch *sidecar.HarnessLaunchError
	switch {
	case errors.Is(err, ErrMcpSubagentAskerOffers):
		return errMcpHarnessAskerOffers
	case errors.Is(err, ErrMcpSubagentTooDeep):
		return errMcpHarnessTooDeep
	case errors.Is(err, ErrMcpSubagentNoTask), errors.Is(err, ErrMcpSubagentNotUr):
		return errMcpHarnessRunArguments
	case errors.Is(err, sidecar.ErrHarnessShareNone), errors.Is(err, sidecar.ErrHarnessShareNoTeam),
		errors.Is(err, sidecar.ErrHarnessShareOtherTeam), errors.Is(err, sidecar.ErrHarnessShareNotGranted),
		errors.Is(err, sidecar.ErrHarnessShareEnded):
		return errMcpHarnessShareRefused
	case errors.As(err, &launch) && launch.Code == sidecar.HarnessLaunchDisclosureRequired:
		return errMcpHarnessDisclosureRequired
	case errors.Is(err, ErrMcpSubagentModelUnusable), errors.As(err, &launch):
		return errMcpHarnessModelRefused
	}
	return err
}

// What a subagent on this device may run on: the Harness's own check under the asking session's run, and a harness
// model only by a Team member's admitting share, whose delivery to that member's session is entry 29's.
type mcpHarnessLocalModels struct {
	harness mcpSubagentHarness
	asker   *sidecar.RunAsker
	shares  *McpHarnessShareView
	now     time.Time
}

func (self *mcpHarnessLocalModels) Usable(ctx context.Context, model string, limitedUse bool) error {
	if strings.HasPrefix(model, "harness/") {
		view := self.shares
		if view == nil {
			view = &McpHarnessShareView{}
		}
		if _, err := sidecar.HarnessShareFor(view.Shares, model, view.TeamId, view.MemberId, self.now); err != nil {
			return err
		}
		return nil
	}
	return self.harness.SubagentModelCheck(ctx, self.asker, model)
}

// Off this device the target's Harness checks the model before it starts.
type mcpHarnessTargetModels struct{}

func (mcpHarnessTargetModels) Usable(ctx context.Context, model string, limitedUse bool) error {
	return nil
}

// Files a remote leg's kind 24 through the network's gate, §5.4's, bound to the call's run and agent, as calendar's
// writes are (tools_calendar.go).
func mcpHarnessAuthorize(call *McpCall) func(ctx context.Context, request *sidecar.HarnessAuthorizeRequest) (*sidecar.SidecarOutcome, error) {
	return func(ctx context.Context, request *sidecar.HarnessAuthorizeRequest) (*sidecar.SidecarOutcome, error) {
		if request == nil || request.Action == nil || request.Effect == nil || request.Kind != sidecar.SidecarActionTaintedSend {
			return nil, sidecar.ErrSidecarActionInvalid
		}
		authorizer, ok := call.Network.(mcpAuthorizer)
		if !ok {
			return nil, errMcpHarnessUnavailable
		}
		runId := call.RunId
		action, err := sidecar.NewSidecarAction(request.Action, request.PolicyRisk, request.AgentAskedRisk, &runId, mcpCallAgentId(call))
		if err != nil {
			return nil, err
		}
		if action.Kind != request.Kind {
			return nil, sidecar.ErrSidecarActionInvalid
		}
		action.Detail = request.Detail
		action.Summary = request.Summary
		action.Effect = request.Effect
		if err := authorizer.Authorize(ctx, action, nil); err != nil {
			return nil, err
		}
		call.noteUse(action.Outcome)
		return action.Outcome, nil
	}
}

// Whether harness_models answers modelCount models although err kept it from reading the attached sessions. A network
// that serves no agents has none, and a limited_use run reaches none. Any other refusal, such as a member with no agents
// repo yet or the feature off, is the answer only where there is no model to list. An unwritten taint still refuses: the
// models' own labels ask for it again.
func mcpHarnessModelsStand(err error, limitedUse bool, modelCount int) bool {
	return errors.Is(err, errMcpAgentsUnavailable) || limitedUse || 0 < modelCount
}

// Registers the five tools on catalog, their runs kept for their askers: every daemon serves them (addAgentsTools),
// each leg answering what it needs where it isn't built yet. sessions names the agents of the sessions that send tasks
// to attached ones; nil for a catalog that serves none, which answers not_available_yet for those.
func addHarnessRunTools(catalog *McpCatalog, server *McpServer, sessions *mcpAgentsSessions) {
	runs := &mcpHarnessRuns{runs: map[string]*mcpHarnessRun{}}

	AddTool(catalog, &McpToolSpec[mcpHarnessModelsIn]{
		Name: mcpToolHarnessModels,
		Tier: McpTierRead,
		Description: "Lists the models harness_run may name past this device's own: your person's connected harnesses' models, " +
			"and those a member of their Team granted your agent, each with its harness, device, label, state and efforts, " +
			"and for a grant the member and the login's kind; and the open sessions attached to this device that your agent may " +
			"send a task to. model lists that model only. Names and labels are untrusted text. Only on your person's own device.",
		Access: func(call *McpCall, in *mcpHarnessModelsIn) ([]McpAccess, error) { return nil, nil },
	}, func(ctx context.Context, call *McpCall, in *mcpHarnessModelsIn, result *McpResult) (*mcpHarnessModelsOut, error) {
		sources := server.harnessModelSourcesOf()
		var deviceErr error = errMcpHarnessModelsDevice
		switch {
		case sources.Device != nil:
			deviceErr = sources.Device(call)
		default:
			if device, ok := call.Network.(mcpHarnessModelsDevice); ok {
				deviceErr = device.HarnessModelsDevice()
			}
		}
		if deviceErr != nil {
			return nil, errMcpHarnessModelsDevice
		}
		result.SetSource(mcpHarnessRunSourceName)
		out := &mcpHarnessModelsOut{Models: []*McpHarnessModel{}}
		if sources.Offers != nil {
			offers, err := sources.Offers(ctx, call)
			if err != nil {
				return nil, errMcpHarnessUnavailable
			}
			out.Models = append(out.Models, offers...)
		}
		if sources.Shares != nil {
			view, err := sources.Shares(ctx, call)
			if err != nil {
				return nil, errMcpHarnessUnavailable
			}
			if view != nil {
				for _, share := range sidecar.HarnessSharesAdmitting(view.Shares, view.TeamId, view.MemberId, catalog.clock.Now()) {
					out.Models = append(out.Models, &McpHarnessModel{
						Model: share.Model, Efforts: share.Efforts, Harness: share.Harness, Device: share.Device, Label: share.Label,
						Grant: &McpHarnessModelGrant{GrantId: share.GrantId.String(), Member: share.OwnerName, Kind: share.Kind,
							LoginKind: share.LoginKind, ExpiresMillis: share.Expires.UnixMilli()},
					})
				}
			}
		}
		if in.Model != "" {
			out.Models = slices.DeleteFunc(out.Models, func(model *McpHarnessModel) bool { return model.Model != in.Model })
		}
		if sessions != nil {
			attached, err := mcpAttachedTask(ctx, call, result, sessions, mcpToolHarnessModels, &sidecar.AttachedModelsInput{Model: in.Model})
			switch {
			case err == nil:
				out.Sessions = attached.Untrusted
			case !mcpHarnessModelsStand(err, call.LimitedUse(), len(out.Models)):
				return nil, err
			}
		}
		if 0 < len(out.Models) {
			// the labels and names are other sessions' and members' words: between the markers, the run tainted first
			if err := result.Untrusted(ctx); err != nil {
				return nil, err
			}
		}
		for _, model := range out.Models {
			model.Device, model.Label = result.Fence(model.Device), result.Fence(model.Label)
			if model.Grant != nil {
				model.Grant.Member = result.Fence(model.Grant.Member)
			}
		}
		return out, nil
	})

	AddTool(catalog, &McpToolSpec[mcpHarnessRunIn]{
		Name:   mcpToolHarnessRun,
		Tier:   McpTierWrite,
		MayAct: true,
		Description: "Hands a whole task to a harness, as to a subagent of your own, and answers the run's id at once; follow it with " +
			"harness_run_wait, harness_run_steer and harness_run_stop. harness \"ur\" runs it in sidecar's own Harness on any model " +
			"your network can use but one your session offers, charged to your agent's budget: on this device by default, or " +
			"with on elsewhere: the name or id of another of your person's devices, or \"enclave:\" and the name of one of their " +
			"cloud computers. There your person approves the start first: at outcome approval_pending, make the same call again " +
			"once they have. The run gets a part of your agent's budget as its limit, and ends with your session. Without harness \"ur\" " +
			"the task goes to a session attached to this device, chosen by a model harness_models lists and on, with your " +
			"person's approval. The run starts tainted, so its outward steps ask your person; its result is untrusted text.",
		Access: func(call *McpCall, in *mcpHarnessRunIn) ([]McpAccess, error) { return nil, nil },
	}, func(ctx context.Context, call *McpCall, in *mcpHarnessRunIn, result *McpResult) (*mcpHarnessRunOut, error) {
		request := &McpSubagentRequest{Harness: in.Harness, Task: in.Task, Model: in.Model, Effort: in.Effort, On: in.On,
			LimitedUse: call.LimitedUse()}
		if !McpSubagentRequested(request) {
			// a connected harness's session's run (entry 29 items 6 and 7)
			if sessions == nil {
				return nil, mcpHarnessNotAvailableYet(mcpToolHarnessRun, mcpHarnessRunAttachedMilestone)
			}
			if in.Harness != "" && !strings.HasPrefix(in.Model, "harness/"+in.Harness+"/") {
				return nil, errMcpHarnessRunArguments
			}
			attached, err := mcpAttachedTask(ctx, call, result, sessions, mcpToolHarnessRun, &sidecar.AttachedTaskInput{Model: in.Model,
				Task: in.Task, Effort: in.Effort, On: in.On, WhenBusy: in.WhenBusy, Dir: in.Dir, ReadOnly: in.ReadOnly})
			if err != nil {
				return nil, err
			}
			on := in.On
			if on == "" {
				on = mcpHarnessRunOnSession
			}
			return &mcpHarnessRunOut{Run: attached.Run, On: on, Outcome: attached.Status, Tainted: true, ApprovalId: attached.ApprovalId,
				Untrusted: attached.Untrusted}, nil
		}
		if in.Effort != "" || in.WhenBusy != "" || in.Dir != "" || in.ReadOnly {
			return nil, errMcpHarnessRunArguments
		}
		asker := mcpHarnessAsker(call)
		if asker.Agent == "" {
			return nil, errMcpHarnessNoAgent
		}
		sources := server.harnessModelSourcesOf()
		var shares *McpHarnessShareView
		if sources.Shares != nil {
			view, err := sources.Shares(ctx, call)
			if err != nil {
				return nil, errMcpHarnessUnavailable
			}
			shares = view
		}
		subagentAsker := &McpSubagentAsker{Agent: asker.Agent, Harness: asker.Harness,
			OfferedModels: mcpHarnessSessionOffers(sources, call, in.Model), Depth: asker.Depth}
		result.SetSource(mcpHarnessRunSourceName)

		if in.On == "" {
			harness, err := mcpSubagentHarnessOf(call)
			if err != nil {
				return nil, err
			}
			models := &mcpHarnessLocalModels{harness: harness, asker: asker, shares: shares, now: catalog.clock.Now()}
			admitted, err := AdmitMcpSubagent(ctx, request, subagentAsker, models, harness.SubagentDepthMax())
			if err != nil {
				return nil, mcpHarnessAdmitError(err)
			}
			if strings.HasPrefix(in.Model, "harness/") {
				// a Team member's granted harness model: the run goes to that member's session, entry 29's delivery
				return nil, mcpHarnessNotAvailableYet(mcpToolHarnessRun, mcpHarnessRunAttachedMilestone)
			}
			asker.Depth = admitted.Depth
			subagent, err := harness.startSubagent(ctx, &sidecar.HarnessSubagentStart{Asker: asker, Model: in.Model, Task: in.Task})
			if err != nil {
				return nil, mcpHarnessAdmitError(err)
			}
			runId := subagent.RunId().String()
			if err := runs.add(runId, &mcpHarnessRun{networkId: call.NetworkId, agent: asker.Agent, agentId: asker.AgentId,
				local: subagent}); err != nil {
				subagent.Stop()
				return nil, err
			}
			return &mcpHarnessRunOut{Run: runId, On: "device", Outcome: mcpHarnessRunStarted, Tainted: admitted.Tainted}, nil
		}

		// another device or the MCP enclave: O, kind 24, through the target that reaches it
		admitted, err := AdmitMcpSubagent(ctx, request, subagentAsker, mcpHarnessTargetModels{}, 0)
		if err != nil {
			return nil, mcpHarnessAdmitError(err)
		}
		targets := server.subagentTargetsOf()
		var target McpSubagentTarget
		switch {
		case targets == nil:
		case in.On == McpSubagentOnEnclave && targets.Enclave != nil:
			target, err = targets.Enclave(call)
		case in.On != McpSubagentOnEnclave && targets.Device != nil:
			target, err = targets.Device(call, in.On)
		}
		if err != nil {
			return nil, err
		}
		if target == nil {
			if in.On == McpSubagentOnEnclave {
				return nil, errMcpHarnessNoEnclave
			}
			return nil, errMcpDeviceUnavailable
		}
		asker.Depth = admitted.Depth
		targetRunId, err := target.Start(ctx, &McpSubagentStart{Request: admitted.Request, Asker: admitted.Asker, Tainted: true,
			Depth: admitted.Depth, Tier: admitted.Tier, OutwardKind: admitted.OutwardKind, Record: asker,
			Authorize: mcpHarnessAuthorize(call)})
		var pending *sidecar.ApprovalPendingError
		if errors.As(err, &pending) {
			return &mcpHarnessRunOut{On: in.On, Outcome: mcpHarnessRunApprovalPending, Tainted: true,
				ApprovalId: pending.ApprovalId.String()}, nil
		}
		if err != nil {
			return nil, mcpHarnessAdmitError(err)
		}
		runId := fmt.Sprintf("%s:%s", in.On, targetRunId)
		if err := runs.add(runId, &mcpHarnessRun{networkId: call.NetworkId, agent: asker.Agent, agentId: asker.AgentId,
			target: target, targetRunId: targetRunId}); err != nil {
			target.Stop(ctx, targetRunId)
			return nil, err
		}
		return &mcpHarnessRunOut{Run: runId, On: in.On, Outcome: mcpHarnessRunStarted, Tainted: true}, nil
	})

	AddTool(catalog, &McpToolSpec[mcpHarnessRunWaitIn]{
		Name: mcpToolHarnessRunWait,
		Tier: McpTierRead,
		Description: "Waits up to timeout_ms, or timeout in seconds (default 20 seconds, at most 25), for news of a run harness_run started: the tools it " +
			"started, by name; an outward step waiting for a decision and where it waits; and once it ends, its result and stop " +
			"reason: on another device also link_lost, where the link to it broke and the run ended with it, and out_of_time. The result is untrusted text, and reading it marks your run as having read untrusted text.",
		Access: func(call *McpCall, in *mcpHarnessRunWaitIn) ([]McpAccess, error) { return nil, nil },
	}, func(ctx context.Context, call *McpCall, in *mcpHarnessRunWaitIn, result *McpResult) (*mcpHarnessRunWaitOut, error) {
		timeout := mcpHarnessRunWaitDefault
		switch most := mcpHarnessRunWaitMax; {
		case 0 < in.TimeoutMs:
			timeout = time.Duration(min(in.TimeoutMs, most.Milliseconds())) * time.Millisecond
		case 0 < in.Timeout:
			timeout = time.Duration(min(int64(in.Timeout), int64(most/time.Second))) * time.Second
		}
		if catalog.settings != nil && 0 < catalog.settings.CallTimeout {
			timeout = max(min(timeout, catalog.settings.CallTimeout-mcpHarnessRunWaitMargin), 0)
		}
		if runs.attached(sessions, in.Run) {
			// a whole number of seconds there, rounded up, so a short wait is no poll
			attached, err := mcpAttachedTask(ctx, call, result, sessions, mcpToolHarnessRunWait,
				&sidecar.AttachedTaskWait{Run: in.Run, Timeout: int((timeout + time.Second - 1) / time.Second)})
			if err != nil {
				return nil, err
			}
			// the card says its state itself, between the markers
			return &mcpHarnessRunWaitOut{Run: in.Run, HarnessSubagentProgress: &sidecar.HarnessSubagentProgress{State: mcpHarnessRunRead},
				Untrusted: attached.Untrusted}, nil
		}
		run, err := runs.of(call, in.Run)
		if err != nil {
			return nil, err
		}
		var progress *sidecar.HarnessSubagentProgress
		if run.local != nil {
			progress, err = run.local.Wait(ctx, timeout)
		} else {
			progress, err = run.target.Wait(ctx, run.targetRunId, timeout)
		}
		if err != nil {
			return nil, mcpHarnessTargetError(err)
		}
		// the run's words reach the asker as untrusted, its run tainted first (§15.2)
		if err := result.Untrusted(ctx); err != nil {
			return nil, err
		}
		result.SetSource(mcpHarnessRunSourceName)
		if progress.Result != "" {
			progress.Result = result.Fence(progress.Result)
		}
		if progress.Prompt != nil {
			progress.Prompt.Text = result.Fence(progress.Prompt.Text)
		}
		if progress.State == sidecar.HarnessSubagentDone || progress.State == sidecar.HarnessSubagentStopped {
			runs.finish(run)
		}
		return &mcpHarnessRunWaitOut{Run: in.Run, HarnessSubagentProgress: progress}, nil
	})

	AddTool(catalog, &McpToolSpec[mcpHarnessRunSteerIn]{
		Name:   mcpToolHarnessRunSteer,
		Tier:   McpTierWrite,
		MayAct: true,
		Description: "Steers a run harness_run started, after its current step, or with mode follow_up adds a follow-up for when " +
			"it has no more work. On another device a steer waits for your person: at outcome approval_pending, make the same " +
			"call again once they have decided.",
		Access: func(call *McpCall, in *mcpHarnessRunSteerIn) ([]McpAccess, error) { return nil, nil },
	}, func(ctx context.Context, call *McpCall, in *mcpHarnessRunSteerIn, result *McpResult) (*mcpHarnessRunActOut, error) {
		if runs.attached(sessions, in.Run) {
			attached, err := mcpAttachedTask(ctx, call, result, sessions, mcpToolHarnessRunSteer,
				&sidecar.AttachedTaskSteer{Run: in.Run, Text: in.Text, Mode: in.Mode})
			if err != nil {
				return nil, err
			}
			return &mcpHarnessRunActOut{Run: in.Run, Outcome: attached.Status, ApprovalId: attached.ApprovalId}, nil
		}
		run, err := runs.of(call, in.Run)
		if err != nil {
			return nil, err
		}
		followUp := false
		switch in.Mode {
		case "", "steer":
		case "follow_up":
			followUp = true
		default:
			return nil, errMcpHarnessRunArguments
		}
		if strings.TrimSpace(in.Text) == "" {
			return nil, errMcpHarnessRunArguments
		}
		if run.local != nil {
			err = run.local.Steer(ctx, in.Text, followUp)
		} else {
			err = run.target.Steer(ctx, run.targetRunId, in.Text, followUp)
		}
		var pending *sidecar.ApprovalPendingError
		switch {
		case errors.As(err, &pending):
			return &mcpHarnessRunActOut{Run: in.Run, Outcome: mcpHarnessRunApprovalPending, ApprovalId: pending.ApprovalId.String()}, nil
		case errors.Is(err, sidecar.ErrHarnessSubagentInvalid):
			return nil, errMcpHarnessStopped
		case err != nil:
			return nil, mcpHarnessTargetError(err)
		}
		return &mcpHarnessRunActOut{Run: in.Run, Outcome: "queued"}, nil
	})

	AddTool(catalog, &McpToolSpec[mcpHarnessRunStopIn]{
		Name:        mcpToolHarnessRunStop,
		Tier:        McpTierWrite,
		Description: "Stops a run harness_run started, or withdraws it before it starts: nothing it had not done happens.",
		Access:      func(call *McpCall, in *mcpHarnessRunStopIn) ([]McpAccess, error) { return nil, nil },
	}, func(ctx context.Context, call *McpCall, in *mcpHarnessRunStopIn, result *McpResult) (*mcpHarnessRunActOut, error) {
		if runs.attached(sessions, in.Run) {
			attached, err := mcpAttachedTask(ctx, call, result, sessions, mcpToolHarnessRunStop, &sidecar.AttachedTaskStop{Run: in.Run})
			if err != nil {
				return nil, err
			}
			return &mcpHarnessRunActOut{Run: in.Run, Outcome: attached.Status, ApprovalId: attached.ApprovalId}, nil
		}
		run, err := runs.of(call, in.Run)
		if err != nil {
			return nil, err
		}
		if run.local != nil {
			run.local.Stop()
		} else if err := run.target.Stop(ctx, run.targetRunId); err != nil {
			return nil, mcpHarnessTargetError(err)
		}
		runs.finish(run)
		return &mcpHarnessRunActOut{Run: in.Run, Outcome: "stopped"}, nil
	})
}
