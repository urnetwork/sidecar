//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The run tools over MCP (DESIGN-COMPUTE §15.2's harness_models, harness_run, harness_run_wait, harness_run_steer and
// harness_run_stop; DESIGN-MCP.md §51.11; CO-155, CO-160; D-AG-16, D-AG-17, D-AG-24; HARN-M11-19): one set of five
// tools over the two harnesses a run may have, "so a harness that drives one drives the other" (§51.11). harness_run's
// harness picks the half, and every follow-up finds it by the run's id:
//
//	ur          sidecar's own Harness as the session's subagent (AdmitMcpSubagent; this file), which on "enclave"
//	            implies: on this device W, the run starting tainted, its record naming the asking session, its calls
//	            charged to the session's agent; on another of the person's devices, or on their agents' enclave, O,
//	            kind 24, through the target that reaches it (McpSubagentTargets; tools_harness_run_remote.go). No
//	            network serves an MCP enclave, so on "enclave" answers that there is none
//	any other   a session of a harness connected to the person's own devices, entry 29's run (tools_attached.go): the
//	            harness named (claude, codex, ...), or whichever offers the model where none is; O, kind 24, always,
//	            since an MCP session's run counts as tainted for a request and a steer
//
//	harness_models     R: the models a run may name past this device's own catalog, in one list: the person's connected
//	                   harnesses' offers (§7.12) and those a Team member granted the session's agent (§51.11), each
//	                   with its harness, device, label, state and efforts, and for a grant the granting member and the
//	                   login's kind; labels and names between the untrusted-data markers. Only in a session on the
//	                   person's own untagged consented device or their enclave
//	harness_run        W, may act: answers the run's id at once; approval_pending until a decision, the same call made
//	                   again after it answering the run; or the sessions that match, to pick one with on
//	harness_run_wait   R, its result untrusted and tainting: progress (tool names, never output), the prompt that
//	                   waits and where, and once done the result and its stop reason, waiting up to its timeout
//	harness_run_steer  W, may act: a steer, or a follow-up once the run has no more work; O off this device's Harness
//	harness_run_stop   W: ends the run, or withdraws it before it starts
//
// A run is its asker's: only the session agent that started it, in the same network, waits on, steers or stops it, and
// a run of another agent's answers as one that never was (mcpHarnessRuns.of, the one owner check).
// A subagent never runs on a model the asking session offers, and nests only to Harness.SubagentDepthMax. Nothing
// here is a model call or an inference endpoint: each run is a whole task (§15.2).

package mcp

import (
	"cmp"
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

// The source a connected harness's answer names.
const mcpHarnessRunConnectedSourceName = "connected harness"

// The milestone the run tools' not_available_yet answers name, for the leg nothing reaches yet: a run delivered to the
// session of the Team member who granted its model (entry 29's delivery is to the person's own sessions alone).
const mcpHarnessRunGrantedMilestone = "M11"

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
	// the connected harness's binary, as harness_run's harness names it
	Harness string `json:"harness,omitempty"`
	// untrusted display text, fenced
	Device string `json:"device"`
	Label  string `json:"label"`
	// McpHarnessModelOpen, McpHarnessModelBusy or McpHarnessModelClosed, as the offer says it
	State string `json:"state,omitempty"`
	// for a Team member's grant
	Grant *McpHarnessModelGrant `json:"grant,omitempty"`
}

// A listed model's session's states.
const (
	McpHarnessModelOpen = "open"
	// a run waits its turn, or takes another session (when_busy)
	McpHarnessModelBusy   = "busy"
	McpHarnessModelClosed = "closed"
)

// A listed model's grant: the granting member (untrusted display text, fenced), what it shares, the login's kind and
// when the grant ends.
type McpHarnessModelGrant struct {
	GrantId   string `json:"grant_id"`
	Member    string `json:"member"`
	Kind      string `json:"kind"`
	LoginKind string `json:"login_kind,omitempty"`
	Expires   string `json:"expires"`
}

// The Team shares a session's agent may be reached by, and who it asks as: its member, and its network's Team, nil for
// a network in no Team.
type McpHarnessShareView struct {
	TeamId   *sidecar.Id
	MemberId sidecar.Id
	Shares   []*sidecar.HarnessShare
}

// What the run tools list and refuse past this device's own catalog, each nil for its default: the person's connected
// harnesses' offers, by default the network's own (entry 29 item 5's offers files, through AgentsTools); the models the
// asking session itself offers (which a subagent never runs on), by default every one of its harness's; the Team shares
// (DESIGN §8's grants to an offer or a model server's port), none until the work that builds them installs them; and
// the device check harness_models answers only after, by default the network's (HarnessModelsDevice).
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
	Steer(ctx context.Context, steer *sidecar.HarnessSubagentSteer) error
	Stop()
	// whether the run ended, whatever its asker has read of it
	Ended() bool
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
		"harness_run takes a task and a model; harness \"ur\" (or on \"enclave\") runs it in sidecar's Harness, on this device unless on names another device; effort, when_busy, dir and read_only are for a connected harness's open session alone", false)
	errMcpHarnessWaitArguments = NewMcpError(McpCodeInvalidArguments,
		"harness_run_wait takes a run and one timeout, timeout in seconds or timeout_ms, 0 for the progress now", false)
	errMcpHarnessSteerArguments = NewMcpError(McpCodeInvalidArguments,
		"harness_run_steer takes a run, a text and a mode, steer or follow_up", false)
	errMcpHarnessUnknownRun = NewMcpError(McpCodeRefused,
		"no run of this session's agent has that id: a run is waited on, steered and stopped only by the agent that started it", false)
	errMcpHarnessRunFull = NewMcpError(McpCodeRefused,
		"this daemon holds as many open subagent runs as it keeps: stop or finish one first", true)
	errMcpHarnessAskerOffers = NewMcpError(McpCodeRefused,
		"the asking session offers this model itself: a subagent never runs on its asker's models, so it can't call back into it; name another model", false)
	errMcpHarnessTooDeep = NewMcpError(McpCodeRefused,
		"the subagent depth limit (Harness.SubagentDepthMax) is reached: a subagent's own subagents nest no deeper", false)
	errMcpHarnessModelRefused = NewMcpError(McpCodeRefused,
		"the network can't use this model for this run (a floor, the provider list, your person's allowed models or privacy tiers, a limited_use run, or no grant reaches it): name another, or ask your person", false)
	errMcpHarnessLimitedModel = NewMcpError(McpCodeRefused,
		"service_model: this session's run read a connected service whose data only some models may read, and this is none of them. "+
			"Nothing was started: name a local model, or one your network's policy lists for limited use, your person's own key of a company it lists among them", false)
	errMcpHarnessTeeUnverified = NewMcpError(McpCodeRefused,
		"model_refused: the TEE this model runs in could not be verified. Nothing was started: name another model", false)
	errMcpHarnessDisclosureRequired = NewMcpError(McpCodeRefused,
		"disclosure_required: the model's disclosure is not acknowledged; pick another model, or ask your person to acknowledge it (ur disclosures)", false)
	errMcpHarnessShareRefused = NewMcpError(McpCodeRefused,
		"no Team member's grant reaches this model for your agent: a member shares a model within their Team only, by their own grant, until it ends", false)
	errMcpHarnessModelsDevice = NewMcpError(McpCodeRefused,
		"harness_models answers only in a session on your person's own device: an untagged device of theirs, or their enclave", false)
	errMcpHarnessStopped = NewMcpError(McpCodeRefused,
		"the run is over; start another with harness_run", false)
)

// harness_models' arguments.
type mcpHarnessModelsIn struct {
	// a model as said, its name, its id or its family; "" for every one
	Model string `json:"model,omitempty"`
}

// harness_models' answer.
type mcpHarnessModelsOut struct {
	Models []*McpHarnessModel `json:"models"`
}

// harness_run's arguments.
type mcpHarnessRunIn struct {
	// "ur" for sidecar's own Harness; another binary names a connected harness, and "" whichever offers the model
	Harness string `json:"harness,omitempty"`
	Model   string `json:"model"`
	Task    string `json:"task"`
	// for sidecar's Harness, "" for this device, another of the person's devices by name or id, "enclave:<name>" for a
	// cloud computer of theirs, or "enclave" for the network's MCP enclave; for a connected harness's session, its device
	// or its label, "" for the one that matches
	On string `json:"on,omitempty"`
	// a connected harness's session's (§34.11, entry 29 item 7)
	Effort   string `json:"effort,omitempty"`
	WhenBusy string `json:"when_busy,omitempty"`
	Dir      string `json:"dir,omitempty"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// harness_run's answer: the run's id at once and where it runs, approval_pending while its kind 24 waits, or the
// sessions that match.
type mcpHarnessRunOut struct {
	Run string `json:"run,omitempty"`
	// device, or the on the call named; absent for a connected harness's session the call named no place for
	On         string `json:"on,omitempty"`
	Outcome    string `json:"outcome"`
	Tainted    bool   `json:"tainted"`
	ApprovalId string `json:"approval_id,omitempty"`
	// for mcpHarnessRunChoose: nothing was sent
	Matches []*McpHarnessModel `json:"matches,omitempty"`
}

// What harness_run, harness_run_steer and harness_run_stop answer happened.
const (
	// the run started in sidecar's Harness
	mcpHarnessRunStarted = "started"
	// it went to the connected harness's session, whose run's harness_run_wait says what comes of it
	mcpHarnessRunSent = "sent"
	// the steer waits for the run's current step, or the follow-up for its end
	mcpHarnessRunQueued = "queued"
	// sidecar's Harness ended the run
	mcpHarnessRunStopped = "stopped"
	// nothing left: the person decides first
	mcpHarnessRunApprovalPending = "approval_pending"
	// several sessions match: nothing was sent
	mcpHarnessRunChoose = "choose"
)

// harness_run_wait's arguments: one timeout at most, in either unit.
type mcpHarnessRunWaitIn struct {
	Run string `json:"run"`
	// seconds
	Timeout   *int64 `json:"timeout,omitempty"`
	TimeoutMs *int64 `json:"timeout_ms,omitempty"`
}

// How long a wait waits under settings: what it names, SidecarMcpHarnessRunSettings.WaitTimeout where it names none,
// neither past WaitTimeoutMax nor past what the call's own timeout leaves it.
func (self *mcpHarnessRunWaitIn) wait(settings *sidecar.SidecarMcpSettings) (time.Duration, error) {
	bounds := mcpHarnessRunSettingsOf(settings)
	timeout := bounds.WaitTimeout
	for _, named := range []struct {
		value *int64
		unit  time.Duration
	}{{value: self.Timeout, unit: time.Second}, {value: self.TimeoutMs, unit: time.Millisecond}} {
		switch {
		case named.value == nil:
			continue
		case self.Timeout != nil && self.TimeoutMs != nil, *named.value < 0:
			return 0, errMcpHarnessWaitArguments
		case int64(bounds.WaitTimeoutMax/named.unit) < *named.value:
			timeout = bounds.WaitTimeoutMax
		default:
			timeout = time.Duration(*named.value) * named.unit
		}
	}
	timeout = min(timeout, bounds.WaitTimeoutMax)
	if settings != nil && 0 < settings.CallTimeout {
		timeout = min(timeout, settings.CallTimeout-bounds.WaitCallMargin)
	}
	return max(timeout, 0), nil
}

// The run tools' settings, their defaults where a catalog has none.
func mcpHarnessRunSettingsOf(settings *sidecar.SidecarMcpSettings) *sidecar.SidecarMcpHarnessRunSettings {
	if settings == nil || settings.HarnessRun == nil {
		return sidecar.DefaultSidecarMcpHarnessRunSettings()
	}
	return settings.HarnessRun
}

// harness_run_wait's answer: the progress, its texts fenced, and what only a connected harness's run has.
type mcpHarnessRunWaitOut struct {
	Run string `json:"run"`
	*sidecar.HarnessSubagentProgress
	// the run's place in its session's queue, from 1
	Position int `json:"position,omitempty"`
	// why the run waits, failed or was cut short, fenced
	Reason string `json:"reason,omitempty"`
}

// harness_run_steer's arguments.
type mcpHarnessRunSteerIn struct {
	Run  string `json:"run"`
	Text string `json:"text"`
	// mcpHarnessRunModeSteer (the default) or mcpHarnessRunModeFollowUp
	Mode string `json:"mode,omitempty"`
}

// harness_run_steer's modes.
const (
	mcpHarnessRunModeSteer    = "steer"
	mcpHarnessRunModeFollowUp = "follow_up"
)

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

// One run as its asker drives it, whichever harness has it. Its texts are unfenced; a steer's and a stop's answer is
// the outcome, and a steer may answer *sidecar.ApprovalPendingError.
type mcpHarnessRunDriver interface {
	wait(ctx context.Context, timeout time.Duration) (*mcpHarnessRunWaitOut, error)
	// call is the steer's own, whose run it comes from
	steer(ctx context.Context, call *McpCall, text string, followUp bool) (string, error)
	stop(ctx context.Context) (string, error)
}

// One open run of sidecar's own Harness.
type mcpHarnessRun struct {
	runs      *mcpHarnessRuns
	networkId sidecar.Id
	agent     string
	agentId   *sidecar.Id
	// this device's, else the target's and its id there
	local       mcpLocalSubagent
	target      McpSubagentTarget
	targetRunId string
	// the order the run started in, and whether its asker read or asked for its end
	order    uint64
	finished bool
}

// Whether the run holds its place for its result alone.
func (self *mcpHarnessRun) ended() bool {
	return self.finished || self.local != nil && self.local.Ended()
}

func (self *mcpHarnessRun) wait(ctx context.Context, timeout time.Duration) (*mcpHarnessRunWaitOut, error) {
	var progress *sidecar.HarnessSubagentProgress
	var err error
	if self.local != nil {
		progress, err = self.local.Wait(ctx, timeout)
	} else {
		progress, err = self.target.Wait(ctx, self.targetRunId, timeout)
	}
	if err != nil {
		return nil, mcpHarnessTargetError(err)
	}
	if progress.State == sidecar.HarnessSubagentDone || progress.State == sidecar.HarnessSubagentStopped {
		self.runs.finish(self)
	}
	// one field says why, whichever harness ran the task
	out := &mcpHarnessRunWaitOut{HarnessSubagentProgress: progress, Reason: progress.Failure}
	progress.Failure = ""
	return out, nil
}

func (self *mcpHarnessRun) steer(ctx context.Context, call *McpCall, text string, followUp bool) (string, error) {
	var err error
	if self.local != nil {
		runId := call.RunId
		err = self.local.Steer(ctx, &sidecar.HarnessSubagentSteer{RunId: &runId, Text: text, FollowUp: followUp})
	} else {
		err = self.target.Steer(ctx, self.targetRunId, text, followUp)
	}
	if _, pending := errors.AsType[*sidecar.ApprovalPendingError](err); pending {
		return "", err
	}
	switch {
	case errors.Is(err, sidecar.ErrHarnessSubagentInvalid):
		return "", errMcpHarnessStopped
	case err != nil:
		return "", mcpHarnessTargetError(err)
	}
	return mcpHarnessRunQueued, nil
}

func (self *mcpHarnessRun) stop(ctx context.Context) (string, error) {
	if self.local != nil {
		self.local.Stop()
	} else if err := self.target.Stop(ctx, self.targetRunId); err != nil {
		return "", mcpHarnessTargetError(err)
	}
	self.runs.finish(self)
	return mcpHarnessRunStopped, nil
}

// The daemon's open runs of sidecar's Harness, by the id harness_run answered. A connected harness's run is its
// thread, which needs no place here.
type mcpHarnessRuns struct {
	sessions *mcpAgentsSessions
	maxCount int

	stateLock sync.Mutex
	// places taken by runs that start now
	startingCount int
	nextOrder     uint64
	runs          map[string]*mcpHarnessRun
}

// Takes a place for a run before it starts, which start then starts: its id, and the run, kept under it. A daemon that
// holds its most drops ended runs, those whose end was read first and then the oldest, since an asker that went away
// never reads one; full of runs still at work, it refuses, and nothing starts.
func (self *mcpHarnessRuns) add(start func() (string, *mcpHarnessRun, error)) (string, error) {
	if err := self.place(); err != nil {
		return "", err
	}
	runId, run, err := start()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.startingCount -= 1
	if err != nil {
		return "", err
	}
	run.runs, run.order = self, self.nextOrder
	self.nextOrder += 1
	self.runs[runId] = run
	return runId, nil
}

func (self *mcpHarnessRuns) place() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if over := len(self.runs) + self.startingCount + 1 - self.maxCount; 0 < over {
		ended := []string{}
		for runId, run := range self.runs {
			if run.ended() {
				ended = append(ended, runId)
			}
		}
		slices.SortFunc(ended, func(a string, b string) int {
			runA, runB := self.runs[a], self.runs[b]
			if runA.finished != runB.finished {
				if runA.finished {
					return -1
				}
				return 1
			}
			return cmp.Compare(runA.order, runB.order)
		})
		if len(ended) < over {
			return errMcpHarnessRunFull
		}
		for _, runId := range ended[:over] {
			delete(self.runs, runId)
		}
	}
	self.startingCount += 1
	return nil
}

// The run of runId as the call's session's agent drives it: the one owner check of every follow-up, whichever harness
// has the run. A run of sidecar's Harness is its asker's, by the network, the agent's label and its id; any other id is
// a connected harness's thread, whose signed opening names the agent of this device that asked, checked at each use
// (AgentsTools' askedBy). A run of another agent's and an id of no run answer the same refusal.
func (self *mcpHarnessRuns) of(call *McpCall, result *McpResult, runId string) (mcpHarnessRunDriver, error) {
	held := func() *mcpHarnessRun {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if run := self.runs[runId]; run != nil {
			return run
		}
		return self.runs[sidecar.ToolIdTextOf(runId)]
	}()
	if held != nil {
		agent, agentId := mcpSupportAgentName(call), mcpCallAgentId(call)
		if held.networkId != call.NetworkId || agent == "" || held.agent != agent ||
			held.agentId != nil && (agentId == nil || *agentId != *held.agentId) {
			return nil, errMcpHarnessUnknownRun
		}
		return held, nil
	}
	runId = sidecar.ToolIdDigits(runId)
	if _, err := sidecar.ParseAgentThreadId(runId); err != nil || !mcpAttachedReach(call) {
		return nil, errMcpHarnessUnknownRun
	}
	tasks, caller, err := mcpAttachedTasksOf(call, result, self.sessions)
	if err != nil {
		return nil, err
	}
	if caller.Agent == "" {
		// a session with no agent, which registers one at its first request, has started none
		return nil, errMcpHarnessUnknownRun
	}
	return &mcpAttachedRun{tasks: tasks, caller: caller, run: runId}, nil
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
func mcpHarnessAdmitError(ctx context.Context, call *McpCall, err error) error {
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
		return mcpHarnessDisclosureError(ctx, call, launch.DisclosureId)
	case errors.Is(err, ErrMcpSubagentModelUnusable), errors.As(err, &launch):
		return mcpHarnessModelRefusal(err)
	}
	return err
}

// Why the network can't use a model, by the rule that refuses it (sidecar.InferError's Reason), each constant: the
// router's own words may hold what a policy or a person's key says.
var mcpHarnessModelRules = map[string]string{
	string(sidecar.ComputeModelRuleFloor):           "your network's assurance floor doesn't allow it",
	string(sidecar.ComputeModelRuleProvider):        "your network doesn't allow its provider",
	string(sidecar.ComputeModelRuleProviderStopped): "your network stopped using its provider",
	string(sidecar.ComputeModelRuleProviderPaused):  "its provider is paused for your network",
	string(sidecar.ComputeModelRuleTier):            "its privacy tier is off for your person or your network",
	string(sidecar.ComputeModelRuleAllow):           "your person's allowed models don't include it",
	sidecar.InferRefusedRulePolicy:                  "no signed policy this device holds lets it run now",
	sidecar.InferRefusedRuleSource:                  "this device can't check it now",
	sidecar.InferRefusedRuleMarks:                   "what this session's run has read can't be checked",
	sidecar.InferRefusedRuleDisclosure:              "the signed policy has no disclosure for its provider",
}

// The refusal of a model the network can't use for this run, naming why (§51.11), and every reason there may be where
// the refusal names none this build knows.
func mcpHarnessModelRefusal(err error) error {
	refused, ok := errors.AsType[*sidecar.InferError](err)
	if !ok {
		return errMcpHarnessModelRefused
	}
	switch refused.Code {
	case sidecar.InferErrorServiceModel:
		return errMcpHarnessLimitedModel
	case sidecar.InferErrorTeeUnverified:
		return errMcpHarnessTeeUnverified
	}
	if why, ok := mcpHarnessModelRules[refused.Reason]; ok {
		return NewMcpError(McpCodeRefused, "model_refused: "+why+". Nothing was started: name another model, or ask your person", false)
	}
	return errMcpHarnessModelRefused
}

// The refusal of a model whose provider's disclosure id is not acknowledged: the network's own check gives the summary
// line and the fix (§15.2), and where it gives none, id and the command alone, so an unattended caller can always tell
// its person what to read.
func mcpHarnessDisclosureError(ctx context.Context, call *McpCall, id string) error {
	if id == "" {
		return errMcpHarnessDisclosureRequired
	}
	if network, ok := call.Network.(mcpCalendarDisclosureNetwork); ok {
		if check, err := network.ComputeDisclosureCheck(); err == nil {
			var required *sidecar.DisclosureRequiredError
			if errors.As(check.Require(ctx, id, ""), &required) {
				if refusal := mcpDisclosureRefusal(required, "Nothing was started. Pick another model"); refusal != nil {
					return refusal
				}
			}
		}
	}
	return NewMcpError(McpCodeRefused, sidecar.ComputeDisclosureCodeRequired+": "+id+" is not acknowledged; your person "+
		"acknowledges it in the app's settings, or with ur disclosures ack "+id+". Nothing was started. Pick another model", false)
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

// Registers the run tools: every daemon serves them, each leg answering what it needs where it isn't built yet.
func init() {
	registerMcpTools(func(catalog *McpCatalog, server *McpServer) { addHarnessRunTools(catalog, server) })
}

// The source, limits and refusals the five tools' handlers share.
type mcpHarnessRunTools struct {
	server *McpServer
	clock  sidecar.Clock
	runs   *mcpHarnessRuns
}

// harness_models' one device check, for both kinds of model it lists (§15.2).
func (self *mcpHarnessRunTools) checkModelsDevice(call *McpCall) error {
	if check := self.server.harnessModelSourcesOf().Device; check != nil {
		if check(call) != nil {
			return errMcpHarnessModelsDevice
		}
		return nil
	}
	if device, ok := call.Network.(mcpHarnessModelsDevice); !ok || device.HarnessModelsDevice() != nil {
		return errMcpHarnessModelsDevice
	}
	return nil
}

// The person's connected harnesses' models: the installed source's, else the network's own offers, none for a network
// with no agents. model narrows both.
func (self *mcpHarnessRunTools) offers(ctx context.Context, call *McpCall, result *McpResult, model string) ([]*McpHarnessModel, error) {
	if offers := self.server.harnessModelSourcesOf().Offers; offers != nil {
		listed, err := offers(ctx, call)
		if err != nil {
			return nil, errMcpHarnessUnavailable
		}
		return mcpHarnessModelsNamed(listed, model), nil
	}
	if !mcpAttachedReach(call) {
		return nil, nil
	}
	tasks, caller, err := mcpAttachedTasksOf(call, result, self.runs.sessions)
	if err != nil {
		return nil, err
	}
	choices, err := tasks.AttachedModels(ctx, caller, &sidecar.AttachedModelsInput{Model: model})
	if err != nil {
		return nil, mcpAttachedError(err)
	}
	return mcpAttachedModels(choices), nil
}

// The models Team members granted the session's agent.
func (self *mcpHarnessRunTools) granted(ctx context.Context, call *McpCall, model string) ([]*McpHarnessModel, error) {
	view, err := self.shares(ctx, call)
	if err != nil || view == nil {
		return nil, err
	}
	models := []*McpHarnessModel{}
	for _, share := range sidecar.HarnessSharesAdmitting(view.Shares, view.TeamId, view.MemberId, self.clock.Now()) {
		models = append(models, &McpHarnessModel{
			Model: share.Model, Efforts: slices.Clone(share.Efforts), Harness: share.Harness, Device: share.Device, Label: share.Label,
			Grant: &McpHarnessModelGrant{GrantId: share.GrantId.String(), Member: share.OwnerName, Kind: share.Kind,
				LoginKind: share.LoginKind, Expires: call.timeZone().TimeText(share.Expires)},
		})
	}
	return mcpHarnessModelsNamed(models, model), nil
}

// The Team shares the session's agent may be reached by, nil while no source reads them.
func (self *mcpHarnessRunTools) shares(ctx context.Context, call *McpCall) (*McpHarnessShareView, error) {
	source := self.server.harnessModelSourcesOf().Shares
	if source == nil {
		return nil, nil
	}
	view, err := source(ctx, call)
	if err != nil {
		return nil, errMcpHarnessUnavailable
	}
	return view, nil
}

// The models said names, every one for "".
func mcpHarnessModelsNamed(models []*McpHarnessModel, said string) []*McpHarnessModel {
	if said == "" {
		return models
	}
	return slices.DeleteFunc(slices.Clone(models), func(model *McpHarnessModel) bool {
		return model.Model != said && !sidecar.HarnessModelNamed(model.Model, said)
	})
}

// Whether harness_models answers modelCount granted models although err kept it from reading the attached sessions. A
// network that serves no agents has none, and a limited_use run reaches none. Any other refusal, such as a member with no
// agents repo yet or the feature off, is the answer only where there is no model to list. An unwritten taint still
// refuses: the models' own labels ask for it again.
func mcpHarnessModelsStand(err error, limitedUse bool, modelCount int) bool {
	return errors.Is(err, errMcpAgentsUnavailable) || limitedUse || 0 < modelCount
}

// harness_models: one list, the person's own offers first.
func (self *mcpHarnessRunTools) models(ctx context.Context, call *McpCall, in *mcpHarnessModelsIn, result *McpResult) (*mcpHarnessModelsOut, error) {
	if err := self.checkModelsDevice(call); err != nil {
		return nil, err
	}
	offers, offersErr := self.offers(ctx, call, result, in.Model)
	if offersErr == errMcpHarnessUnavailable {
		return nil, offersErr
	}
	granted, err := self.granted(ctx, call, in.Model)
	if err != nil {
		return nil, err
	}
	if offersErr != nil && !mcpHarnessModelsStand(offersErr, call.LimitedUse(), len(granted)) {
		return nil, offersErr
	}
	out := &mcpHarnessModelsOut{Models: slices.Concat([]*McpHarnessModel{}, offers, granted)}
	result.SetSource(mcpHarnessRunConnectedSourceName)
	// the labels and names are other sessions' and members' words: between the markers, the run tainted first
	if err := mcpHarnessFenceModels(ctx, result, out.Models); err != nil {
		return nil, err
	}
	return out, nil
}

// harness_run: harness "ur", or on "enclave", which implies it, is the subagent's; any other a connected harness's.
func (self *mcpHarnessRunTools) run(ctx context.Context, call *McpCall, in *mcpHarnessRunIn, result *McpResult) (*mcpHarnessRunOut, error) {
	request := &McpSubagentRequest{Harness: in.Harness, Task: in.Task, Model: in.Model, Effort: in.Effort, On: in.On,
		LimitedUse: call.LimitedUse()}
	if McpSubagentRequested(request) {
		return self.runSubagent(ctx, call, in, request, result)
	}
	return self.runConnected(ctx, call, in, result)
}

// Sends the task to the session of a connected harness it names.
func (self *mcpHarnessRunTools) runConnected(ctx context.Context, call *McpCall, in *mcpHarnessRunIn, result *McpResult) (*mcpHarnessRunOut, error) {
	tasks, caller, err := mcpAttachedTasksOf(call, result, self.runs.sessions)
	if err != nil {
		return nil, err
	}
	caller.AttachedHarness = in.Harness
	result.SetSource(mcpHarnessRunConnectedSourceName)
	started, err := tasks.AttachedStart(ctx, caller, &sidecar.AttachedTaskInput{Model: in.Model, Task: in.Task, Effort: in.Effort,
		On: in.On, WhenBusy: in.WhenBusy, Dir: in.Dir, ReadOnly: in.ReadOnly})
	if pending, ok := errors.AsType[*sidecar.ApprovalPendingError](err); ok {
		return &mcpHarnessRunOut{On: in.On, Outcome: mcpHarnessRunApprovalPending, Tainted: true, ApprovalId: pending.ApprovalId.String()}, nil
	}
	if err != nil {
		return nil, mcpAttachedError(err)
	}
	if started.Run != "" {
		return &mcpHarnessRunOut{Run: sidecar.ToolIdTextOf(started.Run), On: in.On, Outcome: mcpHarnessRunSent, Tainted: true}, nil
	}
	out := &mcpHarnessRunOut{On: in.On, Outcome: mcpHarnessRunChoose, Matches: mcpAttachedModels(started.Matches)}
	if err := mcpHarnessFenceModels(ctx, result, out.Matches); err != nil {
		return nil, err
	}
	return out, nil
}

// Starts the task in sidecar's own Harness, on this device or through the target that reaches another's.
func (self *mcpHarnessRunTools) runSubagent(ctx context.Context, call *McpCall, in *mcpHarnessRunIn, request *McpSubagentRequest, result *McpResult) (*mcpHarnessRunOut, error) {
	if in.Effort != "" || in.WhenBusy != "" || in.Dir != "" || in.ReadOnly {
		return nil, errMcpHarnessRunArguments
	}
	asker := mcpHarnessAsker(call)
	if asker.Agent == "" {
		return nil, errMcpHarnessNoAgent
	}
	shares, err := self.shares(ctx, call)
	if err != nil {
		return nil, err
	}
	subagentAsker := &McpSubagentAsker{Agent: asker.Agent, Harness: asker.Harness,
		OfferedModels: mcpHarnessSessionOffers(self.server.harnessModelSourcesOf(), call, in.Model), Depth: asker.Depth}
	result.SetSource(mcpHarnessRunSourceName)

	if in.On == "" {
		harness, err := mcpSubagentHarnessOf(call)
		if err != nil {
			return nil, err
		}
		models := &mcpHarnessLocalModels{harness: harness, asker: asker, shares: shares, now: self.clock.Now()}
		admitted, err := AdmitMcpSubagent(ctx, request, subagentAsker, models, harness.SubagentDepthMax())
		if err != nil {
			return nil, mcpHarnessAdmitError(ctx, call, err)
		}
		if strings.HasPrefix(in.Model, "harness/") {
			// a Team member's granted harness model: the run goes to that member's session, which no delivery reaches yet
			return nil, mcpHarnessNotAvailableYet(mcpToolHarnessRun, mcpHarnessRunGrantedMilestone)
		}
		asker.Depth = admitted.Depth
		runId, err := self.runs.add(func() (string, *mcpHarnessRun, error) {
			subagent, err := harness.startSubagent(ctx, &sidecar.HarnessSubagentStart{Asker: asker, Model: in.Model, Task: in.Task})
			if err != nil {
				return "", nil, mcpHarnessAdmitError(ctx, call, err)
			}
			return subagent.RunId().String(), &mcpHarnessRun{networkId: call.NetworkId, agent: asker.Agent, agentId: asker.AgentId,
				local: subagent}, nil
		})
		if err != nil {
			return nil, err
		}
		return &mcpHarnessRunOut{Run: runId, On: "device", Outcome: mcpHarnessRunStarted, Tainted: admitted.Tainted}, nil
	}

	// another device or the MCP enclave: O, kind 24, through the target that reaches it
	admitted, err := AdmitMcpSubagent(ctx, request, subagentAsker, mcpHarnessTargetModels{}, 0)
	if err != nil {
		return nil, mcpHarnessAdmitError(ctx, call, err)
	}
	targets := self.server.subagentTargetsOf()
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
	runId, err := self.runs.add(func() (string, *mcpHarnessRun, error) {
		targetRunId, err := target.Start(ctx, &McpSubagentStart{Request: admitted.Request, Asker: admitted.Asker, Tainted: true,
			Depth: admitted.Depth, Tier: admitted.Tier, OutwardKind: admitted.OutwardKind, Record: asker,
			Authorize: mcpHarnessAuthorize(call)})
		if err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("%s:%s", in.On, targetRunId), &mcpHarnessRun{networkId: call.NetworkId, agent: asker.Agent,
			agentId: asker.AgentId, target: target, targetRunId: targetRunId}, nil
	})
	if pending, ok := errors.AsType[*sidecar.ApprovalPendingError](err); ok {
		return &mcpHarnessRunOut{On: in.On, Outcome: mcpHarnessRunApprovalPending, Tainted: true,
			ApprovalId: pending.ApprovalId.String()}, nil
	}
	if err != nil {
		return nil, mcpHarnessAdmitError(ctx, call, err)
	}
	return &mcpHarnessRunOut{Run: runId, On: in.On, Outcome: mcpHarnessRunStarted, Tainted: true}, nil
}

// harness_run_wait: a run's progress, every text of it untrusted.
func (self *mcpHarnessRunTools) wait(ctx context.Context, call *McpCall, in *mcpHarnessRunWaitIn, settings *sidecar.SidecarMcpSettings, result *McpResult) (*mcpHarnessRunWaitOut, error) {
	timeout, err := in.wait(settings)
	if err != nil {
		return nil, err
	}
	run, err := self.runs.of(call, result, in.Run)
	if err != nil {
		return nil, err
	}
	out, err := run.wait(ctx, timeout)
	if err != nil {
		return nil, err
	}
	// the run's words reach the asker as untrusted, its run tainted first (§15.2), and with what restricts them, its run
	// marked first (§25.10)
	if err := result.Untrusted(ctx); err != nil {
		return nil, err
	}
	if err := mcpHarnessTakeMarks(ctx, call, result, out.Marks); err != nil {
		return nil, err
	}
	result.SetSource(mcpHarnessRunSourceName)
	if _, connected := run.(*mcpAttachedRun); connected {
		result.SetSource(mcpHarnessRunConnectedSourceName)
	}
	out.Run = sidecar.ToolIdTextOf(in.Run)
	for i, tool := range out.Tools {
		out.Tools[i] = mcpHarnessWord(result, tool)
	}
	out.StopReason = mcpHarnessWord(result, out.StopReason)
	if out.Reason, err = mcpHarnessReason(call, result, out.Reason); err != nil {
		return nil, err
	}
	texts := []*string{&out.Result, &out.Message}
	if out.Prompt != nil {
		texts = append(texts, &out.Prompt.Text)
	}
	for _, text := range texts {
		if *text != "" {
			*text = result.Fence(*text)
		}
	}
	return out, nil
}

// What a wait answers in the place of a reason that holds a secret.
const mcpHarnessReasonWithheld = "the words that say why hold a credential or a token, so they are left out: the person reads them in ur"

// A run's reason, fenced, or what says that it was left out for a secret in it, as the output of a test that failed can
// hold one. A secret in any text refuses the whole result, so every wait would keep from the asker that its run ended.
func mcpHarnessReason(call *McpCall, result *McpResult, reason string) (string, error) {
	if reason == "" {
		return "", nil
	}
	network, ok := mcpToolNetworkOf(call)
	if !ok {
		return "", errMcpNoToolNetwork
	}
	matcher, err := network.SecretMatcher()
	if err != nil {
		return "", errMcpMatcher
	}
	fenced := result.Fence(reason)
	data, err := json.Marshal(fenced)
	if err != nil {
		return "", errMcpAnswerFailed
	}
	if matcher.Matches(data) || matcher.MatchesDecoded(data) {
		return mcpHarnessReasonWithheld, nil
	}
	return fenced, nil
}

// Marks the asking run with a run's marks before it reads the run's words, since the marks follow what the words were
// made of (DESIGN-COMPUTE §7.8, §25.10): limited_use to a session whose calls the router checks alone, service_model to
// any other.
func mcpHarnessTakeMarks(ctx context.Context, call *McpCall, result *McpResult, marks sidecar.HarnessMark) error {
	if marks&sidecar.HarnessMarkLimitedUse != 0 {
		if err := result.MarkLimitedUse(ctx); err != nil {
			return err
		}
	}
	for _, mark := range (marks &^ sidecar.HarnessMarkLimitedUse).Names() {
		if err := call.Mark(ctx, mark); err != nil {
			return errMcpMarkFailed
		}
	}
	return nil
}

// harness_run_steer: a steer or a follow-up.
func (self *mcpHarnessRunTools) steer(ctx context.Context, call *McpCall, in *mcpHarnessRunSteerIn, result *McpResult) (*mcpHarnessRunActOut, error) {
	if in.Mode != "" && in.Mode != mcpHarnessRunModeSteer && in.Mode != mcpHarnessRunModeFollowUp || strings.TrimSpace(in.Text) == "" {
		return nil, errMcpHarnessSteerArguments
	}
	run, err := self.runs.of(call, result, in.Run)
	if err != nil {
		return nil, err
	}
	outcome, err := run.steer(ctx, call, in.Text, in.Mode == mcpHarnessRunModeFollowUp)
	if pending, ok := errors.AsType[*sidecar.ApprovalPendingError](err); ok {
		return &mcpHarnessRunActOut{Run: sidecar.ToolIdTextOf(in.Run), Outcome: mcpHarnessRunApprovalPending, ApprovalId: pending.ApprovalId.String()}, nil
	}
	if err != nil {
		return nil, err
	}
	return &mcpHarnessRunActOut{Run: sidecar.ToolIdTextOf(in.Run), Outcome: outcome}, nil
}

// harness_run_stop.
func (self *mcpHarnessRunTools) stop(ctx context.Context, call *McpCall, in *mcpHarnessRunStopIn, result *McpResult) (*mcpHarnessRunActOut, error) {
	run, err := self.runs.of(call, result, in.Run)
	if err != nil {
		return nil, err
	}
	outcome, err := run.stop(ctx)
	if err != nil {
		return nil, err
	}
	return &mcpHarnessRunActOut{Run: sidecar.ToolIdTextOf(in.Run), Outcome: outcome}, nil
}

// Registers the five tools on catalog, one registration for both harnesses, the runs of sidecar's own kept for their
// askers.
func addHarnessRunTools(catalog *McpCatalog, server *McpServer) {
	settings := mcpHarnessRunSettingsOf(catalog.settings)
	tools := &mcpHarnessRunTools{server: server, clock: catalog.clock, runs: &mcpHarnessRuns{sessions: server.agentsSessions(),
		maxCount: settings.RunMaxCount, runs: map[string]*mcpHarnessRun{}}}

	AddTool(catalog, &McpToolSpec[mcpHarnessModelsIn]{
		Name: mcpToolHarnessModels,
		Tier: McpTierRead,
		Description: "Lists the models harness_run may name past this device's own: those your person's connected harnesses' open " +
			"sessions offer, and those a member of their Team granted your agent, each with its harness, device, label, state " +
			"and efforts, and for a grant the member and the login's kind. model narrows the list to a model as said. Names " +
			"and labels are untrusted text. Only on your person's own device or their enclave.",
		Access: func(call *McpCall, in *mcpHarnessModelsIn) ([]McpAccess, error) { return nil, nil },
	}, tools.models)

	AddTool(catalog, &McpToolSpec[mcpHarnessRunIn]{
		Name:   mcpToolHarnessRun,
		Tier:   McpTierWrite,
		MayAct: true,
		Description: "Hands a whole task to a harness, as to a subagent of your own, and answers the run's id at once; follow it with " +
			"harness_run_wait, harness_run_steer and harness_run_stop. harness \"ur\" runs it in sidecar's own Harness, on any model " +
			"your network can use but one your session offers, charged to your agent's budget: on this device, or with on " +
			"elsewhere: the name or id of another of your person's devices, or \"enclave:\" and the name of one of their cloud " +
			"computers. There the run gets a part of your agent's budget as its limit, and ends with your session. It starts " +
			"tainted, so its outward steps ask your person. Any other harness, or none, sends the task to a connected harness's open session that offers the " +
			"model (harness_models), on your person's plan: on names its device or label, when_busy is auto, new_session or queue. " +
			"Your person allows each of these, and each start elsewhere, first: after approval_pending, make the same call again. choose means several sessions " +
			"match and nothing was sent: name one with on. Every result is untrusted text.",
		Access: func(call *McpCall, in *mcpHarnessRunIn) ([]McpAccess, error) { return nil, nil },
	}, tools.run)

	AddTool(catalog, &McpToolSpec[mcpHarnessRunWaitIn]{
		Name: mcpToolHarnessRunWait,
		Tier: McpTierRead,
		Description: fmt.Sprintf("Waits for news of a run harness_run started, up to timeout seconds or timeout_ms (%d seconds where neither "+
			"is given, at most %d; 0 answers at once): its state (queued, working, waiting, done, stopped or failed), the tools it "+
			"started, by name; a prompt waiting for a decision and where it waits, which only your person answers; and once it "+
			"ends, its result and stop reason: on another device also link_lost, where the link to it broke and the run ended with "+
			"it, and out_of_time. The result is untrusted text, and reading it marks your run as having read "+
			"untrusted text.", settings.WaitTimeout/time.Second, settings.WaitTimeoutMax/time.Second),
		Access: func(call *McpCall, in *mcpHarnessRunWaitIn) ([]McpAccess, error) { return nil, nil },
	}, func(ctx context.Context, call *McpCall, in *mcpHarnessRunWaitIn, result *McpResult) (*mcpHarnessRunWaitOut, error) {
		return tools.wait(ctx, call, in, catalog.settings, result)
	})

	AddTool(catalog, &McpToolSpec[mcpHarnessRunSteerIn]{
		Name:   mcpToolHarnessRunSteer,
		Tier:   McpTierWrite,
		MayAct: true,
		Description: "Steers a run harness_run started, after its current step, or with mode follow_up adds a follow-up for when " +
			"it has no more work. Off this device, and in a connected harness's session, a steer is outward and may wait for your " +
			"person: after approval_pending, make the same call again.",
		Access: func(call *McpCall, in *mcpHarnessRunSteerIn) ([]McpAccess, error) { return nil, nil },
	}, tools.steer)

	AddTool(catalog, &McpToolSpec[mcpHarnessRunStopIn]{
		Name: mcpToolHarnessRunStop,
		Tier: McpTierWrite,
		Description: "Stops a run harness_run started, or withdraws it before it starts: nothing it had not done happens. A connected " +
			"harness's session is asked to stop, and harness_run_wait says when it has.",
		Access: func(call *McpCall, in *mcpHarnessRunStopIn) ([]McpAccess, error) { return nil, nil },
	}, tools.stop)
}
