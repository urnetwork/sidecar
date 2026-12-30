//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// The daemon's Harness methods (DESIGN-COMPUTE §7.11, DESIGN §5.8's remote mode, R-HARN-1, R-HARN-2): `ur harness` is a
// view of the daemon's Harness, so a run it starts stays open after its terminal closes and `/close` closes it, and a
// desktop app in remote mode reaches the same Harness through the same methods (HARN-M11-10). Each acts on one network
// (Network), that network's Sidecar's Harness behind it, and ur's daemon serves them through urDaemonMethodExtensions.
//
//	harness.agent       {agent?, name?, model?, instructions?}: the open agent of that id, else the open one of that
//	                    registered name, else a new agent of the local profile on model, the catalog's recommended
//	                    local model where none is named, its first message opening with instructions, the person's
//	                    alone since the agent reads them as its person's words. A model given for an open agent is a SetModel, the person's alone. Answers the agent's
//	                    id, name, run and model, whether it was made, and whether it runs a prompt now
//	harness.prompt      {agent, text, mode}: mode prompt (the default), steer or follow_up. The daemon sets the origin,
//	                    never the caller: the person's where the caller confirmed the call, ur having read the text from
//	                    /dev/tty, and no harness process is among its ancestors (Sidecar.HarnessAncestor, the closed
//	                    reading where they cannot be read), else an unknown run's, whose text taints the run before it
//	                    enters it (§7.10's origin). material, what the caller read from a pipe for the prompt, is an
//	                    unknown run's whoever wrote the prompt. mode abort ends the turn, the person's alone
//	harness.events      {agent, after, wait_ms}: the agent's events past seq after, each its JSON as emitted, at once
//	                    where there are some, else after a wait of at most DaemonViewWait; gap where the view log no
//	                    longer holds, or never held, what follows after; closed once the agent closed and nothing more
//	                    follows; and the ui requests waiting on its run. The person's view marks the person attached to
//	                    the agent's run until its session ends (HarnessUiBroker.AttachPerson), so the run may ask them
//	                    and the view can receive its private work, measured activity and time-left samples
//	harness.work.earlier {agent, run, before}: a page of earlier goals of the named run, for the person's view
//	harness.respond_ui  {agent, response}: a select, confirm or input's answer, or a disclosure's decline, the person's
//	                    alone; a disclosure's acknowledgment is CTRUST's act, never this (D-HARN-10)
//	harness.respond_question {agent, run, response}: the person's answer to the waiting question in that run
//	harness.close       {agent}: ends the agent's run for good, its card staying (§20.7), the person's alone. The
//	                    reply names the closed work run and can carry its final plan or clear if the view missed its events
//	harness.model_switch {agent, model, confirm}: what switching the open agent's run to model costs its cache now
//	                    (DESIGN-SECOND-PASS.md entry 25 §50.6, D-CACHE-29), which a person's switch shows before it
//	                    applies; with confirm the model is taken at the next call, as harness.agent's model is, the
//	                    person's alone
//	harness.agents, harness.compact, harness.work.state, harness.work.items  the bot tab's list of agents, a compaction
//	                    and a run's work, the person's alone (harness_daemon_work.go)
//
// Nothing here carries a secret, so every reply passes the reply walk. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// The control methods' names (DESIGN §5.8's remote mode).
const (
	HarnessDaemonMethodAgent           = "harness.agent"
	HarnessDaemonMethodPrompt          = "harness.prompt"
	HarnessDaemonMethodEvents          = "harness.events"
	HarnessDaemonMethodWorkEarlier     = "harness.work.earlier"
	HarnessDaemonMethodRespondUi       = "harness.respond_ui"
	HarnessDaemonMethodRespondQuestion = "harness.respond_question"
	HarnessDaemonMethodClose           = "harness.close"
	HarnessDaemonMethodDeadline        = "harness.deadline"
	HarnessDaemonMethodModelSwitch     = "harness.model_switch"
)

// harness.prompt's modes.
const (
	HarnessPromptModePrompt   = "prompt"
	HarnessPromptModeSteer    = "steer"
	HarnessPromptModeFollowUp = "follow_up"
	HarnessPromptModeAbort    = "abort"
)

// harness.prompt's dispositions, Pi's words and abort's.
const (
	HarnessPromptStarted = "started"
	HarnessPromptQueued  = "queued"
	HarnessPromptAborted = "aborted"
)

var (
	// No model was named, and the catalog recommends none for this device.
	ErrHarnessModelUnnamed = errors.New("name a model: this device's catalog recommends none (ur models lists them)")
	// A run budget that is not a positive amount of whole cents, or one an open agent does not have.
	ErrHarnessRunBudgetInvalid = errors.New("a run budget is a positive amount of USD in whole cents, and an open session keeps its own")
)

// harness.agent's params.
type HarnessAgentParams struct {
	Task          string       `json:"task,omitempty"`
	Hedge         HarnessHedge `json:"hedge,omitempty"`
	SingleAttempt bool         `json:"single_attempt,omitempty"`
	PlanFirst     bool         `json:"plan_first,omitempty"`
	Network       string       `json:"network,omitempty"`
	// An open agent's id.
	Agent string `json:"agent,omitempty"`
	// A registered name: the open agent of it, else a new agent registered under it.
	Name string `json:"name,omitempty"`
	// What the person says first to a new agent with no Name, whose name is made from it (HarnessAgentSpec.FirstWords).
	FirstWords string `json:"first_words,omitempty"`
	// The folder the person runs the command in, whose open threads a new agent of theirs starts with (§36.14).
	Folder                  string `json:"folder,omitempty"`
	Model                   string `json:"model,omitempty"`
	Mentor                  string `json:"mentor,omitempty"`
	MentorLabelAcknowledged bool   `json:"mentor_label_acknowledged,omitempty"`
	Fallback                string `json:"fallback,omitempty"`
	// What a new agent's first message opens with, the person's alone.
	Instructions string `json:"instructions,omitempty"`
	// Attend this run for the caller's session, when the session belongs to the person.
	Watch bool `json:"watch,omitempty"`
	// The caller shows the person now what the reply says of their own settings that ended (HarnessAgentReply.TunedEnd).
	// Without it the reply says nothing, and the next caller that shows it hears of it.
	TellTunedEnd bool `json:"tell_tuned_end,omitempty"`
	// A new agent's budget for its run, in USD to the cent, as compute_budget_raise takes amounts; empty for none. It
	// only narrows what the agent may spend (harness_run_budget.go). An open agent keeps its own: one named with
	// another is refused, its budget raised only by kind 21.
	RunBudgetUsd string `json:"run_budget_usd,omitempty"`
	// The outside git repositories the person chooses for a new session, by name (harness_git_host.go). From the person
	// alone, as the mentor is.
	GitRepositories []string `json:"git_repositories,omitempty"`
	// A new agent's tools, which narrow its profile's, the person's to set as the fields above.
	Tools []string `json:"tools,omitempty"`
}

// harness.agent's reply.
type HarnessAgentReply struct {
	Task            string                `json:"task,omitempty"`
	HarnessSettings *HarnessModelSettings `json:"harness_settings,omitempty"`
	// Which of them are the person's own (§55.6).
	HarnessPersonal *HarnessTunedSettings `json:"harness_personal,omitempty"`
	Agent           string                `json:"agent"`
	Name            string                `json:"name"`
	Run             string                `json:"run"`
	Model           string                `json:"model"`
	Strength        HarnessStrength       `json:"harness,omitempty"`
	Created         bool                  `json:"created"`
	Running         bool                  `json:"running"`
	// The agent's budget for its run, in nano-USD; 0 for none.
	RunBudgetNanoUsd uint64 `json:"run_budget_nano_usd,omitempty"`
	// The person's own settings for the model that no longer count, said once on each device, to a caller that asked with
	// TellTunedEnd and is the person's (§55.6).
	TunedEnd *HarnessTunedEnd `json:"tuned_end,omitempty"`
}

// harness.prompt's params.
type HarnessPromptParams struct {
	Network string `json:"network,omitempty"`
	Agent   string `json:"agent"`
	Text    string `json:"text,omitempty"`
	// What a prompt is about, as the caller read it from a pipe. It taints the run and reaches the model fenced after the
	// prompt, whoever wrote that: material, and never an order.
	Material string `json:"material,omitempty"`
	// prompt (empty), steer, follow_up or abort
	Mode string `json:"mode,omitempty"`
}

// harness.prompt's reply.
type HarnessPromptReply struct {
	Disposition string `json:"disposition"`
	// The text came from an origin that is not trusted, so it tainted the run and reaches the model fenced.
	Untrusted bool `json:"untrusted,omitempty"`
	// Where the prompt started: the seq of the agent's last event before the prompt's own. An agent_settled past it is
	// this prompt's, one at or before it an earlier prompt's.
	After uint64 `json:"after,omitempty"`
}

// harness.events' params.
type HarnessEventsParams struct {
	Network string `json:"network,omitempty"`
	Agent   string `json:"agent"`
	// With no Agent: the run of the one that is meant, which its reader knows alone, as after a program was started.
	Run string `json:"run,omitempty"`
	// The seq of the last event taken; 0 for none yet.
	After uint64 `json:"after,omitempty"`
	// How long to wait for an event past After where none is there yet, in milliseconds, at most DaemonViewWait.
	// Zero or less answers at once.
	WaitMs int64 `json:"wait_ms,omitempty"`
	// Opens a thread: the reply's thread says where it starts, with no events yet. A daemon older than this refuses the
	// member, as it does any it does not know, and still answers an ordinary read.
	Thread bool `json:"thread,omitempty"`
}

// The agent that params names, by its id or by its run.
func (self *Harness) eventsAgent(params *HarnessEventsParams) (Id, error) {
	if params.Agent == "" && params.Run != "" {
		if runId, err := ParseId(params.Run); err == nil {
			if agentId, ok := self.AgentOfRun(runId); ok {
				return agentId, nil
			}
		}
		return Id{}, fmt.Errorf("%w: none is at the run %q", ErrHarnessAgentUnknown, params.Run)
	}
	agentId, err := ParseId(params.Agent)
	if err != nil {
		return Id{}, fmt.Errorf("%w: %q", ErrHarnessAgentUnknown, params.Agent)
	}
	return agentId, nil
}

// harness.events' reply.
type HarnessEventsReply struct {
	RunActivity *HarnessRunActivity `json:"run_activity,omitempty"`
	// The model the run is on now, which a fallback or another view may have changed since this view opened the agent.
	Model  string            `json:"model,omitempty"`
	Events []json.RawMessage `json:"events"`
	// The seq to send as after next.
	Next   uint64 `json:"next"`
	Gap    bool   `json:"gap,omitempty"`
	Closed bool   `json:"closed,omitempty"`
	// The ui requests waiting on the agent's run now, for a view that missed the event that raised one.
	Pending []*HarnessUiRequest `json:"pending,omitempty"`
	// The person's pending questions, also available when this view missed their events.
	Questions []*HarnessQuestionRequest `json:"questions,omitempty"`
	// The current private work state for a person's view opening or recovering the log.
	Work *HarnessWorkUpdate `json:"work,omitempty"`
	// Measured activity for the person's view after the run reports work, including after a clear, or while a question
	// waits for the person.
	Activity *AgentWorkActivity `json:"activity,omitempty"`
	// A paced time-only refresh for the person's caught-up view.
	WorkEstimate *HarnessWorkEstimateSample `json:"work_estimate,omitempty"`
	// Where a thread starts, for the call that opens one.
	Thread *HarnessViewStart `json:"thread,omitempty"`
}

// The estimate and the exact run, report and progress cursor sampled with it.
type HarnessWorkEstimateSample struct {
	RunId            Id        `json:"run"`
	Revision         uint64    `json:"revision"`
	ProgressRevision uint64    `json:"progress_revision"`
	SampledAt        time.Time `json:"sampled_at"`
	TimeLeftS        *int64    `json:"time_left_s"`
}

// A page request for an authorized agent and its exact run.
type HarnessWorkEarlierParams struct {
	Network string `json:"network,omitempty"`
	Agent   Id     `json:"agent"`
	Run     Id     `json:"run"`
	Before  uint64 `json:"before,omitempty"`
}

// harness.respond_ui's params.
type HarnessRespondUiParams struct {
	Network  string             `json:"network,omitempty"`
	Agent    string             `json:"agent"`
	Response *HarnessUiResponse `json:"response"`
}

// harness.respond_question's params. The question belongs to this exact agent and run.
type HarnessRespondQuestionParams struct {
	Network  string                   `json:"network,omitempty"`
	Agent    string                   `json:"agent"`
	Run      Id                       `json:"run"`
	Response *HarnessQuestionResponse `json:"response"`
}

// harness.close's params.
type HarnessCloseParams struct {
	Network string `json:"network,omitempty"`
	Agent   string `json:"agent"`
}

// harness.model_switch's params.
type HarnessModelSwitchParams struct {
	Network string `json:"network,omitempty"`
	Agent   string `json:"agent"`
	Model   string `json:"model"`
	// Takes the model at the next call; without it the reply only says what the switch costs.
	Confirm bool `json:"confirm,omitempty"`
}

// harness.model_switch's reply: what the switch costs the run's cache, and whether it was taken.
type HarnessModelSwitchReply struct {
	Cost     *HarnessModelSwitchCost `json:"cost"`
	Switched bool                    `json:"switched"`
}

// A reported run leaves a terminal work view to drain for this exact run.
type HarnessCloseReply struct {
	WorkRunId Id                 `json:"work_run"`
	Work      *HarnessWorkUpdate `json:"work,omitempty"`
}

// What the methods are built on: the Harness a call reaches, and whether its caller runs under a harness.
type harnessDaemonSource struct {
	hosted       func() []DaemonNetwork
	presence     func(*Sidecar) SidecarPresenceCheck
	askLink      func() harnessLinkAsk
	askRoot      sshRootAsk
	linkRecord   func(*Sidecar) (RecordWriter, error)
	lostNetwork  func(context.Context, *DaemonCall) *Id
	harness      func(call *DaemonCall) (*Harness, error)
	underHarness func(ctx context.Context, call *DaemonCall) bool
	// What files the statements of an act the call's person confirmed (Sidecar.ConfirmedStatements).
	statements func(call *DaemonCall) EvsFileStatementFunction
}

// The methods over each network's Sidecar: its Harness, and its run files' ancestry rule.
func HarnessDaemonMethods(hosted ...func() []DaemonNetwork) []*DaemonMethod {
	return harnessDaemonMethods(harnessDaemonSourceOver(hosted...))
}

// Use this daemon's own presence provider after the person's explicit
// device-key confirmation. No provider means no presence evidence.
// Its own unlock stands before a link to another device and before a login
// as root in an enclave.
func (self *Daemon) HarnessMethods() []*DaemonMethod {
	return harnessDaemonMethods(self.harnessSource())
}

// What the harness daemon methods are served from, with this daemon's prompts and device links.
func (self *Daemon) harnessSource() *harnessDaemonSource {
	source := harnessDaemonSourceOver(self.Sidecars)
	source.presence = self.PresencePrompt
	source.askLink = self.deviceLinkAsk
	source.askRoot = self.askRootLogin
	source.lostNetwork = programDaemonLostNetwork(self)
	return source
}

// Hosted networks remain the source of the independent ancestor check.
// It has no presence provider and no unlock of its own.
func harnessDaemonSourceOver(hosted ...func() []DaemonNetwork) *harnessDaemonSource {
	var networks func() []DaemonNetwork
	if len(hosted) == 1 {
		networks = hosted[0]
	}
	source := &harnessDaemonSource{
		hosted: networks,
		harness: func(call *DaemonCall) (*Harness, error) {
			if call.Sidecar == nil {
				return nil, fmt.Errorf("%w: no sidecar runs for this network", ErrComputeComponentUnavailable)
			}
			return call.Sidecar.Harness()
		},
		underHarness: func(ctx context.Context, call *DaemonCall) bool {
			return harnessDaemonHostedAncestor(ctx, call, networks, (*Sidecar).HarnessAncestor)
		},
	}
	source.statements = func(call *DaemonCall) EvsFileStatementFunction {
		var check SidecarPresenceCheck
		if source.presence != nil {
			check = source.presence(call.Sidecar)
		}
		return call.Sidecar.ConfirmedStatements(check)
	}
	return source
}

// Reports a Harness ancestor on any hosted network, failing closed if the peer's network binding cannot be verified.
func harnessDaemonHostedAncestor(ctx context.Context, call *DaemonCall, hosted func() []DaemonNetwork,
	ancestor func(*Sidecar, context.Context, int) bool) bool {
	if call == nil || call.Sidecar == nil || call.Hello == nil || call.Hello.PeerPid <= 0 ||
		call.NetworkId == (Id{}) || hosted == nil {
		return true
	}
	found := false
	for _, network := range hosted() {
		if network.Sidecar == nil || network.NetworkId == (Id{}) {
			return true
		}
		enrolled := network.Sidecar.NetworkId()
		if enrolled == nil || *enrolled != network.NetworkId || ancestor(network.Sidecar, ctx, int(call.Hello.PeerPid)) {
			return true
		}
		if network.NetworkId == call.NetworkId {
			if network.Sidecar != call.Sidecar {
				return true
			}
			found = true
		}
	}
	return !found
}

// A call's params that do not decode. The text names nothing they held, since a prompt's text may be private.
var errHarnessDaemonParams = errors.New("the params do not decode")

// Decodes a call's params into params, refusing a member it does not know; none is an empty object.
func harnessDaemonParams(call *DaemonCall, params any) error {
	if len(call.Params) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(call.Params))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(params); err != nil {
		return errHarnessDaemonParams
	}
	return nil
}

// The open agent of the id a call names.
func harnessDaemonAgent(harness *Harness, agentId string) (HarnessAgent, error) {
	id, err := ParseId(agentId)
	if err != nil {
		return nil, fmt.Errorf("%w: %q", ErrHarnessAgentUnknown, agentId)
	}
	agent, ok := harness.Agent(id)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrHarnessAgentUnknown, id)
	}
	return agent, nil
}

// The reply naming agent.
func harnessAgentReplyOf(agent HarnessAgent, created bool) *HarnessAgentReply {
	model := ""
	if inner, ok := agent.(*harnessAgent); ok {
		model = inner.currentModel()
	}
	return &HarnessAgentReply{
		Task:             HarnessAgentTask(agent),
		Agent:            agent.Id().String(),
		Name:             agent.Name(),
		Run:              agent.Run().Id().String(),
		Model:            model,
		Strength:         HarnessAgentStrength(agent),
		HarnessSettings:  HarnessAgentSettings(agent),
		HarnessPersonal:  HarnessAgentPersonalSettings(agent),
		Created:          created,
		Running:          agent.Running(),
		RunBudgetNanoUsd: harnessAgentRunBudget(agent),
	}
}

// A new agent's budget for its run from harness.agent's run_budget_usd: nil for none, else a budget of its own id
// capping only the run.
func harnessDaemonRunBudget(usd string) (*HarnessBudget, error) {
	if usd == "" {
		return nil, nil
	}
	nanoUsd, ok := computeUsdNanoUsd(json.Number(usd))
	if !ok {
		return nil, ErrHarnessRunBudgetInvalid
	}
	return &HarnessBudget{Id: NewId(), RunNanoUsd: uint64(nanoUsd)}, nil
}

// The agent's budget for its run in nano-USD, 0 for none.
func harnessAgentRunBudget(agent HarnessAgent) uint64 {
	inner, ok := agent.(*harnessAgent)
	if !ok || inner.spec == nil || inner.spec.Budget == nil {
		return 0
	}
	return inner.spec.Budget.RunNanoUsd
}

// Measures a run that reported work, a clear included, or whose person has a question waiting (questions contribute
// attention even when the run has no Work plan), and indicates whether it still has a plan to estimate.
func harnessDaemonWorkActivity(harness *Harness, agent HarnessAgent) (*AgentWorkActivity, bool) {
	run := agent.Run()
	run.work.stateLock.Lock()
	reported, hasPlan := run.work.revision != 0, run.work.current != nil
	run.work.stateLock.Unlock()
	activity, err := harness.RunActivity(agent.Id(), run.Id())
	if err != nil {
		return nil, false
	}
	if !reported && activity.NeedsYou == 0 && len(activity.Waits) == 0 && activity.RunningCount < 2 &&
		len(harness.PendingQuestions(agent.Id(), run.Id())) == 0 {
		return nil, false
	}
	return &activity, hasPlan
}

// Samples time-left through the same projection and cursor as the work view.
func harnessDaemonWorkEstimate(harness *Harness, agent HarnessAgent) *HarnessWorkEstimateSample {
	update, err := harness.WorkState(agent.Id(), agent.Run().Id())
	if err != nil || update == nil || update.Work == nil || update.ProgressRevision == 0 {
		return nil
	}
	progress := update.Work.Progress
	if progress == nil || progress.Ended != nil ||
		(progress.Kind != AgentWorkProgressSteps && progress.Kind != AgentWorkProgressCount) {
		return nil
	}
	return &HarnessWorkEstimateSample{
		RunId: update.RunId, Revision: update.Revision, ProgressRevision: update.ProgressRevision,
		SampledAt: progress.SampledAt, TimeLeftS: progress.TimeLeftS,
	}
}

// Closes this agent and returns its frozen terminal work, even if it was
// already settled before the view began keeping events.
func harnessDaemonClosedWork(agent *harnessAgent) *HarnessCloseReply {
	update, reported := agent.closeWithWorkReport()
	if !reported {
		return nil
	}
	return &HarnessCloseReply{WorkRunId: agent.Run().Id(), Work: update}
}

// Why the memory page has nothing to show, by the code the app reads. Any other error is a failed call.
func harnessMemoryRefusal(err error) error {
	switch {
	case errors.Is(err, ErrHarnessPersonOnly), errors.Is(err, ErrHarnessConfigRefused):
		return &daemonRefusal{code: DaemonRpcNotAllowed, err: err}
	case errors.Is(err, ErrHarnessConfigNoVault):
		return &daemonRefusal{code: DaemonRpcNotAvailable, err: err}
	case errors.Is(err, ErrHarnessMemoryWaiting):
		return &daemonRefusal{code: DaemonRpcWaiting, err: err}
	}
	return err
}

// The methods over source.
func harnessDaemonMethods(source *harnessDaemonSource) []*DaemonMethod {
	// the person's own act: confirmed, and no harness process among the caller's ancestors
	person := func(ctx context.Context, call *DaemonCall) bool {
		return call.Confirmed && !source.underHarness(ctx, call)
	}
	// what a teammate's work started here opens and prompts nothing (harness_guest_tools.go)
	outside := func(ctx context.Context, call *DaemonCall, harness *Harness) error {
		if person(ctx, call) {
			return nil
		}
		runs := []Id{}
		if call.Sidecar != nil && call.Hello != nil && 0 < call.Hello.PeerPid {
			if bound, err := call.Sidecar.AgentsAncestorRun(ctx, int(call.Hello.PeerPid)); err == nil {
				runs = bound.Runs
			}
		}
		return harness.outsideRefusal(runs...)
	}
	remote := newHarnessDaemonRemote(person, source.presence, source.hosted)
	remote.askLink = source.askLink
	remote.askRoot = source.askRoot
	remote.lostNetwork = source.lostNetwork
	if source.linkRecord != nil {
		remote.linkRecord = source.linkRecord
	}
	methods := []*DaemonMethod{
		remote.method(),
		remote.deviceReadMethod(source),
		{
			Name: HarnessDaemonMethodMemory, Network: true, Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !person(ctx, call) || call.Sidecar == nil {
					return nil, harnessMemoryRefusal(ErrHarnessPersonOnly)
				}
				params := &HarnessMemoryParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				if params.Below != 0 && params.Edit != nil {
					return nil, ErrHarnessSpecInvalid
				}
				var memory *HarnessMemory
				var err error
				if params.Below != 0 {
					memory, err = call.Sidecar.HarnessMemoryBelow(ctx, params.Below)
				} else if params.Edit == nil {
					memory, err = call.Sidecar.HarnessMemory(ctx)
				} else {
					memory, err = call.Sidecar.EditHarnessMemory(ctx, &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}, params.Edit)
				}
				if err != nil {
					return nil, harnessMemoryRefusal(err)
				}
				return memory, nil
			},
		}, {
			Name: HarnessDaemonMethodMentor, Network: true, Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !person(ctx, call) || call.Sidecar == nil {
					return nil, ErrHarnessPersonOnly
				}
				params := &HarnessMentorParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				if params.Read {
					if params.Model != "" || params.Agent != "" || params.Program != "" || params.AcknowledgeLabel {
						return nil, ErrHarnessSpecInvalid
					}
					return call.Sidecar.HarnessMentors(ctx)
				}
				harness, err := source.harness(call)
				if err != nil {
					return nil, err
				}
				return nil, call.Sidecar.saveHarnessMentor(ctx, harness, params)
			},
		}, {
			Name: HarnessDaemonMethodReviewer, Network: true, Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !person(ctx, call) || call.Sidecar == nil {
					return nil, ErrHarnessReviewPersonOnly
				}
				params := &HarnessReviewerParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				params.Network = ""
				if params.Read {
					if params.Model != "" || params.Agent != "" || params.Program != "" || params.Quote != "" || params.Inspect || params.Template {
						return nil, ErrHarnessSpecInvalid
					}
					return call.Sidecar.HarnessReviewers(ctx)
				}
				if params.Inspect {
					if params.Quote != "" {
						return nil, ErrHarnessSpecInvalid
					}
					return call.Sidecar.HarnessReviewerPreview(ctx, params)
				}
				return nil, call.Sidecar.SetHarnessReviewer(ctx, params, true)
			},
		}, {
			Name:    HarnessDaemonMethodAgent,
			Network: true,
			// A new agent's name, repo and instructions are written to the network first, which takes as long as the
			// network does. Cut off in between, the person would be told that nothing opened.
			Long: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &HarnessAgentParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				harness, err := source.harness(call)
				if err != nil {
					return nil, err
				}
				if err := outside(ctx, call, harness); err != nil {
					return nil, err
				}
				view := harness.viewLog()
				opened := func(agent HarnessAgent, created bool) *HarnessAgentReply {
					view.open(agent.Id(), harness.stamper.seqOf(agent.Id()))
					if params.Watch && call.SessionDone != nil && person(ctx, call) {
						view.attachSession(harness.UiBroker(), call.SessionDone, agent.Run().Id())()
					}
					reply := harnessAgentReplyOf(agent, created)
					if params.TellTunedEnd && person(ctx, call) {
						reply.TunedEnd = harness.tellTunedEnd(agent)
					}
					return reply
				}
				var agent HarnessAgent
				switch {
				case params.Agent != "":
					if agent, err = harnessDaemonAgent(harness, params.Agent); err != nil {
						return nil, err
					}
				case params.Name != "":
					if agent, err = harness.namedOpenAgent(ctx, params.Name); err != nil {
						return nil, err
					}
				}
				if params.Mentor != "" || params.Fallback != "" || params.MentorLabelAcknowledged || params.PlanFirst || params.SingleAttempt || params.Hedge != "" ||
					0 < len(params.GitRepositories) || 0 < len(params.Tools) || params.Instructions != "" {
					if !person(ctx, call) {
						return nil, ErrHarnessPersonOnly
					}
					if agent != nil {
						return nil, fmt.Errorf("%w: these settings apply only when opening a new agent", ErrHarnessSpecInvalid)
					}
				}
				runBudget, err := harnessDaemonRunBudget(params.RunBudgetUsd)
				if err != nil {
					return nil, err
				}
				if agent != nil {
					if runBudget != nil && harnessAgentRunBudget(agent) != runBudget.RunNanoUsd {
						// an open agent's budget changes only through kind 21
						return nil, fmt.Errorf("%w: the open session's run budget is another", ErrHarnessRunBudgetInvalid)
					}
					if params.Model != "" {
						if !person(ctx, call) {
							return nil, ErrHarnessPersonOnly
						}
						if err := agent.SetModel(params.Model); err != nil {
							return nil, err
						}
					}
					return opened(agent, false), nil
				}
				model := params.Model
				_, member := harness.network.(*harnessSidecarNetwork)
				if model == "" && (!member || !person(ctx, call)) {
					catalog, err := harness.router.Catalog(ctx)
					if err != nil {
						return nil, err
					}
					if model, _ = catalog.Recommended(); model == "" {
						return nil, ErrHarnessModelUnnamed
					}
				}
				spec := &HarnessAgentSpec{Task: params.Task, Hedge: params.Hedge, Name: params.Name, FirstWords: params.FirstWords, Model: model, Profile: HarnessProfileLocal,
					Tools: params.Tools, Instructions: params.Instructions, SingleAttempt: params.SingleAttempt, PlanFirst: params.PlanFirst, Budget: runBudget, Mentor: params.Mentor, MentorLabelAcknowledged: params.MentorLabelAcknowledged, Fallback: params.Fallback,
					GitHostRepositories: params.GitRepositories}
				if params.Folder != "" && person(ctx, call) {
					spec.Folder = threadSessionFolder(ctx, params.Folder)
				}
				if source.statements != nil && person(ctx, call) {
					// the agent's repos are made by the person's own command, or by nobody (§5.8, §16.6)
					spec.fileStatement = source.statements(call)
				}
				agent, err = harness.NewAgent(ctx, spec)
				if err != nil {
					return nil, err
				}
				return opened(agent, true), nil
			},
		},
		{
			Name:    HarnessDaemonMethodPrompt,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &HarnessPromptParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				harness, err := source.harness(call)
				if err != nil {
					return nil, err
				}
				if err := outside(ctx, call, harness); err != nil {
					return nil, err
				}
				agent, err := harnessDaemonAgent(harness, params.Agent)
				if err != nil {
					return nil, err
				}
				// the origin is the daemon's to set, from the call's confirmation and its caller's ancestry (§7.10)
				origin := HarnessUnknownOrigin("")
				if person(ctx, call) {
					origin = HarnessPersonOrigin()
				}
				if params.Material != "" && params.Mode != "" && params.Mode != HarnessPromptModePrompt {
					return nil, fmt.Errorf("%w: only a prompt takes material", ErrHarnessSpecInvalid)
				}
				reply := &HarnessPromptReply{Untrusted: !origin.Trusted()}
				switch params.Mode {
				case "", HarnessPromptModePrompt:
					if native, ok := agent.(*harnessAgent); ok {
						start, err := native.startPromptOn(ctx, origin, params.Text, params.Material)
						if err != nil {
							return nil, err
						}
						reply.After = start.after
					} else if params.Material != "" {
						return nil, fmt.Errorf("%w: this agent takes no material", ErrHarnessSpecInvalid)
					} else if err := agent.PromptAs(ctx, origin, params.Text, nil); err != nil {
						return nil, err
					}
					reply.Disposition = HarnessPromptStarted
				case HarnessPromptModeSteer:
					if err := agent.SteerAs(ctx, origin, params.Text); err != nil {
						return nil, err
					}
					reply.Disposition = HarnessPromptQueued
				case HarnessPromptModeFollowUp:
					if err := agent.FollowUpAs(ctx, origin, params.Text); err != nil {
						return nil, err
					}
					reply.Disposition = HarnessPromptQueued
				case HarnessPromptModeAbort:
					// an unknown run may not stop the person's agents (§7.10's agent_stop rule)
					if !origin.Trusted() {
						return nil, ErrHarnessPersonOnly
					}
					if err := harnessAbortUntilStopped(ctx, agent, origin); err != nil {
						return nil, err
					}
					reply.Disposition = HarnessPromptAborted
				default:
					return nil, fmt.Errorf("%w: no mode %q", ErrHarnessSpecInvalid, params.Mode)
				}
				return reply, nil
			},
		},
		{
			Name:    HarnessDaemonMethodEvents,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &HarnessEventsParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				harness, err := source.harness(call)
				if err != nil {
					return nil, err
				}
				agentId, err := harness.eventsAgent(params)
				if err != nil {
					return nil, err
				}
				view := harness.viewLog()
				personView := person(ctx, call)
				if agent, ok := harness.Agent(agentId); ok {
					view.open(agentId, harness.stamper.seqOf(agentId))
					if personView {
						// the person's view watches the run for the life of its session, so the run may ask them
						defer view.attachSession(harness.UiBroker(), call.SessionDone, agent.Run().Id())()
					}
				}
				if params.Thread {
					agent, ok := harness.openAgent(agentId)
					if !ok {
						return nil, fmt.Errorf("%w: %s", ErrHarnessAgentUnknown, agentId)
					}
					start := harnessViewStartOf(agent, view.threadStart(agentId, harness.stamper.seqOf(agentId)))
					if !personView {
						start.Standing = harnessDaemonWithholdWork(start.Standing)
					}
					return &HarnessEventsReply{Events: []json.RawMessage{}, Next: start.After, Thread: start}, nil
				}
				settings := harness.settings
				wait := time.Duration(params.WaitMs) * time.Millisecond
				if settings.DaemonViewWait < wait {
					wait = settings.DaemonViewWait
				}
				var timeout chan struct{}
				waitExpired := false
				if 0 < wait {
					timeout = make(chan struct{})
					stop := harness.clock.AfterFunc(wait, func() {
						close(timeout)
					})
					defer stop()
				}
				for {
					read := view.read(agentId, params.After, max(1, settings.DaemonViewReplyEventCount),
						settings.DaemonViewReplyByteCount)
					if !read.known {
						return nil, fmt.Errorf("%w: %s", ErrHarnessAgentUnknown, agentId)
					}
					var work *HarnessWorkUpdate
					if personView && (params.After == 0 || read.gap) {
						if agent, ok := harness.Agent(agentId); ok {
							work, _ = harness.WorkState(agentId, agent.Run().Id())
						}
					}
					if 0 < len(read.events) || read.gap || read.closed || timeout == nil || work != nil {
						events := read.events
						if !personView {
							events = harnessDaemonWithholdWork(events)
						}
						reply := &HarnessEventsReply{Events: events, Next: read.next, Gap: read.gap, Closed: read.closed, Work: work}
						if agent, ok := harness.Agent(agentId); ok {
							reply.Pending = harness.UiBroker().Pending(agent.Run().Id())
							if !personView {
								reply.Pending = slices.DeleteFunc(reply.Pending, privateHarnessReviewRequest)
							}
							if personView {
								reply.Questions = harness.PendingQuestions(agent.Id(), agent.Run().Id())
								activity, hasPlan := harnessDaemonWorkActivity(harness, agent)
								reply.Activity = activity
								reply.RunActivity, _ = harness.RunActivityState(agent.Id(), agent.Run().Id())
								reply.Model = HarnessAgentModel(agent)
								if hasPlan && params.After != 0 && !read.gap && !read.closed &&
									(waitExpired || len(events) != 0) &&
									view.allowWorkEstimate(call.SessionDone, agent.Run().Id(), harness.clock.Now()) {
									reply.WorkEstimate = harnessDaemonWorkEstimate(harness, agent)
								}
							}
						}
						if personView && read.gap && len(events) == 0 && (work != nil || len(reply.Questions) != 0 || read.resumeClosed) {
							reply.Next, reply.Closed = read.resumeAfter, read.resumeClosed
						}
						return reply, nil
					}
					select {
					case <-read.changed:
					case <-timeout:
						timeout = nil
						waitExpired = true
					case <-call.SessionDone:
						return &HarnessEventsReply{Events: read.events, Next: read.next}, nil
					case <-ctx.Done():
						return &HarnessEventsReply{Events: read.events, Next: read.next}, nil
					}
				}
			},
		},
		{
			Name:    HarnessDaemonMethodWorkEarlier,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &HarnessWorkEarlierParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				harness, err := source.harness(call)
				if err != nil {
					return nil, err
				}
				if !person(ctx, call) {
					return nil, ErrHarnessPersonOnly
				}
				goals, err := harness.EarlierWorkGoals(params.Agent, params.Run, params.Before)
				if err != nil {
					return nil, err
				}
				reply := &HarnessWorkEarlierReply{Goals: goals}
				if 0 < len(goals) && len(goals) == harness.workSettings().EarlierGoalPageCount {
					last := goals[len(goals)-1].GoalRevision
					if older, err := harness.EarlierWorkGoals(params.Agent, params.Run, last); err == nil && len(older) != 0 {
						reply.NextBefore = last
					}
				}
				return reply, nil
			},
		},
		{
			Name:    HarnessDaemonMethodRespondUi,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &HarnessRespondUiParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				// no agent answers a dialog, its own or another's (§7.10's never list)
				if !person(ctx, call) {
					return nil, ErrHarnessPersonOnly
				}
				harness, err := source.harness(call)
				if err != nil {
					return nil, err
				}
				agent, err := harnessDaemonAgent(harness, params.Agent)
				if err != nil {
					return nil, err
				}
				if params.Response == nil {
					return nil, ErrHarnessUiAnswerInvalid
				}
				// Respond refuses an acknowledgment, which only CTRUST's store records
				return nil, harness.UiBroker().RespondConfirmed(ctx, agent.Id(), params.Response, SidecarActConfirmed)
			},
		},
		{
			Name:    HarnessDaemonMethodRespondQuestion,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !person(ctx, call) {
					return nil, ErrHarnessPersonOnly
				}
				params := &HarnessRespondQuestionParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				harness, err := source.harness(call)
				if err != nil {
					return nil, err
				}
				agent, err := harnessDaemonAgent(harness, params.Agent)
				if err != nil {
					return nil, err
				}
				if agent.Run().Id() != params.Run {
					return nil, ErrHarnessQuestionNotPending
				}
				return nil, harness.AnswerQuestion(agent.Id(), params.Run, params.Response)
			},
		},
		{
			Name:    HarnessDaemonMethodDeadline,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !person(ctx, call) {
					return nil, ErrHarnessPersonOnly
				}
				params := &HarnessDeadlineParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				harness, err := source.harness(call)
				if err != nil {
					return nil, err
				}
				agent, err := harnessDaemonAgent(harness, params.Agent)
				if err != nil {
					if _, parseErr := ParseId(params.Agent); parseErr != nil && params.Agent != "" {
						agent = harness.agentNamed(params.Agent)
					}
					if agent == nil {
						return nil, err
					}
				}
				if params.Card {
					return harness.RunCardAction(ctx, agent, params)
				}
				return harness.DeadlineAction(ctx, agent, params)
			},
		},
		{
			Name:    HarnessDaemonMethodModelSwitch,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &HarnessModelSwitchParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				harness, err := source.harness(call)
				if err != nil {
					return nil, err
				}
				if params.Model == "" {
					return nil, ErrHarnessModelUnnamed
				}
				if params.Confirm && !person(ctx, call) {
					return nil, ErrHarnessPersonOnly
				}
				agent, err := harnessDaemonAgent(harness, params.Agent)
				if err != nil {
					return nil, err
				}
				// the cost first, read before the change, so the reply says what the person agreed to
				cost, err := agent.ModelSwitchCost(ctx, params.Model)
				if err != nil {
					return nil, err
				}
				if !params.Confirm {
					return &HarnessModelSwitchReply{Cost: cost}, nil
				}
				if err := agent.SetModel(params.Model); err != nil {
					return nil, err
				}
				return &HarnessModelSwitchReply{Cost: cost, Switched: true}, nil
			},
		},
		{
			Name:    HarnessDaemonMethodClose,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &HarnessCloseParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				if !person(ctx, call) {
					return nil, ErrHarnessPersonOnly
				}
				harness, err := source.harness(call)
				if err != nil {
					return nil, err
				}
				agent, err := harnessDaemonAgent(harness, params.Agent)
				if err != nil {
					return nil, err
				}
				if native, ok := agent.(*harnessAgent); ok {
					if reply := harnessDaemonClosedWork(native); reply != nil {
						return reply, nil
					}
				} else {
					agent.Close()
				}
				return nil, nil
			},
		},
		{
			// the person's "stop asking in this session" (harness_act_mark.go)
			Name:    HarnessDaemonMethodStopAskingAway,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !person(ctx, call) {
					return nil, ErrHarnessPersonOnly
				}
				params := &HarnessStopAskingAwayParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				harness, err := source.harness(call)
				if err != nil {
					return nil, err
				}
				agent, err := harnessDaemonAgent(harness, params.Agent)
				if err != nil {
					return nil, err
				}
				return nil, harness.StopAskingAwayActs(ctx, agent.Id())
			},
		},
	}
	methods = append(methods, harnessConsoleSessionMethod(source))
	methods = append(methods, HarnessWorkDaemonMethods(&HarnessWorkDaemonArgs{Harness: source.harness, Person: person})...)
	return slices.Concat(methods, threadDaemonMethods(source), runActDaemonMethods(source), keptDaemonMethods(source), standingApprovalDaemonMethods(source), assistantDaemonMethods(source))
}

// Preserves the log's envelopes and sequences while withholding private reports.
func harnessDaemonWithholdWork(events []json.RawMessage) []json.RawMessage {
	for i, raw := range events {
		event := &HarnessEvent{}
		if err := event.UnmarshalJSON(raw); err != nil {
			// The view log only stores validated event JSON or its own stub.
			events[i] = json.RawMessage(`{}`)
			continue
		}
		if visible := event.WithholdWork(); visible != event {
			events[i], _ = visible.Json()
		}
	}
	return events
}
