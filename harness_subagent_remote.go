//go:build !ios_extension && !sidecar_http && !js

// Sidecar's Harness on another of the person's devices as a connected harness's subagent (DESIGN-MCP.md §51.11's
// harness_run with on; D-AG-24, R-AG-18): the session here hands a task to the Harness of a device of theirs, or of their
// own agents' enclave. Harness.StartRemoteSubagent starts it over the one path that starts an agent elsewhere
// (harness_remote_child.go), with all of its checks, and answers a HarnessRemoteSubagent to wait on, steer and stop.
//
//	stands for   the run is another device's, and that path needs a run here that asks: an agent of this Harness stands
//	             for the subagent (harnessAgent.carries). It is tainted from its start, holds the task and the link to the
//	             child in its record, says "working" while the child does, makes no model call, takes no text, and is over
//	             with the child. A person's stop of it, or of the run that asked, ends the child
//	name         that agent is named after the one that asked, <agent>-subagent, and has the name, its card and its status
//	             to itself: both devices hold the child to a status that names its run, so one beside another, or within
//	             a minute of it, takes the next suffix (takeName). A name is used again once it is free
//	rights       the network's rules must let this device start agents on that one (AclState.AllowsDeviceHarnessAttach),
//	             asked here before anything else and there again, on every message
//	approval     one kind 24 for the start and one for each steer, bound to the run and agent of the session that asks,
//	             naming the device, the model, the limit and the whole task or text. The launch is the approval's one use:
//	             nothing but the question whether the device answers leaves before it, and the same task asks again
//	budget       the run gets a limit (HarnessSettings.SubagentRemoteBudgetPercent of the asking agent's smallest budget,
//	             or what that has left), which the other device's ledger enforces. This device's ledger holds it for as
//	             long as the child runs and then keeps what the child spent, so one agent's subagents elsewhere can't
//	             pass its budget together
//	taint        the child starts tainted; its answer taints the agent that stands for it, and the session that reads it
//	depth        the asker's and one more, held to SubagentDepthMax here and there
//
// The link is the child's life: lost, stopped or out of time, the child ends on its device.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What a subagent on another device starts from. Asker's Depth is the subagent's own.
type HarnessRemoteSubagentStart struct {
	Asker *RunAsker
	// The device's name or id, "device:<id>", or "enclave:<name>" for the person's own agents' enclave.
	On    string
	Model string
	Task  string
	// Asks for the approval, bound to the asking session's run and agent.
	Authorize HarnessRemoteSubagentAuthorize
}

// The gate as the asking session's call reaches it.
type HarnessRemoteSubagentAuthorize func(ctx context.Context, request *HarnessAuthorizeRequest) (*SidecarOutcome, error)

// Why a subagent on another device ended, beside a run's own reasons (HarnessStopEnded and the others): the link to
// the device was lost, and its time was over.
const (
	HarnessStopLinkLost  = "link_lost"
	HarnessStopOutOfTime = "out_of_time"
)

// The tool a steer's approval names, and record.proto's mode of one.
const (
	harnessRemoteSteerTool        = "harness_run_steer"
	harnessRemoteSteerMode uint32 = 2
)

// No target has this name, so a list read with it asks no other device anything: nothing here is a run's or a person's
// question yet.
const harnessNoTarget = "none"

// A connected harness's subagent on another device, as the session that asked drives it.
type HarnessRemoteSubagent struct {
	harness *Harness
	asker   *RunAsker
	origin  *HarnessOrigin
	target  RemoteHarnessTarget
	// an enclave's reach as the approval names it, nil for a device
	reach  *harnessCrossingView
	budget *harnessRemoteSubagentBudget
	// what a wait reads
	watch *harnessRemoteWatch
	// closed once the run is over and its budget settled
	finished chan struct{}

	stateLock sync.Mutex
	agent     *harnessAgent
	message   *HarnessPiMessage
	child     *HarnessRemoteChild
	waiting   []*harnessRemoteSay
	sending   []*harnessRemoteSay
	over      bool
	// what the other device said last, with what the calls open then held, and the most a call may have cost since
	spentNanoUsd uint64
	callNanoUsd  uint64
	stop         string
}

// A steer on its way, and where its sender hears of it.
type harnessRemoteSay struct {
	harnessAskedSay
	done chan error
}

// See harnessCarried.
func (self *HarnessRemoteSubagent) askerRun() Id {
	if self.asker.RunId == nil {
		return Id{}
	}
	return *self.asker.RunId
}

// What the name of an agent that stands for a subagent elsewhere ends on, and what the child's there adds to it.
const (
	harnessCarriedNameTail      = "-subagent"
	harnessCarriedChildNameTail = "-remote"
)

// The first name to try for the agent that stands for a subagent of asker's: the asking agent's, cut so that a suffix
// still fits into what the child's name on the other device keeps of it.
func (self *Harness) carriedName(asker *RunAsker) string {
	settings := self.skillSettings
	name, err := ParseAgentName(asker.Agent, settings)
	if err != nil {
		name = DeriveAgentName(asker.Agent, settings)
	}
	room := settings.NameMaxByteCount - len(harnessCarriedChildNameTail) - len(harnessCarriedNameTail) - len("-"+strconv.Itoa(settings.NameSuffixMax))
	return strings.TrimRight(string(name[:min(len(name), max(room, 1))]), "-") + harnessCarriedNameTail
}

// See harnessCarried: a name that no open agent here and no other subagent has, and under which a status is written at
// once, since the start waits for it within its caller's time. It is this subagent's until it is over, or until it takes
// the next, which it does where another device's agent has the card.
func (self *HarnessRemoteSubagent) takeName(name AgentName) bool {
	if skill, ok := self.harness.skill.(*AgentsHarnessSkill); ok && skill.statusWriter != nil {
		if writer, _ := skill.statusWriter(); writer != nil && !writer.writesAtOnce(name) {
			return false
		}
	}
	return self.harness.holdName(name, self)
}

// The subagent elsewhere that agent stands for, nil for an agent that works here.
func harnessCarriedBy(agent *harnessAgent) *HarnessRemoteSubagent {
	if agent == nil {
		return nil
	}
	carried, _ := agent.carries.(*HarnessRemoteSubagent)
	return carried
}

// Starts a subagent of a connected harness on another device, as the file header says. *ApprovalPendingError while the
// person decides, after which the caller asks for the same again; *HarnessRemoteSubagentError for anything that keeps
// it from starting.
func (self *Harness) StartRemoteSubagent(ctx context.Context, start *HarnessRemoteSubagentStart) (*HarnessRemoteSubagent, error) {
	if start == nil || start.Asker == nil || start.On == "" || start.Model == "" || start.Task == "" || start.Authorize == nil {
		return nil, ErrHarnessSubagentInvalid
	}
	// an agent's words aren't ours there either
	task := harnessQuoteOwnLines(start.Task)
	asker := start.Asker.clone()
	runs := []Id{}
	if asker.RunId != nil {
		runs = append(runs, *asker.RunId)
	}
	if err := self.outsideRefusal(runs...); err != nil {
		return nil, err
	}
	if asker.Depth < 1 || self.SubagentDepthMax() < asker.Depth {
		return nil, &HarnessRemoteSubagentError{Code: HarnessRemoteSubagentDepth}
	}
	target, answers, err := self.remoteSubagentTarget(ctx, start.On)
	if err != nil {
		return nil, err
	}
	if err := self.SubagentModelCheck(ctx, asker, start.Model); err != nil {
		return nil, harnessRemoteSubagentFailure(err)
	}
	budget, err := self.remoteSubagentBudget(ctx, asker, start.Model)
	if err != nil {
		return nil, err
	}
	fields := &protocol.SendFields{Text: task, Model: start.Model,
		Budget: &protocol.BudgetFields{Period: approvalComputeBudgetPeriodRun, Amount: budget.capNanoUsd}}
	if asker.AgentId != nil {
		fields.Budget.AgentId = asker.AgentId.Bytes()
	}
	action, reach, err := self.remoteSubagentAction(ctx, target, HarnessToolAgentLaunch, fields)
	if err != nil {
		return nil, err
	}
	// the person isn't asked about a device that can't be reached now
	if answers != nil {
		if err := answers(ctx); err != nil {
			return nil, harnessRemoteSubagentFailure(err)
		}
	}
	subagent := &HarnessRemoteSubagent{harness: self, asker: asker, origin: HarnessUnknownOrigin(harnessSubagentSender(asker)),
		target: target, reach: reach, budget: budget, finished: make(chan struct{}),
		watch: newHarnessRemoteWatch(self.clock, 0)}
	use := &harnessRemoteSubagentUse{action: action,
		run: func(ctx context.Context) error { return subagent.start(ctx, start.Model, task) },
		// the call that asked went away while its use was taken: nobody would ever wait on the run
		undo: func() { subagent.Stop(context.WithoutCancel(ctx)) }}
	if err := use.authorize(ctx, start.Authorize); err != nil {
		return nil, err
	}
	return subagent, nil
}

// The person's own device or agents' enclave that on names, held to the network's rules, and how to ask whether it
// answers, nil where only the launch can tell.
func (self *Harness) remoteSubagentTarget(ctx context.Context, on string) (RemoteHarnessTarget, func(context.Context) error, error) {
	refuse := func(code string, reason string) (RemoteHarnessTarget, func(context.Context) error, error) {
		return RemoteHarnessTarget{}, nil, &HarnessRemoteSubagentError{Code: code, Reason: reason}
	}
	network, ok := self.network.(*harnessSidecarNetwork)
	if !ok || network == nil || network.sidecar == nil {
		return refuse(HarnessRemoteSubagentUnavailable, "")
	}
	// a daemon has no member replica: it reads the person's devices over its own follower, as it lists them for its person
	list, targets, host, err := network.sidecar.remoteHarnessTargetsFor(ctx, network.sidecar.captureDaemonMemberTeamScope, harnessNoTarget, Id{})
	if err != nil || host == nil || host.launch == nil {
		self.logRemoteSubagent("the person's other devices", err)
		return refuse(HarnessRemoteSubagentUnavailable, "")
	}
	name, code := harnessRemoteSubagentNamed(list.Harnesses, on)
	if code != "" {
		looked := "devices"
		if strings.HasPrefix(strings.TrimSpace(on), "enclave:") {
			looked = "enclaves"
		}
		if identity := network.sidecar.currentIdentity(); identity != nil && strings.TrimPrefix(strings.TrimSpace(on), "device:") == identity.SidecarId.String() {
			code = HarnessRemoteSubagentHere
		} else if code == HarnessRemoteSubagentUnknown && slices.Contains(list.NotBuilt, looked) {
			// ur daemon has no list of the devices to look for the name in, and the enclaves could not be read now
			code = HarnessRemoteSubagentUnavailable
		}
		return refuse(code, "")
	}
	target := targets[name]
	if target.EnclaveId != (Id{}) {
		if target.writer == (Id{}) {
			// no machine of it runs
			return refuse(HarnessRemoteSubagentOffline, "")
		}
		return target, nil, nil
	}
	state, err := network.sidecar.verifiedConfigState()
	if err != nil {
		return refuse(HarnessRemoteSubagentUnavailable, "")
	}
	acl, err := state.Acl()
	if err != nil {
		return refuse(HarnessRemoteSubagentUnavailable, "")
	}
	now := time.UnixMilli(max(state.TimeMs(), clockOrReal(self.clock).Now().UnixMilli()))
	caller, device := AclSidecarSubject(target.CallerId), AclSidecarSubject(target.DeviceId)
	if !acl.AllowsDeviceHarnessAttach(caller, device, "agent", now) {
		return refuse(HarnessRemoteSubagentDenied, acl.deviceHarnessTargetDeniedBy(caller, device, now))
	}
	if host.answers == nil {
		return target, nil, nil
	}
	return target, func(ctx context.Context) error { return host.answers(ctx, target) }, nil
}

// The one target that on names: an id as the list has it, a device's id alone, or a device's name whatever its case.
// The code of why there is none otherwise.
func harnessRemoteSubagentNamed(rows []*RemoteHarnessListEntry, on string) (string, string) {
	on = strings.TrimSpace(on)
	for _, row := range rows {
		if row.Id == on || row.Kind == "device" && row.Id == "device:"+on {
			return row.Id, ""
		}
	}
	name := ""
	for _, row := range rows {
		if row.Kind != "device" || on == "" || !strings.EqualFold(strings.TrimSpace(row.Name), on) {
			continue
		}
		if name != "" {
			return "", HarnessRemoteSubagentNamed
		}
		name = row.Id
	}
	if name == "" {
		return "", HarnessRemoteSubagentUnknown
	}
	return name, ""
}

// The kind 24 of a send to a subagent on target: the same bytes for as long as what is sent and where stay the same,
// so that an approval given meanwhile is found. An enclave's names its reach too, which its launch is held to.
func (self *Harness) remoteSubagentAction(ctx context.Context, target RemoteHarnessTarget, tool string, fields *protocol.SendFields) (*StoredCanonicalAction, *harnessCrossingView, error) {
	action := &protocol.CanonicalAction{Kind: uint32(SidecarActionTaintedSend), Version: canonicalActionVersionCompute, Tool: tool,
		Subject: target.writer.Bytes(), Send: fields, TaintReasons: []string{string(RunTaintMcpSubagent)}}
	var reach *harnessCrossingView
	if target.EnclaveId != (Id{}) {
		network, ok := self.network.(*harnessSidecarNetwork)
		if !ok || network == nil || network.sidecar == nil {
			return nil, nil, &HarnessRemoteSubagentError{Code: HarnessRemoteSubagentUnavailable}
		}
		view, err := network.sidecar.childReach(ctx, target)
		if err != nil {
			self.logRemoteSubagent("the enclave's reach", err)
			return nil, nil, &HarnessRemoteSubagentError{Code: HarnessRemoteSubagentRefused}
		}
		mode, ok := enclaveEgressBridgeMode(view.mode)
		egress := uint32(mode)
		if view.mode == EnclaveEgressDirect {
			egress = approvalComputeEgressModeDirect
		} else if !ok {
			return nil, nil, &HarnessRemoteSubagentError{Code: HarnessRemoteSubagentRefused}
		}
		reach, action.Enclave, action.EgressMode = view, view.enclave, egress
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(fields)
	if err != nil {
		return nil, nil, err
	}
	digest := sha256.Sum256(encoded)
	action.BodySha256 = digest[:]
	facts := &SafetyAutoFacts{Text: fields.GetText()}
	if budget := fields.GetBudget(); budget != nil {
		facts.LaunchBudget = &SafetyAutoBudget{Period: budget.GetPeriod(), AmountNanoUsd: budget.GetAmount()}
	}
	action.Auto = SafetyAutoFields(SidecarActionTaintedSend, facts, nil)
	stored, err := NewCanonicalAction(action)
	return stored, reach, err
}

// Whether view is the reach that the session's approval named: the enclave, its settings and the rules as they were.
func (self *HarnessRemoteSubagent) approvedReach(view *harnessCrossingView) bool {
	approved := self.reach
	return approved != nil && view.valid() && view.guest == approved.guest && view.sponsor == approved.sponsor &&
		view.read.Version == approved.read.Version && view.read.WriterSidecarId == approved.read.WriterSidecarId &&
		view.mode == approved.mode && view.dials == approved.dials && proto.Equal(view.pin, approved.pin) && proto.Equal(view.enclave, approved.enclave)
}

// One approval's one use: what it lets go happens inside it, once, and what is asked for again asks the person again.
type harnessRemoteSubagentUse struct {
	action *StoredCanonicalAction
	run    func(ctx context.Context) error
	// takes back what run did, where the call that asked is gone; nil where nothing need be
	undo func()

	stateLock sync.Mutex
	taken     bool
	ran       bool
	gone      bool
	failure   error
}

var _ SidecarEffectStanding = (*harnessRemoteSubagentUse)(nil)

// See SidecarEffect. An effect that failed had not happened: the child waits for the first subscribe before it reads its
// task, and its link was closed before one.
func (self *harnessRemoteSubagentUse) Run(ctx context.Context, key []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || len(key) != sha256.Size || spend.ApprovalId == (Id{}) || !bytes.Equal(spend.Action, self.action.Bytes) || ctx.Err() != nil {
		return nil, ErrSidecarEffectNotDone
	}
	self.stateLock.Lock()
	taken := self.taken
	self.taken = true
	self.stateLock.Unlock()
	if taken {
		return nil, ErrSidecarEffectNotDone
	}
	err := self.run(ctx)
	self.stateLock.Lock()
	self.ran, self.failure = err == nil, err
	gone := self.gone
	self.stateLock.Unlock()
	if err != nil {
		var uncertain *harnessRemoteSayUnheard
		if errors.As(err, &uncertain) {
			return nil, err
		}
		return nil, errors.Join(ErrSidecarEffectNotDone, err)
	}
	if gone && self.undo != nil {
		self.undo()
	}
	return spend.ApprovalId.Bytes(), nil
}

// See SidecarEffectStanding: a use that is over answers for nothing but itself.
func (self *harnessRemoteSubagentUse) Stands(ctx context.Context, effectKey []byte, effectRef []byte) (bool, error) {
	return false, nil
}

// Asks for the approval and has its use run, answering once that is over: nil where it did what it was for.
func (self *harnessRemoteSubagentUse) authorize(ctx context.Context, authorize HarnessRemoteSubagentAuthorize) error {
	outcome, err := authorize(ctx, &HarnessAuthorizeRequest{Kind: SidecarActionTaintedSend, Action: self.action,
		PolicyRisk: SidecarRiskNormal, AgentAskedRisk: SidecarRiskNormal, Uses: 1, Effect: self})
	self.stateLock.Lock()
	ran, failure := self.ran, self.failure
	self.gone = err != nil
	self.stateLock.Unlock()
	if err != nil {
		if ran && self.undo != nil {
			self.undo()
		}
		var pending *ApprovalPendingError
		if errors.As(err, &pending) || ctx.Err() != nil {
			return err
		}
		if reason := SidecarRefusalIdOf(err); reason != "" {
			return &HarnessRemoteSubagentError{Code: HarnessRemoteSubagentUnapproved, Reason: reason}
		}
		return err
	}
	if failure != nil {
		return failure
	}
	if !ran || outcome == nil || outcome.State != ApprovalOutcomeDone {
		return &HarnessRemoteSubagentError{Code: HarnessRemoteSubagentRepeated}
	}
	return nil
}

// What keeps the launch from standing, in the words a session is told.
func harnessRemoteSubagentFailure(err error) error {
	var known *HarnessRemoteSubagentError
	if errors.As(err, &known) {
		return known
	}
	code := HarnessRemoteSubagentOffline
	var launch *HarnessLaunchError
	switch {
	case errors.As(err, &launch) && launch.Code == HarnessLaunchDisclosureRequired:
		code = HarnessRemoteSubagentDisclosure
	case errors.As(err, &launch) && launch.Code == HarnessLaunchBudgetLimit:
		code = HarnessRemoteSubagentBudget
	case errors.As(err, &launch):
		code = HarnessRemoteSubagentModel
	case errors.Is(err, ErrHarnessRpcRefused), errors.Is(err, ErrHarnessAttachOriginRefused), errors.Is(err, ErrSshDeviceKeyRefused),
		errors.Is(err, ErrMemberTeamScopeRefused), errors.Is(err, ErrEnclaveEvidenceInvalid), errors.Is(err, errHarnessGuestElsewhere):
		code = HarnessRemoteSubagentRefused
	}
	return &HarnessRemoteSubagentError{Code: code}
}

// Logs why a subagent for another device didn't start.
func (self *Harness) logRemoteSubagent(step string, err error) {
	if err != nil && self.log != nil {
		self.log.Warningf("[harness]a subagent for another device did not start: %s: %v", step, err)
	}
}

// Starts the agent that stands for the subagent and the child on the other device, inside the approval's use. An
// error leaves nothing running on either device, and the agent here ended with it.
func (self *HarnessRemoteSubagent) start(ctx context.Context, model string, task string) error {
	h := self.harness
	limit, err := self.budget.hold()
	if err != nil {
		return err
	}
	began := false
	defer func() {
		if !began {
			self.budget.release()
			h.leaveName(self)
		}
	}()
	marks, err := self.askerMarks()
	if err != nil {
		return err
	}
	self.watch.heard(nil, nil, marks)
	agent, err := h.startAgent(ctx, &HarnessAgentSpec{Name: h.carriedName(self.asker), Model: model, Asker: self.asker, BillingAgentId: self.asker.AgentId,
		Budget: &HarnessBudget{RunNanoUsd: limit}}, &harnessAgentStart{carries: self, marks: marks})
	if err != nil {
		h.logRemoteSubagent("its record here", err)
		return &HarnessRemoteSubagentError{Code: HarnessRemoteSubagentUnavailable}
	}
	self.stateLock.Lock()
	self.agent = agent
	// all of it, until the other device says more
	self.callNanoUsd = limit
	self.stateLock.Unlock()
	message, err := agent.startCarried(self.origin, task)
	if err == nil {
		err = agent.awaitCarriedStatus(ctx)
	}
	if err != nil {
		h.logRemoteSubagent("its record here", err)
		agent.endCarried(message, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: "the run could not be recorded on this device"})
		return &HarnessRemoteSubagentError{Code: HarnessRemoteSubagentUnavailable}
	}
	deadline, current := agent.remoteChildWrapAt(h.clock.Now())
	if !current {
		err = ErrHarnessRpcRefused
	}
	var child *HarnessRemoteChild
	if err == nil {
		room := h.skillSettings.NameMaxByteCount - len(harnessCarriedChildNameTail)
		name := strings.TrimRight(agent.cardName()[:min(len(agent.cardName()), room)], "-") + harnessCarriedChildNameTail
		child, err = h.launchRemote(ctx, agent, self.target, &HarnessLaunchSpec{Where: self.target.Name, Name: name,
			Model: model, Instructions: task, Deadline: deadline})
	}
	if err != nil {
		h.logRemoteSubagent("the other device", err)
		agent.endCarried(message, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: "the other device did not take the task"})
		return harnessRemoteSubagentFailure(err)
	}
	self.stateLock.Lock()
	self.message, self.child = message, child
	self.stateLock.Unlock()
	began = true
	if agent.isStopping() {
		// a person's stop that came before there was a child to end
		child.Cancel()
	}
	child.onDone(self.finish)
	return nil
}

// Opens the one run of an agent that stands for work elsewhere: at work and dated as any run is, the task its first
// message, from an origin that is not trusted. No turn follows.
func (self *harnessAgent) startCarried(origin *HarnessOrigin, task string) (*HarnessPiMessage, error) {
	ctx, err := self.startRun()
	if err != nil {
		return nil, err
	}
	input := &harnessInput{requested: self.harness.clock.Now(), text: task, origin: origin}
	self.takeWork(origin, true)
	self.startDeadline(input)
	self.workEntryAgent().workActivity.openProgress(self.id)
	self.run.startPrompt()
	self.emit(NewHarnessAgentStartEvent())
	message := self.userMessage(input)
	entry, err := self.journalMessage(ctx, message, true, origin.SenderLabel())
	if err != nil {
		return message, err
	}
	if err := self.journalDeadlines(ctx); err != nil {
		return message, err
	}
	self.startMeter(entry.Timestamp())
	self.emitDeliveredMessage(message, &[]*HarnessPiMessage{})
	agentsHarnessTurnHook.note(self, AgentStateWorking, "working on another device", nil)
	return message, nil
}

// Ends that run and the agent with it.
func (self *harnessAgent) endCarried(message *HarnessPiMessage, end *harnessRunEnd) {
	if self.Running() {
		messages := []*HarnessPiMessage{}
		if message != nil {
			messages = append(messages, message)
		}
		self.settle(context.WithoutCancel(self.lifeCtx), messages, end)
		self.endRun()
	}
	self.Close()
}

// Waits until the agent's status names its run: both devices read it from the person's agents before a child starts. A
// status that could not be written is the error, and the start ends with it.
func (self *harnessAgent) awaitCarriedStatus(ctx context.Context) error {
	skill, ok := self.harness.skill.(*AgentsHarnessSkill)
	if !ok || skill == nil || skill.client == nil {
		return ErrHarnessSkillUnavailable
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(self.lifeCtx, cancel)
	defer stop()
	err := self.awaitRunStatus(ctx)
	if self.lifeCtx.Err() != nil {
		return ErrHarnessAgentClosed
	}
	if err != nil {
		return err
	}
	client, err := skill.client()
	if err != nil {
		return err
	}
	if client == nil {
		return ErrHarnessSkillUnavailable
	}
	status, err := client.Status(ctx, AgentName(self.cardName()))
	if err != nil {
		return err
	}
	if status == nil || status.Status == nil || status.Status.RunId != self.run.Id() {
		// this device writes none, or another run's stands under the label
		return errHarnessNoCarriedStatus
	}
	return nil
}

// The child's run is over, or its link: the session reads the answer or why there is none, the budget keeps what was
// spent, and the agent here ends.
func (self *HarnessRemoteSubagent) finish() {
	_, text, err := self.child.readAnswer(context.Background(), false)
	self.stateLock.Lock()
	self.over = true
	heard, spent := self.stop, self.spentNanoUsd
	if heard == "" {
		spent += self.callNanoUsd
	}
	waiting, sending := self.waiting, self.sending
	self.waiting, self.sending = nil, nil
	self.stateLock.Unlock()
	for _, say := range waiting {
		say.done <- errHarnessRemoteSubagentOver
	}
	for _, say := range sending {
		say.done <- &harnessRemoteSayUnheard{}
	}
	self.child.stateLock.Lock()
	stopped := self.child.stopped
	self.child.stateLock.Unlock()
	end := &harnessRunEnd{stopReason: HarnessStopEnded}
	stop := HarnessStopEnded
	switch deadline := self.child.offer.Deadline; {
	case err == nil && heard == HarnessStopEnded:
	case stopped:
		stop, end = HarnessStopAborted, self.agent.aborted()
	case heard != "" && heard != HarnessStopEnded:
		stop, end = heard, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: "the run on the other device ended: " + heard}
	case !deadline.IsZero() && !self.harness.clock.Now().Before(deadline):
		stop, end = HarnessStopOutOfTime, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: "the run's time was over"}
	default:
		stop, end = HarnessStopLinkLost, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: "the link to the other device was lost"}
	}
	if stop != HarnessStopEnded {
		text = ""
	}
	self.budget.settle(spent)
	self.agent.endCarried(self.message, end)
	self.harness.leaveName(self)
	self.watch.end(text, stop, end.errorMessage)
	close(self.finished)
}

// The session's next words into a subscribe, in the order they were let go.
func (self *HarnessRemoteSubagent) say(cmd *HarnessRpcCommand) error {
	if self == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.waiting) == 0 {
		return nil
	}
	said := []*harnessAskedSay{}
	for _, say := range self.waiting {
		said = append(said, &say.harnessAskedSay)
	}
	if err := cmd.SetField(harnessAskedSayMember, said); err != nil {
		return err
	}
	self.sending, self.waiting = self.waiting, nil
	return nil
}

// Takes what the other device says of the child, beside what an ordinary parent reads: false for a completion that is
// not one of a connected harness's subagent, or of an ordinary child with what only such a one has. Nothing in it is
// believed past its form: a tool that was not offered is no news, and a spend past the limit is the limit.
func (self *HarnessRemoteSubagent) heard(result *harnessChildCompletion, offer *harnessChildOffer) bool {
	asked := result.Asked
	if self == nil {
		return asked == nil
	}
	if asked == nil || asked.Marks&^harnessMarkAll != 0 || result.Ended != (asked.Stop != "") || asked.Stop != "" && !harnessAskedWord(asked.Stop) {
		return false
	}
	var prompt *HarnessSubagentPrompt
	if asked.Prompt != nil {
		// a call that waits for something else than an approval has neither its id nor a kind
		_, err := ParseId(asked.Prompt.ApprovalId)
		approval := err == nil && harnessAskedWord(asked.Prompt.Kind)
		if !approval && (asked.Prompt.ApprovalId != "" || asked.Prompt.Kind != "") || self.harness.settings.ResultCapByteCount < len(asked.Prompt.Text) {
			return false
		}
		copied := *asked.Prompt
		copied.At = HarnessSubagentPromptAtDevices
		prompt = &copied
	}
	self.stateLock.Lock()
	self.stop = asked.Stop
	// its last word stands: what an open call held is given back once the call's charge is known
	self.spentNanoUsd = min(asked.SpentNanoUsd, offer.Budget.RunNanoUsd)
	self.callNanoUsd = min(asked.CallNanoUsd, offer.Budget.RunNanoUsd)
	sent := self.sending
	self.sending = nil
	self.stateLock.Unlock()
	for _, say := range sent {
		if result.Ended {
			say.done <- errHarnessRemoteSubagentOver
		} else {
			say.done <- nil
		}
	}
	tools := []string{}
	for _, tool := range asked.Tools {
		if slices.Contains(offer.Tools, tool) {
			tools = append(tools, tool)
		}
	}
	self.watch.heard(tools, prompt, asked.Marks|result.Marks&harnessMarkAll)
	return true
}

// The run's id on the device that works on it, which harness_run answers.
func (self *HarnessRemoteSubagent) RunId() Id {
	return self.child.registration.Run
}

// Waits as HarnessSubagent.Wait does.
func (self *HarnessRemoteSubagent) Wait(ctx context.Context, timeout time.Duration) (*HarnessSubagentProgress, error) {
	return self.watch.Wait(ctx, timeout)
}

// The status that a child's device would read doesn't name the run that asks for the child.
var errHarnessNoCarriedStatus = errors.New("the run's status is not written")

// A steer or follow-up for a run that is over.
var errHarnessRemoteSubagentOver = errors.Join(ErrHarnessSubagentInvalid, errors.New("the run is over"))

// The link was lost as a steer was under way, so nobody knows whether the run took it.
type harnessRemoteSayUnheard struct{}

// Says that the link dropped before the other device confirmed it had the text, so it may or may not have arrived.
func (self *harnessRemoteSayUnheard) Error() string {
	return "the link to the other device was lost before it said that it had the text"
}

// Whether err is a steer's of which nobody knows whether the run took it.
func HarnessRemoteSteerUnheard(err error) bool {
	var unheard *harnessRemoteSayUnheard
	return errors.As(err, &unheard)
}

// The marks of the run that asks, as its file has them now; every mark for a session with no run (Harness.askerMarks).
func (self *HarnessRemoteSubagent) askerMarks() (HarnessMark, error) {
	if self.asker.RunId == nil {
		return harnessMarkAll, nil
	}
	names, err := self.harness.runs.Marks(*self.asker.RunId)
	if err != nil {
		self.harness.logRemoteSubagent("the asking run's marks", err)
		return 0, &HarnessRemoteSubagentError{Code: HarnessRemoteSubagentUnavailable}
	}
	return HarnessMarkOf(names), nil
}

// Whether what the session has read may still go to the child, whose calls are held to the marks it started with.
func (self *HarnessRemoteSubagent) marksHold() error {
	marks, err := self.askerMarks()
	if err != nil {
		return err
	}
	if marks&^self.child.offer.Marks != 0 {
		return &HarnessRemoteSubagentError{Code: HarnessRemoteSubagentMarks}
	}
	return nil
}

// Steers the run, or with followUp follows up once it has no more work: a kind 24 of the call that asks for it, naming
// the device and the whole text, and nil once the other device has it. *ApprovalPendingError while the person decides.
// Refused where the asking run has a mark that the child doesn't have, before the person is asked and again as it goes.
func (self *HarnessRemoteSubagent) Steer(ctx context.Context, text string, followUp bool, authorize HarnessRemoteSubagentAuthorize) error {
	if strings.TrimSpace(text) == "" || authorize == nil {
		return ErrHarnessSubagentInvalid
	}
	if self.isOver() {
		return errHarnessRemoteSubagentOver
	}
	if err := self.marksHold(); err != nil {
		return err
	}
	text = harnessQuoteOwnLines(text)
	fields := &protocol.SendFields{TargetAgentId: self.child.registration.Agent.Bytes(), Text: text, Mode: harnessRemoteSteerMode}
	if followUp {
		fields.Mode = approvalComputeSendModeFollowUp
	}
	action, _, err := self.harness.remoteSubagentAction(ctx, self.target, harnessRemoteSteerTool, fields)
	if err != nil {
		return err
	}
	use := &harnessRemoteSubagentUse{action: action, run: func(ctx context.Context) error {
		if err := self.marksHold(); err != nil {
			return err
		}
		say := &harnessRemoteSay{harnessAskedSay: harnessAskedSay{Text: text, FollowUp: followUp}, done: make(chan error, 1)}
		self.stateLock.Lock()
		if self.over {
			self.stateLock.Unlock()
			return errHarnessRemoteSubagentOver
		}
		self.waiting = append(self.waiting, say)
		self.stateLock.Unlock()
		// the use is spent either way: it goes with the next look at the child, whether its caller still waits or not
		return <-say.done
	}}
	return use.authorize(ctx, authorize)
}

// Whether the subagent on the other device has come to its end.
func (self *HarnessRemoteSubagent) isOver() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.over
}

// Ends the run: its link closes, which ends it on its device, and nothing it had not done happens. Answers once it is
// over here. A run that is over stays as it ended.
func (self *HarnessRemoteSubagent) Stop(ctx context.Context) error {
	self.stateLock.Lock()
	child := self.child
	self.stateLock.Unlock()
	if child == nil {
		return nil
	}
	child.Cancel()
	select {
	case <-self.finished:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Closed once the run is over.
func (self *HarnessRemoteSubagent) Done() <-chan struct{} {
	return self.finished
}

// What a subagent elsewhere may spend, and the hold on it here.
type harnessRemoteSubagentBudget struct {
	ledger  HarnessRunBudgetLedger
	budgets []*ComputeBudget
	// the limit as the person approves it: the same for as long as the agent's budgets are
	capNanoUsd uint64
	// the most one call on the model may cost, 0 where that isn't known here or it costs nothing
	worstNanoUsd uint64
	callId       Id
	heldNanoUsd  uint64
}

// The limit of a subagent elsewhere out of the asking agent's own budgets, or out of the device's for a session whose
// agent has no id, and refused where a priced model has no room left in them.
func (self *Harness) remoteSubagentBudget(ctx context.Context, asker *RunAsker, model string) (*harnessRemoteSubagentBudget, error) {
	refused := &HarnessRemoteSubagentError{Code: HarnessRemoteSubagentUnavailable}
	network, ok := self.network.(*harnessSidecarNetwork)
	if !ok || network == nil || network.sidecar == nil || self.runBudgets == nil {
		return nil, refused
	}
	now := self.clock.Now()
	call, err := network.sidecar.computeBudgetCall(asker.AgentId, now)
	if err != nil {
		self.logRemoteSubagent("the agent's budgets", err)
		return nil, refused
	}
	ledger, err := self.runBudgets.Ledger()
	if err != nil || ledger == nil {
		self.logRemoteSubagent("the budget ledger", err)
		return nil, refused
	}
	budget := newHarnessRemoteSubagentBudget(ledger, ComputeBudgetsFor(call, network.sidecar.settings.Budget, now), asker.AgentId, self.settings.SubagentRemoteBudgetPercent)
	priced := false
	if entry, err := self.turnModelEntry(ctx, model); err == nil && harnessRunBudgetBinds(entry.Entry) {
		priced = true
		budget.worstNanoUsd, _ = self.runBudgets.WorstCase(entry.Entry)
	}
	if room := budget.room(); priced && (room == 0 || room < budget.worstNanoUsd) {
		return nil, &HarnessRemoteSubagentError{Code: HarnessRemoteSubagentBudget}
	}
	return budget, nil
}

// The budgets of agentId among all that bind a call here, and percent of the smallest.
func newHarnessRemoteSubagentBudget(ledger HarnessRunBudgetLedger, all []*ComputeBudget, agentId *Id, percent int) *harnessRemoteSubagentBudget {
	if percent <= 0 || 100 < percent {
		percent = DefaultHarnessSubagentRemoteBudgetPercent
	}
	budget := &harnessRemoteSubagentBudget{ledger: ledger, callId: NewId()}
	smallest := uint64(0)
	for _, one := range all {
		own := agentId != nil && one.Name == ComputeBudgetNameAgent && one.SubjectId == *agentId ||
			agentId == nil && (one.Name == ComputeBudgetNameDevice || one.Name == ComputeBudgetNameSubject)
		if !own || !one.DeviceCounts {
			continue
		}
		budget.budgets = append(budget.budgets, one)
		if smallest == 0 || one.CapNanoUsd < smallest {
			smallest = one.CapNanoUsd
		}
	}
	if smallest == 0 {
		// no budget binds the agent here: the limit is the usual one's part all the same
		smallest = DefaultBudgetSettings().AgentDayNanoUsd
	}
	budget.capNanoUsd = max(1, smallest/100*uint64(percent))
	return budget
}

// What the budgets have left, the least of them.
func (self *harnessRemoteSubagentBudget) room() uint64 {
	room := self.capNanoUsd
	for _, budget := range self.budgets {
		room = min(room, self.ledger.Room(budget))
	}
	return room
}

// Holds the limit in the agent's budgets and answers it: what was approved, or what is left of them. With nothing left
// it is too small for any priced call, so a run on a model that costs nothing still goes.
func (self *harnessRemoteSubagentBudget) hold() (uint64, error) {
	limit := self.room()
	if limit == 0 {
		return 1, nil
	}
	if err := self.ledger.Hold(self.callId, self.budgets, limit); err != nil {
		return 0, &HarnessRemoteSubagentError{Code: HarnessRemoteSubagentBudget}
	}
	self.heldNanoUsd = limit
	return limit, nil
}

// Nothing ran.
func (self *harnessRemoteSubagentBudget) release() {
	if self.heldNanoUsd != 0 {
		self.ledger.Release(self.callId)
	}
}

// Keeps what the run spent, as its device said last. Where that was not its last word, a call may have gone out since,
// which its caller counts at the most it can cost, as any call does whose charge never came.
func (self *harnessRemoteSubagentBudget) settle(spentNanoUsd uint64) {
	if self.heldNanoUsd != 0 {
		self.ledger.Settle(self.callId, min(spentNanoUsd, self.heldNanoUsd))
	}
}
