//go:build !ios_extension && !sidecar_http && !js

// A single remote child is owned by its parent. The scheduler gets no
// session handle or command API and delivers the result exactly once.
package sidecar

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// These values identify the one child on the authenticated link. The
// result becomes visible only after transport closure and parent checks.
type HarnessRemoteChild struct {
	parent       *harnessAgent
	target       RemoteHarnessTarget
	offer        *harnessChildOffer
	origin       *HarnessOrigin
	registration harnessChildRegistration
	currentGrant func(context.Context) bool
	check        func(context.Context, *harnessAgent, string) (string, error)
	cancel       context.CancelFunc
	done         chan struct{}
	stateLock    sync.Mutex
	stopped      bool
	ended        bool
	checked      bool
	answer       string
	// Whether the answer leaves the run that reads it untainted (answerTaints); false until accept has judged it
	untainted  bool
	leavesActs bool
	listeners  []func()
	held       func()
	// Orders the message that says how the child ended with the agent_wait that reads the same (hearRemoteChild).
	tellLock sync.Mutex
	told     bool
}

// Closing the link cancels a blocked command. No abort can be sent to
// another named agent, even if the remote harness replaces the child.
func (self *HarnessRemoteChild) Cancel() {
	self.stateLock.Lock()
	if !self.ended {
		self.stopped = true
	}
	self.stateLock.Unlock()
	self.cancel()
}

// Cancel, and return once the link is closed, with which its host stops the
// child. No later start of the same work overlaps with this one's.
func (self *HarnessRemoteChild) end() {
	self.Cancel()
	<-self.done
}

// Closed once the parent's check and the terminal result are final.
func (self *HarnessRemoteChild) Done() <-chan struct{} { return self.done }

// A late subscriber takes the same result without acquiring a transport lock.
func (self *HarnessRemoteChild) onDone(settled func()) {
	if settled == nil {
		return
	}
	self.stateLock.Lock()
	if !self.ended {
		self.listeners = append(self.listeners, settled)
		self.stateLock.Unlock()
		return
	}
	self.stateLock.Unlock()
	settled()
}

// Hears each report that the host keeps the child waiting. Only the
// scheduler listens, for a step it may give another host.
func (self *HarnessRemoteChild) onHeld(held func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.held = held
}

// Passes on what the host reported. A child launched by name has no
// listener and stays where its parent put it.
func (self *HarnessRemoteChild) reportHeld() {
	self.stateLock.Lock()
	held := self.held
	self.stateLock.Unlock()
	if held != nil {
		held()
	}
}

// Neither an unfinished work item nor a successful unchecked answer
// satisfies a scheduler's evidence requirement.
func (self *HarnessRemoteChild) Checked() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ended && self.checked
}

// Publish one terminal result, then invoke each callback once.
func (self *HarnessRemoteChild) settle(text string, checked bool) {
	self.stateLock.Lock()
	if self.ended {
		self.stateLock.Unlock()
		return
	}
	if !self.stopped && text != "" {
		self.checked, self.answer = checked, text
	}
	self.ended = true
	listeners := self.listeners
	self.listeners = nil
	close(self.done)
	self.stateLock.Unlock()
	for _, listener := range listeners {
		listener()
	}
}

// A shrinking wrap time terminates any outstanding longer grant.
// An undated parent does not override a child's earlier absolute cap.
func (self *harnessAgent) childWindow(now, deadline time.Time) bool {
	if !deadline.IsZero() && !now.Before(deadline) {
		return false
	}
	if clock, ok := any(self).(interface {
		remoteChildWrapAt(time.Time) (time.Time, bool)
	}); ok {
		wrap, ok := clock.remoteChildWrapAt(now)
		return ok && (wrap.IsZero() || !deadline.IsZero() && !wrap.Before(deadline))
	}
	return true
}

// Why a child whose link this device ended gave no answer, for this device's own log: its time ran out while its parent
// goes on. Nil where the parent or the person ended it, which each of them knows.
func (self *HarnessRemoteChild) outOfTime() error {
	self.stateLock.Lock()
	stopped := self.stopped
	self.stateLock.Unlock()
	deadline := self.offer.Deadline
	if stopped || self.parent.lifeCtx.Err() != nil || deadline.IsZero() || self.parent.harness.clock.Now().Before(deadline) {
		return nil
	}
	return errors.New("its time ran out")
}

// This also rechecks the exact original parent after link closure,
// before an answer can enter a model or be displayed as verified.
func (self *HarnessRemoteChild) current(ctx context.Context) bool {
	return self.refusal(ctx) == nil
}

// Why the parent may not have the child's answer now, for this device's own
// log, or nil where it may.
func (self *HarnessRemoteChild) refusal(ctx context.Context) error {
	parent := self.parent
	h := parent.harness
	live, err := h.workAgent(parent.id, parent.run.Id())
	if err != nil || live != parent || parent.lifeCtx.Err() != nil {
		return fmt.Errorf("%w: the parent's run is over", ErrHarnessRpcRefused)
	}
	if !parent.childWindow(h.clock.Now(), self.offer.Deadline) {
		return fmt.Errorf("%w: the parent's time for it is up", ErrHarnessRpcRefused)
	}
	if !self.currentGrant(ctx) {
		return fmt.Errorf("%w: the right to the host is gone", ErrHarnessRpcRefused)
	}
	if err := h.childAncestryRefusal(ctx, self.offer, self.origin, self.target.CallerId); err != nil {
		return err
	}
	if !h.childGroupCurrent(ctx, self.offer, self.origin, self.target.CallerId, parent.spec.Program) {
		return fmt.Errorf("%w: the parent's program is not what it was", ErrHarnessRpcRefused)
	}
	if ctx.Err() != nil || !self.currentGrant(ctx) || parent.lifeCtx.Err() != nil || !parent.childWindow(h.clock.Now(), self.offer.Deadline) {
		return fmt.Errorf("%w: the parent changed meanwhile", ErrHarnessRpcRefused)
	}
	return nil
}

// Only the scheduler consumes a checked result. Ordinary agent_wait
// may also read a successful bounded reply without an outcome claim.
func (self *HarnessRemoteChild) parentAnswer(ctx context.Context) (*HarnessOrigin, string, error) {
	return self.readAnswer(ctx, true)
}

// While the child runs, its host is one the run has work on, so the run reads
// that host's resources. The link only reports. A plan's own steps still go
// only to hosts the person's session is attached to.
func (self *HarnessRemoteChild) reportHost(host *RemoteHarnessHost) func() {
	pool := self.parent.harness.hostPool()
	if pool == nil || host.scheduler == nil {
		return func() {}
	}
	release, err := pool.attach(HarnessHostSource{
		SidecarId: self.target.writer, Enclave: self.target.EnclaveId != (Id{}), Phone: self.target.EnclaveId == (Id{}),
		run:     self.parent.run.Id(),
		Allowed: self.current,
		Sample: func(ctx context.Context) (*HarnessHostSample, error) {
			return host.scheduler(ctx, self.target)
		},
	})
	if err != nil {
		return func() {}
	}
	return release
}

// Untrusted text never flows from the remote event stream. The caller
// gets only the authenticated child identity and final bounded answer.
// The origin is tainted as the answer is (answerTaints), and every reader
// goes by it: agent_wait, the message of the child's end and a plan's step.
func (self *HarnessRemoteChild) readAnswer(ctx context.Context, checked bool) (*HarnessOrigin, string, error) {
	self.stateLock.Lock()
	ready, text, tainted := self.ended && (!checked || self.checked), self.answer, !self.untainted
	self.stateLock.Unlock()
	if !ready || text == "" || !self.current(ctx) || tainted && !self.parent.run.Tainted() {
		return nil, "", ErrHarnessRpcRefused
	}
	return HarnessRunOrigin(self.registration.Run, self.registration.Agent, tainted), text, nil
}

// The one rule for what a child on another computer answers (§7.10, Q-HARN-8
// (b), decision 1687): it taints the run that reads it where the run over
// there was tainted at its end. A run on the person's own computer says that
// itself, as its Harness keeps the taint where no agent can clear it. The
// answer taints as well where its host said nothing of it, and where the
// computer isn't, or is no longer, the person's own.
func (self *HarnessRemoteChild) answerTaints(result *harnessChildCompletion) bool {
	return result.Tainted == nil || *result.Tainted || self.origin.Tainted || !self.target.own()
}

// The result carries all inherited marks, and the parent's run takes them and
// the taint of the answer (answerTaints) before anything may read it.
func (self *HarnessRemoteChild) accept(ctx context.Context, result *harnessChildCompletion) (string, bool) {
	parent := self.parent
	if !result.Ended || result.Held || result.Run != self.registration.Run || result.Agent != self.registration.Agent ||
		self.origin.Tainted && !result.saysTainted() || result.Marks & ^harnessMarkAll != 0 ||
		result.Marks&self.offer.Marks != self.offer.Marks || result.Text == "" ||
		len(result.Text) > parent.harness.settings.ResultCapByteCount || !self.current(ctx) {
		return "", false
	}
	if result.Marks != 0 && parent.run.Mark(ctx, result.Marks) != nil {
		return "", false
	}
	tainted := self.answerTaints(result)
	// Its words are one of the inputs that the automatic check reads then (§27.6), and no call of the parent's is open here
	// that would register them as its result.
	if tainted && parent.run.taintReading(ctx, result.Text) != nil {
		return "", false
	}
	text := result.Text
	if self.check != nil {
		var err error
		text, err = self.check(ctx, parent, text)
		if err != nil || text == "" || len(text) > parent.harness.settings.ResultCapByteCount {
			return "", false
		}
	}
	if !self.current(ctx) {
		return "", false
	}
	self.stateLock.Lock()
	self.untainted = !tainted
	self.stateLock.Unlock()
	return text, result.Checked
}

// Keep a single command outstanding. An absent result, replay for a
// different child or unexpected event closes the link without retry.
// The error says why there is no answer, for this device's own log.
func (self *HarnessRemoteChild) follow(ctx context.Context, remote *HarnessRemoteSession) (string, bool, error) {
	h := self.parent.harness
	if h.settings.WorkEventInterval <= 0 {
		return "", false, ErrHarnessRpcRefused
	}
	carried := harnessCarriedBy(self.parent)
	for {
		if err := self.refusal(ctx); err != nil {
			return "", false, err
		}
		cmd := NewHarnessRpcCommand(NewId().String(), HarnessRpcManageSubscribe)
		if err := errors.Join(cmd.SetField("agents", []string{self.registration.Agent.String()}), carried.say(cmd)); err != nil {
			return "", false, err
		}
		response, err := remote.call(ctx, cmd, HarnessRpcManageSubscribe)
		result := &harnessChildCompletion{}
		if err != nil {
			return "", false, fmt.Errorf("its host did not answer: %w", err)
		}
		if !response.Success {
			return "", false, fmt.Errorf("%w: its host did not take its end for an answer", ErrHarnessRpcRefused)
		}
		if jsonv2.Unmarshal(response.Data, result, jsonv2.RejectUnknownMembers(true)) != nil ||
			result.Agent != self.registration.Agent || result.Run != self.registration.Run {
			return "", false, fmt.Errorf("%w: its host answered for something else", ErrHarnessRpcRefused)
		}
		if err := remote.refusal(ctx, remote.codec.Mode()); err != nil {
			return "", false, fmt.Errorf("the link may not be used any more: %w", err)
		}
		if !carried.heard(result, self.offer) {
			return "", false, fmt.Errorf("%w: what its host says of its work does not read", ErrHarnessRpcRefused)
		}
		if result.Ended {
			self.leavesActs = result.Open
			text, checked := self.accept(ctx, result)
			if text == "" {
				if err := self.refusal(ctx); err != nil {
					return "", false, err
				}
				return "", false, fmt.Errorf("%w: its answer was not taken here", ErrHarnessRpcRefused)
			}
			return text, checked, nil
		}
		if result.Text != "" || result.Checked || result.saysTainted() || result.Marks != 0 {
			return "", false, fmt.Errorf("%w: its host answered before the end", ErrHarnessRpcRefused)
		}
		if result.Held {
			self.reportHeld()
		}
		select {
		case <-ctx.Done():
			return "", false, ctx.Err()
		case <-h.clock.After(h.settings.WorkEventInterval):
		}
	}
}

// A parent can offer only currently held tools in the declared order.
// An explicit request cannot turn an empty intersection into all tools.
func childTools(parent, asked []string) ([]string, error) {
	if len(parent) == 0 {
		return nil, ErrHarnessRpcRefused
	}
	if len(asked) == 0 {
		return slices.Clone(parent), nil
	}
	out := []string{}
	for _, name := range parent {
		if slices.Contains(asked, name) {
			out = append(out, name)
		}
	}
	if len(out) != len(asked) {
		return nil, ErrHarnessRpcRefused
	}
	return out, nil
}

// Build a sealed request from this live parent only. A recording
// reference must describe a fresh, already recorded ordinary root.
func (self *Harness) childOffer(ctx context.Context, parent *harnessAgent, spec *HarnessLaunchSpec) (*harnessChildOffer, error) {
	if parent != nil && parent.lease.lateCard().isOpen() {
		// the other device reads the parent's card
		return nil, ErrAgentCardPending
	}
	if parent == nil || parent.harness != self || parent.run == nil || parent.run.schedule != nil || parent.run.scheduleRestricted || parent.spec == nil ||
		spec == nil || spec.Intent != nil || spec.Paths != nil || spec.Workspace != "" || spec.Hedge != "" ||
		spec.attemptDir != "" || spec.attemptTest != "" || spec.helps || spec.itemDir != "" || spec.itemFiles != nil || parent.cardId() == (Id{}) || parent.id != parent.run.AgentId() ||
		!parent.childWindow(self.clock.Now(), spec.Deadline) {
		return nil, ErrHarnessRpcRefused
	}
	parent.stateLock.Lock()
	leaf := parent.leafNodeId
	grouped := parent.spec.Program != nil
	ordinary := parent.ordinaryPrompt && parent.promptProgram == nil && parent.spec.Parent == nil && parent.parent == nil
	parent.stateLock.Unlock()
	if grouped && !ordinary {
		return nil, ErrHarnessRpcRefused
	}
	budget, err := harnessChildBudget(parent, spec.Budget)
	if err != nil {
		return nil, err
	}
	if budget != nil {
		copy := *budget
		budget = &copy
	}
	head := parent.parentHead()
	if head.tools == nil {
		return nil, ErrHarnessRpcRefused
	}
	tools, err := childTools(head.tools.names, spec.Tools)
	if err != nil {
		return nil, err
	}
	marks, err := parent.run.Marks()
	if err != nil {
		return nil, err
	}
	turns := spec.MaxTurnCount
	if turns == 0 {
		turns = self.settings.MaxTurnCount
	}
	offer := &harnessChildOffer{Parent: parent.id, Card: parent.cardId(), ParentName: AgentName(parent.cardName()), Leaf: leaf,
		Depth: parent.depth + 1, Marks: marks, Name: spec.Name, Model: spec.Model, Instructions: spec.Instructions,
		Tools: tools, Budget: budget, Turns: turns, Deadline: spec.Deadline, AnswerSchema: slices.Clone(spec.AnswerSchema)}
	if carried := harnessCarriedBy(parent); carried != nil {
		offer.Asker = carried.asker.clone()
	}
	if !offer.valid(HarnessRunOrigin(parent.run.Id(), parent.id, parent.run.Tainted()), self) {
		return nil, ErrHarnessRpcRefused
	}
	return offer, self.launchModelCheck(ctx, parent, spec.Model)
}

// One try at an agent on another device: how far it came, for this device's
// log, and what its parent had read as it began.
type harnessRemoteLaunch struct {
	step    string
	tainted bool
	// The host was sent the launch, and may have taken it.
	sent bool
}

// Launches an agent on the target's device. Whatever the parent reads while the
// launch is made, as another child's tainted answer, taints its run, and everything
// so far was signed and judged for an untainted one. The launch is then made
// again from its start under the taint, with whatever that asks of the person,
// while the host was sent nothing. A run's taint stays, so that happens once.
func (self *Harness) launchRemote(ctx context.Context, parent *harnessAgent, target RemoteHarnessTarget, spec *HarnessLaunchSpec) (*HarnessRemoteChild, error) {
	for {
		attempt := &harnessRemoteLaunch{step: "the host is no longer the one it was offered"}
		launched, err := self.launchRemoteOnce(ctx, parent, target, spec, attempt)
		if err == nil || ctx.Err() != nil {
			return launched, err
		}
		again := !attempt.sent && !attempt.tainted && parent != nil && parent.run != nil && parent.run.Tainted()
		// The agent learns only that it was refused, and this device's log why.
		if self.log != nil {
			next := ""
			if again {
				next = ", and is started again now that its parent's run is tainted"
			}
			self.log.Warningf("[harness]an agent for another device did not start: %s: %v%s", attempt.step, sshEnclaveLogged(err), next)
		}
		if again {
			continue
		}
		if errors.Is(err, ErrHarnessRpcRefused) {
			// the reason stays in the log
			err = ErrHarnessRpcRefused
		}
		return nil, err
	}
}

// The connection is pinned to the local harness, current component,
// caller and target. The grant still needs rechecking after the reply.
func (self *Harness) launchRemoteOnce(ctx context.Context, parent *harnessAgent, target RemoteHarnessTarget, spec *HarnessLaunchSpec, attempt *harnessRemoteLaunch) (*HarnessRemoteChild, error) {
	if parent != nil && parent.run != nil {
		attempt.tainted = parent.run.Tainted()
	}
	if parent != nil && len(parent.currentWork().guests) != 0 {
		attempt.step = "its parent works for somebody with a spending limit"
		return nil, errHarnessGuestElsewhere
	}
	network, ok := self.network.(*harnessSidecarNetwork)
	if !ok || network == nil || network.sidecar == nil || target.scope == nil || !target.standing() ||
		target.writer == (Id{}) || target.CallerId == (Id{}) || target.writer == target.CallerId || target.Name == "" ||
		spec == nil || spec.Where != "" && spec.Where != target.Name {
		return nil, ErrHarnessRpcRefused
	}
	attempt.step = "this device reaches no other"
	component, err := sidecarComputeComponent[remoteHarnessComponent](network.sidecar, remoteHarnessComponentName)
	if err != nil {
		return nil, err
	}
	host := component.current()
	if host == nil || host.launch == nil {
		return nil, ErrHarnessRpcRefused
	}
	attempt.step = "what it was asked for"
	offer, err := self.childOffer(ctx, parent, spec)
	if err != nil {
		return nil, err
	}
	check, err := offer.reader(self, nil)
	if err != nil {
		return nil, err
	}
	origin := HarnessRunOrigin(parent.run.Id(), parent.id, parent.run.Tainted())
	attempt.step = "its parent's card and status"
	if err := self.childAncestryRefusal(ctx, offer, origin, target.CallerId); err != nil {
		// Both devices read the parent's status, which this one writes beside the parent's turns. An agent that starts
		// another in its first turn, or right after a run before, is ahead of that write, so wait for it and check once
		// more.
		waited := parent.awaitRunStatus(ctx)
		if err := self.childAncestryRefusal(ctx, offer, origin, target.CallerId); err != nil {
			return nil, errors.Join(err, waited)
		}
	}
	attempt.step = "its parent's program"
	if err := self.childGroupRefusal(ctx, offer, origin, target.CallerId, parent.spec.Program); err != nil {
		// Both devices read the parent's first prompt in the vault's record, which leaves this one in batches. An agent
		// that starts another in its first turns is ahead of that, so send the record now and check once more.
		record, sent := network.sidecar.Record()
		if sent == nil {
			sent = record.Flush(ctx)
		}
		if err := self.childGroupRefusal(ctx, offer, origin, target.CallerId, parent.spec.Program); err != nil {
			return nil, errors.Join(err, sent)
		}
	}
	attempt.step = "its reach"
	grant := &harnessChildGrant{owner: network.sidecar, target: target, parent: parent, offer: offer}
	if err := grant.prepare(ctx); err != nil {
		return nil, err
	}
	if origin.Tainted != parent.run.Tainted() || !grant.current(ctx) {
		return nil, ErrHarnessRpcRefused
	}
	life, cancel := context.WithCancel(parent.lifeCtx)
	stop := context.AfterFunc(ctx, cancel)
	var timer func() bool
	if !offer.Deadline.IsZero() {
		timer = self.clock.AfterFunc(offer.Deadline.Sub(self.clock.Now()), cancel)
	}
	keep := false
	defer func() {
		if !keep {
			stop()
			cancel()
			if timer != nil {
				timer()
			}
		}
	}()
	attempt.step = "the link"
	remote, err := host.launch(life, parent, target)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !keep {
			remote.Close()
		}
	}()
	if !remote.runLaunch || !sshDeviceRunLaunch(remote.codec.link, origin) || !remote.allowed(life) || remote.peer != target.CallerId {
		return nil, ErrHarnessRpcRefused
	}
	link, ok := remote.codec.link.(*sshDeviceLink)
	if !ok || link.grant == nil {
		return nil, ErrHarnessRpcRefused
	}
	reaches := func(holds func(context.Context) bool) func(context.Context) bool {
		return func(ctx context.Context) bool {
			// a change of the configuration this device was only told of so far refuses nothing: it is followed first
			return holds(ctx) && component.current() == host && target.standing() && link.grant.verifyFollowed(ctx) == nil
		}
	}
	child := &HarnessRemoteChild{parent: parent, target: target, offer: offer, origin: origin, check: check, cancel: cancel, done: make(chan struct{}),
		currentGrant: reaches(grant.current)}
	attempt.step = "what its approval rests on"
	if err := grant.again(life); err != nil {
		return nil, err
	}
	attempt.step = "the parent and the host as they are now"
	cmd, err := offer.command()
	if err != nil || !child.current(life) {
		return nil, ErrHarnessRpcRefused
	}
	attempt.step = "the host's answer"
	response, err := remote.call(life, cmd, HarnessRpcLaunchAgent)
	var unsent *harnessRemoteUnsent
	if errors.As(err, &unsent) {
		// the parent's run was tainted, or the link ended, since the look at it above
		attempt.step = "the link as the launch was to go"
		return nil, ErrHarnessRpcRefused
	}
	attempt.sent = true
	child.currentGrant = reaches(grant.stands)
	if refused := offer.askedRefusal(life, response, err); refused != nil {
		return nil, refused
	}
	if err != nil || !response.Success || jsonv2.Unmarshal(response.Data, &child.registration, jsonv2.RejectUnknownMembers(true)) != nil ||
		!child.registration.valid() || !child.current(life) {
		return nil, ErrHarnessRpcRefused
	}
	attempt.step = "its place in the parent's session"
	registered := child.registration
	if !parent.childIdFree(registered.Agent) {
		return nil, ErrHarnessRpcRefused
	}
	event := &HarnessAgentLink{ChildId: registered.Agent, Name: registered.Name, Model: offer.Model, RunId: registered.Run, Where: target.Name}
	entry := NewHarnessPiLinkEntry(parent.entryIds.next(), offer.Leaf, self.clock.Now(), &HarnessPiLink{To: "child", AgentId: registered.Agent, RunId: registered.Run, Place: target.Name})
	if err := parent.journalChild(life, entry, spec); err != nil {
		return nil, err
	}
	// the child acts from the first subscription on
	ended, err := parent.nameRemoteChild(life, registered.Run, target.writer)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !keep {
			ended(true, false)
		}
	}()
	if !stop() || life.Err() != nil {
		return nil, ErrHarnessRpcRefused
	}
	parent.stateLock.Lock()
	if parent.closed || parent.remoteChildren[registered.Agent] != nil {
		parent.stateLock.Unlock()
		return nil, ErrHarnessRpcRefused
	}
	if parent.remoteChildren == nil {
		parent.remoteChildren = map[Id]harnessRemoteReference{}
	}
	parent.remoteChildren[registered.Agent] = child
	parent.stateLock.Unlock()
	keep = true
	unwatch := child.reportHost(host)
	parent.emit(NewHarnessAgentSpawnedEvent(event))
	go func() {
		text, checked, err := child.follow(life, remote)
		unwatch()
		if life.Err() != nil {
			text, checked = "", false
			// the end of its link is no reason by itself
			err = child.outOfTime()
		}
		if err != nil && self.log != nil {
			// the parent is told only that no usable answer came
			self.log.Warningf("[harness]an agent on another device gave no answer: %v", err)
		}
		if timer != nil {
			timer()
		}
		remote.Close()
		cancel()
		ended(text != "", child.leavesActs)
		reason := HarnessStopError
		if text != "" {
			reason = HarnessStopEnded
		}
		parent.emit(NewHarnessAgentExitedEvent(event, reason))
		child.settle(text, checked)
	}()
	return child, nil
}
