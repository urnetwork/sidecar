//go:build !ios_extension && !sidecar_http

// Parked calls (DESIGN-COMPUTE §34.6, D-PAR-2, R-PAR-1; Appendix K's K-29 and K-54 to K-59 and K-81): a call of the
// loop whose outward action waits for a person no longer holds its agent.
//
//	parks     an O call's before-hook found its action waiting for a person (approval_pending) while
//	          HarnessSettings.ParkCalls is on and the agent holds fewer than ParkedCallCount parked calls; else it
//	          waits as before
//	answers   at once: {parked: <id>, waiting_on: <what, in words>}, with "This hasn't happened yet. Go on with work
//	          that doesn't need it; its result comes as a message."; call_parked names it
//	keys      a parked call holds no key: its batch's later calls run, whatever they touch
//	decided   approved: the call is made again from its arguments, its before-hook building the action as it would be
//	          now and the gate matching it, byte for byte, against what the person approved (DESIGN §16.6); where a
//	          later call changed its target so its action differs, the gate files a new request and the call parks
//	          again on it, the person seeing what changed (Loopjacking); otherwise the gate spends the approval and
//	          the call runs once
//	message   its result, a refusal, the denial, the new approval or the expiry reaches the agent between turns: a
//	          steer while it runs, else a follow-up that resumes it; call_resumed says how it was decided
//	expires   at its request's not_after, or after ParkedCallTimeout where it has none, the call never run
//	outlives  its run: the watch runs on the agent's life, so a decision after the run ended resumes it
//	never     nothing runs before its approval: only the gate runs the effect; a parked call is evidence for no
//	          other approval; its result keeps the trust it would have had, a tainting result tainting the run
//
// A scheduled run's paused action parks the same way (§29.10, Q-PROG-2): HarnessRun.ParkUnder names the row and the
// pause limit its parked calls wait under (K-86), for the scheduled run's code (PROG-M13-13).
//
// Not yet: a parked call survives no restart of the daemon (its request stays in the approvals, and the person's
// decision then reaches no one); the run's deadline does not yet withdraw a parked call of later work (§35.9); a
// confirmation, a disclosure, a personal-data match and a connection request do not park yet (K-1, K-30, K-65, K-74),
// since they ask through ui_request.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// §7.6's parked-call events.
const (
	HarnessEventCallParked  HarnessEventType = "call_parked"
	HarnessEventCallResumed HarnessEventType = "call_resumed"
)

// How a parked call was decided (§7.6's call_resumed).
type HarnessParkedOutcome string

// A parked call ran; went back to the person because its effect changed; was refused at its check; was denied; or
// expired. A parked call of later work withdrawn at the run's deadline (§35.9) will be withdrawn.
const (
	HarnessParkedRan       HarnessParkedOutcome = "ran"
	HarnessParkedChanged   HarnessParkedOutcome = "changed"
	HarnessParkedRefused   HarnessParkedOutcome = "refused"
	HarnessParkedDenied    HarnessParkedOutcome = "denied"
	HarnessParkedExpired   HarnessParkedOutcome = "expired"
	HarnessParkedWithdrawn HarnessParkedOutcome = "withdrawn"
)

// The notice a parked call's answer carries.
const harnessParkedNotice = "This hasn't happened yet. Go on with work that doesn't need it; its result comes as a message."

// The before-hook's answer where the loop parks the call: the action waits for this person's approval.
type harnessParkedError struct {
	ApprovalId Id
	Kind       SidecarActionKind
	// the request's not_after, zero where it names none
	NotAfter time.Time
}

// Names the approval it waits on.
func (self *harnessParkedError) Error() string {
	return fmt.Sprintf("the call is parked on approval %s", self.ApprovalId)
}

// A parked call as call_parked, call_resumed and the run's card show it.
type HarnessParkedCall struct {
	Id         Id     `json:"parked"`
	RunId      Id     `json:"run"`
	AgentId    Id     `json:"agent"`
	CallId     string `json:"call"`
	ToolName   string `json:"tool"`
	Row        string `json:"row"`
	WaitingOn  string `json:"waiting_on"`
	ApprovalId Id     `json:"approval"`
	// the approval it waited on before its effect changed, where it went back to the person
	ChangedFrom *Id                  `json:"changed_from,omitempty"`
	ParkedAt    time.Time            `json:"parked_at"`
	Expires     time.Time            `json:"expires"`
	Outcome     HarnessParkedOutcome `json:"outcome,omitempty"`
}

// The row a parked approval of kind waits under (Appendix K): an enclave's create, egress or delete K-54, a budget
// raise K-55, a composed URL K-56, a tainted send K-57, a calendar write K-58, a service's write K-59, a support
// message K-81, and the rest of DESIGN §16.5's O tier K-29.
var harnessParkedRows = map[SidecarActionKind]string{
	SidecarActionEnclaveCreate:       "K-54",
	SidecarActionEnclaveEgressDirect: "K-54",
	SidecarActionEnclaveDelete:       "K-54",
	SidecarActionComputeBudgetRaise:  "K-55",
	SidecarActionFetchUnlistedUrl:    "K-56",
	SidecarActionTaintedSend:         "K-57",
	SidecarActionCalendarWrite:       "K-58",
	SidecarActionServiceWrite:        "K-59",
	SidecarActionSupportSend:         "K-81",
}

// The row of kind's parked approval.
func harnessParkedRowOf(kind SidecarActionKind) string {
	if row, ok := harnessParkedRows[kind]; ok {
		return row
	}
	return "K-29"
}

// Where a scheduled run's parked actions wait (§29.10): their row and the pause limit, from the first parked action.
type harnessParkPolicy struct {
	row      string
	deadline time.Time
}

// Parks the run's calls under row until deadline, whatever their kind: a scheduled run's paused actions, K-86, wait
// out the pause limit counted from its first parked action (§29.10, Q-PROG-2). An empty row restores the kinds' rows.
// Refused where row is no row of the register.
func (self *HarnessRun) ParkUnder(row string, deadline time.Time) error {
	if row == "" {
		self.parkPolicy.Store(nil)
		return nil
	}
	if row != "K-86" || deadline.IsZero() {
		return fmt.Errorf("%w: %q", ErrHarnessWaitInvalid, row)
	}
	self.parkPolicy.Store(&harnessParkPolicy{row: row, deadline: deadline})
	return nil
}

// One parked call and what remaking it needs.
type harnessParkedCall struct {
	view     HarnessParkedCall
	agent    *harnessAgent
	spec     *HarnessToolSpec
	tool     HarnessTool
	toolCall *HarnessPiToolCall
}

// Every agent's parked calls.
type harnessParkedCalls struct {
	harness   *Harness
	stateLock sync.Mutex
	// by agent, then by parked id
	agents map[Id]map[Id]*harnessParkedCall
}

// None parked.
func newHarnessParkedCalls(harness *Harness) *harnessParkedCalls {
	return &harnessParkedCalls{harness: harness, agents: map[Id]map[Id]*harnessParkedCall{}}
}

// Whether agent's next call may park: parking on, approvals to watch, and fewer than ParkedCallCount parked.
func (self *harnessParkedCalls) mayPark(agent *harnessAgent) bool {
	if !self.harness.settings.ParkCalls || self.harness.approvals == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.agents[agent.id]) < max(self.harness.settings.ParkedCallCount, 0)
}

// The run's parked calls still waiting, oldest first, for its card.
func (self *Harness) ParkedCalls(runId Id) []*HarnessParkedCall {
	self.parked.stateLock.Lock()
	defer self.parked.stateLock.Unlock()
	calls := []*HarnessParkedCall{}
	for _, parked := range self.parked.agents {
		for _, call := range parked {
			if call.view.RunId == runId {
				view := call.view
				calls = append(calls, &view)
			}
		}
	}
	slices.SortFunc(calls, func(a *HarnessParkedCall, b *HarnessParkedCall) int {
		return a.ParkedAt.Compare(b.ParkedAt)
	})
	return calls
}

// What a parked call answers the model and records.
type harnessParkedAnswer struct {
	text    string
	details json.RawMessage
}

// Parks call, whose before-hook answered parked, and starts its watch on the agent's life. Answers the model's text.
func (self *harnessParkedCalls) park(agent *harnessAgent, call *HarnessCall, spec *HarnessToolSpec, tool HarnessTool,
	toolCall *HarnessPiToolCall, parked *harnessParkedError) *harnessParkedAnswer {
	now := self.harness.clock.Now()
	row, expires := harnessParkedRowOf(parked.Kind), now.Add(self.harness.settings.ParkedCallTimeout)
	if !parked.NotAfter.IsZero() && parked.NotAfter.Before(expires) {
		expires = parked.NotAfter
	}
	if policy := call.run.parkPolicy.Load(); policy != nil {
		row = policy.row
		if policy.deadline.Before(expires) {
			expires = policy.deadline
		}
	}
	entry := &harnessParkedCall{
		view: HarnessParkedCall{Id: NewId(), RunId: call.run.Id(), AgentId: agent.id, CallId: toolCall.Id,
			ToolName: toolCall.Name, Row: row, WaitingOn: harnessParkedWaitingOn(self.harness, parked.ApprovalId, toolCall.Name),
			ApprovalId: parked.ApprovalId, ParkedAt: now, Expires: expires},
		agent: agent, spec: spec, tool: tool, toolCall: toolCall,
	}
	self.stateLock.Lock()
	if self.agents[agent.id] == nil {
		self.agents[agent.id] = map[Id]*harnessParkedCall{}
	}
	self.agents[agent.id][entry.view.Id] = entry
	self.stateLock.Unlock()
	view := entry.view
	self.emit(agent.id, newHarnessParkedEvent(HarnessEventCallParked, &view))
	go self.watch(entry)

	answer := struct {
		Parked    Id     `json:"parked"`
		WaitingOn string `json:"waiting_on"`
		Notice    string `json:"notice"`
	}{Parked: view.Id, WaitingOn: view.WaitingOn, Notice: harnessParkedNotice}
	text, _ := json.Marshal(answer)
	details, _ := json.Marshal(&view)
	return &harnessParkedAnswer{text: string(text), details: details}
}

// What a parked call waits on, in words: the approval's kind as an approver's device shows it.
func harnessParkedWaitingOn(harness *Harness, approvalId Id, toolName string) string {
	if harness.approvals != nil {
		if render, err := harness.approvals.Render(approvalId); err == nil && render.KindName != "" {
			return fmt.Sprintf("your approval of %s (%s, approval %s)", toolName, render.KindName, approvalId)
		}
	}
	return fmt.Sprintf("your approval of %s (approval %s)", toolName, approvalId)
}

// Watches entry's approval until it is decided or expires, remaking the call once it is approved, and tells the agent.
func (self *harnessParkedCalls) watch(entry *harnessParkedCall) {
	ctx := entry.agent.lifeCtx
	// each move of the approvals closes the current wait's ready, or is kept for the next wait where none waits
	var movedLock sync.Mutex
	var ready chan struct{}
	missed := false
	removeCallback := self.harness.approvals.AddUpdateCallback(func(approvalId Id) {
		movedLock.Lock()
		defer movedLock.Unlock()
		if ready != nil {
			close(ready)
			ready = nil
		} else {
			missed = true
		}
	})
	defer removeCallback()
	defer self.forget(entry)

	var seen *ApprovalStatus
	for {
		movedLock.Lock()
		missed = false
		movedLock.Unlock()
		approvalId := entry.view.ApprovalId
		status, err := self.harness.approvals.Status(approvalId)
		if err != nil {
			self.settle(ctx, entry, HarnessParkedRefused, fmt.Sprintf("its approval %s does not read: %v", approvalId, err))
			return
		}
		switch status.State {
		case ApprovalStatusDenied, ApprovalStatusCancelled:
			self.settle(ctx, entry, HarnessParkedDenied, fmt.Sprintf("the person %s it, so it did not run", status.State))
			return
		case ApprovalStatusExpired:
			self.settle(ctx, entry, HarnessParkedExpired, "its approval expired with no decision, so it did not run")
			return
		}
		if status.State != ApprovalStatusPending && (seen == nil || harnessApprovalMoved(seen, status)) {
			seen = status
			if done := self.remake(ctx, entry); done {
				return
			}
			continue
		}
		seen = status
		// the approval's next move, or the expiry; a move since the status was read is waited for no longer
		next := make(chan struct{})
		movedLock.Lock()
		if missed {
			close(next)
		} else {
			ready = next
		}
		movedLock.Unlock()
		wait := &HarnessWait{Row: entry.view.Row, Cause: HarnessWaitApproval, Holds: HarnessWaitHoldsCall,
			On: entry.view.WaitingOn, Deadline: entry.view.Expires, RunId: entry.view.RunId, AgentId: entry.view.AgentId,
			CallId: entry.view.CallId}
		expired := errors.New("expired")
		err = self.harness.Wait(ctx, wait, next, func() error { return expired })
		movedLock.Lock()
		ready = nil
		movedLock.Unlock()
		switch {
		case errors.Is(err, expired):
			self.settle(ctx, entry, HarnessParkedExpired, "no decision came by "+entry.view.Expires.UTC().Format(time.RFC3339)+
				", so it did not run")
			return
		case ctx.Err() != nil:
			// the agent closed: its parked calls end with it, unrun
			return
		case err != nil:
			self.harness.log.Warningf("[harness]a parked call's wait did not run through the wait helper: %v", err)
			harnessAwaitUnseen(ctx, next)
		}
	}
}

// Makes entry's call again now its approval moved. Answers true once the call is settled: it ran, or was refused at
// its check; false where it parked again, on the same approval (a decision the gate did not count) or a new one.
func (self *harnessParkedCalls) remake(ctx context.Context, entry *harnessParkedCall) bool {
	claim := entry.agent.keyQueue.reserve(harnessCallKeys(entry.tool, entry.toolCall.Arguments), entry.toolCall.Id)
	defer entry.agent.keyQueue.release(claim)
	if claim.acquire(ctx, entry.agent) != nil {
		return true
	}
	if !self.harness.clock.Now().Before(entry.view.Expires) {
		self.settle(ctx, entry, HarnessParkedExpired, "its approval expired before the call could run")
		return true
	}
	call := entry.agent.newLoopCall(entry.agent.run, entry.toolCall)
	call.parkable = func() bool { return true }
	call.announcedApprovals = []Id{entry.view.ApprovalId}
	ran, err := harnessRunToolCall(ctx, call, entry.spec, entry.tool, entry.toolCall.Arguments, nil)
	parked := (*harnessParkedError)(nil)
	switch {
	case errors.As(err, &parked) && parked.ApprovalId == entry.view.ApprovalId:
		return false
	case errors.As(err, &parked):
		// its action is not what the person approved: a new request, showing what changed
		waitingOn := harnessParkedWaitingOn(self.harness, parked.ApprovalId, entry.toolCall.Name)
		self.stateLock.Lock()
		was := entry.view.ApprovalId
		entry.view.ChangedFrom = &was
		entry.view.ApprovalId = parked.ApprovalId
		entry.view.WaitingOn = waitingOn
		if !parked.NotAfter.IsZero() && parked.NotAfter.Before(entry.view.Expires) {
			entry.view.Expires = parked.NotAfter
		}
		entry.view.Outcome = HarnessParkedChanged
		view := entry.view
		self.stateLock.Unlock()
		self.emit(entry.agent.id, newHarnessParkedEvent(HarnessEventCallResumed, &view))
		self.tell(ctx, entry, fmt.Sprintf("[sidecar] Your call %s (%s) changed what it would do since the person saw it, "+
			"so it did not run: it waits on a new approval showing what changed, %s.", entry.toolCall.Id, entry.toolCall.Name,
			view.WaitingOn))
		return false
	case err != nil:
		self.settle(ctx, entry, HarnessParkedRefused, "it was approved, and refused at its check: "+err.Error())
		return true
	}
	text := ""
	if ran != nil && ran.result != nil {
		text = ran.result.Text
	}
	self.settle(ctx, entry, HarnessParkedRan, "it was approved and ran: "+harnessParkedResultText(text,
		self.harness.settings.ParkedResultByteCount))
	return true
}

// A result's text cut to limit bytes at a rune's start, saying so.
func harnessParkedResultText(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	cut := max(limit, 0)
	for 0 < cut && cut < len(text) && text[cut]&0xC0 == 0x80 {
		cut -= 1
	}
	return text[:cut] + fmt.Sprintf(" [sidecar] … %d more bytes of the result are in the record.", len(text)-cut)
}

// Ends entry with outcome: call_resumed, and the message.
func (self *harnessParkedCalls) settle(ctx context.Context, entry *harnessParkedCall, outcome HarnessParkedOutcome, what string) {
	self.stateLock.Lock()
	entry.view.Outcome = outcome
	view := entry.view
	self.stateLock.Unlock()
	self.emit(entry.agent.id, newHarnessParkedEvent(HarnessEventCallResumed, &view))
	self.tell(ctx, entry, fmt.Sprintf("[sidecar] Your call %s (%s, which waited on %s): %s", entry.toolCall.Id,
		entry.toolCall.Name, view.WaitingOn, what))
}

// Tells the agent between turns, logging a message that does not reach it.
func (self *harnessParkedCalls) tell(ctx context.Context, entry *harnessParkedCall, text string) {
	if ctx.Err() != nil {
		return
	}
	if err := entry.agent.deliverLater(ctx, text); err != nil && !errors.Is(err, ErrHarnessAgentClosed) {
		self.harness.log.Warningf("[harness]a parked call's result did not reach its agent: %v", err)
	}
}

// Drops entry from the parked calls.
func (self *harnessParkedCalls) forget(entry *harnessParkedCall) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.agents[entry.agent.id], entry.view.Id)
	if len(self.agents[entry.agent.id]) == 0 {
		delete(self.agents, entry.agent.id)
	}
}

// Emits a parked-call event, logging one that does not emit.
func (self *harnessParkedCalls) emit(agentId Id, event *HarnessEvent) {
	if _, err := self.harness.publishEvent(agentId, event, nil); err != nil && !errors.Is(err, ErrHarnessAgentClosed) {
		self.harness.log.Warningf("[harness]a parked call's event did not emit: %v", err)
	}
}

// Builds call_parked or call_resumed.
func newHarnessParkedEvent(eventType HarnessEventType, call *HarnessParkedCall) *HarnessEvent {
	event := NewHarnessEvent(eventType)
	event.fields.set("parked", call)
	return event
}

// The parked call a call_parked or call_resumed carries, nil for any other event.
func (self *HarnessEvent) ParkedCall() *HarnessParkedCall {
	call := &HarnessParkedCall{}
	if (self.Type != HarnessEventCallParked && self.Type != HarnessEventCallResumed) || !self.Decode("parked", call) ||
		call.Id == (Id{}) {
		return nil
	}
	return call
}

// Registers the parked-call events with their terminal renderings.
func init() {
	RegisterHarnessEventType(HarnessEventCallParked, renderHarnessParked)
	RegisterHarnessEventType(HarnessEventCallResumed, renderHarnessParked)
}

// A parked call's card as one line.
func renderHarnessParked(event *HarnessEvent) ([]string, error) {
	call := event.ParkedCall()
	if call == nil {
		return nil, ErrHarnessEventInvalid
	}
	if event.Type == HarnessEventCallParked {
		return []string{fmt.Sprintf("Parked %s (%s): waiting on %s", call.ToolName, call.CallId, call.WaitingOn)}, nil
	}
	return []string{fmt.Sprintf("Parked %s (%s): %s", call.ToolName, call.CallId, call.Outcome)}, nil
}

// Hands text to the agent between turns (§34.6's message): a steer while it runs, else a follow-up that starts a run on
// it. A run that ends before it takes the steer is resumed on it once idle. The text is the run's own, trusted while
// the run is untainted.
func (self *harnessAgent) deliverLater(ctx context.Context, text string) error {
	origin := HarnessRunOrigin(self.run.Id(), self.id, self.run.Tainted())
	for {
		err := self.PromptAs(ctx, origin, text, nil)
		if !errors.Is(err, ErrHarnessAgentRunning) {
			return err
		}
		if err := self.admit(ctx, origin); err != nil {
			return err
		}
		queued := &harnessQueued{text: text, origin: origin}
		idle, steered := func() (chan struct{}, bool) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.closed {
				return nil, true
			}
			if !self.running {
				return nil, false
			}
			self.steering = append(self.steering, queued)
			return self.idle, true
		}()
		if !steered {
			continue
		}
		if idle == nil {
			return ErrHarnessAgentClosed
		}
		steering, followUps := self.queues()
		self.emit(NewHarnessQueueUpdateEvent(steering, followUps))
		go self.resumeOnLater(ctx, idle, queued)
		return nil
	}
}

// Once the run that took a later message's steer is idle, a steer it never took starts a run of its own.
func (self *harnessAgent) resumeOnLater(ctx context.Context, idle chan struct{}, queued *harnessQueued) {
	// a watcher, holding no one's work: the steer waits in the queue meanwhile
	harnessAwaitUnseen(ctx, idle)
	if ctx.Err() != nil {
		return
	}
	left := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		index := slices.Index(self.steering, queued)
		if index < 0 {
			return false
		}
		self.steering = slices.Delete(self.steering, index, index+1)
		return true
	}()
	if left {
		if err := self.deliverLater(ctx, queued.text); err != nil && !errors.Is(err, ErrHarnessAgentClosed) {
			self.harness.log.Warningf("[harness]a later message did not reach its agent: %v", err)
		}
	}
}
