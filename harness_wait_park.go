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
// The deadline withdraws later calls locally (§35.9). A call with a native disclosure, confirmation or connection waits
// on the broker, separately from an O approval. A daemon that restarts takes its parked calls up again
// (harness_wait_reopen.go).
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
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

// What a parked call waits for, for an app's own words: WaitingOn has it in English, for the model and for ur.
type HarnessCallNeed string

const (
	HarnessNeedApproval HarnessCallNeed = "approval"
	// typed by the person into the device's own dialog (§37.15), on the device the run is on and no other
	HarnessNeedPrivateInput HarnessCallNeed = "private_input"
	// that device can't ask for it, ErrHumanInputNotHere: the call was refused
	HarnessNeedPrivateInputNotHere HarnessCallNeed = "private_input_not_here"
	// the end of the person's edit of a file, NeedOf its path
	HarnessNeedFile HarnessCallNeed = "file"
	// the person's acknowledgment of a disclosure, NeedOf its id
	HarnessNeedDisclosure HarnessCallNeed = "disclosure"
	HarnessNeedConnection HarnessCallNeed = "connection"
	// a yes in a dialog of the harness, which is no approval
	HarnessNeedConfirmation HarnessCallNeed = "confirmation"
)

// The details of a call refused at once for want of need, which its events and its record carry beside its text.
type harnessNeedDetails struct {
	Need HarnessCallNeed `json:"need"`
}

// The details for err, nil for one that names no need.
func harnessNeedDetailsOf(err error) json.RawMessage {
	if !errors.Is(err, ErrHumanInputNotHere) {
		return nil
	}
	details, _ := json.Marshal(&harnessNeedDetails{Need: HarnessNeedPrivateInputNotHere})
	return details
}

// The notice a parked call's answer carries.
const harnessParkedNotice = "This hasn't happened yet. Go on with work that doesn't need it; its result comes as a message."

// The before-hook's answer where the loop parks the call: the action waits for this person's approval.
type harnessParkedError struct {
	HumanId    Id
	File       *fileHoldWait
	Dialog     *HarnessUiRequest
	ApprovalId Id
	Kind       SidecarActionKind
	// the action presented for the approval
	Action *StoredCanonicalAction
	// what the person's yes to it rests on (harness_crossing_rights.go), nil for an action that names nothing
	facts []harnessYesFact
	// the request's not_after, zero where it names none
	NotAfter time.Time
	// what was known of acts that may have been done, as the request was made (harnessOpenActs.judgedVersion)
	actVersion uint64
	// the approval is another action's of the session (ApprovalPendingError.Shared)
	shared bool
}

// Names the approval it waits on.
func (self *harnessParkedError) Error() string {
	if self.HumanId != (Id{}) {
		return harnessHumanWaitingOn
	}
	if self.File != nil {
		return self.File.reason
	}
	if self.Dialog != nil {
		return "the call is parked on a " + string(self.Dialog.Method)
	}
	return fmt.Sprintf("the call is parked on approval %s", self.ApprovalId)
}

// What the call's answer says first, "" for what every such answer says beside what it waits for.
func (self *harnessParkedError) notice() string {
	if self.Kind != SidecarActionRepositoryCreate || self.Action == nil {
		return ""
	}
	create, err := parseRepositoryCreate(self.Action.Action.GetDeviceAction())
	if err != nil {
		return ""
	}
	return repositoryWaitsText(create.Name)
}

// What the call waits for, and of what.
func (self *harnessParkedError) need() (HarnessCallNeed, string) {
	switch {
	case self.HumanId != (Id{}):
		return HarnessNeedPrivateInput, ""
	case self.File != nil:
		return HarnessNeedFile, self.File.path
	case self.Dialog == nil:
		return HarnessNeedApproval, ""
	case self.Dialog.Method == HarnessUiDisclosure:
		return HarnessNeedDisclosure, self.Dialog.DisclosureId
	case self.Dialog.Method == HarnessUiConnect:
		return HarnessNeedConnection, ""
	default:
		return HarnessNeedConfirmation, ""
	}
}

// A parked call as call_parked, call_resumed and the run's card show it.
type HarnessParkedCall struct {
	Later           bool   `json:"later,omitempty"`
	LocalWithdrawal bool   `json:"local_withdrawal,omitempty"`
	Id              Id     `json:"parked"`
	RunId           Id     `json:"run"`
	AgentId         Id     `json:"agent"`
	CallId          string `json:"call"`
	ToolName        string `json:"tool"`
	Row             string `json:"row"`
	WaitingOn       string `json:"waiting_on"`
	// a HarnessNeed*; "" from a harness of an earlier release
	Need       HarnessCallNeed `json:"need,omitempty"`
	NeedOf     string          `json:"need_of,omitempty"`
	ApprovalId Id              `json:"approval"`
	// the approval it waited on before its effect changed, where it went back to the person
	ChangedFrom *Id                  `json:"changed_from,omitempty"`
	ParkedAt    time.Time            `json:"parked_at"`
	Expires     time.Time            `json:"expires"`
	Outcome     HarnessParkedOutcome `json:"outcome,omitempty"`
	// it ended, and nothing says whether it ran
	isUnknown bool
	// what its answer says first, in the place of harnessParkedNotice; "" for that
	notice string
}

// The row a parked approval of kind waits under (Appendix K): an enclave's create, egress or delete K-54, a budget
// raise K-55, a composed URL K-56, a tainted send K-57, a calendar write K-58, a service's write K-59, a support
// message K-81, and the rest of DESIGN §16.5's O tier K-29.
var harnessParkedRows = map[SidecarActionKind]string{
	SidecarActionDeliveryReview:      "K-139",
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

// The review decision belongs to the person even if the call cannot
// enter the parked queue. No agent approval satisfies this row.
func harnessParkedCause(row string) HarnessWaitCause {
	if row == "K-139" {
		return HarnessWaitPerson
	}
	return HarnessWaitApproval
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
	limit    time.Duration
	start    sync.Once
	deadline time.Time
}

// Begin the shared countdown exactly once. An individual request can expire
// sooner without using up any other action's remaining time.
func (self *harnessParkPolicy) expiresAt(now, requestDeadline time.Time) time.Time {
	self.start.Do(func() {
		if self.limit > 0 {
			self.deadline = now.Add(self.limit)
		}
	})
	if requestDeadline.Before(self.deadline) {
		return requestDeadline
	}
	return self.deadline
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

// Applies a schedule's checked pause limit from the first action that parks.
// Set it once before starting the run. A run that never parks uses no pause time.
func (self *HarnessRun) ParkUnderFor(row string, limit time.Duration) error {
	if row != "K-86" || limit <= 0 {
		return fmt.Errorf("%w: %q for %s", ErrHarnessWaitInvalid, row, limit)
	}
	self.parkPolicy.Store(&harnessParkPolicy{row: row, limit: limit})
	return nil
}

// One parked call and what remaking it needs.
type harnessParkedCall struct {
	calendar *calendarParkedSource
	// harnessParkedError's, of its last request, and whether the call is made again since it changed
	actVersion uint64
	isJudged   bool
	// The first registered kind 31 wait stays personal even if the
	// original effect subsequently needs its own independent approval.
	failedDelivery *HarnessReview
	mailOrigin     harnessMailOrigin
	mailPending    bool
	reviewRequired bool
	review         *harnessReviewBinding
	enclaveLaunch  *EnclaveToolPending
	timer          *harnessTimedAction
	background     bool
	// whom the agent worked for as the call was parked, for its result; nil after a restart (harness_guest_budget.go)
	work *harnessWork
	file *fileHoldWait
	// Drop cancels only this watch. The registry lock protects thread and execution ownership.
	pending   context.Context
	cancel    context.CancelFunc
	threadId  Id
	executing bool
	// every request the call waited on, the newest last
	approvalIds []Id
	tier        string
	dialog      *HarnessUiRequest
	answer      *harnessDialogAnswer
	// It waits for a yes to an outside repository, which the person may put on their list instead: a request that was
	// withdrawn has the call made again, and the list says whether it runs (git_host_tool.go).
	repositoryUse bool
	withdrawn     bool
	// It waits on the request of another action of its session, for a yes that this one needs too (ApprovalPendingError.Shared):
	// that one withdrawn, it is made again and asks for itself.
	shared   bool
	view     HarnessParkedCall
	agent    *harnessAgent
	spec     *HarnessToolSpec
	tool     HarnessTool
	toolCall *HarnessPiToolCall
	human    *harnessHumanPrompt
	// the action its approval was asked for, nil without one
	action *StoredCanonicalAction
	// what the yes to that action rests on, as its card was made
	facts []harnessYesFact
	// what the call came to once it was made again, a failed one's too, nil until then
	decided *harnessCallResult
	// Read back after a restart that lost what making the call again needs (harness_wait_reopen.go).
	lost bool
	// The leaf as the call first parked, beneath the message that made it. Its records hang there, however far the run
	// has gone on, so that no later call of the same id is taken for it.
	askedAt string
	// Whether a record of it is journaled, from which the next daemon takes it up.
	kept bool
}

// Every agent's parked calls.
type harnessParkedCalls struct {
	screen    harnessKeyQueue
	harness   *Harness
	stateLock sync.Mutex
	// by agent, then by parked id
	agents map[Id]map[Id]*harnessParkedCall
	// A call that saw a pending decision can still be unwinding its preflight.
	reservations map[*HarnessCall]bool
}

// None parked.
func newHarnessParkedCalls(harness *Harness) *harnessParkedCalls {
	return &harnessParkedCalls{harness: harness, agents: map[Id]map[Id]*harnessParkedCall{}, reservations: map[*HarnessCall]bool{}}
}

// Reserve the last available place under the same lock that publishes a parked
// call. Independent keys can wait on the person's decision at the same time.
func (self *harnessParkedCalls) reserve(call *HarnessCall) bool {
	if !self.harness.settings.ParkCalls || call.agent != nil && !call.agent.controls.ParkCalls.enabled(true) {
		return false
	}
	if call.resumingTier != "" {
		return true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.reservations[call] {
		return true
	}
	count := len(self.agents[call.agentId])
	for other := range self.reservations {
		if other.agentId == call.agentId {
			count++
		}
	}
	if count >= self.harness.settings.ParkedCallCount {
		return false
	}
	self.reservations[call] = true
	return true
}

// Release a preflight that failed or returned before it could park.
func (self *harnessParkedCalls) release(call *HarnessCall) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.reservations, call)
}

// Whether a call of agent's run is parked on an approval its person has not decided.
func (self *harnessParkedCalls) waitsForApproval(agent *harnessAgent) bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, entry := range self.agents[agent.id] {
		if entry.view.Outcome == "" && entry.view.ApprovalId != (Id{}) && !entry.executing && harnessParkedCause(entry.view.Row) == HarnessWaitApproval {
			return true
		}
	}
	return false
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
				if view.ChangedFrom != nil {
					previous := *view.ChangedFrom
					view.ChangedFrom = &previous
				}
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
	// Lines that stand before everything else, also before what a script printed; "" for none.
	first   string
	text    string
	details json.RawMessage
}

// Parks call, whose before-hook answered parked, and starts its watch on the agent's life. Answers the model's text.
func (self *harnessParkedCalls) park(agent *harnessAgent, call *HarnessCall, spec *HarnessToolSpec, tool HarnessTool,
	toolCall *HarnessPiToolCall, parked *harnessParkedError) *harnessParkedAnswer {
	if err := call.run.schedule.enter(); err != nil {
		self.release(call)
		return &harnessParkedAnswer{text: "The scheduled run stopped. This action did not run."}
	}
	now := self.harness.clock.Now()
	row, expires := harnessParkedRowOf(parked.Kind), now.Add(self.harness.settings.ParkedCallTimeout)
	if !parked.NotAfter.IsZero() {
		expires = parked.NotAfter
	}
	if call.reviewRequired && call.review != nil && call.review.review != nil && call.review.review.approval != nil {
		signed := time.UnixMilli(call.review.review.approval.ExpiresMillis)
		if signed.Before(expires) {
			expires = signed
		}
	}
	waitingOn := ""
	if parked.HumanId != (Id{}) {
		row = "K-100"
		waitingOn = harnessHumanWaitingOn
	} else if parked.File != nil {
		row = "K-102"
		waitingOn = parked.File.reason
	} else if parked.Dialog != nil {
		row = parked.Dialog.waitRow
		waitingOn = parked.Dialog.waitingOn()
	} else {
		waitingOn = harnessParkedWaitingOn(self.harness, parked.ApprovalId, toolCall.Name)
	}
	if policy := call.run.parkPolicy.Load(); policy != nil {
		if parked.Dialog == nil && parked.HumanId == (Id{}) && parked.File == nil && parked.Kind != SidecarActionDeliveryReview {
			row = policy.row
		}
		expires = policy.expiresAt(now, expires)
	}
	need, needOf := parked.need()
	pending, cancel := context.WithCancel(agent.lifeCtx)
	leaf := func() string {
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		return agent.leafNodeId
	}()
	entry := &harnessParkedCall{
		askedAt:    leaf,
		calendar:   captureCalendarParkedSource(agent, tool),
		actVersion: parked.actVersion,
		mailOrigin: call.mailOrigin, mailPending: call.mailPending,
		reviewRequired: call.reviewRequired, review: call.review,
		enclaveLaunch: call.enclaveLaunch,
		file:          parked.File,
		background:    call.job != nil && call.job.background,
		work:          call.forWork(),
		repositoryUse: parked.Kind == SidecarActionGitRepositoryUse,
		shared:        parked.shared,
		pending:       pending, cancel: cancel,
		view: HarnessParkedCall{Later: call.timer != nil, Id: NewId(), RunId: call.run.Id(), AgentId: agent.id, CallId: toolCall.Id,
			ToolName: toolCall.Name, Row: row, WaitingOn: waitingOn, Need: need, NeedOf: needOf,
			ApprovalId: parked.ApprovalId, ParkedAt: now, Expires: expires, notice: parked.notice()},
		agent: agent, spec: spec, tool: tool, toolCall: toolCall, dialog: parked.Dialog, human: call.human, tier: call.tier,
		approvalIds: threadApprovalIds(nil, []Id{parked.ApprovalId}),
		action:      parked.Action, facts: parked.facts,
	}
	if call.run.schedule != nil && parked.Kind == SidecarActionDeliveryReview && call.reviewRequired &&
		call.review != nil && call.review.review != nil && parked.ApprovalId != (Id{}) {
		entry.failedDelivery = call.review.failed
	}
	self.stateLock.Lock()
	delete(self.reservations, call)
	if self.agents[agent.id] == nil {
		self.agents[agent.id] = map[Id]*harnessParkedCall{}
	}
	self.agents[agent.id][entry.view.Id] = entry
	view := entry.view
	self.stateLock.Unlock()
	agent.parkWork(1)
	self.emit(agent.id, newHarnessParkedEvent(HarnessEventCallParked, &view))
	self.keep(entry, view, entry.waitsForRequestAlone())
	if view.Later {
		entry.timer = agent.watchLater(func() { self.withdrawLater(entry) })
		if agent.recordTimedPark(view) != nil || !entry.timer.available() {
			self.withdrawLater(entry)
		}
	}
	agent.goWaking(func() { self.watch(entry) })
	return view.answer()
}

// The parked call's own result, which the model reads until the message that ends it comes.
func (self *HarnessParkedCall) answer() *harnessParkedAnswer {
	answer, first := struct {
		Parked    Id     `json:"parked"`
		WaitingOn string `json:"waiting_on"`
		Notice    string `json:"notice,omitempty"`
	}{Parked: self.Id, WaitingOn: self.WaitingOn, Notice: harnessParkedNotice}, ""
	if self.notice != "" {
		// what an agent goes by isn't left to the end of a line
		first, answer.Notice = self.notice+"\n", ""
	}
	text, _ := json.Marshal(answer)
	details, _ := json.Marshal(self)
	return &harnessParkedAnswer{first: first, text: string(text), details: details}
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
	ctx := context.WithValue(entry.agent.workContext(entry.pending), harnessParkedDeadlineKey{}, true)
	defer func() { entry.agent.run.schedule.leave(self.unsettledEnd(entry)) }()
	defer entry.cancel()
	defer entry.timer.close()
	defer self.forget(entry)
	if ctx.Err() != nil {
		return
	}
	for entry.human != nil || entry.file != nil || entry.dialog != nil {
		if entry.human != nil {
			if self.watchHuman(ctx, entry) {
				return
			}
		} else if entry.file != nil {
			if self.watchFile(ctx, entry) {
				return
			}
		} else if self.watchDialog(ctx, entry) {
			return
		}
	}
	if entry.lost && entry.view.ApprovalId == (Id{}) {
		self.settleUnknown(ctx, entry, HarnessParkedWithdrawn, harnessParkedLostText(true))
		return
	}
	if self.harness.approvals == nil || entry.view.ApprovalId == (Id{}) {
		self.settle(ctx, entry, HarnessParkedRefused, "the request is unavailable")
		return
	}
	// each move of the approvals closes the current wait's ready, or is kept for the next wait where none waits
	var movedLock sync.Mutex
	var ready chan struct{}
	missed := false
	move := func() {
		movedLock.Lock()
		defer movedLock.Unlock()
		if ready != nil {
			close(ready)
			ready = nil
		} else {
			missed = true
		}
	}
	defer self.harness.approvals.AddUpdateCallback(func(approvalId Id) { move() })()
	openActs := &entry.agent.run.openActs
	defer openActs.addCallback(move)()

	var seen *ApprovalStatus
	for {
		if entry.human != nil {
			if self.watchHuman(ctx, entry) {
				return
			}
			seen = nil
			continue
		}
		if entry.file != nil {
			if self.watchFile(ctx, entry) {
				return
			}
			seen = nil
			continue
		}
		if entry.dialog != nil {
			if self.watchDialog(ctx, entry) {
				return
			}
			seen = nil
			continue
		}
		movedLock.Lock()
		missed = false
		movedLock.Unlock()
		approvalId := entry.view.ApprovalId
		status, err := self.harness.approvals.Status(approvalId)
		if err != nil {
			self.settleUnknown(ctx, entry, HarnessParkedRefused, fmt.Sprintf("its approval %s does not read: %v", approvalId, err))
			return
		}
		switch status.State {
		case ApprovalStatusDenied, ApprovalStatusCancelled:
			entry.agent.run.emitResolved(approvalId)
			if status.State == ApprovalStatusCancelled && self.droppedElsewhere(entry) {
				return
			}
			if status.State == ApprovalStatusCancelled && (entry.repositoryUse || entry.shared) {
				entry.repositoryUse, entry.withdrawn = false, true
				if self.remake(ctx, entry) {
					return
				}
				continue
			}
			if tool, answers := entry.tool.(harnessAnsweredTool); answers {
				if text, isDone := tool.answered(ctx, approvalId, entry.action); isDone {
					self.settle(ctx, entry, HarnessParkedRan, text)
					return
				} else if text != "" {
					self.settle(ctx, entry, HarnessParkedDenied, text)
					return
				}
			}
			what := fmt.Sprintf("the person %s it, so it did not run", status.State)
			if entry.shared {
				what = "the person said no to the change that asked for both, so it did not run"
			}
			self.settle(ctx, entry, HarnessParkedDenied, what)
			return
		case ApprovalStatusExpired:
			entry.agent.run.emitResolved(approvalId)
			self.settle(ctx, entry, HarnessParkedExpired, "its approval expired with no decision, so it did not run")
			return
		}
		if entry.lost {
			self.settle(ctx, entry, HarnessParkedWithdrawn, harnessParkedLostText(false))
			return
		}
		actVersion := openActs.judgedVersion()
		isJudged := actVersion != entry.actVersion
		if isJudged || status.State != ApprovalStatusPending && (seen == nil || seen.ApprovalId != approvalId || harnessApprovalMoved(seen, status)) {
			seen, entry.actVersion, entry.isJudged = status, actVersion, isJudged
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
		wait := &HarnessWait{Row: entry.view.Row, Cause: harnessParkedCause(entry.view.Row), Holds: HarnessWaitHoldsCall,
			On: entry.view.WaitingOn, Deadline: entry.view.Expires, RunId: entry.view.RunId, AgentId: entry.view.AgentId,
			CallId: entry.view.CallId}
		expired := errors.New("expired")
		resume := harnessObserveWorkWait(ctx, entry.view.RunId, entry.view.AgentId, "waiting for approval",
			AgentWorkAttentionApproval, approvalId.String())
		err = self.harness.Wait(ctx, wait, next, func() error { return expired })
		resume()
		movedLock.Lock()
		ready = nil
		movedLock.Unlock()
		switch {
		case errors.Is(err, expired):
			self.settle(ctx, entry, HarnessParkedExpired, "no decision came by "+self.harness.timeZone().TimeText(entry.view.Expires)+
				", so it did not run")
			return
		case ctx.Err() != nil:
			// the agent closed: its parked calls end with it, unrun
			return
		case err != nil:
			self.settleError(ctx, entry, HarnessParkedRefused, "", err)
			return
		}
	}
}

// How the message that ends a parked call goes on before the call's own answer, which a run opened again reads there
// (harness_deadline_refused_kept.go).
const (
	harnessParkedRanWords         = "it was approved and ran: "
	harnessParkedRefusedWords     = "it was approved, and refused at its check: "
	harnessParkedFileRanWords     = "the editor released the file and the checked write ran: "
	harnessParkedFileRefusedWords = "the editor released the file, but the write was refused: "
	// once it is known what another device of the person did before
	harnessParkedJudgedRanWords     = "it needs no answer any more and ran: "
	harnessParkedJudgedRefusedWords = "it was refused at its check: "
)

// Makes entry's call again now its approval moved. Answers true once the call is settled: it ran, or was refused at
// its check; false where it parked again, on the same approval (a decision the gate did not count) or a new one.
func (self *harnessParkedCalls) remake(ctx context.Context, entry *harnessParkedCall) bool {
	expired := "its approval expired before the call could run"
	refused := harnessParkedRefusedWords
	succeeded := harnessParkedRanWords
	if entry.isJudged {
		// what another device did before is known by now, and nobody may have decided
		refused, succeeded = harnessParkedJudgedRefusedWords, harnessParkedJudgedRanWords
	}
	if entry.view.Row == "K-102" {
		expired = "in_use: the edit wait expired before the call could run"
		refused = harnessParkedFileRefusedWords
		succeeded = harnessParkedFileRanWords
	}
	withdrawn := entry.withdrawn
	entry.withdrawn = false
	if withdrawn {
		refused = "its request was withdrawn, and the call was refused at its check: "
		succeeded = "its request was withdrawn, and the call was made again: "
	}

	var claim *harnessKeyClaim
	release := func() { entry.agent.workspaceRef.keyQueue.release(claim) }
	transferred := false
	defer func() {
		if !transferred {
			release()
		}
	}()
	var stopped error
	for {
		isHeld := entry.agent.awaitSession(ctx, entry)
		claim = entry.agent.workspaceRef.keyQueue.reserveCall(entry.agent.id, entry.agent.callKeys(entry.tool, entry.toolCall.Arguments), entry.toolCall.Id)
		if err := claim.acquireUntil(ctx, entry.agent, entry.view.Expires); err != nil {
			if ctx.Err() == nil {
				self.settle(ctx, entry, HarnessParkedExpired, expired)
			}
			return true
		}
		// Remaking bypasses invokeCall. The approval and the invocation keys cannot
		// prove a suspended device still holds the session after another device took over.
		stopped = entry.agent.sessionResumes(ctx, entry)
		if !isHeld || !errors.Is(stopped, ErrSessionActionWaits) || !entry.agent.lease.admitsWork() || !self.harness.clock.Now().Before(entry.view.Expires) {
			break
		}
		// the network went while the call waited for its keys: others may have them until it is back
		release()
	}
	if stopped != nil && (ctx.Err() != nil || !entry.agent.lease.admitsWork()) {
		// the session is lost, or the app ends: the call ends with it, unrun
		return true
	}
	if !self.harness.clock.Now().Before(entry.view.Expires) {
		self.settle(ctx, entry, HarnessParkedExpired, expired)
		return true
	}
	if stopped != nil {
		self.settleError(ctx, entry, HarnessParkedRefused, "", stopped)
		return true
	}
	if !entry.timer.available() {
		self.withdrawLater(entry)
		return true
	}
	if !self.beginRemake(entry) {
		return true
	}
	defer func() {
		self.endRemake(entry)
		if !entry.timer.available() {
			self.withdrawLater(entry)
		}
	}()
	ctx = harnessKeyClaimContext(ctx, claim)
	call := entry.agent.newLoopCall(entry.agent.run, entry.toolCall)
	call.parkedInvocation = entry.view.Id
	call.timer = entry.timer
	call.parkable = func() bool { return true }
	call.resumingTier = entry.tier
	call.enclaveLaunch = entry.enclaveLaunch
	call.mailOrigin, call.mailPending = entry.mailOrigin, entry.mailPending
	call.reviewUntil = entry.view.Expires
	if entry.work != nil {
		call.work = entry.work
	}
	call.reviewRequired = entry.reviewRequired
	call.review = entry.review
	human := entry.human
	call.human = human
	entry.human = nil
	previousAnswer := entry.answer
	call.dialogAnswer = previousAnswer
	entry.answer = nil
	if entry.view.ApprovalId != (Id{}) && !withdrawn {
		call.announcedApprovals = []Id{entry.view.ApprovalId}
		call.parkedAction, call.parkedFacts = entry.action, entry.facts
	}
	// Fresh authority and version checks still precede job admission. Keep a
	// resumed dialog synchronous until its original interaction is complete.
	run := func(ctx context.Context, job *harnessJob) *harnessCallResult {
		defer release()
		call.job = job
		var update func(*HarnessToolUpdate)
		if job != nil {
			job.later = entry.timer != nil
			update = func(partial *HarnessToolUpdate) { job.update(partial.Text) }
		}
		ran, err := harnessRunToolCall(ctx, call, entry.spec, entry.tool, entry.toolCall.Arguments, update)
		self.humanUnused(ctx, entry, human)
		result := &harnessCallResult{toolCall: entry.toolCall, keep: true, builtIn: entry.spec.BuiltIn, resumeError: err,
			commandStarted: call.commandStarted.Load()}
		if err != nil {
			result.isError = true
			result.text = harnessQuoteOwnLines(err.Error())
			result.noteUnparsed(err)
		} else if ran != nil && ran.result != nil {
			result.taintJob = ran.taintJob
			result.files = ran.files
			// what the run's check reads of the write, as of one that never waited
			result.readback, result.writtenPath, result.executed = call.readback, ran.result.writtenPath, entry.toolCall
			ran.result.tellChange(entry.toolCall.Name)
			result.text = entry.agent.answerText(ctx, call, ran.result)
			result.note = ran.result.note
			result.keep = ran.keep
			result.untrusted = ran.result.Trust == HarnessToolUntrusted
			if result.keep && entry.calendar != nil {
				result.calendarProposals = entry.agent.bindCalendarProposals(entry.tool, result, ran.result.calendarProposals)
			}
		}
		return result
	}
	transferred = true
	var answer *harnessCallResult
	if entry.dialog == nil && harnessJobEligible(entry.toolCall.Name) && entry.agent.jobsEnabled() {
		answer = entry.agent.runJobCall(ctx, entry.toolCall, entry.background, run)
	} else {
		answer = run(ctx, nil)
	}
	// The original parked receipt is already journaled. This message
	// must never lend its links to that receipt or a later execution.
	defer answer.files.discard()
	err := answer.resumeError
	if answer.isError && err == nil {
		err = errors.New(answer.text)
	}
	parked := (*harnessParkedError)(nil)
	// The same call can park first on K-30 and then on the separate
	// one-use approval. Preserve only the exact confirmed review.
	if previousAnswer != nil && previousAnswer.request != nil && previousAnswer.response != nil &&
		previousAnswer.request.continuationReview != "" && previousAnswer.request.continuationReview == previousAnswer.response.continuationReview &&
		errors.As(err, &parked) && parked.ApprovalId != (Id{}) {
		entry.answer = previousAnswer
	}
	switch {
	case errors.As(err, &parked) && parked.HumanId != (Id{}):
		if call.human == nil || call.human.request.RequestId != parked.HumanId {
			self.settle(ctx, entry, HarnessParkedRefused, "declined")
			return true
		}
		self.stateLock.Lock()
		entry.human = call.human
		entry.dialog = nil
		entry.view.ApprovalId = Id{}
		entry.view.Row = "K-100"
		entry.view.WaitingOn = harnessHumanWaitingOn
		entry.view.Need, entry.view.NeedOf = parked.need()
		if parked.NotAfter.Before(entry.view.Expires) {
			entry.view.Expires = parked.NotAfter
		}
		view := entry.view
		self.stateLock.Unlock()
		self.emit(entry.agent.id, newHarnessParkedEvent(HarnessEventCallParked, &view))
		return false
	case errors.As(err, &parked) && parked.File != nil:
		self.parkFileAgain(entry, parked)
		return false
	case errors.As(err, &parked) && parked.Dialog != nil:
		self.stateLock.Lock()
		entry.dialog = parked.Dialog
		entry.view.ApprovalId = Id{}
		entry.view.Row = parked.Dialog.waitRow
		entry.view.WaitingOn = parked.Dialog.waitingOn()
		entry.view.Need, entry.view.NeedOf = parked.need()
		view := entry.view
		self.stateLock.Unlock()
		self.emit(entry.agent.id, newHarnessParkedEvent(HarnessEventCallParked, &view))
		return false
	case errors.As(err, &parked) && parked.ApprovalId == entry.view.ApprovalId:
		return false
	case errors.As(err, &parked):
		// its action is not what the person approved: a new request, showing what changed
		waitingOn := harnessParkedWaitingOn(self.harness, parked.ApprovalId, entry.toolCall.Name)
		self.stateLock.Lock()
		entry.repositoryUse = parked.Kind == SidecarActionGitRepositoryUse
		wasShared := entry.shared
		entry.shared = parked.shared
		was := entry.view.ApprovalId
		entry.dialog = nil
		entry.view.Row = harnessParkedRowOf(parked.Kind)
		if policy := call.run.parkPolicy.Load(); policy != nil && parked.Kind != SidecarActionDeliveryReview {
			entry.view.Row = policy.row
		}
		if was != (Id{}) {
			entry.view.ChangedFrom = &was
		}
		entry.view.ApprovalId = parked.ApprovalId
		entry.approvalIds = threadApprovalIds(entry.approvalIds, []Id{parked.ApprovalId})
		filed := entry.threadId != (Id{})
		entry.action, entry.facts = parked.Action, parked.facts
		entry.view.WaitingOn = waitingOn
		entry.view.Need, entry.view.NeedOf = parked.need()
		if !parked.NotAfter.IsZero() && parked.NotAfter.Before(entry.view.Expires) {
			entry.view.Expires = parked.NotAfter
		}
		entry.view.Outcome = HarnessParkedChanged
		view := entry.view
		self.stateLock.Unlock()
		if view.Later && entry.agent.recordTimedPark(view) != nil {
			entry.timer.close()
			return true
		}
		self.keep(entry, view, entry.waitsForRequestAlone())
		if was != (Id{}) {
			entry.agent.run.emitResolved(was)
		}
		self.emit(entry.agent.id, newHarnessParkedEvent(HarnessEventCallResumed, &view))
		why := "changed what it would do since the person saw it, so it did not run: it waits on a new approval showing what changed"
		if wasShared {
			why = "did not run yet: it waited on the approval of another change, which gave no yes to this one"
		}
		if entry.isJudged {
			why = "did not run yet: what another device of the person did before is known by now, so it waits on a new approval that says so"
		}
		switch self.effectOf(entry) {
		case harnessParkedMayBeDone:
			why = "began before, and nothing says whether it took effect: it waits on a new approval"
		case harnessParkedPartDone, harnessParkedDone:
			why = "did a part of its work that was approved, and waits on a new approval for the rest"
		}
		self.tell(ctx, entry, fmt.Sprintf("[sidecar] Your call %s (%s) %s, %s.", entry.toolCall.Id, entry.toolCall.Name, why,
			view.WaitingOn), nil, nil)
		if filed {
			// its Drop takes the new request back too
			entry.agent.fileParkedThreads(ctx)
		}
		return false
	case err != nil:
		if !entry.timer.available() {
			return true
		}
		if errors.Is(err, ErrSessionActDone) {
			refused = ""
		}
		entry.decided = answer
		self.settleError(ctx, entry, HarnessParkedRefused, refused, err)
		return true
	}
	text := ""
	if answer.keep {
		text = answer.text
		if self.harness.settings.ParkedResultByteCount < len(text) {
			// checked whole before its beginning alone is shown
			text = entry.agent.run.checkedText(text)
		}
	}
	resultOf := []string{entry.toolCall.Id}
	if answer.isReceipt {
		// it runs on as a job, whose own message brings the result
		resultOf = nil
	}
	entry.decided = answer
	text = harnessParkedResultText(text, self.harness.settings.ParkedResultByteCount)
	if answer.note != "" {
		text += "\n[sidecar] " + answer.note
	}
	self.settleWithCalendar(ctx, entry, HarnessParkedRan, succeeded+text, answer.calendarProposals, resultOf)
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

// Ends entry, which has no result, with outcome: its approval's card, call_resumed, and the message. what says why it did not run, which
// the agent hears where nothing of it can have been done, and else how it stands (harness_wait_effect.go).
func (self *harnessParkedCalls) settle(ctx context.Context, entry *harnessParkedCall, outcome HarnessParkedOutcome, what string) {
	self.settleError(ctx, entry, outcome, what, nil)
}

// Ends entry as settle does. cause is the error that ended it, nil for none, which the agent hears in any case, after what where it did not
// run.
func (self *harnessParkedCalls) settleError(ctx context.Context, entry *harnessParkedCall, outcome HarnessParkedOutcome, what string, cause error) {
	resultOf := []string{entry.toolCall.Id}
	effect := self.effectOf(entry)
	if effect == harnessParkedMayBeDone {
		text := harnessParkedMayBeDoneText
		if entry.lost {
			text = harnessParkedLostText(true)
		}
		if cause != nil {
			text += harnessParkedCauseWords + harnessQuoteOwnLines(cause.Error())
		}
		self.settleUnknown(ctx, entry, outcome, text)
		return
	}
	if effect == harnessParkedDone {
		if cause != nil {
			self.settleAs(ctx, entry, HarnessParkedRan, harnessParkedDoneFailedWords+harnessQuoteOwnLines(cause.Error()), resultOf)
		} else {
			self.settleAs(ctx, entry, HarnessParkedRan, harnessParkedDoneText, resultOf)
		}
		return
	}
	if cause != nil {
		what += harnessQuoteOwnLines(cause.Error())
	}
	if effect == harnessParkedPartDone {
		what = harnessParkedPartDoneWords + what
	}
	self.settleAs(ctx, entry, outcome, what, resultOf)
}

// Ends entry as settle does where nothing says whether it ran. The message brings no result, so an act that the call began stays open
// (harness_act_mark.go).
func (self *harnessParkedCalls) settleUnknown(ctx context.Context, entry *harnessParkedCall, outcome HarnessParkedOutcome, what string) {
	self.stateLock.Lock()
	entry.view.isUnknown = true
	self.stateLock.Unlock()
	self.settleAs(ctx, entry, outcome, what, nil)
}

// Ends entry with outcome, and tells its agent what in one message, which carries the results of the tool calls resultOf. The cards of
// its approvals that nothing waits on any more close.
func (self *harnessParkedCalls) settleAs(ctx context.Context, entry *harnessParkedCall, outcome HarnessParkedOutcome, what string, resultOf []string) {
	self.stateLock.Lock()
	approvalIds := entry.askedWithLock()
	self.stateLock.Unlock()
	entry.agent.run.emitLeft(approvalIds)
	self.settleWithCalendar(ctx, entry, outcome, what, nil, resultOf)
}

// Only a kept, verified result can accompany the one message reporting the final outcome.
func (self *harnessParkedCalls) settleWithCalendar(ctx context.Context, entry *harnessParkedCall, outcome HarnessParkedOutcome, what string, proposals *calendarProposalProjection, resultOf []string) {
	self.stateLock.Lock()
	if entry.view.Outcome == HarnessParkedWithdrawn {
		self.stateLock.Unlock()
		return
	}
	entry.view.Outcome = outcome
	view := entry.view
	self.stateLock.Unlock()
	limit := entry.agent.run.scheduledPauseExpired(&view, self.harness.clock.Now())
	self.emit(entry.agent.id, newHarnessParkedEvent(HarnessEventCallResumed, &view))
	if limit {
		return
	}
	text := harnessParkedEndText(entry.toolCall.Id, entry.toolCall.Name) + view.WaitingOn + "): " + what
	self.tell(ctx, entry, text, entry.calendar.delivery(view, text, proposals), resultOf)
}

// Tells the agent between turns, logging a message that does not reach it.
func (self *harnessParkedCalls) tell(ctx context.Context, entry *harnessParkedCall, text string, calendar *calendarParkedDelivery, resultOf []string) {
	// The call_resumed event is the receipt. Do not launch another
	// turn to report an independent verdict or a person's decision.
	if entry.failedDelivery != nil || ctx.Err() != nil {
		return
	}
	agent := entry.agent
	// A denial can also wake a suspended agent, without going through remake.
	if !agent.sessionHears(ctx) {
		return
	}
	origin := HarnessRunOrigin(agent.run.Id(), agent.id, agent.run.Tainted()).workOf(agent)
	if entry.work != nil {
		origin.work = entry.work
	}
	if err := agent.deliverWake(ctx, &harnessQueued{wake: true, origin: origin, text: text, calendar: calendar, resultOf: resultOf, decided: entry.decided}); err != nil && !errors.Is(err, ErrHarnessAgentClosed) {
		self.harness.log.Warningf("[harness]a parked call's result did not reach its agent: %v", err)
	}
}

// Drops entry from the parked calls.
func (self *harnessParkedCalls) forget(entry *harnessParkedCall) {
	self.stateLock.Lock()
	threadId, view := entry.threadId, entry.view
	delete(self.agents[entry.agent.id], entry.view.Id)
	if len(self.agents[entry.agent.id]) == 0 {
		delete(self.agents, entry.agent.id)
	}
	self.stateLock.Unlock()
	entry.agent.parkWork(-1)
	isOpen := view.Outcome == "" || view.Outcome == HarnessParkedChanged
	if isOpen && (self.leavesOpen(entry, &view) || !entry.agent.lease.open()) {
		// The next daemon takes the call up, or the device that has the session by now. The request waits for the person
		// until then, and so does its thread.
		return
	}
	if version := self.closeThread(threadId, &view); version != nil && view.Outcome != HarnessParkedWithdrawn {
		// a Drop that came while the call ran took nothing back
		self.dropThread(version)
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
		label := "Parked"
		if call.ChangedFrom != nil {
			label = "Changed · Parked"
		}
		return []string{fmt.Sprintf("%s %s (%s): waiting on %s", label, call.ToolName, call.CallId, call.WaitingOn)}, nil
	}
	if call.LocalWithdrawal {
		return []string{fmt.Sprintf("Parked %s (%s) withdrawn locally at the deadline", call.ToolName, call.CallId)}, nil
	}
	return []string{fmt.Sprintf("Parked %s (%s): %s", call.ToolName, call.CallId, call.Outcome)}, nil
}

// A late approval or answer uses the same wake as jobs and children.
// The idle transition claims a queued result exactly once. person is whether text is the person's own answer, and
// decisions are the questions that it says nobody answered.
func (self *harnessAgent) deliverLater(ctx context.Context, text string, person bool, decisions ...HarnessQuestionDecision) error {
	origin := HarnessRunOrigin(self.run.Id(), self.id, self.run.Tainted()).workOf(self)
	return self.deliverWake(ctx, &harnessQueued{origin: origin, text: text, wake: true, person: person, decisions: decisions})
}

// A confirmation belongs to exactly one call, for the request the broker showed.
type harnessDialogAnswer struct {
	request  *HarnessUiRequest
	response *HarnessUiResponse
}

// Detach only native preflight dialogs. Rechecking a disclosure or connection reads the
// live store. Confirmation is consumed once, after the fresh request matches.
func (self *HarnessCall) parkDialog(request *HarnessUiRequest) (*HarnessUiResponse, error) {
	dialog := *request
	dialog.Options = slices.Clone(request.Options)
	dialog.Connect = slices.Clone(request.Connect)
	switch dialog.Method {
	case HarnessUiDisclosure:
		dialog.waitRow = "K-1"
	case HarnessUiConfirm:
		dialog.waitRow = "K-30"
		if self.toolName == "web_search" {
			dialog.waitRow = "K-65"
		}
	case HarnessUiConnect:
		dialog.waitRow = "K-74"
	default:
		return nil, nil
	}
	if answer := self.dialogAnswer; answer != nil {
		self.dialogAnswer = nil
		if dialog.Method == HarnessUiConfirm && reflect.DeepEqual(answer.request, &dialog) {
			return answer.response, nil
		}
	} else if !self.agent.harness.parked.reserve(self) {
		if dialog.continuationReview != "" {
			return nil, ErrSessionEnclaveConfirm
		}
		return nil, nil
	}
	self.parkedDialog = &harnessParkedError{Dialog: &dialog}
	return nil, self.parkedDialog
}

// A public summary contains no query, connection body or free-form text.
func (self *HarnessUiRequest) waitingOn() string {
	switch self.Method {
	case HarnessUiDisclosure:
		return "your acknowledgment of " + self.DisclosureId
	case HarnessUiConnect:
		return "your connection on this device"
	default:
		return "your confirmation"
	}
}

// The screen is shared by all agents. Release it before reacquiring tool keys.
func (self *harnessParkedCalls) watchDialog(ctx context.Context, entry *harnessParkedCall) bool {
	claim := self.screen.reserve([]HarnessToolKey{{Kind: "screen", Writes: true}}, entry.view.CallId)
	answer, err := func() (*HarnessUiResponse, error) {
		defer self.screen.release(claim)
		if err := claim.acquireUntil(ctx, entry.agent, entry.view.Expires); err != nil {
			return nil, err
		}
		dialog := *entry.dialog
		dialog.waitCall = entry.view.CallId
		dialog.waitDeadline = entry.view.Expires
		return self.harness.ui.Ask(ctx, entry.view.RunId, entry.agent.id, &dialog)
	}()
	switch {
	case ctx.Err() != nil:
		return true
	case !self.harness.clock.Now().Before(entry.view.Expires):
		why := "no decision came before the call expired"
		if entry.dialog.Method == HarnessUiDisclosure {
			// the code the call fails with wherever the acknowledgment is missing (K-1)
			why = string(InferErrorDisclosureRequired) + ": nobody acknowledged it before the call expired, so it did not run"
		}
		self.settle(ctx, entry, HarnessParkedExpired, why)
		return true
	case err != nil:
		self.settleError(ctx, entry, HarnessParkedRefused, "", err)
		return true
	case answer == nil || answer.Cancelled || (answer.Confirmed != nil && !*answer.Confirmed) ||
		(entry.dialog.Method == HarnessUiConfirm && answer.Confirmed == nil):
		self.settle(ctx, entry, HarnessParkedDenied, "the person declined, so it did not run")
		return true
	}
	entry.answer = &harnessDialogAnswer{request: entry.dialog, response: answer}
	entry.dialog = nil
	return self.remake(ctx, entry)
}
