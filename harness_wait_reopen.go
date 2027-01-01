//go:build !ios_extension && !sidecar_http

// A parked call over a restart of its daemon (DESIGN-COMPUTE §34.6, Q-PAR-8). The call outlives its run and the person
// may decide days later, so a call that waits is also on record beside its run:
//
//	recorded  as it parks, as its request changes, and as it ends without a message to its agent: its ids, its request,
//	          its row and its times, never its arguments, which the message that made the call holds
//	left      a daemon that stops ends no parked call: the request waits on, and so does the call's thread
//	restored  the reopened run takes up each recorded call that has no end, under the same parked id, request and
//	          expiry. The gate decides as ever: a decision made meanwhile counts, and a use already reserved answers
//	          with its own outcome (DESIGN §16.6), never with a second effect
//	told      a call that waited for more than its request can't be taken up, since what it held went with the process: a
//	          dialog, a private value, a file open in an editor, a machine's launch, a review or another party's rights.
//	          Its agent hears that nothing runs it any more
//	never     a scheduled run's call, whose occurrence ended with its daemon (program_schedule_settle.go)

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// A native entry beside the run's messages, which the model's context never holds.
const harnessParkedCallEntry = "ur_parked_call"

// What a restarted daemon needs to take a parked call up.
type harnessParkedRecord struct {
	Run      Id        `json:"run"`
	Agent    Id        `json:"agent"`
	Parked   Id        `json:"parked"`
	Call     string    `json:"call"`
	Tool     string    `json:"tool"`
	Tier     string    `json:"tier"`
	Row      string    `json:"row"`
	Approval Id        `json:"approval,omitzero"`
	Later    bool      `json:"later,omitempty"`
	ParkedAt time.Time `json:"parked_at"`
	Expires  time.Time `json:"expires"`
	// The call waits for its request alone, so that it can be made again from its message.
	Again bool `json:"again,omitempty"`
	// The request is another action's of the session.
	Shared bool `json:"shared,omitempty"`
	// Set where the call ended with no message to its agent.
	Outcome HarnessParkedOutcome `json:"outcome,omitempty"`
}

// The approvals that can say which action a request asked for, and how the use of an approval ended (harness_wait_effect.go).
type harnessApprovalActions interface {
	Action(approvalId Id) (*StoredCanonicalAction, error)
	UsedFor(approvalId Id, payloadSha256 []byte) (ApprovalOutcomeState, error)
}

// The ledger's request for the approval, as its requester filed it.
func (self *harnessGateApprovals) Action(approvalId Id) (*StoredCanonicalAction, error) {
	state, err := self.gate.args.Ledger.State(approvalId)
	if err != nil {
		return nil, err
	}
	if state.Request == nil {
		return nil, fmt.Errorf("%w: %s", ErrApprovalUnknown, approvalId)
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil {
		return nil, err
	}
	return request.Action, nil
}

// Whether entry is a parked call's record, which no run continues from.
func harnessParkedEntry(entry *HarnessPiEntry) bool {
	if entry.Type() != HarnessPiEntryCustom {
		return false
	}
	kind := entry.object.str("customType")
	return kind == harnessParkedCallEntry || kind == harnessTimedParkEntry
}

// What the message that ends a parked call begins with.
func harnessParkedEndText(callId string, toolName string) string {
	return fmt.Sprintf("[sidecar] Your call %s (%s, which waited on ", callId, toolName)
}

// Whether a reopened run would take the agent's parked calls up.
func (self *harnessParkedCalls) recorded(agent *harnessAgent) bool {
	return self.harness.openRuns != nil && agent.run != nil && agent.run.schedule == nil && !agent.run.scheduleRestricted
}

// Whether the call holds nothing that a restart loses. Its watcher's own, or before it has one.
func (self *harnessParkedCall) waitsForRequestAlone() bool {
	return self.view.ApprovalId != (Id{}) && self.human == nil && self.file == nil && self.dialog == nil &&
		self.enclaveLaunch == nil && !self.mailPending && !self.reviewRequired && len(self.facts) == 0
}

// Puts view of the call on record. A record that does not journal costs the call its restart alone, so the call waits
// on.
func (self *harnessParkedCalls) keep(entry *harnessParkedCall, view HarnessParkedCall, again bool) {
	agent := entry.agent
	if !self.recorded(agent) {
		return
	}
	record := &harnessParkedRecord{Run: view.RunId, Agent: view.AgentId, Parked: view.Id, Call: view.CallId, Tool: view.ToolName,
		Tier: entry.tier, Row: view.Row, Approval: view.ApprovalId, Later: view.Later, ParkedAt: view.ParkedAt, Expires: view.Expires,
		Again: again, Shared: entry.shared}
	if view.Outcome != HarnessParkedChanged {
		record.Outcome = view.Outcome
	}
	data, err := json.Marshal(record)
	if err == nil {
		journaled := NewHarnessPiCustomEntry(agent.entryIds.next(), entry.askedAt, self.harness.clock.Now(), harnessParkedCallEntry, data)
		err = agent.appendJournalNode(agent.lifeCtx, journaled, nil, false, "", nil)
	}
	if err == nil {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		entry.kept = true
	} else if !errors.Is(err, context.Canceled) {
		self.harness.log.Warningf("[harness]a parked call was not recorded: %v", err)
	}
}

// Whether the call waits on for the next daemon as this one stops: one that is on record, of a run that stays open.
func (self *harnessParkedCalls) leavesOpen(entry *harnessParkedCall, view *HarnessParkedCall) bool {
	kept := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return entry.kept
	}()
	return kept && (view.Outcome == "" || view.Outcome == HarnessParkedChanged) && self.recorded(entry.agent) && entry.agent.leftToNextDaemon()
}

// The record node holds, nil for any other node and for one that is not this run's own.
func (self *harnessAgent) parkedRecordOf(node *HarnessJournalNode) *harnessParkedRecord {
	entry := node.Entry
	if entry.Type() != HarnessPiEntryCustom || entry.object.str("customType") != harnessParkedCallEntry || node.Untrusted || node.untrustedAccounting {
		return nil
	}
	record := &harnessParkedRecord{}
	if json.Unmarshal(entry.Field("data"), record) != nil || record.Run != self.run.Id() || record.Agent != self.id ||
		record.Parked == (Id{}) || record.Call == "" || record.Tool == "" || record.Expires.IsZero() {
		return nil
	}
	return record
}

// The parked call of later work that node records as withdrawn at the run's deadline (harness_deadline_action.go), zero
// for any other node.
func (self *harnessAgent) withdrawnParkOf(node *HarnessJournalNode) Id {
	record := harnessTimedPark{}
	if node.Entry.Type() != HarnessPiEntryCustom || node.Entry.object.str("customType") != harnessTimedParkEntry ||
		json.Unmarshal(node.Entry.Field("data"), &record) != nil || !record.Withdrawn {
		return Id{}
	}
	return record.Parked
}

// Lets a call of later work wait on until the run's deadline, which its new watcher keeps. A restart retires each such
// call until then (restoreTimedPark).
func (self *harnessAgent) readmitPark(record *harnessParkedRecord) {
	self.deadline.lock.Lock()
	defer self.deadline.lock.Unlock()
	delete(self.deadline.retired, record.Approval)
	delete(self.deadline.retiredCalls, record.Parked)
}

// Reads the calls that still wait from the run's nodes, oldest first, for reopen to watch once the agent is open.
func (self *harnessParkedCalls) restore(ctx context.Context, agent *harnessAgent, nodes []*HarnessJournalNode) {
	if !self.recorded(agent) {
		return
	}
	ordered := slices.DeleteFunc(slices.Clone(nodes), func(node *HarnessJournalNode) bool {
		return node == nil || node.Entry == nil || node.RunId != agent.run.Id() || node.AgentId != agent.id
	})
	slices.SortStableFunc(ordered, func(a, b *HarnessJournalNode) int { return cmp.Compare(a.recordSequence, b.recordSequence) })
	type waitingCall struct {
		record *harnessParkedRecord
		node   *HarnessJournalNode
	}
	keyNodes := map[string]*HarnessJournalNode{}
	waiting := []*waitingCall{}
	for _, node := range ordered {
		keyNodes[node.Entry.Id()] = node
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleUser {
			text := message.Text()
			ended := func(call *waitingCall) bool {
				return strings.Contains(text, harnessParkedEndText(call.record.Call, call.record.Tool))
			}
			// a model may give two calls one id, and the message names the request of the one it ends
			named := func(call *waitingCall) bool {
				return ended(call) && call.record.Approval != (Id{}) && strings.Contains(text, call.record.Approval.String())
			}
			if slices.ContainsFunc(waiting, named) {
				waiting = slices.DeleteFunc(waiting, named)
			} else {
				waiting = slices.DeleteFunc(waiting, ended)
			}
			continue
		}
		if withdrawn := agent.withdrawnParkOf(node); withdrawn != (Id{}) {
			waiting = slices.DeleteFunc(waiting, func(call *waitingCall) bool { return call.record.Parked == withdrawn })
			continue
		}
		record := agent.parkedRecordOf(node)
		if record == nil {
			continue
		}
		agent.parkedBefore = true
		// the newest record of a call says where it stands
		waiting = slices.DeleteFunc(waiting, func(call *waitingCall) bool { return call.record.Parked == record.Parked })
		if record.Outcome == "" {
			waiting = append(waiting, &waitingCall{record: record, node: node})
		}
	}
	for _, call := range waiting {
		if call.record.Later {
			agent.readmitPark(call.record)
		}
		agent.reopenedParks = append(agent.reopenedParks, self.restored(ctx, agent, call.record, call.node, keyNodes))
	}
}

// The recorded call as its watcher takes it up, made again from the message that asked for it.
func (self *harnessParkedCalls) restored(ctx context.Context, agent *harnessAgent, record *harnessParkedRecord, node *HarnessJournalNode,
	keyNodes map[string]*HarnessJournalNode) *harnessParkedCall {
	pending, cancel := context.WithCancel(agent.lifeCtx)
	askedAt, _ := node.Entry.ParentId()
	entry := &harnessParkedCall{pending: pending, cancel: cancel, agent: agent, tier: record.Tier, lost: true, askedAt: askedAt, kept: true, shared: record.Shared,
		toolCall: &HarnessPiToolCall{Id: record.Call, Name: record.Tool},
		view: HarnessParkedCall{Later: record.Later, Id: record.Parked, RunId: record.Run, AgentId: record.Agent, CallId: record.Call,
			ToolName: record.Tool, Row: record.Row, ApprovalId: record.Approval, WaitingOn: "you", ParkedAt: record.ParkedAt, Expires: record.Expires}}
	if record.Approval != (Id{}) {
		entry.view.WaitingOn = harnessParkedWaitingOn(self.harness, record.Approval, record.Tool)
	}
	asked := harnessParkedToolCall(record.Call, node, keyNodes)
	if !record.Again || record.Approval == (Id{}) || asked == nil {
		return entry
	}
	tool, spec, ok := agent.toolSet.tool(asked.Name)
	agent.readAgain(ctx, asked)
	args, _, err := harnessJobArguments(asked)
	if err != nil {
		return entry
	}
	if ok && asked.Name == harnessToolUr {
		command, err := agent.urInvocation(ctx, spec, args)
		if err != nil {
			return entry
		}
		tool, spec, args = command.tool, command.spec, command.args
	}
	if !ok || spec.Name != record.Tool {
		return entry
	}
	entry.tool, entry.spec, entry.toolCall.Arguments = tool, spec, args
	entry.calendar = captureCalendarParkedSource(agent, tool)
	if approvals, says := self.harness.approvals.(harnessApprovalActions); says && !record.Shared {
		// without it a sealed part is made afresh, and the person asked again
		entry.action, _ = approvals.Action(record.Approval)
		// one that was withdrawn has the call made again (git_host_tool.go)
		entry.repositoryUse = entry.action != nil && SidecarActionKind(entry.action.Action.GetKind()) == SidecarActionGitRepositoryUse
	}
	entry.lost = false
	return entry
}

// The call named id in the nearest message above node, nil where the record holds none.
func harnessParkedToolCall(id string, node *HarnessJournalNode, keyNodes map[string]*HarnessJournalNode) *HarnessPiToolCall {
	for range len(keyNodes) {
		parentKey, _ := node.Entry.ParentId()
		if node = keyNodes[parentKey]; node == nil {
			return nil
		}
		calls, err := harnessRecordedToolCalls(node.Entry.Message())
		if err != nil {
			return nil
		}
		if at := slices.IndexFunc(calls, func(call *HarnessPiToolCall) bool { return call.Id == id }); 0 <= at {
			return calls[at]
		}
	}
	return nil
}

// Watches a reopened agent's parked calls again. Their threads are read first, so that a Drop made meanwhile withdraws
// its call before a decision runs it.
func (self *harnessParkedCalls) reopen(agent *harnessAgent) {
	entries := agent.reopenedParks
	agent.reopenedParks = nil
	if len(entries) == 0 && !agent.parkedBefore {
		return
	}
	views := func() []HarnessParkedCall {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.agents[agent.id] == nil {
			self.agents[agent.id] = map[Id]*harnessParkedCall{}
		}
		views := []HarnessParkedCall{}
		for _, entry := range entries {
			self.agents[agent.id][entry.view.Id] = entry
			views = append(views, entry.view)
		}
		return views
	}()
	for _, view := range views {
		agent.parkWork(1)
		self.emit(agent.id, newHarnessParkedEvent(HarnessEventCallParked, &view))
	}
	started := agent.goWakingOpen(func() {
		if threads := self.harness.threads; threads != nil {
			settings := threads.store.Settings()
			ctx, cancel := context.WithTimeout(threadRunContext(agent.lifeCtx, settings), settings.EndCheckTimeout)
			agent.fileParkedThreads(ctx)
			agent.closeSettledParks(ctx)
			cancel()
		}
		for _, entry := range entries {
			if entry.view.Later {
				entry.timer = agent.watchLater(func() { self.withdrawLater(entry) })
				if !entry.timer.available() {
					self.withdrawLater(entry)
				}
			}
			agent.goWaking(func() { self.watch(entry) })
		}
	})
	if !started {
		for _, entry := range entries {
			entry.cancel()
			self.forget(entry)
		}
	}
}

// What a call that can't be taken up tells its agent.
func harnessParkedLostText(mayBeDone bool) string {
	if !mayBeDone {
		return "the daemon restarted while it waited, so it did not run. Make the call again if the work still needs it"
	}
	return "the daemon restarted before its result came, and nothing runs it now. Look whether it took effect before you make it again"
}
