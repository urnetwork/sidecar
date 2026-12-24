//go:build !ios_extension && !sidecar_http

// An outward act that was begun, and whose result isn't in the record, may already have been done: the process ended, or another device
// went on with the session, before the result was written. The same holds for one that ended in a time limit or a broken connection. It is
// never done again on a standing grant, a schedule, an automatic decision or the harness's own evidence alone: the person is asked, and
// sees what may have happened, on which device and when (DESIGN-COMPUTE §7.10, §24.7; approval_earlier_act.go).
//
// Before its effect each act leaves a mark in the run's record, durable when the effect begins, beside the path that the model reads. The
// act is open while the call that asked for it has no result there. A receipt that says the call still runs, or waits for a person, is no
// result; the message that brings the result later is one, and both say so (harnessReceiptMember, harnessResultOfMember). An act whose
// outcome is uncertain gets a second mark, and stays open whatever its call answered.
//
// A run that continues another one takes its open acts over as marks of its own, on whichever device it goes on. Where the last holder of
// the session never gave it up, what it did after its last entry isn't known here at all, so a mark says that this device was away, and
// every outward act of the new run goes to the person. That ends when the device is back and its run has ended in the record
// (harness_session_old_run.go), when it is revoked, or when the person says so for the session.
//
// What the core can't know is what the other side did. An act may have been done though its answer was an error or never came, so an open
// act is one that may have happened, never one that did.
//
// A mark holds the act's identity alone, never its text. Not covered: an act that needs no approval doesn't pass the gate and has no mark,
// and neither has one of a run that an earlier version recorded.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// The custom entry that a mark is.
	harnessActEntry = "ur-harness-act"
	// Set on a call's result message that is no result yet: the call runs on as a job, or waits for a person.
	harnessReceiptMember = "sidecarReceipt"
	// The calls whose results a later message brings, by id.
	harnessResultOfMember = "sidecarResultOf"
)

// What a mark says of its act.
type harnessActState string

const (
	// its effect begins next
	harnessActBegun harnessActState = "begun"
	// it ended without an answer that says whether it was done
	harnessActUncertain harnessActState = "uncertain"
	// a retry under its own approval found out how it ended, or the person asks no more about a device that was away
	harnessActSettled harnessActState = "settled"
	// no act that is known: Device had the session last and never gave it up
	harnessActAway harnessActState = "away"
	// Device did it, in the run that this one continues, after the point where this one went on from it
	harnessActDone harnessActState = "done"
	// no act: the session went on on Device, and this is the run's last entry (harness_session_moved.go)
	harnessActMoved harnessActState = "moved"
	// no act: the run was closed while its claim couldn't be given up, and this is its last entry
	harnessActEnded harnessActState = "ended"
)

type harnessActMark struct {
	Run   Id              `json:"run"`
	Agent Id              `json:"agent"`
	Act   Id              `json:"act"`
	State harnessActState `json:"state"`
	// set with begun, and with uncertain for an act of the run that this one continues
	Kind   uint32 `json:"kind,omitempty"`
	Sha256 []byte `json:"sha256,omitempty"`
	// the tool call that asked for it, empty for none
	Call string `json:"call,omitempty"`
	// the approval that its use is reserved under, none for a standing grant
	Approval *Id `json:"approval,omitempty"`
	// the open act that the person decided on with this one
	Settles *Id `json:"settles,omitempty"`
	// the device that did it and when, where it isn't this run's own: an act of the run that this one continues
	Device *Id   `json:"device,omitempty"`
	Millis int64 `json:"millis,omitempty"`
	// the run of the act where it isn't this one, whose call and time those are; with away, the run that Device had
	From *Id `json:"from,omitempty"`
	// with away: how far this run has read that one, by its writer's seq
	After uint64 `json:"after,omitempty"`
}

// An act that may already have been done.
type harnessOpenAct struct {
	// the zero Id for a mark that doesn't read
	id Id
	// 0 where it isn't known, as for a mark that doesn't read or a device that was away: it may be of any kind
	kind   SidecarActionKind
	sha256 []byte
	call   string
	// of this device, for an act of its own
	approvalId Id
	// the zero Id for this device
	deviceId Id
	// The run it belongs to, the zero Id for this one: the call is one of that run then. Of a device that was away it is the run that it had,
	// whose last entry ends the question, and after is how far this one has read it.
	runId    Id
	after    uint64
	began    time.Time
	evidence protocol.ApprovalEarlierEvidence
}

func (self *harnessOpenAct) isAway() bool {
	return self.evidence == protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY
}

func (self *harnessOpenAct) isDone() bool {
	return self.evidence == protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DONE
}

// What the person is told of it beside an action of these bytes.
func (self *harnessOpenAct) earlier(sha256 []byte) *ApprovalEarlierAct {
	if self == nil {
		return nil
	}
	return &ApprovalEarlierAct{SidecarId: self.deviceId, Began: self.began, Evidence: self.evidence,
		Same: !self.isAway() && bytes.Equal(self.sha256, sha256), approvalId: self.approvalId}
}

// The open acts of a run: those that the record left open when the run was taken up again, those of the run that it continues, and those
// of this process that ended uncertain. One that is under way here is not among them, since this process hears how it ends.
type harnessOpenActs struct {
	stateLock sync.Mutex
	acts      []*harnessOpenAct
	// the run's last entry, once it has one: the run is over, and the session went on on movedTo, zero for a run that was closed
	isOver  bool
	movedTo Id
	// told of an act whose result the record holds, nil for nobody
	ended func(act *harnessOpenAct, message *HarnessPiMessage)

	// called as something unknown has become known, so that a request that waits is judged again
	callbacks CallbackList[func()]
	version   uint64
}

// Reads the open acts back from the nodes of the run, in the order in which they were written.
func (self *harnessOpenActs) restore(runId Id, nodes []*HarnessJournalNode) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.acts, self.isOver, self.movedTo = nil, false, Id{}
	for _, node := range nodes {
		if node != nil && node.Entry != nil {
			self.takeNodeWithLock(runId, node)
		}
	}
}

// Takes the run's next node.
func (self *harnessOpenActs) take(runId Id, node *HarnessJournalNode) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if node.Entry == nil {
		self.takeUnreadWithLock(time.Time{})
		return
	}
	self.takeNodeWithLock(runId, node)
}

func (self *harnessOpenActs) takeNodeWithLock(runId Id, node *HarnessJournalNode) {
	if message := node.Entry.Message(); message != nil {
		// a call's id may come again in a later turn, so a result settles what was begun before it
		if node.untrustedAccounting {
			return
		}
		for _, callId := range harnessResultsIn(message) {
			self.acts = slices.DeleteFunc(self.acts, func(act *harnessOpenAct) bool {
				isEnded := act.runId == (Id{}) && act.call != "" && act.call == callId &&
					act.evidence == protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
				if isEnded && self.ended != nil {
					self.ended(act, message)
				}
				return isEnded
			})
		}
		return
	}
	if !harnessIsActEntry(node.Entry) {
		return
	}
	mark := &harnessActMark{}
	if node.Untrusted || node.untrustedAccounting || json.Unmarshal(node.Entry.Field("data"), mark) != nil || mark.Run != runId || mark.Act == (Id{}) {
		self.takeUnreadWithLock(node.Entry.Timestamp())
		return
	}
	self.takeWithLock(mark, node.Entry.Timestamp())
}

// One mark that doesn't read stands for all of them, the newest.
func (self *harnessOpenActs) takeUnreadWithLock(at time.Time) {
	self.settleWithLock(Id{})
	self.acts = append(self.acts, &harnessOpenAct{began: at, evidence: protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT})
}

func (self *harnessOpenActs) takeWithLock(mark *harnessActMark, at time.Time) {
	act := &harnessOpenAct{id: mark.Act, kind: SidecarActionKind(mark.Kind), sha256: mark.Sha256, call: mark.Call, began: at}
	if mark.Approval != nil {
		act.approvalId = *mark.Approval
	}
	if mark.Device != nil {
		act.deviceId, act.began = *mark.Device, time.UnixMilli(mark.Millis)
	}
	if mark.From != nil {
		act.runId = *mark.From
	}
	switch mark.State {
	case harnessActBegun:
		if mark.Settles != nil {
			self.settleWithLock(*mark.Settles)
		}
		act.evidence = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
		self.putWithLock(act)
	case harnessActUncertain:
		act.evidence = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN
		if i := slices.IndexFunc(self.acts, func(begun *harnessOpenAct) bool { return begun.id == mark.Act }); 0 <= i {
			self.acts[i].evidence = act.evidence
		} else if mark.Device != nil {
			self.acts = append(self.acts, act)
		}
	case harnessActAway:
		act.evidence, act.began, act.after = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY, time.Time{}, mark.After
		self.putWithLock(act)
	case harnessActDone:
		act.evidence = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DONE
		self.putWithLock(act)
	case harnessActSettled:
		self.settleWithLock(mark.Act)
	case harnessActMoved:
		self.isOver, self.movedTo = true, act.deviceId
	case harnessActEnded:
		self.isOver = true
	default:
		self.takeUnreadWithLock(at)
	}
}

// Adds an act that this process heard of: one that ended uncertain here, or one of another run.
func (self *harnessOpenActs) add(act *harnessOpenAct) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.putWithLock(act)
}

// The newest word on an act stands for it.
func (self *harnessOpenActs) putWithLock(act *harnessOpenAct) {
	self.settleWithLock(act.id)
	self.acts = append(self.acts, act)
}

func (self *harnessOpenActs) has(id Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.acts, func(act *harnessOpenAct) bool { return act.id == id })
}

// Whether the run has its last entry.
func (self *harnessOpenActs) over() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.isOver
}

// Calls callback each time that something unknown has become known. The answer removes it.
func (self *harnessOpenActs) addCallback(callback func()) (remove func()) {
	callbackId := self.callbacks.Add(callback)
	return sync.OnceFunc(func() { self.callbacks.Remove(callbackId) })
}

// Counts the times that something unknown has become known.
func (self *harnessOpenActs) judgedVersion() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.version
}

func (self *harnessOpenActs) judged() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.version += 1
	}()
	for _, callback := range self.callbacks.Get() {
		callback()
	}
}

func (self *harnessOpenActs) settle(id Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.settleWithLock(id)
}

func (self *harnessOpenActs) settleWithLock(id Id) {
	self.acts = slices.DeleteFunc(self.acts, func(act *harnessOpenAct) bool { return act.id == id })
}

// The open act that an action of this kind and these bytes may repeat, nil for none: the newest with the same bytes, else the newest of the
// same kind, since an agent that asks again words it anew. After those, one that isn't known: a mark that doesn't read, or whatever a
// device did that was away.
func (self *harnessOpenActs) of(kind SidecarActionKind, sha256 []byte) *harnessOpenAct {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var found, unread, away *harnessOpenAct
	for _, act := range slices.Backward(self.acts) {
		switch {
		case act.isAway():
			away = cmp.Or(away, act)
		case act.kind == 0:
			unread = cmp.Or(unread, act)
		case act.kind != kind:
		case bytes.Equal(act.sha256, sha256):
			return act
		default:
			found = cmp.Or(found, act)
		}
	}
	return cmp.Or(found, unread, away)
}

// The devices that were away, each act by its id.
func (self *harnessOpenActs) awayActs() []*harnessOpenAct {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(slices.Clone(self.acts), func(act *harnessOpenAct) bool { return !act.isAway() })
}

// All of them, oldest first, for a run that continues this one.
func (self *harnessOpenActs) all() []*harnessOpenAct {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.acts)
}

// Whether entry is a mark, which no context is built on.
func harnessIsActEntry(entry *HarnessPiEntry) bool {
	return entry.Type() == HarnessPiEntryCustom && entry.object.str("customType") == harnessActEntry
}

// The entry that mark is, beside the node of parentKey.
func newHarnessActEntry(mark *harnessActMark, parentKey string, at time.Time) (*HarnessPiEntry, error) {
	data, err := json.Marshal(mark)
	if err != nil {
		return nil, err
	}
	return NewHarnessPiCustomEntry(NewHarnessPiEntryId(), parentKey, at, harnessActEntry, data), nil
}

// Says on message which calls' results it brings, beside its own call's.
func harnessStampResultOf(message *HarnessPiMessage, callIds []string) {
	if 0 < len(callIds) {
		message.object.set(harnessResultOfMember, callIds)
	}
}

// The calls whose results message holds.
func harnessResultsIn(message *HarnessPiMessage) []string {
	callIds := []string{}
	message.object.decode(harnessResultOfMember, &callIds)
	isReceipt := false
	if message.Role() == HarnessPiRoleToolResult && !(message.object.decode(harnessReceiptMember, &isReceipt) && isReceipt) {
		callIds = append(callIds, message.ToolCallId())
	}
	return callIds
}

// One presentation of an act to the gate, from the run's side: what may already have happened, and the act's mark.
type harnessActStep struct {
	run    *HarnessRun
	agent  *harnessAgent
	call   string
	kind   SidecarActionKind
	sha256 []byte
	// the open act that this one may repeat, nil for none; it stays until the person has decided, though another act settles it meanwhile
	open *harnessOpenAct
	// this act once it began
	begun *harnessOpenAct
}

// The step of action, which call asks for, nil for none. An act of a run that no agent of the Harness has, a person's own command in a
// terminal, leaves no mark.
func (self *HarnessRun) actStep(action *SidecarAction, sha256 []byte, call *HarnessCall) *harnessActStep {
	step := &harnessActStep{run: self, kind: action.Kind, sha256: sha256}
	if self.harness == nil || self.terminalCommand() {
		return step
	}
	step.agent, _ = self.harness.agentOf(self.agentId)
	if call != nil {
		step.call = call.toolCallId
		if call.agent != nil {
			step.agent = call.agent
		}
	}
	return step
}

// What may already have been done, as it stands before the action is presented.
func (self *harnessActStep) look() *ApprovalEarlierAct {
	if self.isJudged() {
		self.open = nil
	}
	for self.open == nil && self.agent != nil {
		open := self.run.openActs.of(self.kind, self.sha256)
		if open == nil {
			break
		}
		if self.run.isKnownByNow(open) {
			self.run.openActs.settle(open.id)
			continue
		}
		if open.isAway() && self.run.lease.isRevoked(open.deviceId) {
			// what it did stays unknown, and it can do nothing more
			self.close(context.Background(), &harnessActMark{Act: open.id, State: harnessActSettled})
			self.run.openActs.settle(open.id)
			continue
		}
		self.open = open
	}
	return self.open.earlier(self.sha256)
}

// Whether the device that the person is asked about was away and no longer is, or is no longer asked about.
func (self *harnessActStep) isJudged() bool {
	return self.open != nil && self.open.isAway() && !self.run.openActs.has(self.open.id)
}

// Whether the act is one that another device did already, to the byte.
func (self *harnessActStep) isDone() bool {
	return self.open != nil && self.open.isDone() && bytes.Equal(self.open.sha256, self.sha256)
}

// Whether the approvals have found out since how an act of uncertain outcome ended, as they do for one that they can look up.
func (self *HarnessRun) isKnownByNow(open *harnessOpenAct) bool {
	if self.approvals == nil || open.approvalId == (Id{}) || open.evidence != protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN {
		return false
	}
	status, err := self.approvals.Status(open.approvalId)
	return err == nil && 0 < status.UsedCount && status.State != ApprovalStatusUncertain
}

// Writes the mark of the act, whose effect begins next, settling the open act that the person decided on with it. False when it could not
// be written, and then nothing is done.
func (self *harnessActStep) begin(ctx context.Context, approvalId Id) bool {
	if self.agent == nil {
		return true
	}
	mark := &harnessActMark{Act: NewId(), State: harnessActBegun, Kind: uint32(self.kind), Sha256: self.sha256, Call: self.call}
	// one answer of the person is about one act, and what a device that was away did may be any number of them
	settles := self.open != nil && !self.open.isAway()
	begun := &harnessOpenAct{id: mark.Act, kind: self.kind, sha256: self.sha256, call: self.call, approvalId: approvalId}
	if approvalId != (Id{}) {
		mark.Approval = &approvalId
	}
	if settles {
		mark.Settles = &self.open.id
	}
	at, err := self.write(ctx, mark)
	if err != nil {
		self.run.harness.log.Warningf("[harness]an act was not begun, since its mark could not be written: %v", err)
		return false
	}
	begun.began = at
	if settles {
		self.run.openActs.settle(self.open.id)
	}
	self.begun = begun
	return true
}

// Takes the gate's answer: an act that began and has no outcome that says whether it was done stays open.
func (self *harnessActStep) end(ctx context.Context, outcome *SidecarOutcome) {
	isFinal := outcome != nil && outcome.State.final()
	if self.begun == nil {
		if isFinal && self.open != nil && self.open.approvalId != (Id{}) && bytes.Equal(self.open.sha256, self.sha256) {
			// a retry under the act's own approval, which answered with how it ended
			self.close(ctx, &harnessActMark{Act: self.open.id, State: harnessActSettled})
			self.run.openActs.settle(self.open.id)
		}
		return
	}
	if isFinal {
		return
	}
	self.begun.evidence = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN
	self.run.openActs.add(self.begun)
	self.close(ctx, &harnessActMark{Act: self.begun.id, State: harnessActUncertain})
}

// Writes the open acts of the run that this one continues as its own, before it may act.
func (self *harnessAgent) carryActs(ctx context.Context, acts []*harnessOpenAct) error {
	step := &harnessActStep{run: self.run, agent: self}
	for _, act := range acts {
		carried := &harnessOpenAct{}
		*carried = *act
		// another run's approval answers no retry here
		carried.approvalId = Id{}
		if carried.id == (Id{}) {
			// a mark that doesn't read
			carried.id = NewId()
		}
		mark := &harnessActMark{Act: carried.id, State: harnessActBegun, Kind: uint32(act.kind), Sha256: act.sha256, Call: act.call,
			Device: &carried.deviceId, From: &carried.runId, After: act.after}
		switch {
		case act.isAway():
			mark.State = harnessActAway
		case act.isDone():
			mark.State = harnessActDone
		case act.evidence == protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN:
			mark.State = harnessActUncertain
		}
		if !act.began.IsZero() {
			mark.Millis = act.began.UnixMilli()
		}
		if _, err := step.write(ctx, mark); err != nil {
			return err
		}
		self.run.openActs.add(carried)
	}
	return nil
}

// The open acts of a run read from the record, whichever device wrote it.
func sessionOpenActs(view *SessionRunView) *harnessOpenActs {
	writerId := sessionRunWriter(view)
	reads := slices.SortedStableFunc(slices.Values(view.Nodes), func(a *SessionReadNode, b *SessionReadNode) int { return cmp.Compare(a.Seq, b.Seq) })
	nodes := make([]*HarnessJournalNode, 0, len(reads))
	for _, read := range reads {
		if read.Body == nil {
			continue
		}
		held, ok := view.itemOf(read)
		if !ok {
			continue
		}
		if entry := sessionContinueEntryOf(held.Body.GetItem()); entry != nil {
			nodes = append(nodes, &HarnessJournalNode{RunId: view.RunId, Entry: entry,
				untrustedAccounting: read.Invalid != nil || read.untrustedAccounting || held.untrustedAccounting})
		}
	}
	open := &harnessOpenActs{}
	open.restore(view.RunId, nodes)
	for _, act := range open.all() {
		// one that it had taken over itself keeps its own run and device
		act.runId, act.deviceId = cmp.Or(act.runId, view.RunId), cmp.Or(act.deviceId, writerId)
	}
	return open
}

// The person's own word for this session: ask no more about what a device that was away may have done. A standing grant and the rest count
// again, but for an act that is known to be open. Never for an agent: no command and no tool reaches it.
func (self *Harness) StopAskingAwayActs(ctx context.Context, agentId Id) error {
	agent, ok := self.agentOf(agentId)
	if !ok {
		return ErrHarnessAgentUnknown
	}
	ids := []Id{}
	for _, act := range agent.run.openActs.awayActs() {
		ids = append(ids, act.id)
	}
	return agent.settleActs(ctx, ids...)
}

// Writes a mark of an act that has ended. The call that asked may be cancelled by now, and the mark is written all the same.
func (self *harnessActStep) close(ctx context.Context, mark *harnessActMark) {
	if _, err := self.write(context.WithoutCancel(ctx), mark); err != nil {
		self.run.harness.log.Warningf("[harness]how an act ended could not be written: %v", err)
	}
}

func (self *harnessActStep) write(ctx context.Context, mark *harnessActMark) (time.Time, error) {
	mark.Run, mark.Agent = self.run.runId, self.run.agentId
	entry, err := newHarnessActEntry(mark, self.agent.turnPoint().leaf, self.run.harness.clock.Now())
	if err != nil {
		return time.Time{}, err
	}
	// the time as the record gives it back
	return entry.Timestamp(), self.agent.appendJournalNode(ctx, entry, nil, false, "", nil)
}
