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
// The runs of one session tree, an agent and the children it launched at any depth, may be asked for the same act one after the other. So
// each act is held against the open acts of them all. A child's marks are in its own record, and before its first act the root run's
// record names the child: whoever opens that run again without the child, or goes on with it on another device, takes the child's acts as
// not known. That name stays while an act of the child is open. A child whose root run is closed, where no record can name it any more,
// asks the person once instead of acting unasked.
//
// A run's record holds the hash of its own acts alone, so that nothing which a person could guess an act by is left elsewhere once the act's
// conversation is erased. What another run did, the one that this one continues or a child that closed, is known to the byte only while the
// process lasts.
//
// What the core can't know is what the other side did. An act may have been done though its answer was an error or never came, so an open
// act is one that may have happened, never one that did.
//
// A mark holds the act's identity alone, never its text. Not covered: an act that needs no approval doesn't pass the gate and has no mark,
// and neither has one of a run that an earlier version recorded. A child in an enclave writes a record of its own there, which its root run
// here doesn't name.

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
	// no act that is known: the run whose id Act is, a child's, did one or more, and has them in its own record
	harnessActChild harnessActState = "child"
)

type harnessActMark struct {
	Run   Id              `json:"run"`
	Agent Id              `json:"agent"`
	Act   Id              `json:"act"`
	State harnessActState `json:"state"`
	// set with begun, and with uncertain for an act of the run that this one continues
	Kind uint32 `json:"kind,omitempty"`
	// of the run's own act alone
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
	// the zero Id for a mark that doesn't read, the child's run for what a child did
	id Id
	// what a child of the run did, which its own open acts say while the Harness has it
	isChild bool
	// the child that did it, where that one closed: the act is known in this process alone, and the record names the child
	childRunId Id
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

	// the batch of calls it began in (harnessOpenActs), whether its effect still runs, and the job that its call runs on as, nil for none
	batch      int
	isUnderWay bool
	job        *harnessJob
}

// Whether the call that did it is over, so that a result which isn't in the record may never come.
func (self *harnessOpenAct) isOver() bool {
	if self.isUnderWay {
		return false
	}
	if self.job != nil {
		select {
		case <-self.job.done:
		default:
			return false
		}
	}
	return true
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

// The open acts of a run: those that the record left open when the run was taken up again, those of the run that it continues, those of
// this process that ended uncertain, and those whose result never came into the record, as a stop, a limit or a journal that refuses it
// leaves them: the model doesn't know of them, whatever this process knows. One that is under way here is not among them.
type harnessOpenActs struct {
	stateLock sync.Mutex
	acts      []*harnessOpenAct
	// the run's last entry, once it has one: the run is over, and the session went on on movedTo, zero for a run that was closed
	isOver  bool
	movedTo Id
	// told of an act whose result the record holds, nil for nobody
	heard func(act *harnessOpenAct, message *HarnessPiMessage)

	// called as something unknown has become known, so that a request that waits is judged again
	callbacks CallbackList[func()]
	version   uint64

	// begun in this process by a call whose result isn't in the record yet
	unrecorded []*harnessOpenAct
	// how many messages of the model asked for calls: the results of one batch are in the record before the next one, or they never come
	batch int
	// the acts that the run's record says are settled: a child's own record doesn't know it
	settledIds map[Id]bool
	// a child's run that its root run's record names, or that the person was asked for once since none can
	isNamed bool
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
		// a call's id may come again in a later turn, so a result settles what was begun before it, and since that call
		self.takeCallsWithLock(message)
		if node.untrustedAccounting {
			return
		}
		for _, callId := range harnessResultsIn(message) {
			self.acts = slices.DeleteFunc(self.acts, func(act *harnessOpenAct) bool {
				isEnded := act.runId == (Id{}) && act.call != "" && act.call == callId &&
					act.evidence == protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
				if isEnded && self.heard != nil {
					self.heard(act, message)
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
			self.settledWithLock(*mark.Settles)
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
	case harnessActChild:
		self.settleWithLock(mark.Act)
		act.isChild, act.evidence = true, protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
		self.acts = append(self.acts, act)
	case harnessActSettled:
		self.settledWithLock(mark.Act)
	case harnessActMoved:
		self.isOver, self.movedTo = true, act.deviceId
	case harnessActEnded:
		self.isOver = true
	default:
		self.takeUnreadWithLock(at)
	}
}

// Adds an act that this process heard of: one of another run, or a child that is named.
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

// Adds an act of this process that ended uncertain.
func (self *harnessOpenActs) addUncertain(act *harnessOpenAct) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	act.evidence = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN
	self.acts = append(self.acts, act)
}

// The act id asks nobody any more. What the run's record has to say is settled: the act, and the child that did it where that was its last
// open one.
func (self *harnessOpenActs) settle(id Id) (recordIds []Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	at := slices.IndexFunc(self.acts, func(act *harnessOpenAct) bool { return act.id == id })
	if at < 0 {
		return nil
	}
	childRunId := self.acts[at].childRunId
	self.settledWithLock(id)
	if childRunId == (Id{}) || slices.ContainsFunc(self.acts, func(act *harnessOpenAct) bool { return act.childRunId == childRunId }) {
		return []Id{id}
	}
	self.settledWithLock(childRunId)
	return []Id{id, childRunId}
}

func (self *harnessOpenActs) settledWithLock(id Id) {
	self.settleWithLock(id)
	if self.settledIds == nil {
		self.settledIds = map[Id]bool{}
	}
	self.settledIds[id] = true
}

// Takes what a child left open that isn't here any more, known until the process ends: the run's own record names the child alone. With
// nothing left open the child is asked about no more.
func (self *harnessOpenActs) takeChild(childRunId Id, acts []*harnessOpenAct) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.acts = slices.DeleteFunc(self.acts, func(act *harnessOpenAct) bool { return act.childRunId == childRunId })
	// the device that had the child, which the child's own marks don't say
	deviceId := Id{}
	if at := slices.IndexFunc(self.acts, func(act *harnessOpenAct) bool { return act.id == childRunId }); 0 <= at {
		deviceId = self.acts[at].deviceId
	}
	isOpen := false
	for _, act := range acts {
		if self.settledIds[act.id] {
			continue
		}
		isOpen = true
		self.acts = append(self.acts, &harnessOpenAct{id: act.id, childRunId: childRunId, isChild: act.isChild, kind: act.kind, sha256: act.sha256,
			call: act.call, deviceId: cmp.Or(act.deviceId, deviceId), runId: childRunId, began: act.began, evidence: act.evidence})
	}
	if !isOpen {
		self.settleWithLock(childRunId)
	}
}

// The children that are only named, by their runs: nothing is known yet of what they left open.
func (self *harnessOpenActs) unreadChildren() []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	runIds := []Id{}
	for _, act := range self.acts {
		if act.isChild && act.childRunId == (Id{}) &&
			!slices.ContainsFunc(self.acts, func(read *harnessOpenAct) bool { return read.childRunId == act.id }) {
			runIds = append(runIds, act.id)
		}
	}
	return runIds
}

// What the record of a run left open, false where it can't be read whole, as one that is erased. A child is named before its first act, so
// a record without a mark isn't all of it.
func harnessActsOf(runId Id, nodes []*HarnessJournalNode) ([]*harnessOpenAct, bool) {
	isMarked := false
	for _, node := range nodes {
		if node == nil || node.Entry == nil {
			return nil, false
		}
		isMarked = isMarked || harnessIsActEntry(node.Entry)
	}
	if !isMarked {
		return nil, false
	}
	openActs := &harnessOpenActs{}
	openActs.restore(runId, harnessWithoutContextEditCopies(nodes))
	return openActs.all(), true
}

func (self *harnessOpenActs) named() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.isNamed
}

func (self *harnessOpenActs) setNamed() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isNamed = true
}

func (self *harnessOpenActs) has(id Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.acts, func(act *harnessOpenAct) bool { return act.id == id })
}

func (self *harnessOpenActs) settleWithLock(id Id) {
	isSettled := func(act *harnessOpenAct) bool { return act.id == id }
	self.acts = slices.DeleteFunc(self.acts, isSettled)
	self.unrecorded = slices.DeleteFunc(self.unrecorded, isSettled)
}

// The model asks for calls: one with the id of an earlier call is another one, whose result says nothing of the earlier.
func (self *harnessOpenActs) takeCallsWithLock(message *HarnessPiMessage) {
	if message.Role() != HarnessPiRoleAssistant {
		return
	}
	calls := message.ToolCalls()
	if len(calls) == 0 {
		return
	}
	self.batch += 1
	for _, act := range slices.Concat(self.acts, self.unrecorded) {
		if act.runId == (Id{}) && slices.ContainsFunc(calls, func(call *HarnessPiToolCall) bool { return call.Id == act.call }) {
			act.call = ""
		}
	}
}

// How near the open act is to an action of this kind and these bytes, 0 for none that it may be: the same bytes come first, then the same
// kind, since an agent that asks again words it anew. After those, one that isn't known: a mark that doesn't read or what a child did, and
// last whatever a device did that was away.
func (self *harnessOpenAct) nearness(kind SidecarActionKind, sha256 []byte) int {
	switch {
	case self.isAway():
		return 1
	case self.kind == 0:
		return 2
	case self.kind != kind:
		return 0
	case !bytes.Equal(self.sha256, sha256):
		return 3
	}
	return 4
}

// Which of acts, oldest first, an action of this kind and these bytes may repeat: the newest of the nearest, nil for none.
func harnessNearestAct(acts []*harnessOpenAct, kind SidecarActionKind, sha256 []byte) *harnessOpenAct {
	var found *harnessOpenAct
	nearest := 0
	for _, act := range slices.Backward(acts) {
		if near := act.nearness(kind, sha256); nearest < near {
			found, nearest = act, near
		}
	}
	return found
}

// An act begins that a call asked for.
func (self *harnessOpenActs) begin(act *harnessOpenAct) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if act.call != "" {
		act.batch, act.isUnderWay = self.batch, true
		self.unrecorded = append(self.unrecorded, act)
	}
}

// The effect of an act has answered. One that wasn't done asks nobody.
func (self *harnessOpenActs) ended(act *harnessOpenAct, isDone bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	act.isUnderWay = false
	if !isDone {
		self.settleWithLock(act.id)
	}
}

// message is in the record, and with it the results of its calls: a late one settles its act too.
func (self *harnessOpenActs) recorded(message *HarnessPiMessage) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.takeCallsWithLock(message)
	if len(self.unrecorded) == 0 {
		return
	}
	callIds := harnessResultsIn(message)
	for _, act := range slices.Clone(self.unrecorded) {
		if act.call == "" || !slices.Contains(callIds, act.call) {
			continue
		}
		if act.evidence == protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT {
			self.settleWithLock(act.id)
		} else {
			self.unrecorded = slices.DeleteFunc(self.unrecorded, func(held *harnessOpenAct) bool { return held == act })
		}
	}
}

// Whether the call of callId began an act whose result isn't in the record.
func (self *harnessOpenActs) isUnrecorded(callId string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.unrecorded, func(act *harnessOpenAct) bool { return act.call != "" && act.call == callId })
}

// All of them as they stand for a call that is asked for now, oldest first: also those of this process whose result never came, for which
// the calls of their batch are over. isRunning is whether the agent of the run is at work.
func (self *harnessOpenActs) now(isRunning bool) []*harnessOpenAct {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, act := range self.unrecorded {
		if (act.batch != self.batch || !isRunning) && act.isOver() && !slices.Contains(self.acts, act) {
			self.acts = append(self.acts, act)
		}
	}
	return slices.Clone(self.acts)
}

// What is open once the run has ended here: also an act whose call was cut off before its result was written.
func (self *harnessOpenActs) atClose() []*harnessOpenAct {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	acts := slices.Clone(self.acts)
	for _, act := range self.unrecorded {
		if !slices.Contains(acts, act) {
			acts = append(acts, act)
		}
	}
	return acts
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
	job    *harnessJob
	kind   SidecarActionKind
	sha256 []byte
	// the open act that this one may repeat, nil for none; it stays until the person has decided, though another act settles it meanwhile
	open *harnessOpenAct
	// only a person's word lets the act go on, though nothing is open: the agent is a child that no record can name
	asksPerson bool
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
		step.call, step.job = call.toolCallId, call.job
		if call.agent != nil {
			step.agent = call.agent
		}
	}
	return step
}

// What may already have been done, as it stands before the action is presented.
func (self *harnessActStep) look(ctx context.Context) *ApprovalEarlierAct {
	self.asksPerson = self.agent != nil && self.agent.isAlone()
	if self.isJudged() {
		self.open = nil
	}
	for self.open == nil && self.agent != nil {
		open, isOwn := self.agent.openActFor(ctx, self.kind, self.sha256)
		if open == nil {
			break
		}
		if self.run.isKnownByNow(open) {
			// nothing is written, since the approvals say it again after a restart
			for _, agent := range self.agent.sessionAgents() {
				agent.run.openActs.settle(open.id)
			}
			continue
		}
		if open.isAway() && self.run.lease.isRevoked(open.deviceId) {
			// what it did stays unknown, and it can do nothing more
			self.settleOpen(ctx, open.id)
			continue
		}
		if !isOwn {
			// another run's approval, which this one can't retry under
			other := *open
			other.approvalId = Id{}
			open = &other
		}
		self.open = open
	}
	return self.open.earlier(self.sha256)
}

// Whether the device that the person is asked about was away and no longer is, or is no longer asked about.
func (self *harnessActStep) isJudged() bool {
	return self.open != nil && self.open.isAway() &&
		!slices.ContainsFunc(self.agent.sessionAgents(), func(agent *harnessAgent) bool { return agent.run.openActs.has(self.open.id) })
}

// Whether the act is one that another device did already, to the byte.
func (self *harnessActStep) isDone() bool {
	return self.open != nil && self.open.isDone() && bytes.Equal(self.open.sha256, self.sha256)
}

// The agents of this one's session tree that the Harness has, itself among them.
func (self *harnessAgent) sessionAgents() []*harnessAgent {
	agents := []*harnessAgent{self}
	self.harness.stateLock.Lock()
	defer self.harness.stateLock.Unlock()
	for _, agent := range self.harness.agents {
		if agent != self && agent.run != nil && agent.treeId() == self.treeId() {
			agents = append(agents, agent)
		}
	}
	return agents
}

func (self *harnessAgent) isRunning() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.running
}

// The root agent of this one's session tree.
func (self *harnessAgent) treeId() Id {
	return cmp.Or(self.rootId, self.id)
}

// The open act of any run of the session tree that an action of this kind and these bytes may repeat, nil for none, and whether it is this
// run's own.
func (self *harnessAgent) openActFor(ctx context.Context, kind SidecarActionKind, sha256 []byte) (open *harnessOpenAct, isOwn bool) {
	agents := self.sessionAgents()
	isHere := func(runId Id) bool {
		return slices.ContainsFunc(agents, func(agent *harnessAgent) bool { return agent.run.runId == runId })
	}
	for _, agent := range agents {
		for _, childRunId := range agent.run.openActs.unreadChildren() {
			if !isHere(childRunId) {
				self.harness.readChildActs(ctx, agent.run, childRunId)
			}
		}
		all := agent.run.openActs.now(agent.isRunning())
		acts := slices.DeleteFunc(slices.Clone(all), func(act *harnessOpenAct) bool {
			// a child that is here says itself what it did, and one that isn't has said it where its record could be read
			return act.childRunId != (Id{}) && isHere(act.childRunId) || act.isChild && (isHere(act.id) ||
				slices.ContainsFunc(all, func(left *harnessOpenAct) bool { return left.childRunId == act.id }))
		})
		act := harnessNearestAct(acts, kind, sha256)
		if act == nil {
			continue
		}
		if open != nil {
			near, nearest := act.nearness(kind, sha256), open.nearness(kind, sha256)
			if near < nearest || near == nearest && !open.began.Before(act.began) {
				continue
			}
		}
		open, isOwn = act, agent == self
	}
	return open, isOwn
}

// The open act id asks nobody any more, in whichever runs of the session tree have it.
func (self *harnessActStep) settleOpen(ctx context.Context, id Id) {
	for _, agent := range self.agent.sessionAgents() {
		for _, recordId := range agent.run.openActs.settle(id) {
			step := &harnessActStep{run: agent.run, agent: agent}
			step.close(ctx, &harnessActMark{Act: recordId, State: harnessActSettled})
		}
	}
}

// The agent whose run's record names this child, nil for a root agent and where that one is closed.
func (self *harnessAgent) openRoot() *harnessAgent {
	if self.rootId == (Id{}) {
		return nil
	}
	root, ok := self.harness.agentOf(self.rootId)
	if !ok || root.run == nil || root.isClosed() {
		return nil
	}
	return root
}

// Whether this is a child that no record can name before its first act, since its root run is closed here.
func (self *harnessAgent) isAlone() bool {
	return self.rootId != (Id{}) && self.openRoot() == nil && !self.run.openActs.named()
}

// Names this child in the root run's record, before its first act. An error where that can't be done.
func (self *harnessAgent) nameToRoot(ctx context.Context) error {
	if self.rootId == (Id{}) || self.run.openActs.named() {
		return nil
	}
	root := self.openRoot()
	if root == nil {
		return ErrHarnessClosed
	}
	if err := root.nameChild(ctx, self.run.runId); err != nil {
		return err
	}
	self.run.openActs.setNamed()
	return nil
}

// Names the child whose run is runId in this root run's record, once.
func (self *harnessAgent) nameChild(ctx context.Context, runId Id) error {
	if self.run.openActs.has(runId) {
		return nil
	}
	step := &harnessActStep{run: self.run, agent: self}
	at, err := step.write(ctx, &harnessActMark{Act: runId, State: harnessActChild})
	if err != nil {
		return err
	}
	self.run.openActs.add(&harnessOpenAct{id: runId, isChild: true, began: at,
		evidence: protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT})
	return nil
}

// A child's run is over. The root run asks about its open acts from here on, those among them whose calls it was closed in, and the root's
// record goes on naming the child until they are settled.
func (self *Harness) actsClosed(child *harnessAgent) {
	root := child.openRoot()
	if root == nil {
		return
	}
	acts := child.run.openActs.atClose()
	if len(acts) == 0 {
		step := &harnessActStep{run: root.run, agent: root}
		step.settleOpen(context.WithoutCancel(root.lifeCtx), child.run.runId)
		return
	}
	if err := root.nameChild(context.WithoutCancel(root.lifeCtx), child.run.runId); err != nil {
		self.log.Warningf("[harness]a closed child could not be named in its session's record: %v", err)
	}
	root.run.openActs.takeChild(child.run.runId, acts)
}

// Asks the record of a child that isn't here what it left open. Where it can't be read the child stays one act that isn't known.
func (self *Harness) readChildActs(ctx context.Context, run *HarnessRun, childRunId Id) {
	if self.runReader == nil {
		return
	}
	nodes, err := self.runReader.Nodes(ctx, childRunId)
	if err != nil {
		return
	}
	if acts, isWhole := harnessActsOf(childRunId, nodes); isWhole {
		run.openActs.takeChild(childRunId, acts)
	}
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
	if self.asksPerson {
		// asked for once: nothing can say of this child what a session that goes on would have to know
		self.run.openActs.setNamed()
	} else if err := self.agent.nameToRoot(ctx); err != nil {
		self.run.harness.log.Warningf("[harness]an act was not begun, since its session's record could not name the child: %v", err)
		return false
	}
	mark := &harnessActMark{Act: NewId(), State: harnessActBegun, Kind: uint32(self.kind), Sha256: self.sha256, Call: self.call}
	// one answer of the person is about one act, and what a device that was away did may be any number of them
	settles := self.open != nil && !self.open.isAway()
	begun := &harnessOpenAct{id: mark.Act, kind: self.kind, sha256: self.sha256, call: self.call, job: self.job, approvalId: approvalId}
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
	begun.began, begun.evidence = at, protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
	self.run.openActs.begin(begun)
	if settles {
		self.settleOpen(ctx, self.open.id)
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
			self.settleOpen(ctx, self.open.id)
		}
		return
	}
	self.run.openActs.ended(self.begun, !isFinal || outcome.State != ApprovalOutcomeNotDone)
	if isFinal {
		return
	}
	self.run.openActs.addUncertain(self.begun)
	self.close(ctx, &harnessActMark{Act: self.begun.id, State: harnessActUncertain})
}

// Writes the open acts of the run that this one continues as its own, before it may act.
func (self *harnessAgent) carryActs(ctx context.Context, acts []*harnessOpenAct) error {
	step := &harnessActStep{run: self.run, agent: self}
	for _, act := range acts {
		// a result of its call is another run's, and its approval too, which answers no retry here
		carried := &harnessOpenAct{id: act.id, isChild: act.isChild, childRunId: act.childRunId, kind: act.kind, sha256: act.sha256, call: act.call,
			deviceId: act.deviceId, runId: act.runId, after: act.after, began: act.began, evidence: act.evidence}
		if carried.id == (Id{}) {
			// a mark that doesn't read
			carried.id = NewId()
		}
		if act.childRunId != (Id{}) {
			// the child that did it is carried too, by name
			self.run.openActs.add(carried)
			continue
		}
		mark := &harnessActMark{Act: carried.id, State: harnessActBegun, Kind: uint32(act.kind), Call: act.call, Device: &carried.deviceId,
			From: &carried.runId, After: act.after}
		switch {
		case act.isAway():
			mark.State = harnessActAway
		case act.isDone():
			mark.State = harnessActDone
		case act.isChild:
			mark.State = harnessActChild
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

// The open acts of a run read from the record, whichever device wrote it, and whether all of the record is here.
func sessionOpenActs(view *SessionRunView) (openActs *harnessOpenActs, isWhole bool) {
	writerId := sessionRunWriter(view)
	reads := slices.SortedStableFunc(slices.Values(view.Nodes), func(a *SessionReadNode, b *SessionReadNode) int { return cmp.Compare(a.Seq, b.Seq) })
	nodes := make([]*HarnessJournalNode, 0, len(reads))
	isWhole = true
	for _, read := range reads {
		held, ok := view.itemOf(read)
		if !ok {
			isWhole = false
			continue
		}
		if entry := sessionContinueEntryOf(held.Body.GetItem()); entry != nil {
			nodes = append(nodes, &HarnessJournalNode{RunId: view.RunId, Entry: entry,
				untrustedAccounting: read.Invalid != nil || read.untrustedAccounting || held.untrustedAccounting})
		}
	}
	openActs = &harnessOpenActs{}
	openActs.restore(view.RunId, nodes)
	for _, act := range openActs.all() {
		// one that it had taken over itself keeps its own run and device
		act.runId, act.deviceId = cmp.Or(act.runId, view.RunId), cmp.Or(act.deviceId, writerId)
	}
	isMarked := slices.ContainsFunc(nodes, func(node *HarnessJournalNode) bool { return harnessIsActEntry(node.Entry) })
	return openActs, isWhole && isMarked
}

// The open acts of a session whose last run is view, each child's by the child's own record where open can read it whole.
func sessionTreeOpenActs(view *SessionRunView, open func(runId Id) (*SessionRunView, error)) *harnessOpenActs {
	openActs, _ := sessionOpenActs(view)
	for _, childRunId := range openActs.unreadChildren() {
		child, err := open(childRunId)
		if err != nil {
			continue
		}
		if childActs, isWhole := sessionOpenActs(child); isWhole {
			openActs.takeChild(childRunId, childActs.all())
		}
	}
	return openActs
}

// The person's own word for this session: ask no more about what a device that was away may have done. A standing grant and the rest count
// again, but for an act that is known to be open. Never for an agent: no command and no tool reaches it.
func (self *Harness) StopAskingAwayActs(ctx context.Context, agentId Id) error {
	agent, ok := self.agentOf(agentId)
	if !ok {
		return ErrHarnessAgentUnknown
	}
	ids := []Id{}
	for _, agent := range agent.sessionAgents() {
		for _, act := range agent.run.openActs.awayActs() {
			ids = append(ids, act.id)
		}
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
