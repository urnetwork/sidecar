//go:build !ios_extension && !sidecar_http

// An outward act that was begun, and whose result isn't in the record, may already have been done: the process ended, or another device
// went on with the session, before the result was written. The same holds for one that ended in a time limit or a broken connection. It is
// never done again on a standing grant, a schedule, an automatic decision or the harness's own evidence alone: the person is asked, and
// sees what may have happened, on which device and when (DESIGN-COMPUTE §7.10, §24.7; approval_earlier_act.go).
//
// Before its effect each act leaves a mark in the run's record, durable when the effect begins, beside the path that the model reads. The
// act is open while the call that asked for it has no result there. A receipt that says the call still runs, or waits for a person, is no
// result, and neither is the word that a restart cut the call off; the message that brings the result later is one, and both say so (harnessReceiptMember, harnessResultOfMember). An act whose
// outcome is uncertain gets a second mark, and stays open whatever its call answered.
//
// A run that continues another one takes its open acts over as marks of its own, on whichever device it goes on. Where the last holder of
// the session never gave it up, what it did after its last entry isn't known here at all, so a mark says that this device was away, and
// every outward act of the new run goes to the person. That ends when the device is back and its run has ended in the record
// (harness_session_old_run.go), when it is revoked, or when the person says so for the session.
//
// The runs of one session tree, an agent and the children it launched at any depth, may be asked for the same act one after the other. So
// each act is held against the open acts of them all. A child's marks are in its own record, and before its first act the root run's
// record names the child: whoever opens that run again without the child, or goes on with it on another device, takes the child's acts out
// of the child's record. That name stays while an act of the child is open. A child whose root run is closed, where no record can name it
// any more, asks the person once instead of acting unasked.
//
// A child goes on after its root agent closed, so its record may not say yet what it is still to do. While another device has the child's
// session, or never gave it up, that device counts as one that was away, beside the open acts in the record; that ends too once the child's
// session is given up. An agent hears of a child's acts as that child closes, and an agent that goes on without the child never does. So
// each act that ended in the record of a child which is still named is asked about once as well, as one that was done. A child that is open
// on this device is asked itself, whichever agent goes on with the session, and that agent is asked about what the child does just then.
// While its record can't be read, or isn't all in the vault yet, it counts as acts that aren't known, whatever else is known of it, and only
// of one whose record is gone for good does an answer of the person settle them.
//
// A child that another device starts for an agent here is named the same way before it may do anything. While the link to that device stands,
// its acts are asked about that ended without a known outcome, once they are in its record; what isn't there yet isn't, and neither is one
// that it finished, as for a child here. The agent then hears by the link how the child ended, and whether it left an act open. Only those
// are asked about from then on. Where the link breaks first, the child is one that nobody heard of.
//
// A run's record holds the hash of its own acts alone, so that nothing which a person could guess an act by is left elsewhere once the act's
// conversation is erased. What another run did, the one that this one continues or a child that closed, is known to the byte only while the
// process lasts.
//
// What the core can't know is what the other side did. An act may have been done though its answer was an error or never came, so an open
// act is one that may have happened, never one that did.
//
// A mark holds the act's identity alone, never its text. Not covered: an act that needs no approval doesn't pass the gate and has no mark
// here (a paid web search has its own, harness_paid_search.go), and neither has one of a run that an earlier version recorded. A child in an
// enclave writes a record of its own there, which its root run here doesn't name.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// The custom entry that a mark is.
	harnessActEntry = "ur-harness-act"
	// Set on a call's result message that is no result: the call runs on as a job, waits for a person, or was cut off by a restart.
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

// One record in a run's journal about an act: which it is and what became of it.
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
	// with child: this run hears nothing of what it does, since the session went on here without it, or another device started it
	Unheard bool `json:"unheard,omitempty"`
	// with child: it closed while its root agent was open, which heard of it, and left acts open
	Heard bool `json:"heard,omitempty"`
	// with child: what that one may do beyond its record is asked about no more, nor what it did there, but for the open acts and Known
	Stopped bool `json:"stopped,omitempty"`
	Known   []Id `json:"known,omitempty"`
	// with settled: the retry found that the act was done
	Done bool `json:"done,omitempty"`
}

// An act that may already have been done.
type harnessOpenAct struct {
	// the zero Id for a mark that doesn't read, the child's run for what a child did
	id Id
	// what a child of the run did, which its own open acts say while the Harness has it
	isChild bool
	// of a child: it may have done more than its record says, or do more, since another device has it or never gave it up. One answer of
	// the person doesn't settle it
	mayDoMore bool
	// of a child: its record can't be read now, or isn't all here, so nothing says yet what it did. Neither one answer of the person nor
	// their wish for no more questions settles that
	isUnread bool
	// of a child on another device: its agent here is still to hear from it how it ended
	isLinked bool
	// of a child: that is asked about no more, but for the open acts in its record, and those of knownIds however they ended since
	isStopped bool
	knownIds  []Id
	// of a child: the run that names it hears nothing of what it does, so the acts that ended in its record are asked about too
	isUnheard bool
	// of a child: its agent heard of it as it closed
	isHeard bool
	// what a child did that nobody heard of, but its own agent, which knows how it ended
	isEnded bool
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

// Whether all that is known is that the device which did the act is away.
func (self *harnessOpenAct) isAway() bool {
	return self.evidence == protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY
}

// Whether the act is known to be done.
func (self *harnessOpenAct) isDone() bool {
	return self.evidence == protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DONE
}

// What the person is told of it beside an action of these bytes.
func (self *harnessOpenAct) earlier(sha256 []byte) *ApprovalEarlierAct {
	if self == nil {
		return nil
	}
	earlier := &ApprovalEarlierAct{SidecarId: self.deviceId, Began: self.began, Evidence: self.evidence,
		Same: !self.isAway() && bytes.Equal(self.sha256, sha256), approvalId: self.approvalId}
	if self.isAway() {
		// a child's has the time at which its session named it, which says nothing of an act
		earlier.Began = time.Time{}
	}
	return earlier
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

	// called as something unknown has become known, so that a request that waits is judged again
	callbacks CallbackList[func()]
	version   uint64

	// begun in this process by a call whose result isn't in the record yet
	unrecorded []*harnessOpenAct
	// how often each call that waited is being made again now, by its id: the agent is about to be told of what such a call began
	remakes map[string]int
	// how many messages of the model asked for calls: the results of one batch are in the record before the next one, or they never come
	batch int
	// the acts that the run's record says are settled: a child's own record doesn't know it
	settledIds map[Id]bool
	// a child's run that its root run's record names, or that the person was asked for once since none can
	isNamed bool
	// what was read from a record has a mark in it
	isMarked bool
	// by request of this process, what it told the person of a device that was away (harness_act_shown.go)
	shownIds map[Id][]Id
	// told of an act that the record says the end of, nil for nobody
	heard func(act *harnessOpenAct, evidence protocol.ApprovalEarlierEvidence)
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

// Takes one journal entry into the open acts: a tool result ends the call that has none, and a mark is applied.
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
					evidence := protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DONE
					if message.IsError() {
						// the effect began, and an error that a tool answers doesn't say that nothing was done
						evidence = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN
					}
					self.heard(act, evidence)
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

// Applies one mark: it opens an act, ends it or changes what is known of it.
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
		act.isChild, act.isUnheard, act.isHeard, act.isStopped, act.knownIds = true, mark.Unheard, mark.Heard, mark.Stopped, mark.Known
		act.evidence = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
		self.acts = append(self.acts, act)
	case harnessActSettled:
		if i := slices.IndexFunc(self.acts, func(open *harnessOpenAct) bool { return open.id == mark.Act }); 0 <= i && mark.Done && self.heard != nil {
			self.heard(self.acts[i], protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DONE)
		}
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

// Raises the judged version and tells whoever listens.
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

// The act id, of which no result was known, has ended uncertain. Whether that is news.
func (self *harnessOpenActs) setUncertain(id Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	at := slices.IndexFunc(self.acts, func(act *harnessOpenAct) bool {
		return act.id == id && act.evidence == protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
	})
	if at < 0 {
		return false
	}
	self.acts[at].evidence = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN
	return true
}

// The act id asks nobody any more. What the run's record has to say is settled: the act, and the child that did it where that was its last
// open one and it can do no more.
func (self *harnessOpenActs) settle(id Id) (recordIds []Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	at := slices.IndexFunc(self.acts, func(act *harnessOpenAct) bool { return act.id == id })
	if at < 0 {
		return nil
	}
	childRunId := self.acts[at].childRunId
	self.settledWithLock(id)
	if childRunId == (Id{}) || slices.ContainsFunc(self.acts, func(act *harnessOpenAct) bool {
		return act.childRunId == childRunId || act.id == childRunId && (act.mayDoMore || act.isUnread || act.isLinked)
	}) {
		return []Id{id}
	}
	self.settledWithLock(childRunId)
	return []Id{id, childRunId}
}

// Drops an act and remembers that it was settled.
func (self *harnessOpenActs) settledWithLock(id Id) {
	self.settleWithLock(id)
	if self.settledIds == nil {
		self.settledIds = map[Id]bool{}
	}
	self.settledIds[id] = true
}

// What is known of a child that isn't here.
type harnessChildActs struct {
	// what its record left open, and what ended there unheard, where it says anything: one that is erased doesn't
	acts   []*harnessOpenAct
	isRead bool
	// see harnessOpenAct
	mayDoMore bool
	isUnread  bool
	// it is still at work, on this device or behind a link, and closes later
	isHere bool
	// read while its link stood, so only the acts that ended without a known outcome
	isLinked bool
}

// Takes what a child left open that isn't here any more, known until the process ends: the run's own record names the child alone. With
// nothing left open the child is asked about no more, unless it may do more than its record says.
func (self *harnessOpenActs) takeChild(childRunId Id, known *harnessChildActs) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	child := &harnessOpenAct{}
	at := slices.IndexFunc(self.acts, func(act *harnessOpenAct) bool { return act.id == childRunId })
	if known.isLinked && (at < 0 || !self.acts[at].isLinked) {
		// the link ended during the read: the child is settled by now, or its whole record is still to be read
		return
	}
	if 0 <= at {
		*child = *self.acts[at]
		child.mayDoMore, child.isUnread = known.mayDoMore && !child.isStopped, known.isUnread
		child.evidence = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
		if child.mayDoMore && !child.isUnread && child.deviceId != (Id{}) {
			child.evidence = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY
		}
		// a new one, since a call may be looking at the old
		self.acts[at] = child
	}
	if !known.isRead {
		return
	}
	self.acts = slices.DeleteFunc(self.acts, func(act *harnessOpenAct) bool { return act.childRunId == childRunId })
	isOpen := false
	for _, act := range known.acts {
		if self.settledIds[act.id] || slices.ContainsFunc(self.acts, func(own *harnessOpenAct) bool { return own.id == act.id }) {
			// decided on, or this run has a mark of its own about it
			continue
		}
		isOpen = true
		// the child's own marks don't say which device had it
		self.acts = append(self.acts, &harnessOpenAct{id: act.id, childRunId: childRunId, isChild: act.isChild, kind: act.kind, sha256: act.sha256,
			call: act.call, deviceId: cmp.Or(act.deviceId, child.deviceId), runId: childRunId, began: act.began, evidence: act.evidence, isEnded: act.isEnded})
	}
	if !isOpen && !child.mayDoMore && !child.isUnread && !known.isHere {
		self.settleWithLock(childRunId)
	}
}

// What a device that was away may have done is asked about no more, nor what a child may do beyond its record.
func (self *harnessOpenActs) stopAway(away *harnessOpenAct) {
	if !away.isChild {
		self.settle(away.id)
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if at := slices.IndexFunc(self.acts, func(act *harnessOpenAct) bool { return act.id == away.id }); 0 <= at {
		child := *self.acts[at]
		child.isStopped, child.mayDoMore, child.evidence = true, false, protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
		child.knownIds = self.idsOfWithLock(away.id)
		self.acts[at] = &child
	}
}

// The acts that are known of the child whose run is childRunId, and are asked about.
func (self *harnessOpenActs) idsOf(childRunId Id) []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.idsOfWithLock(childRunId)
}

// The IDs of the open acts that stand for a child's run.
func (self *harnessOpenActs) idsOfWithLock(childRunId Id) []Id {
	ids := []Id{}
	for _, act := range self.acts {
		if act.childRunId == childRunId {
			ids = append(ids, act.id)
		}
	}
	return ids
}

// The children whose records are to be asked what they left open: nothing is known of it yet, or it may be more by now.
func (self *harnessOpenActs) unreadChildren() []*harnessOpenAct {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(harnessCopiedActs(self.acts), func(act *harnessOpenAct) bool {
		return !act.isChild || act.childRunId != (Id{}) || !act.isLinked && !act.mayDoMore && !act.isUnread && harnessHasActsOf(self.acts, act.id)
	})
}

// Whether this run names the child whose run is childRunId and hears nothing of what it does.
func (self *harnessOpenActs) isUnheard(childRunId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.acts, func(act *harnessOpenAct) bool { return act.id == childRunId && act.isUnheard })
}

// The child whose run is childRunId has closed, and this run's agent heard of it.
func (self *harnessOpenActs) hear(childRunId Id, at time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.settleWithLock(childRunId)
	self.acts = append(self.acts, &harnessOpenAct{id: childRunId, isChild: true, isHeard: true, began: at,
		evidence: protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT})
}

// Whether the record of the child whose run is childRunId couldn't be read whole.
func (self *harnessOpenActs) isUnread(childRunId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.acts, func(act *harnessOpenAct) bool { return act.id == childRunId && act.isUnread })
}

// The link to the device of the child whose run is childRunId ended. isHeard is whether its agent here has the child's answer, and with it
// how its acts ended, but for those that it left open.
func (self *harnessOpenActs) unlink(childRunId Id, isHeard bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if at := slices.IndexFunc(self.acts, func(act *harnessOpenAct) bool { return act.id == childRunId }); 0 <= at {
		child := *self.acts[at]
		child.isLinked, child.isHeard, child.isUnheard = false, isHeard, !isHeard
		// it may have done more since its record was last read, and that read left out what the agent was still to hear
		child.isUnread = true
		self.acts[at] = &child
	}
}

// The run's agent has the answer of the child whose run is childRunId, which left nothing open: nothing is asked about it any more, nor about
// an act that its record left open while the link stood. Whether the run's own record has the child's end still to say.
func (self *harnessOpenActs) settleLinked(childRunId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !slices.ContainsFunc(self.acts, func(act *harnessOpenAct) bool { return act.id == childRunId }) {
		return false
	}
	self.acts = slices.DeleteFunc(self.acts, func(act *harnessOpenAct) bool { return act.childRunId == childRunId })
	self.settledWithLock(childRunId)
	return true
}

// Whether acts has open acts out of the record of the child whose run is childRunId.
func harnessHasActsOf(acts []*harnessOpenAct, childRunId Id) bool {
	return slices.ContainsFunc(acts, func(act *harnessOpenAct) bool { return act.childRunId == childRunId })
}

// What the record of child leaves to the run that names it, false where it can't be read whole, as one that is erased. A child is named
// before its first act, so a record without a mark isn't all of it.
func harnessActsOf(child *harnessOpenAct, nodes []*HarnessJournalNode) ([]*harnessOpenAct, bool) {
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
	return child.leftBy(&harnessOpenActs{}, harnessWithoutContextEditCopies(nodes)), true
}

// Reads the nodes of the child's run into openActs. The open acts, and those that ended unheard.
func (self *harnessOpenAct) leftBy(openActs *harnessOpenActs, nodes []*HarnessJournalNode) []*harnessOpenAct {
	ended := []*harnessOpenAct{}
	if self.isChild && !self.isHeard {
		openActs.heard = func(act *harnessOpenAct, evidence protocol.ApprovalEarlierEvidence) {
			if act.isAway() || act.isChild || self.isStopped && !slices.Contains(self.knownIds, act.id) {
				return
			}
			known := *act
			known.evidence, known.isEnded = evidence, true
			ended = append(ended, &known)
		}
	}
	openActs.restore(self.id, nodes)
	return append(ended, openActs.all()...)
}

// Whether setNamed was called.
func (self *harnessOpenActs) named() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.isNamed
}

// Records that the acts were named.
func (self *harnessOpenActs) setNamed() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isNamed = true
}

// Whether the act is among the open ones.
func (self *harnessOpenActs) has(id Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.acts, func(act *harnessOpenAct) bool { return act.id == id })
}

// Whether the act id is what a device did that was away, and still is.
func (self *harnessOpenActs) isAway(id Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.acts, func(act *harnessOpenAct) bool { return act.id == id && act.isAway() })
}

// Whether the act id is settled here for good, as by the person's decision.
func (self *harnessOpenActs) isSettled(id Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.settledIds[id]
}

// Drops an act from the open and the unrecorded ones.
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

// The act id was done, as its approval told the very call that began it, which goes on after a restart. The model hears of it by the message
// that brings the call's result, and until that is in the record the act is open, as in the process that began it. False where the act
// isn't open.
func (self *harnessOpenActs) answered(id Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	at := slices.IndexFunc(self.acts, func(act *harnessOpenAct) bool { return act.id == id })
	if at < 0 {
		return false
	}
	act := self.acts[at]
	act.evidence = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
	if !slices.Contains(self.unrecorded, act) {
		self.unrecorded = append(self.unrecorded, act)
	}
	return true
}

// message is in the record, and with it the results of its calls: a late one settles its act too.
func (self *harnessOpenActs) recorded(message *HarnessPiMessage) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.takeCallsWithLock(message)
	if len(self.unrecorded) == 0 && len(self.acts) == 0 {
		return
	}
	callIds := harnessResultsIn(message)
	// a call that waited over a restart ends one that the last process began, as it does when the record is read again
	for _, act := range slices.Concat(self.unrecorded, self.acts) {
		if act.call == "" || act.runId != (Id{}) || act.childRunId != (Id{}) || !slices.Contains(callIds, act.call) {
			continue
		}
		if act.evidence == protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT {
			self.settleWithLock(act.id)
		} else {
			self.unrecorded = slices.DeleteFunc(self.unrecorded, func(held *harnessOpenAct) bool { return held == act })
		}
	}
}

// The call of callId, which waited, is made again. Until ended is called, which comes once the agent has been told how the call ended, no
// other call takes what it began for an act whose result never came.
func (self *harnessOpenActs) remake(callId string) (ended func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.remakes == nil {
		self.remakes = map[string]int{}
	}
	self.remakes[callId] += 1
	return sync.OnceFunc(func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.remakes[callId] -= 1
		if self.remakes[callId] == 0 {
			delete(self.remakes, callId)
		}
	})
}

// Whether the call of callId began an act whose result isn't in the record.
func (self *harnessOpenActs) isUnrecorded(callId string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.unrecorded, func(act *harnessOpenAct) bool { return act.call != "" && act.call == callId })
}

// All of them as they stand for a call that is asked for now, oldest first: also those of this process whose result never came, for which
// the calls of their batch are over, and with a call that waited the agent has been told. isRunning is whether the agent of the run is at work.
func (self *harnessOpenActs) now(isRunning bool) []*harnessOpenAct {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, act := range self.unrecorded {
		if (act.batch != self.batch || !isRunning) && act.isOver() && self.remakes[act.call] == 0 && !slices.Contains(self.acts, act) {
			self.acts = append(self.acts, act)
		}
	}
	return harnessCopiedActs(self.acts)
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
	return harnessCopiedActs(acts)
}

// The devices that were away and the children that may have done more than is known, each by its id.
func (self *harnessOpenActs) awayActs() []*harnessOpenAct {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(harnessCopiedActs(self.acts), func(act *harnessOpenAct) bool { return !act.isAway() && !act.mayDoMore })
}

// All of them, oldest first, for a run that continues this one.
func (self *harnessOpenActs) all() []*harnessOpenAct {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return harnessCopiedActs(self.acts)
}

// Says of which run and device the acts are that a record leaves. One that the run had taken over itself keeps its own.
func (self *harnessOpenActs) setOrigin(runId Id, deviceId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, act := range self.acts {
		act.runId, act.deviceId = cmp.Or(act.runId, runId), cmp.Or(act.deviceId, deviceId)
	}
}

// The acts as they stand now, for a reader without the lock: the run writes on in its own.
func harnessCopiedActs(acts []*harnessOpenAct) []*harnessOpenAct {
	copies := make([]*harnessOpenAct, 0, len(acts))
	for _, act := range acts {
		copied := *act
		copies = append(copies, &copied)
	}
	return copies
}

// Whether entry is a mark, which no context is built on.
func harnessIsActEntry(entry *HarnessPiEntry) bool {
	return entry.Type() == HarnessPiEntryCustom && entry.object.str("customType") == harnessActEntry
}

// The entry that mark is, beside the node of parentKey.
func newHarnessActEntry(id string, mark *harnessActMark, parentKey string, at time.Time) (*HarnessPiEntry, error) {
	data, err := json.Marshal(mark)
	if err != nil {
		return nil, err
	}
	return NewHarnessPiCustomEntry(id, parentKey, at, harnessActEntry, data), nil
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
	// with an open act of a device that was away: all that it may have done, as far as is known
	awayIds []Id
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
			// what it did that isn't in the vault stays unknown, and it can do nothing more
			err := self.agent.endAway(context.WithoutCancel(ctx), open)
			if err == nil {
				continue
			}
			self.run.harness.log.Warningf("[harness]what a revoked device did last could not be read or written, so the person is asked: %v", err)
		}
		if !isOwn {
			// another run's approval, which this one can't retry under
			other := *open
			other.approvalId = Id{}
			open = &other
		}
		self.open = open
	}
	self.awayIds = nil
	if self.open != nil && self.open.isAway() {
		self.awayIds = self.agent.awayIdsOf(self.open.deviceId)
	}
	return self.open.earlier(self.sha256)
}

// Whether the device that the person is asked about was away and no longer is, or is no longer asked about.
func (self *harnessActStep) isJudged() bool {
	return self.open != nil && self.open.isAway() &&
		!slices.ContainsFunc(self.agent.sessionAgents(), func(agent *harnessAgent) bool { return agent.run.openActs.isAway(self.open.id) })
}

// Whether the act is one that another device did already, to the byte. What a child did that this run names is the person's to decide.
func (self *harnessActStep) isDone() bool {
	return self.open != nil && self.open.isDone() && self.open.childRunId == (Id{}) && bytes.Equal(self.open.sha256, self.sha256)
}

// The agents of this one's session that the Harness has, itself first.
func (self *harnessAgent) sessionAgents() []*harnessAgent {
	others := func() []*harnessAgent {
		self.harness.stateLock.Lock()
		defer self.harness.stateLock.Unlock()
		others := []*harnessAgent{}
		for _, agent := range self.harness.agents {
			if agent != self && agent.run != nil {
				others = append(others, agent)
			}
		}
		return others
	}()
	agents := []*harnessAgent{self}
	for i := 0; i < len(agents) && 0 < len(others); i += 1 {
		others = slices.DeleteFunc(others, func(agent *harnessAgent) bool {
			if !agents[i].sharesSession(agent) {
				return false
			}
			agents = append(agents, agent)
			return true
		})
	}
	return agents
}

// Whether the two are of one session tree, or one went on with a session whose child the other is, which goes on after its root agent
// closed.
func (self *harnessAgent) sharesSession(other *harnessAgent) bool {
	return self.treeId() == other.treeId() || self.run.openActs.has(other.run.runId) || other.run.openActs.has(self.run.runId)
}

// Whether the agent has a run under way.
func (self *harnessAgent) isRunning() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.running
}

// The root agent of this one's session tree.
func (self *harnessAgent) treeId() Id {
	return cmp.Or(self.rootId, self.id)
}

// The open act of any run of the session that an action of this kind and these bytes may repeat, nil for none, and whether it is this
// run's own.
func (self *harnessAgent) openActFor(ctx context.Context, kind SidecarActionKind, sha256 []byte) (open *harnessOpenAct, isOwn bool) {
	agents := self.sessionAgents()
	isHere := func(runId Id) bool {
		return slices.ContainsFunc(agents, func(agent *harnessAgent) bool { return agent.run.runId == runId })
	}
	isUnheard := func(runId Id) bool {
		return slices.ContainsFunc(agents, func(agent *harnessAgent) bool { return agent.run.openActs.isUnheard(runId) })
	}
	isSent := self.harness.sending(ctx)
	for _, agent := range agents {
		for _, child := range agent.run.openActs.unreadChildren() {
			if child.isUnheard || !isHere(child.id) {
				self.harness.readChildActs(ctx, agent.run, child, isSent)
			}
		}
		all := agent.run.openActs.now(agent.isRunning())
		if agent != self && isUnheard(agent.run.runId) {
			// also what it does just now, which nobody else will hear of
			all = agent.run.openActs.atClose()
		}
		acts := slices.DeleteFunc(slices.Clone(all), func(act *harnessOpenAct) bool {
			// a child that is here says itself what it left open, and one that isn't has said it where its record could be read, but for what
			// it may do beyond that. What ended unheard its own agent knows
			return act.childRunId != (Id{}) && isHere(act.childRunId) && (!act.isEnded || act.childRunId == self.run.runId) ||
				act.isChild && (act.isLinked || isHere(act.id) && !(act.isUnheard && act.isUnread) ||
					!act.isUnread && (act.isStopped || !act.mayDoMore && harnessHasActsOf(all, act.id)))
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
func (self *harnessActStep) settleOpen(ctx context.Context, id Id, isDone bool) {
	for _, agent := range self.agent.sessionAgents() {
		for _, recordId := range agent.run.openActs.settle(id) {
			step := &harnessActStep{run: agent.run, agent: agent}
			step.close(ctx, &harnessActMark{Act: recordId, State: harnessActSettled, Done: isDone && recordId == id})
		}
	}
}

// Nothing is asked any more in this step's run about the child whose run is childRunId, since the run heard all that the child did. An
// agent that went on from the session, as a fork does while this one works, heard none of it and goes on asking.
func (self *harnessActStep) settleChild(ctx context.Context, childRunId Id) {
	for _, recordId := range self.run.openActs.settle(childRunId) {
		self.close(ctx, &harnessActMark{Act: recordId, State: harnessActSettled})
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

// Names in the root run's record the child that deviceId starts for this agent, before that child may act: in this run's own where the root
// is closed. The answer is called once the link to that device ends: isHeard where the agent has the child's answer, and leavesActs where
// that said that it left an act open. Nothing is asked about one that left none.
func (self *harnessAgent) nameRemoteChild(ctx context.Context, runId Id, deviceId Id) (ended func(isHeard bool, leavesActs bool), err error) {
	root := self
	if open := self.openRoot(); open != nil {
		root = open
	}
	step := &harnessActStep{run: root.run, agent: root}
	mark := &harnessActMark{Act: runId, State: harnessActChild, Unheard: true, Device: &deviceId, Millis: self.harness.clock.Now().UnixMilli()}
	if _, err := step.write(ctx, mark); err != nil {
		return nil, err
	}
	root.run.openActs.add(&harnessOpenAct{id: runId, isChild: true, isUnheard: true, isLinked: true, deviceId: deviceId,
		began: time.UnixMilli(mark.Millis), evidence: protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT})
	return func(isHeard bool, leavesActs bool) {
		if isHeard && !leavesActs {
			if root.run.openActs.settleLinked(runId) {
				step.close(ctx, &harnessActMark{Act: runId, State: harnessActSettled})
			}
			return
		}
		if isHeard {
			step.close(ctx, &harnessActMark{Act: runId, State: harnessActChild, Heard: true, Device: &deviceId, Millis: mark.Millis})
		}
		root.run.openActs.unlink(runId, isHeard)
	}, nil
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
		step.settleChild(context.WithoutCancel(root.lifeCtx), child.run.runId)
		return
	}
	step := &harnessActStep{run: root.run, agent: root}
	at, err := step.write(context.WithoutCancel(root.lifeCtx), &harnessActMark{Act: child.run.runId, State: harnessActChild, Heard: true})
	if err != nil {
		self.log.Warningf("[harness]a closed child could not be named in its session's record: %v", err)
		at = self.clock.Now()
	}
	root.run.openActs.hear(child.run.runId, at)
	root.run.openActs.takeChild(child.run.runId, &harnessChildActs{acts: acts, isRead: true})
}

// Whether this agent, which rests, or a child of it leaves an act whose outcome isn't known.
func (self *harnessAgent) leavesActs() bool {
	agents := self.sessionAgents()
	return slices.ContainsFunc(agents, func(agent *harnessAgent) bool {
		return slices.ContainsFunc(agent.run.openActs.now(agent.isRunning()), func(act *harnessOpenAct) bool {
			// a child that is here says so itself
			return !act.isChild || !slices.ContainsFunc(agents, func(child *harnessAgent) bool { return child.run.runId == act.id })
		})
	})
}

// Asks the record of a child that isn't here what it left open, and its session's claim whether it may do more. A child whose record is
// erased stays one act that isn't known, and one that can't be read may have done anything.
func (self *Harness) readChildActs(ctx context.Context, run *HarnessRun, child *harnessOpenAct, isSent func(runId Id) bool) {
	if child.isLinked {
		self.readLinkedChildActs(ctx, run, child)
		return
	}
	// both first: a child that is closed, and a device that gave the session up, have written all of it
	known := &harnessChildActs{isHere: self.hasRun(child.id)}
	known.mayDoMore = known.isHere || self.sessionAvailable().mayAct(ctx, child.id, child.deviceId)
	if self.runReader == nil {
		known.isUnread = true
		run.openActs.takeChild(child.id, known)
		return
	}
	known.isUnread = !isSent(child.id)
	nodes, err := self.runReader.Nodes(ctx, child.id)
	if err == nil {
		known.acts, known.isRead = harnessActsOf(child, nodes)
	} else if !harnessRecordGone(err) {
		known.isUnread = true
	}
	run.openActs.takeChild(child.id, known)
}

// Asks the record of a child on another device, whose link stands, which of its acts ended by now without a known outcome. One without a
// result may be under way, and how the others ended is for its agent to hear.
func (self *Harness) readLinkedChildActs(ctx context.Context, run *HarnessRun, child *harnessOpenAct) {
	if self.runReader == nil {
		return
	}
	nodes, err := self.runReader.Nodes(ctx, child.id)
	if err != nil {
		return
	}
	acts, isRead := harnessActsOf(child, nodes)
	acts = slices.DeleteFunc(acts, func(act *harnessOpenAct) bool {
		return act.isEnded || act.evidence != protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN
	})
	run.openActs.takeChild(child.id, &harnessChildActs{acts: acts, isRead: isRead, isHere: true, isLinked: true})
}

// Whether err says that a run's record will never be read whole: it was erased or has expired, all of it or some, or the vault has nothing of
// the run, which counts only once nobody has anything of it to send.
func harnessRecordGone(err error) bool {
	return errors.Is(err, errHarnessRunErased) || errors.Is(err, errHarnessRunPartGone) || errors.Is(err, ErrSessionRunUnknown)
}

// Asks isSent of one run after the other. After one that isn't in the vault it says so of all others too, at once: nothing goes up now.
func (self *Harness) sending(ctx context.Context) func(runId Id) bool {
	isStuck := false
	return func(runId Id) bool {
		isStuck = isStuck || !self.isSent(ctx, runId)
		return !isStuck
	}
}

// Whether the vault, which the runs are read from, has all that this device wrote of the run.
func (self *Harness) isSent(ctx context.Context, runId Id) bool {
	sender, ok := self.journal.(harnessRunSender)
	if !ok {
		return true
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopWait := self.clock.AfterFunc(self.settings.SessionClaimTimeout, cancel)
	defer stopWait()
	return sender.runSent(ctx, runId) == nil
}

// Whether an agent that is open here has the run.
func (self *Harness) hasRun(runId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, agent := range self.agents {
		if agent.run != nil && agent.run.runId == runId {
			return true
		}
	}
	return false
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
	// one answer of the person is about one act, and what a device that was away did may be any number of them, as what a child did that
	// isn't known in full
	settles := self.open != nil && !self.open.isAway() && !self.open.mayDoMore && !self.open.isUnread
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
		self.settleOpen(ctx, self.open.id, false)
	}
	self.begun = begun
	return true
}

// Takes the gate's answer: an act that began and has no outcome that says whether it was done stays open.
func (self *harnessActStep) end(ctx context.Context, outcome *SidecarOutcome) {
	isFinal := outcome != nil && outcome.State.final()
	if self.begun == nil {
		if outcome == nil || self.open == nil || self.open.approvalId == (Id{}) || !bytes.Equal(self.open.sha256, self.sha256) {
			return
		}
		// a retry under the act's own approval, which answered with how it ended
		if isFinal {
			if outcome.State == ApprovalOutcomeDone && self.call != "" && self.call == self.open.call && self.run.openActs.answered(self.open.id) {
				// the agent hears of it by the call's own message, which ends the act once it is in the record
				return
			}
			self.settleOpen(ctx, self.open.id, outcome.State == ApprovalOutcomeDone)
		} else if self.run.openActs.setUncertain(self.open.id) {
			// or doesn't know either: a call that is made again has the act's id, and its result must not end the act
			self.close(ctx, &harnessActMark{Act: self.open.id, State: harnessActUncertain})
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
		if act.id == (Id{}) {
			// a mark that doesn't read; the caller's act has the id too, by which it knows what was carried
			act.id = NewId()
		}
		// a result of its call is another run's, and its approval too, which answers no retry here
		carried := &harnessOpenAct{id: act.id, isChild: act.isChild, mayDoMore: act.mayDoMore, isStopped: act.isStopped, knownIds: act.knownIds,
			isUnheard: act.isChild && !act.isHeard, isHeard: act.isHeard, isUnread: act.isUnread, isEnded: act.isEnded, childRunId: act.childRunId,
			kind: act.kind, sha256: act.sha256, call: act.call, deviceId: act.deviceId, runId: act.runId, after: act.after, began: act.began,
			evidence: act.evidence}
		if act.childRunId != (Id{}) {
			// the child that did it is carried too, by name
			self.run.openActs.add(carried)
			continue
		}
		mark := &harnessActMark{Act: carried.id, State: harnessActBegun, Kind: uint32(act.kind), Call: act.call, Device: &carried.deviceId,
			From: &carried.runId, After: act.after}
		switch {
		case act.isChild:
			// whether it may do more is asked again when the run is opened again
			mark.State, mark.Unheard, mark.Heard, mark.Stopped, mark.Known = harnessActChild, carried.isUnheard, act.isHeard, act.isStopped, act.knownIds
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

// What the record of a run leaves to a run that goes on from it, or names it as child does, whichever device wrote it, and whether all of
// the record is here.
func sessionOpenActs(view *SessionRunView, child *harnessOpenAct) (openActs *harnessOpenActs, left []*harnessOpenAct, isHeld bool) {
	writerId := sessionRunWriter(view)
	nodes, isHeld := sessionEntryNodes(view)
	openActs = &harnessOpenActs{isMarked: slices.ContainsFunc(nodes, func(node *HarnessJournalNode) bool { return harnessIsActEntry(node.Entry) })}
	left = child.leftBy(openActs, nodes)
	openActs.setOrigin(view.RunId, writerId)
	for _, act := range left {
		// one that it had taken over itself keeps its own run and device
		act.runId, act.deviceId = cmp.Or(act.runId, view.RunId), cmp.Or(act.deviceId, writerId)
	}
	return openActs, left, isHeld
}

// The Harness's entries in the record of a run, in the order they were written, and whether all of the record is here.
func sessionEntryNodes(view *SessionRunView) (nodes []*HarnessJournalNode, isHeld bool) {
	reads := slices.SortedStableFunc(slices.Values(view.Nodes), func(a *SessionReadNode, b *SessionReadNode) int { return cmp.Compare(a.Seq, b.Seq) })
	nodes = make([]*HarnessJournalNode, 0, len(reads))
	isHeld = true
	for _, read := range reads {
		held, ok := view.itemOf(read)
		if !ok {
			isHeld = false
			continue
		}
		if entry := sessionContinueEntryOf(held.Body.GetItem()); entry != nil {
			nodes = append(nodes, &HarnessJournalNode{RunId: view.RunId, Entry: entry,
				untrustedAccounting: read.Invalid != nil || read.untrustedAccounting || held.untrustedAccounting})
		}
	}
	return nodes, isHeld
}

// The open acts of a session whose last run is view, each child's by what childOf knows of it, nil for nothing.
func sessionTreeOpenActs(view *SessionRunView, childOf func(child *harnessOpenAct) *harnessChildActs) *harnessOpenActs {
	openActs, _, _ := sessionOpenActs(view, &harnessOpenAct{id: view.RunId})
	for _, child := range openActs.unreadChildren() {
		if known := childOf(child); known != nil {
			openActs.takeChild(child.id, known)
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
	return self.stopAskingAway(ctx, agent, func(act *harnessOpenAct) bool { return true })
}

// Asks in agent's session no more about those that isMeant names of the devices that were away.
func (self *Harness) stopAskingAway(ctx context.Context, agent *harnessAgent, isMeant func(act *harnessOpenAct) bool) error {
	agents := agent.sessionAgents()
	defer func() {
		for _, agent := range agents {
			agent.run.openActs.judged()
		}
	}()
	isSent := self.sending(ctx)
	for _, agent := range agents {
		for _, child := range agent.run.openActs.unreadChildren() {
			isHere := slices.ContainsFunc(agents, func(other *harnessAgent) bool { return other.run.runId == child.id })
			if isMeant(child) && !child.isLinked && (child.isUnheard || !isHere) {
				// also one that nothing was asked about since the app started: only its claim says that it may do more
				self.readChildActs(ctx, agent.run, child, isSent)
			}
		}
		for _, act := range agent.run.openActs.awayActs() {
			// what is known of a child by now goes on being asked about, and all of it where that can't be found out
			if !isMeant(act) || act.isChild && agent.run.openActs.isUnread(act.id) {
				continue
			}
			if err := agent.stopAskingAway(ctx, act); err != nil {
				return err
			}
		}
	}
	return nil
}

// Ask in this run no more about act, what a device that was away or a child may have done. The open acts in a child's record still are.
func (self *harnessAgent) stopAskingAway(ctx context.Context, act *harnessOpenAct) error {
	mark := &harnessActMark{Act: act.id, State: harnessActSettled}
	if act.isChild {
		mark.State, mark.Unheard, mark.Heard, mark.Stopped = harnessActChild, act.isUnheard, act.isHeard, true
		mark.Known = self.run.openActs.idsOf(act.id)
		mark.Device = &act.deviceId
		if !act.began.IsZero() {
			mark.Millis = act.began.UnixMilli()
		}
	}
	step := &harnessActStep{run: self.run, agent: self}
	if _, err := step.write(ctx, mark); err != nil {
		return err
	}
	self.run.openActs.stopAway(act)
	return nil
}

// Writes a mark of an act that has ended. The call that asked may be cancelled by now, and the mark is written all the same.
func (self *harnessActStep) close(ctx context.Context, mark *harnessActMark) {
	if _, err := self.write(context.WithoutCancel(ctx), mark); err != nil {
		self.run.harness.log.Warningf("[harness]how an act ended could not be written: %v", err)
	}
}

// Appends the mark to the run's journal and gives back the time the record holds for it.
func (self *harnessActStep) write(ctx context.Context, mark *harnessActMark) (time.Time, error) {
	mark.Run, mark.Agent = self.run.runId, self.run.agentId
	entry, err := newHarnessActEntry(self.agent.entryIds.next(), mark, self.agent.turnPoint().leaf, self.run.harness.clock.Now())
	if err != nil {
		return time.Time{}, err
	}
	// the time as the record gives it back
	return entry.Timestamp(), self.agent.appendJournalNode(ctx, entry, nil, false, "", nil)
}
