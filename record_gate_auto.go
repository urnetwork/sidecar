//go:build !ios_extension

// The gate's automatic decision (DESIGN-COMPUTE §27.9, CF-21; SAFE-M13-09; R-SAFE-7, D-SAFE-6, IC-22, I-8, I-9), at
// §16.6's step 4 (record_gate.go): before a taint-driven request is filed for the person, the requesting sidecar's
// own classifier decides it, under auto_ok, through ApprovalAutoEvidence, which SAFE's SafetyAutoApprover answers.
//
//	asks auto   the action is at version 5, of kinds 23 to 27, its field 70 basis taint naming no rule, no template,
//	            in a run tainted now; every other action files as before, and with no Auto the gate is as before
//	request     found waiting or written into the ledger, never filed in the log yet (ApprovalRouter.findOrRecord); a
//	            request the log took already is the person's, and the classifier does not decide it again
//	member      the member this device is at P (HarnessStates.DeviceMember), the request's one approver; any other
//	            shape asks the person, since channel 4 spends only alone, for the member whose setting applied
//	once        one automatic decision at a time per request (autoFlights): a second caller of the action waits for it
//	verdict     auto_ok's verdict, journaled as its auto_verdict entry by the approver (AutoVerdict), then at once kept
//	            in the ledger beside the request (ApprovalAutoVerdictRow), before anything is signed, so a retry after a
//	            kill between the verdict and the decision decides on that verdict, never classifying again, and spends
//	            once; a kill between the journal and the row leaves a verdict entry no decision names, and the retry
//	            classifies again
//	allow       the channel-4 decision the approver signs on the kept verdict (AutoDecision), kept through the inbox's
//	            intake, which checks it as the spend check will; then request and decision filed together
//	            (ApprovalAutoLog.FileAutoDecided) and the ledger's filed row; then the spend, step 5
//	ask         nothing kept but the verdict: the request is filed for the person's approval-capable devices as before
//	            (findOrFile), its card the person's to read (SAFE-M13-11)
//
// The record before the effect (IC-22): a channel-4 decision the ledger keeps spends only once the log holds it and its
// request (fileAutoOwed, before step 5), so a kill between the decision row and the filing files them at the next
// presentation, and a log that cannot file them refuses the spend. A failure of the classifier, its record or its
// signature asks the person; one of the ledger refuses the call, as every ledger failure does.
//
// A person's decline of a request in a run ends auto in it (§27.8's run_flagged): the inbox's update callback hands
// each kept denial of a request naming a run to ApprovalAutoEvidence.Declined.
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// SAFE-M13-09's automatic decision as the gate asks it (see the file comment): SafetyAutoApprover is one.
type ApprovalAutoEvidence interface {
	// auto_ok's verdict on args.Request, journaled as its auto_verdict entry before this returns: the entry's
	// AutoVerdictBody as stored, nil where the verdict was not made in auto mode, which journals nothing. Nil, or an
	// error, asks the person.
	AutoVerdict(ctx context.Context, args *ApprovalAutoArgs) ([]byte, error)
	// The channel-4 decision on args.Request resting on verdict, the entry's body as stored, its Signed as stored; nil
	// where the verdict asks. Nil, or an error, asks the person.
	AutoDecision(ctx context.Context, args *ApprovalAutoArgs, verdict []byte) ([]byte, error)
	// The person declined request, which names a run: auto ends in that run (§27.8).
	Declined(ctx context.Context, request *StoredApprovalRequest)
}

// What an automatic decision decides.
type ApprovalAutoArgs struct {
	// Only the requesting daemon's local classifier can consume this proof.
	enclave *approvalEnclaveActor
	// The action as presented, and its request as the ledger stores it, not yet filed in the log.
	Action  *SidecarAction
	Request *StoredApprovalRequest
	// The member whose setting applies: this device's at P, the request's one approver.
	MemberId Id
	// P, which the decision names as the pin it was judged at.
	Pin *bridge.AuthPin
}

// What files a channel-4 decision with its request: RecordApprovals.
type ApprovalAutoLog interface {
	FileAutoDecided(request *StoredApprovalRequest, verdict []byte, storedDecision []byte) (*RecordEntryRef, error)
}

var _ ApprovalAutoLog = (*RecordApprovals)(nil)

// A ledger row keeping the verdict entry an automatic decision journaled for the request, so a retry decides on it.
const ApprovalLedgerAutoVerdict ApprovalLedgerRowKind = "auto_verdict"

// The verdict entry's AutoVerdictBody as stored: the bytes the record holds and the decision's evidence_sha256 hashes.
type ApprovalAutoVerdictRow struct {
	Verdict []byte `json:"verdict"`
}

// See ApprovalLedgerRowBody.
func (self *ApprovalAutoVerdictRow) ApprovalLedgerRowKind() ApprovalLedgerRowKind {
	return ApprovalLedgerAutoVerdict
}

// The first verdict row of state, nil for none or one that does not read.
func approvalAutoVerdictOf(state *ApprovalLedgerState) []byte {
	for _, row := range state.Rows {
		if row.Kind != ApprovalLedgerAutoVerdict {
			continue
		}
		body := &ApprovalAutoVerdictRow{}
		if err := json.Unmarshal(row.Body, body); err != nil || len(body.Verdict) == 0 {
			return nil
		}
		return body.Verdict
	}
	return nil
}

// Whether state holds the log's filed row.
func approvalFiledIn(state *ApprovalLedgerState) bool {
	return slices.ContainsFunc(state.Rows, func(row *ApprovalLedgerRow) bool {
		return row.Kind == ApprovalLedgerFiled
	})
}

// Whether a version-5 action asks the classifier (see the file comment): kinds 23 to 27, field 70 basis taint naming
// no rule, no template, in a run tainted now.
func approvalAsksAuto(stored *StoredCanonicalAction, tainted bool) bool {
	action := stored.Action
	auto := action.GetAuto()
	return tainted && !approvalScheduledScope(action) && !action.GetScope() && action.GetVersion() == canonicalActionVersionCompute &&
		slices.Contains(aclComputeApprovalKindsAll, SidecarActionKind(action.GetKind())) &&
		auto != nil && auto.GetBasis() == approvalComputeAutoBasisTaint && len(auto.GetRules()) == 0
}

// The member this device is at states, when it is the request's one approver; false for any other shape.
func approvalAutoMember(states ApprovalStates, sidecarId Id, request *StoredApprovalRequest) (Id, bool) {
	harnessStates, ok := states.(HarnessStates)
	if !ok {
		return Id{}, false
	}
	memberId, ok := harnessStates.DeviceMember(sidecarId)
	if !ok {
		return Id{}, false
	}
	approvers := request.Request.GetApprovers()
	if len(approvers) != 1 || !bytes.Equal(approvers[0], memberId[:]) {
		return Id{}, false
	}
	return memberId, true
}

// One automatic decision in flight per request, which every caller of its action joins.
type approvalAutoFlights struct {
	stateLock         sync.Mutex
	approvalIdFlights map[Id]*approvalAutoFlight
}

// One flight, and its answer once done is closed.
type approvalAutoFlight struct {
	done    chan struct{}
	decided bool
	err     error
}

// No flight.
func newApprovalAutoFlights() *approvalAutoFlights {
	return &approvalAutoFlights{approvalIdFlights: map[Id]*approvalAutoFlight{}}
}

// Runs decide once for approvalId while callers wait on it, each with its answer; a caller after it ends runs it
// again, which finds what the first kept.
func (self *approvalAutoFlights) do(ctx context.Context, approvalId Id, decide func() (bool, error)) (bool, error) {
	flight, leader := func() (*approvalAutoFlight, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if flight, ok := self.approvalIdFlights[approvalId]; ok {
			return flight, false
		}
		flight := &approvalAutoFlight{done: make(chan struct{}), err: errors.New("the automatic decision ended without an answer")}
		self.approvalIdFlights[approvalId] = flight
		return flight, true
	}()
	if leader {
		func() {
			defer func() {
				func() {
					self.stateLock.Lock()
					defer self.stateLock.Unlock()
					delete(self.approvalIdFlights, approvalId)
				}()
				close(flight.done)
			}()
			flight.decided, flight.err = decide()
		}()
		return flight.decided, flight.err
	}
	select {
	case <-flight.done:
		return flight.decided, flight.err
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// The request for action found waiting or written into the ledger, never filed in the log here: what the automatic
// decision decides before anything reaches an approver (SAFE-M13-09). Answers whether the log took it already, which
// makes it the person's. findOrFile's rules otherwise: the same action, detail, run, agent, taint and uses find one
// request, under the filing lock, and answered is asked before one is written.
func (self *ApprovalRouter) findOrRecord(ctx context.Context, action *SidecarAction, stored *StoredCanonicalAction, tainted bool, answered func() error) (*StoredApprovalRequest, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if err := self.inbox.ensureLoaded(); err != nil {
		return nil, false, err
	}
	uses, err := approvalActionUses(action, stored)
	if err != nil {
		return nil, false, err
	}
	self.fileLock.Lock()
	defer self.fileLock.Unlock()
	if waiting := self.inbox.waitingFor(stored, action.Detail, action.RunId, action.AgentId, tainted, uses, self.args.Clock.Now(),
		func(request *StoredApprovalRequest) bool {
			// one that names an earlier act is the person's from the start
			return request.Request.GetEarlier() == nil
		}); waiting != nil {
		return waiting.request, waiting.filed, nil
	}
	if answered != nil {
		if err := answered(); err != nil {
			return nil, false, err
		}
	}
	request, err := self.newRequest(action, stored, tainted, uses, approvalRequestVersion2)
	if err != nil {
		return nil, false, err
	}
	if err := self.args.Ledger.Append(request.ApprovalId(), &ApprovalRequestRow{Request: request.Bytes, Rests: approvalRests(action.Effect)}); err != nil {
		return nil, false, err
	}
	self.inbox.index(newApprovalIndexed(request, nil))
	return request, false, nil
}

// Step 4's automatic decision for action, which asks auto (see the file comment): the approval it decided, true, or
// false where the person decides, the request then filed by findOrFile. An error refuses the call.
func (self *ApprovalGate) autoRequest(ctx context.Context, action *SidecarAction, stored *StoredCanonicalAction, tainted bool, answered func() error) (Id, bool, error) {
	request, filed, err := self.router.findOrRecord(ctx, action, stored, tainted, answered)
	if err != nil {
		return Id{}, false, err
	}
	if filed {
		// the person's already: the classifier does not decide it again
		return Id{}, false, nil
	}
	approvalId := request.ApprovalId()
	decided, err := self.autoFlights.do(ctx, approvalId, func() (bool, error) {
		return self.autoDecide(ctx, action, request)
	})
	if err != nil {
		return Id{}, false, err
	}
	return approvalId, decided, nil
}

// One automatic decision of request (see the file comment), answering whether a decision is kept for it.
func (self *ApprovalGate) autoDecide(ctx context.Context, action *SidecarAction, request *StoredApprovalRequest) (bool, error) {
	approvalId := request.ApprovalId()
	state, err := self.args.Ledger.State(approvalId)
	if err != nil {
		return false, err
	}
	if 0 < len(state.Decisions) {
		// decided while this caller waited: step 5 judges what is kept
		return true, nil
	}
	if approvalFiledIn(state) {
		return false, nil
	}
	states, err := self.args.states()
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[approval]no state to decide approval %s automatically: %s", approvalId, err)
		}
		return false, nil
	}
	memberId, ok := approvalAutoMember(states, self.args.SidecarId, request)
	args := &ApprovalAutoArgs{Action: action, Request: request, MemberId: memberId, Pin: states.Pin()}
	if !ok {
		classifier, local := self.auto.(approvalEnclaveClassifier)
		actor := approvalEnclaveFor(states, self.args.SidecarId, request, self.args.Clock.Now())
		if !local || actor == nil {
			return false, nil
		}
		args.MemberId, args.enclave = actor.member, actor
		if !classifier.checkEnclaveAuto(ctx, args, nil, nil) {
			return false, nil
		}
	}
	// a verdict a kill left before the signature is decided on as it stands, never classified again
	verdict := approvalAutoVerdictOf(state)
	if verdict == nil {
		verdict, err = self.auto.AutoVerdict(ctx, args)
		if err != nil {
			self.log.Warningf("[approval]approval %s goes to the person: its automatic verdict failed: %s", approvalId, err)
			return false, nil
		}
		if len(verdict) == 0 {
			return false, nil
		}
		// journaled already; kept beside the request before anything is signed, so a retry decides on it
		if err := self.args.Ledger.Append(approvalId, &ApprovalAutoVerdictRow{Verdict: bytes.Clone(verdict)}); err != nil {
			return false, err
		}
	}
	decision, err := self.auto.AutoDecision(ctx, args, verdict)
	if err != nil {
		self.log.Warningf("[approval]approval %s goes to the person: its automatic decision failed: %s", approvalId, err)
		return false, nil
	}
	if len(decision) == 0 {
		return false, nil
	}
	if _, err := self.inbox.Receive(ctx, decision); err != nil {
		// a decision the spend check would refuse is no decision: the person decides
		self.log.Warningf("[approval]approval %s goes to the person: its automatic decision was not kept: %s", approvalId, err)
		return false, nil
	}
	if err := self.fileAutoOwed(approvalId); err != nil {
		return false, err
	}
	return true, nil
}

// Files approvalId's channel-4 decision and its request in the log where the ledger keeps the decision and no filed
// row (the file comment's record before the effect): nil once the log holds them, or where none is owed. A channel-4
// decision kept with no verdict entry beside it, or a log that files none, refuses.
func (self *ApprovalGate) fileAutoOwed(approvalId Id) error {
	state, err := self.args.Ledger.State(approvalId)
	if err != nil {
		return err
	}
	if approvalFiledIn(state) || state.Request == nil {
		return nil
	}
	var automatic []byte
	for _, storedSigned := range state.Decisions {
		decision, err := ParseStoredApprovalDecision(storedSigned)
		if err == nil && approvalChannelAuto(decision) {
			automatic = storedSigned
			break
		}
	}
	if automatic == nil {
		return nil
	}
	verdict := approvalAutoVerdictOf(state)
	if verdict == nil {
		return fmt.Errorf("%w: approval %s keeps an automatic decision with no verdict entry", ErrApprovalRefused, approvalId)
	}
	log, ok := self.args.Approvals.(ApprovalAutoLog)
	if !ok {
		return fmt.Errorf("%w: approval %s's log files no automatic decision", ErrApprovalRefused, approvalId)
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil {
		return err
	}
	ref, err := log.FileAutoDecided(request, verdict, automatic)
	if err != nil {
		return err
	}
	return self.markLocalFiled(approvalId, ref)
}

// A locally decided request is spendable only after recording its log
// destination, or the durable spool holding it until publication.
func (self *ApprovalGate) markLocalFiled(approvalId Id, ref *RecordEntryRef) error {
	filed := &ApprovalFiledRow{Spooled: ref.Spooled, Millis: self.args.Clock.Now().UnixMilli()}
	if !ref.Spooled {
		filed.LogId = ref.LogId
		filed.EntryId = ref.EntryId
	}
	if err := self.args.Ledger.Append(approvalId, filed); err != nil {
		return err
	}
	self.inbox.markFiled(approvalId)
	return nil
}

// The inbox's update callback while an automatic decision is installed: a person's denial kept for a request naming a
// run hands the request to ApprovalAutoEvidence.Declined. A ledger that does not read hands nothing.
func (self *ApprovalGate) autoNoteDecline(approvalId Id) {
	state, err := self.args.Ledger.State(approvalId)
	if err != nil || state.Request == nil {
		return
	}
	_, denied := approvalKeptDecisions(state)
	if !denied {
		return
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil || len(request.Request.GetRunId()) == 0 {
		return
	}
	self.auto.Declined(context.Background(), request)
}

// Whether a kind is one an automatic decision spends on: 23 to 27.
func approvalAutoKind(kind SidecarActionKind) bool {
	return slices.Contains(aclComputeApprovalKindsAll, kind)
}
