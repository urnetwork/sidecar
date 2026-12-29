//go:build !ios_extension

// §16.6's approver side while the store gives no answer: DESIGN-COMPUTE 7.10's one exception, by which an act that the person
// approves on this device then goes on without the session's claim.
//
//	list    the log is always asked first. Only where it gave no answer at all (store_no_answer.go) the list is what this device
//	        read of it before, with its own requests from its ledger, which the log may not have yet. Where none of its own waits,
//	        the log's error stands, so that nobody takes an old list for what waits now
//	decide  a request of this device's own alone, with the same evidence as ever: a presence key or the computer's unlock. The
//	        decision goes into this device's journal, which sends it once the store answers, and to its gate at once. An approval
//	        that a server checks is refused, with that reason. A no is kept as online, and its cancel is filed later
//	memory  that an approval was given here while nothing answered, and when, is known to this process alone. After a restart
//	        nobody can say it for certain, so the act waits for the claim (HarnessRun.actsAway)
//	untold  in a run that the store was told nothing of (record_untold.go) nobody else could approve, and nobody before the network
//	        went, so there an approval counts after a restart too (approvedIn)
//
// Another device's request takes its answer through the log, so deciding on one fails here as before. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// An approval that a server checks can't be given while none answers.
var ErrApprovalNeedsServer = errors.New("a server checks this approval, and this device can't reach it now: nothing was approved, try again once you are online")

// What a log also does while its store gives no answer.
type approverAwayLog interface {
	// Pending, of what was read before.
	pendingRead() ([]*RecordPendingApproval, error)
	// Files the decision on a request of this device's own, its Signed as stored, with nothing read first.
	fileOwnDecision(request *StoredApprovalRequest, storedSigned []byte) (*RecordEntryRef, error)
}

var _ approverAwayLog = (*RecordApprovals)(nil)

// See approverAwayLog.
func (self *RecordApprovals) pendingRead() ([]*RecordPendingApproval, error) {
	logIds, err := self.approvalLogs()
	if err != nil {
		return nil, err
	}
	return self.pendingIn(logIds, self.writer.unsentAnswers()), nil
}

// See approverAwayLog.
func (self *RecordApprovals) fileOwnDecision(request *StoredApprovalRequest, storedSigned []byte) (*RecordEntryRef, error) {
	return self.appendOwn(request, &RecordDraft{Kind: RecordKindApprovalDecision, Source: RecordSourceApprover, NoSession: true, StoredBody: storedSigned})
}

// The log's list, and whether it failed for want of any answer. While the store is known to be silent it is waited for no longer than a
// turn waits.
func (self *ApprovalApprover) pendingInLog(ctx context.Context) (pending []*RecordPendingApproval, isSilent bool, err error) {
	ask := func(ctx context.Context) (err error) {
		pending, err = self.log.Pending(ctx)
		return err
	}
	if self.sidecar != nil {
		if limit, lasts := self.sidecar.storeSilent(); lasts {
			isSilent, err = askStore(ctx, self.sidecar.clock, limit, ask)
			return pending, isSilent, err
		}
	}
	asked, answers := withStoreAnswers(ctx)
	if err = ask(asked); err != nil {
		isSilent = storeWasSilent(asked, answers, err)
	}
	return pending, isSilent, err
}

// What the person at this device can still answer while the store is silent (the file header's list row), empty where nothing of its own
// waits.
func (self *ApprovalApprover) waitingAway() []*RecordPendingApproval {
	log, ok := self.log.(approverAwayLog)
	if !ok {
		return nil
	}
	gate, err := self.sidecar.ApprovalGate()
	if err != nil {
		return nil
	}
	pending, err := gate.inbox.waitingHere()
	if err != nil || len(pending) == 0 {
		return nil
	}
	read, err := log.pendingRead()
	if err != nil {
		return pending
	}
	for _, waiting := range read {
		if waiting.Request != nil && recordIdOf(waiting.Request.Request.GetRequesterSidecarId()) != gate.args.SidecarId {
			pending = append(pending, waiting)
		}
	}
	return pending
}

// Nil where the approval of waiting can be given now: any that the log listed, and while the store is silent one that no server checks.
func approvalAwayRefusal(waiting *RecordPendingApproval) error {
	if !waiting.isAway {
		return nil
	}
	if sidecarActionServerGated(SidecarActionKind(waiting.Request.Action.Action.GetKind())) {
		return ErrApprovalNeedsServer
	}
	if _, err := ParseAclGrantAction(waiting.Request.Action.Action); err == nil {
		// the network's log takes the grant, with the approvals it rests on
		return ErrApprovalNeedsServer
	}
	return nil
}

// Files the person's decision on a request of this device's own while the store is silent: the file header's decide row.
func (self *ApprovalApprover) fileAway(ctx context.Context, waiting *RecordPendingApproval, storedSigned []byte) error {
	log, ok := self.log.(approverAwayLog)
	if !ok {
		return ErrRecordStreamsUnavailable
	}
	gate, err := self.sidecar.ApprovalGate()
	if err != nil {
		return err
	}
	if _, err := log.fileOwnDecision(waiting.Request, storedSigned); err != nil {
		return err
	}
	return gate.inbox.receiveAway(ctx, waiting.Request.ApprovalId(), storedSigned)
}

// The requests of this device's own that wait for an answer, as an approver lists them while the store is silent.
func (self *ApprovalInbox) waitingHere() ([]*RecordPendingApproval, error) {
	requests, err := self.Filed(func(request *StoredApprovalRequest) bool { return self.waitsWithLock(request.ApprovalId()) })
	if err != nil {
		return nil, err
	}
	pending := []*RecordPendingApproval{}
	for _, request := range requests {
		state, err := self.args.Ledger.State(request.ApprovalId())
		if err != nil {
			// a file that doesn't read is approved nowhere
			continue
		}
		waiting := &RecordPendingApproval{Request: request, Flagged: request.Request.GetTainted(), WriterSidecarId: self.args.SidecarId, isAway: true}
		if 0 < state.RequestMillis {
			waiting.RaisedAt = time.UnixMilli(state.RequestMillis)
		}
		for _, row := range state.Rows {
			filed := &ApprovalFiledRow{}
			if row.Kind == ApprovalLedgerFiled && json.Unmarshal(row.Body, filed) == nil {
				waiting.LogId, waiting.EntryId = filed.LogId, filed.EntryId
			}
		}
		pending = append(pending, waiting)
	}
	return pending, nil
}

// Receive, of a decision that the person made on this device just now, while the store was silent.
func (self *ApprovalInbox) receiveAway(ctx context.Context, approvalId Id, storedSigned []byte) error {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// before Receive wakes whoever waits for it
		self.decidedAway[approvalId] = self.args.Clock.Now()
	}()
	// it is in the journal already
	_, err := self.Receive(context.WithoutCancel(ctx), storedSigned)
	if err != nil {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.decidedAway, approvalId)
	}
	return err
}

// Whether the person approved approvalId on this device while the store was silent, after since. False where this process can't say.
func (self *ApprovalInbox) approvedAway(approvalId Id, since time.Time) bool {
	self.stateLock.Lock()
	decidedAt, ok := self.decidedAway[approvalId]
	self.stateLock.Unlock()
	if !ok || !decidedAt.After(since) {
		return false
	}
	status, err := self.Status(approvalId)
	return err == nil && status.State == ApprovalStatusApproved
}

// Whether the person approved this very request of the run and the approval still stands: at a device or with the computer's unlock, not
// by a rule or a check of this device's own.
func (self *ApprovalInbox) approvedIn(approvalId Id, runId Id) bool {
	state, err := self.args.Ledger.State(approvalId)
	if err != nil || state.Request == nil {
		return false
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil || !bytes.Equal(request.Request.GetRunId(), runId[:]) {
		return false
	}
	status := self.statusOf(state, request, self.args.Clock.Now())
	return status.State == ApprovalStatusApproved && !slices.ContainsFunc(status.Channels, func(channel protocol.ApprovalChannel) bool {
		return channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE && channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE &&
			channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_UNLOCK
	})
}
