//go:build !ios_extension

// The requester's side of an answer that no log it reads carries (§16.8; owner decision 447; R-MCP-7, R-MCP-9, I-8):
// what ApprovalInbox does with an ApprovalDelivery sealed to this sidecar, which record_approval_open.go opens.
//
//	named     the answer counts where an approver the request names gave it: a decision's own approver, or the member
//	          whose approval-capable device signed the cancel. The intake then holds it to what a decision from a log is
//	          held to, so a delivery carries nothing an entry could not
//	first     a poll takes what was delivered before what its log holds, so an admin's refusal stands before the
//	          member's approval that came after it. One kept is a ledger row, so no restart and no later answer undoes it
//	cancel    one on a request nobody decided yet closes it in the ledger too, where a log's is read again at each poll
//
// Nothing here creates, derives or unwraps a key. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An answer to a request of this sidecar's that a delivery carried: its Signed as its approver filed it.
type ApprovalDeliveredAnswer struct {
	StoredSigned []byte
	// An ApprovalCancel, else an ApprovalDecision.
	Cancel bool
}

// The answers the network's log carries sealed to this sidecar. Safe for concurrent use.
type ApprovalDeliveries interface {
	// Those on approvalId, in the log's order, opened and nothing more: each is the inbox's to check. What was read is
	// answered beside an error, which says that there may be more.
	DeliveredAnswers(ctx context.Context, approvalId Id) ([]*ApprovalDeliveredAnswer, error)
}

// The ledger's state of approvalId and its request, nil for none this ledger holds.
func (self *ApprovalInbox) heldRequest(approvalId Id) (*ApprovalLedgerState, *StoredApprovalRequest, error) {
	state, err := self.args.Ledger.State(approvalId)
	if err != nil || state.Request == nil {
		return nil, nil, err
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	return state, request, err
}

// Whether a cancel of approvalId is kept.
func (self *ApprovalInbox) cancelKept(approvalId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	indexed, ok := self.approvalIdRequests[approvalId]
	return ok && indexed.cancelled
}

// Keeps the answers on approvalId that a delivery brought, a cancel or a denial among them closing the request. One that
// does not check is not kept and the request keeps waiting; the error is of a state that can check none.
func (self *ApprovalInbox) pollDelivered(ctx context.Context, approvalId Id) error {
	if self.args.Deliveries == nil {
		return nil
	}
	answers, err := self.args.Deliveries.DeliveredAnswers(ctx, approvalId)
	if err != nil && self.log.V(1).Enabled() {
		// the rest comes at a later poll; an answer the record holds does not wait for it
		self.log.Infof("[approval]the answers delivered on approval %s: %s", approvalId, err)
	}
	if len(answers) == 0 {
		return nil
	}
	_, request, err := self.heldRequest(approvalId)
	if err != nil || request == nil {
		return err
	}
	for _, answer := range answers {
		if err := self.receiveDelivered(ctx, request, answer); errors.Is(err, ErrApprovalNoState) {
			return err
		} else if err != nil {
			self.log.Warningf("[approval]an answer delivered on approval %s was not kept: %s", approvalId, err)
		}
	}
	return nil
}

// Keeps one delivered answer to request (the file header's named and cancel rows).
func (self *ApprovalInbox) receiveDelivered(ctx context.Context, request *StoredApprovalRequest, answer *ApprovalDeliveredAnswer) error {
	approvalId := request.ApprovalId()
	if !answer.Cancel {
		decision, err := ParseStoredApprovalDecision(answer.StoredSigned)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrApprovalRefused, err)
		}
		if !approvalRequestNames(request, decision.Decision.GetApproverMemberId()) {
			return fmt.Errorf("%w: a decision of a member the request does not name", ErrApprovalRefused)
		}
		_, err = self.Receive(ctx, answer.StoredSigned)
		return err
	}
	if self.cancelKept(approvalId) {
		return nil
	}
	state, err := self.args.Ledger.State(approvalId)
	if err != nil {
		return err
	}
	if 0 < len(state.Decisions) {
		// a decision its own approver cancels, as from a log
		_, err := self.ReceiveCancel(ctx, answer.StoredSigned)
		return err
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(answer.StoredSigned, signed); err != nil {
		return fmt.Errorf("%w: a cancel that does not parse", ErrApprovalRefused)
	}
	states, err := self.args.states()
	if err != nil {
		return err
	}
	refused := fmt.Errorf("%w: a cancel of a request that names no approver", ErrApprovalRefused)
	if !slices.ContainsFunc(request.Request.GetApprovers(), func(approver []byte) bool {
		refused = checkApprovalCancelBy(signed, approvalId.Bytes(), recordIdOf(approver), states)
		return refused == nil
	}) {
		return refused
	}
	written, err := self.keepCancel(approvalId, signed)
	if err != nil {
		return err
	}
	self.markCancelled(approvalId)
	if written {
		self.notify(approvalId)
	}
	return nil
}

// Whether request names memberId among its approvers.
func approvalRequestNames(request *StoredApprovalRequest, memberId []byte) bool {
	return slices.ContainsFunc(request.Request.GetApprovers(), func(approver []byte) bool { return bytes.Equal(approver, memberId) })
}

