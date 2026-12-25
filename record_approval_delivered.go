//go:build !ios_extension

// The requester's side of an answer that no log it reads carries (§16.8; owner decision 447; R-MCP-7, R-MCP-9, I-8):
// what ApprovalInbox does with an ApprovalDelivery sealed to this sidecar, which record_approval_open.go opens.
//
//	named     the answer counts where an approver the request names gave it: a decision's own approver, or the member
//	          whose approval-capable device signed the cancel, which may also be this sidecar's own member or sponsor,
//	          asked or not (recordApprovalCancels). The intake then holds it to what a decision from a log is
//	          held to, so a delivery carries nothing an entry could not. A denial or a cancel stands though its device
//	          was revoked since, an approval does not
//	first     a poll takes what was delivered before what its log holds, so an admin's refusal stands before the
//	          member's approval that came after it. One kept is a ledger row, so no restart and no later answer undoes it
//	cancel    one on a request nobody decided yet closes it in the ledger too, where a log's is read again at each poll.
//	          One that takes an approval away is kept before that approval, whether it was delivered after it or is in the
//	          log alone, and one that takes a kept approval away before the approval that would complete a set with it: an
//	          approval is good for a use from the moment it is kept
//	copy      an answer another member gave than the one this sidecar works for is filed, as signed, in that person's
//	          vault with source observed, once: their other devices look there, find the request answered and drop its
//	          card. An answer of the person's own is in that vault already. Only one the ledger kept is copied
//
// Nothing here creates, derives or unwraps a key. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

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
	// Whether the answer's copy was filed, and that it was, for a request that expires at notAfterMs.
	Copied(approvalId Id, answer *ApprovalDeliveredAnswer) bool
	NoteCopied(approvalId Id, answer *ApprovalDeliveredAnswer, notAfterMs int64) error
}

// What an ApprovalLog may also do: file the copy of an answer this sidecar was delivered.
type ApprovalDeliveredLog interface {
	// Files storedSigned, an answer to request, in the vault of the person this sidecar works for. A nil reference where
	// that vault holds no such request, so that no device lists one.
	FileDelivered(request *StoredApprovalRequest, storedSigned []byte) (*RecordEntryRef, error)
}

var _ ApprovalDeliveredLog = (*RecordApprovals)(nil)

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
	state, request, err := self.heldRequest(approvalId)
	if err != nil || request == nil {
		return err
	}
	before, rest, approvals, err := self.orderDelivered(state, request, answers)
	if err != nil {
		return err
	}
	receive := func(answers []*ApprovalDeliveredAnswer) error {
		for _, answer := range answers {
			if err := self.receiveDelivered(ctx, request, answer); errors.Is(err, ErrApprovalNoState) {
				return err
			} else if err != nil {
				self.log.Warningf("[approval]an answer delivered on approval %s was not kept: %s", approvalId, err)
			}
		}
		return nil
	}
	if err := receive(before); err != nil {
		return err
	}
	if 0 < len(approvals) && !self.cancelKept(approvalId) {
		if cancelled, err := self.cancelledUnread(ctx, approvalId, approvals); errors.Is(err, ErrApprovalNoState) || cancelled {
			return err
		} else if err != nil && self.log.V(1).Enabled() {
			// a log that is away holds no delivered answer back, as it takes back no approval kept
			self.log.Infof("[approval]the cancels of approval %s did not read: %s", approvalId, err)
		}
	}
	return receive(rest)
}

// Splits answers for their keeping: what comes before the approvals of a member request names, with every cancel that takes
// one of those, or one state keeps already, away, though it was delivered after it, and the rest from the first of them on.
// An approval is good for a use as it is kept, and its waiters hear of it then.
func (self *ApprovalInbox) orderDelivered(state *ApprovalLedgerState, request *StoredApprovalRequest, answers []*ApprovalDeliveredAnswer) (before []*ApprovalDeliveredAnswer, rest []*ApprovalDeliveredAnswer, approvals []*StoredApprovalDecision, err error) {
	first := len(answers)
	for i, answer := range answers {
		if answer.Cancel {
			continue
		}
		decision, err := ParseStoredApprovalDecision(answer.StoredSigned)
		if err != nil || protocol.ApprovalVerdict(decision.Decision.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE ||
			!approvalRequestNames(request, decision.Decision.GetApproverMemberId()) {
			continue
		}
		approvals = append(approvals, decision)
		first = min(first, i)
	}
	if len(approvals) == 0 {
		return answers, nil, nil, nil
	}
	states, err := self.args.states()
	if err != nil {
		return nil, nil, nil, err
	}
	// answers may lack one kept already, as after a restart while the head that folded it does not read
	taken := slices.Clone(approvals)
	for _, keptSigned := range state.Decisions {
		if kept, err := ParseStoredApprovalDecision(keptSigned); err == nil {
			taken = append(taken, kept)
		}
	}
	before = slices.Clone(answers[:first])
	for _, answer := range answers[first:] {
		signed := &bridge.Signed{}
		if answer.Cancel && proto.Unmarshal(answer.StoredSigned, signed) == nil && approvalCancelNames(signed, request.ApprovalId()) &&
			self.cancelTakes(signed, taken, states) {
			before = append(before, answer)
		} else {
			rest = append(rest, answer)
		}
	}
	return before, rest, approvals, nil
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
	asked := slices.ContainsFunc(request.Request.GetApprovers(), func(approver []byte) bool {
		refused = checkApprovalCancelBy(signed, approvalId.Bytes(), recordIdOf(approver), states)
		return refused == nil
	})
	if !asked && !(approvalCancelNames(signed, approvalId) &&
		// one whose device was revoked since stands, as a denial's does (record_approval_quorum.go)
		(approvalCancelOfAsked(signed, request, states) || approvalByRequesterMember(signed, self.args.SidecarId, states))) {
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

// Whether signed is a cancel of approvalId, its signature unchecked.
func approvalCancelNames(signed *bridge.Signed, approvalId Id) bool {
	cancel := &protocol.ApprovalCancel{}
	return signed.GetType() == uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL) && proto.Unmarshal(signed.GetBody(), cancel) == nil &&
		bytes.Equal(cancel.GetApprovalId(), approvalId.Bytes())
}

// Whether request names memberId among its approvers.
func approvalRequestNames(request *StoredApprovalRequest, memberId []byte) bool {
	return slices.ContainsFunc(request.Request.GetApprovers(), func(approver []byte) bool { return bytes.Equal(approver, memberId) })
}

// Files the copies still owed of what was delivered on the requests that have not expired at now (the file header's copy
// row): after the answers are kept, so a stop between the two files the copy at the next poll.
func (self *ApprovalInbox) copyDelivered(ctx context.Context, now time.Time) error {
	log, ok := self.args.Approvals.(ApprovalDeliveredLog)
	if !ok || self.args.Deliveries == nil {
		return nil
	}
	live := func() []Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		live := []Id{}
		for approvalId, indexed := range self.approvalIdRequests {
			if now.UnixMilli() < indexed.request.Request.GetNotAfterMillis() && (indexed.decided || indexed.cancelled) {
				live = append(live, approvalId)
			}
		}
		slices.SortFunc(live, Id.Cmp)
		return live
	}()
	errs := []error{}
	for _, approvalId := range live {
		// beside an error, what did read: the ledger holds what of it counts, and the rest is asked for at the next poll
		answers, _ := self.args.Deliveries.DeliveredAnswers(ctx, approvalId)
		if len(answers) == 0 {
			continue
		}
		state, request, err := self.heldRequest(approvalId)
		if err != nil || request == nil {
			errs = append(errs, err)
			continue
		}
		for _, answer := range answers {
			if !approvalAnswerKept(state, answer) || self.args.Deliveries.Copied(approvalId, answer) {
				continue
			}
			if _, err := log.FileDelivered(request, answer.StoredSigned); err != nil {
				errs = append(errs, err)
				continue
			}
			if err := self.args.Deliveries.NoteCopied(approvalId, answer, request.Request.GetNotAfterMillis()); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// Whether the ledger holds answer: the decision among its rows, or its signer's cancel.
func approvalAnswerKept(state *ApprovalLedgerState, answer *ApprovalDeliveredAnswer) bool {
	if !answer.Cancel {
		return slices.ContainsFunc(state.Decisions, func(kept []byte) bool { return bytes.Equal(kept, answer.StoredSigned) })
	}
	return state.Cancel != nil && approvalSignedBy(answer.StoredSigned, state.Cancel.SignerSidecarId)
}

// See ApprovalDeliveredLog. Its writer is the sidecar that asked, so the entry says observed: the approver's own
// signature inside is what counts, for every reader. No copy goes to the team record, whose admin's answer it is.
func (self *RecordApprovals) FileDelivered(request *StoredApprovalRequest, storedSigned []byte) (*RecordEntryRef, error) {
	if request == nil || request.Request == nil {
		return nil, fmt.Errorf("%w: no request", ErrRecordDraftInvalid)
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(storedSigned, signed); err != nil {
		return nil, fmt.Errorf("%w: an answer that does not parse", ErrRecordStoredInvalid)
	}
	kind := RecordKindApprovalDecision
	if signed.GetType() == uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL) {
		kind = RecordKindApprovalCancel
	}
	approvalId, ok := recordAnswerApprovalIdOf(kind, storedSigned)
	if !ok || approvalId != request.ApprovalId() {
		return nil, fmt.Errorf("%w: an answer to another request", ErrRecordStoredInvalid)
	}
	auth := self.writer.auth()
	authorId, ok := recordApprovalAuthor(auth, self.writer.sidecarId)
	if !ok {
		// a tagged sidecar with no sponsor: nobody's vault holds its request
		return nil, nil
	}
	if named, others := recordApprovalNames(request.Request, authorId); others && !named {
		return nil, nil
	}
	if kind == RecordKindApprovalDecision {
		if decision, err := ParseStoredApprovalDecision(storedSigned); err != nil || bytes.Equal(decision.Decision.GetApproverMemberId(), authorId[:]) {
			return nil, err
		}
	} else if memberId, ok := auth.Member(recordIdOf(signed.GetSignerId())); ok && memberId == authorId {
		return nil, nil
	}
	draft := &RecordDraft{
		Kind:       kind,
		Source:     RecordSourceObserved,
		ActionId:   bytes.Clone(request.Request.GetActionId()),
		StoredBody: bytes.Clone(storedSigned),
		VaultOnly:  true,
	}
	if run := request.Request.GetRunId(); len(run) != 0 {
		id := recordIdOf(run)
		draft.RunId = &id
	}
	if agent := request.Request.GetAgentId(); len(agent) != 0 {
		id := recordIdOf(agent)
		draft.AgentId = &id
	}
	draft.NoSession = draft.RunId == nil && !request.Request.GetTainted()
	ref, err := self.appendOne(draft)
	if err != nil {
		return nil, err
	}
	// the request's notice, which the member's phone leases alone, follows as at any answer this device files
	if holder := self.notices.Load(); holder != nil && !ref.Spooled {
		if route, err := self.route(); err == nil && !route.deposit {
			holder.noter.noteAnswer(ref, approvalId, kind)
		}
	}
	return ref, nil
}
