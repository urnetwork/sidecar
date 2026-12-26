//go:build !ios_extension

// A request its requester takes back (§16.6's cancel row; DESIGN-COMPUTE §34.6, §36.7, QD-2017; T1, T5, T9, T22): what
// a stopped run or a dropped call still asked for.
//
//	what      the requests no decision answered, and those approved with no use taken: a call that waited on one is
//	          gone, so a later decision could only be spent by an action the person never saw it for. A use reserved
//	          before it still completes, and a template some of whose uses are taken stays as it was approved
//	here      a Cancel row in the ledger, fsynced, marked as the requester's: from there on nothing spends a decision on
//	          the request, whichever device made it and whenever it comes, after a restart too
//	there     an ApprovalCancel in the request's log, by this device's identity key, so the request leaves every
//	          approver's list. Only where a person withdrew it (QD-2017): a program, a parent agent or a deadline retires
//	          it here, and the log says that nobody waits for it (record_approval_retired.go). It is filed by the poll,
//	          which tries again until the log took it, so one withdrawn while the device is away, or just before the app
//	          ends, goes out later
//	elsewhere another of the person's devices takes back what this one asked for, by the same ApprovalCancel under its own
//	          key (CancelAsked). Read beside a decision, a cancel comes first: that decision is not taken up any more
//	again     the same action asked later is a new request: a withdrawn one refuses nothing
//
// Safe for concurrent use.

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

// A ledger row noting that the approval family's log took the cancel of a request a person withdrew.
const ApprovalLedgerWithdrawalFiled ApprovalLedgerRowKind = "withdrawal_filed"

// Where the cancel went.
type approvalWithdrawalFiledRow struct {
	ApprovalFiledRow
}

// See ApprovalLedgerRowBody.
func (self *approvalWithdrawalFiledRow) ApprovalLedgerRowKind() ApprovalLedgerRowKind {
	return ApprovalLedgerWithdrawalFiled
}

// Appends the requester's own Cancel. See ApprovalHold.Cancel.
func (self *ApprovalHold) withdraw(signerSidecarId Id, person bool) error {
	if self.released {
		return errors.New("the approval's hold was released")
	}
	return self.ledger.appendRow(self.approvalId, &ApprovalCancelRow{
		Millis:          self.ledger.clock.Now().UnixMilli(),
		SignerSidecarId: signerSidecarId,
		Withdrawn:       true,
		Person:          person,
	})
}

// Takes back what agentId of runId still asks for. person where a person's own act did it, which its approvers then
// hear of.
func (self *ApprovalInbox) WithdrawRun(runId Id, agentId Id, person bool) error {
	return self.withdrawWhere(person, func(approvalId Id, indexed *approvalIndexed) bool {
		return indexed.runId == runId && indexed.agentId == agentId
	})
}

// Takes back one request of agentId of runId, none where that agent asked for no such thing. See WithdrawRun.
func (self *ApprovalInbox) Withdraw(runId Id, agentId Id, approvalId Id, person bool) error {
	return self.withdrawWhere(person, func(id Id, indexed *approvalIndexed) bool {
		return id == approvalId && indexed.runId == runId && indexed.agentId == agentId
	})
}

// Withdraws each request that named answers.
func (self *ApprovalInbox) withdrawWhere(person bool, named func(approvalId Id, indexed *approvalIndexed) bool) error {
	if err := self.ensureLoaded(); err != nil {
		return err
	}
	approvalIds := func() []Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		approvalIds := []Id{}
		for approvalId, indexed := range self.approvalIdRequests {
			if !indexed.cancelled && named(approvalId, indexed) {
				approvalIds = append(approvalIds, approvalId)
			}
		}
		slices.SortFunc(approvalIds, Id.Cmp)
		return approvalIds
	}()
	errs := []error{}
	untold := false
	for _, approvalId := range approvalIds {
		withdrawn, err := self.withdrawOne(approvalId, person)
		if err != nil {
			errs = append(errs, err)
		}
		if withdrawn {
			untold = true
			self.notify(approvalId)
		}
	}
	if untold {
		select {
		case self.withdrawals <- struct{}{}:
		default:
		}
	}
	return errors.Join(errs...)
}

// Withdraws one request, and answers whether nothing spends from it any more on that account. Where its row can't be
// written it still holds for as long as this process runs.
func (self *ApprovalInbox) withdrawOne(approvalId Id, person bool) (bool, error) {
	// the approval's hold, so that a use is either reserved before it, or never
	hold := self.args.Ledger.Hold(approvalId)
	defer hold.Release()
	state, err := hold.State()
	if err != nil {
		return false, err
	}
	if state.Request == nil || state.Cancel != nil || 0 < len(state.Reserves) {
		return false, nil
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil {
		return false, err
	}
	switch approvalStatusOf(state, request, self.logCancelled(approvalId), self.args.Clock.Now()).State {
	case ApprovalStatusPending, ApprovalStatusApproved:
	default:
		return false, nil
	}
	err = hold.withdraw(self.args.SidecarId, person)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if indexed, ok := self.approvalIdRequests[approvalId]; ok {
		indexed.cancelled, indexed.withdrawn, indexed.untold = true, true, person
		indexed.unretired = !person && len(state.Decisions) == 0
	}
	return true, err
}

// Whether the requester took the request back.
func (self *ApprovalInbox) withdrawn(approvalId Id) bool {
	if self.ensureLoaded() != nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	indexed, ok := self.approvalIdRequests[approvalId]
	return ok && indexed.withdrawn
}

// Files the cancel of each request a person withdrew that its log took and has no cancel of yet, and that nobody waits
// for each one that no person did. What the log doesn't take now waits for the next poll. A request past its not_after
// has left every list by itself.
func (self *ApprovalInbox) tellWithdrawn(ctx context.Context) error {
	nowMillis := self.args.Clock.Now().UnixMilli()
	retired := map[Id]bool{}
	requests := func() []*StoredApprovalRequest {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		requests := []*StoredApprovalRequest{}
		for _, indexed := range self.approvalIdRequests {
			if !indexed.filed || indexed.request.Request.GetNotAfterMillis() <= nowMillis {
				continue
			}
			if indexed.untold && self.args.SignCancel != nil {
				requests = append(requests, indexed.request)
			} else if indexed.unretired {
				requests = append(requests, indexed.request)
				retired[indexed.request.ApprovalId()] = true
			}
		}
		return requests
	}()
	errs := []error{}
	for _, request := range requests {
		if err := ctx.Err(); err != nil {
			return err
		}
		approvalId := request.ApprovalId()
		ref, err := self.fileWithdrawn(request, retired[approvalId])
		if err != nil {
			errs = append(errs, err)
			continue
		}
		row := &approvalWithdrawalFiledRow{ApprovalFiledRow: ApprovalFiledRow{Spooled: ref.Spooled, Millis: nowMillis}}
		if !ref.Spooled {
			row.LogId, row.EntryId = ref.LogId, ref.EntryId
		}
		// a row not kept files the cancel once more after a restart, which its approvers read as one
		if err := self.args.Ledger.Append(approvalId, row); err != nil {
			errs = append(errs, err)
		}
		self.stateLock.Lock()
		if indexed, ok := self.approvalIdRequests[approvalId]; ok {
			indexed.untold, indexed.unretired = false, false
		}
		self.stateLock.Unlock()
	}
	return errors.Join(errs...)
}

// Files that nobody waits for request where retired, and a person's cancel of it otherwise.
func (self *ApprovalInbox) fileWithdrawn(request *StoredApprovalRequest, retired bool) (*RecordEntryRef, error) {
	if retired {
		return self.args.Approvals.FileRetired(request)
	}
	storedSigned, err := self.args.SignCancel(request.ApprovalId())
	if err != nil {
		return nil, err
	}
	return self.args.Approvals.FileWithdrawal(request, storedSigned)
}

// What one agent of one run asked for on SidecarId, a device of the person's.
type ApprovalAsked struct {
	SidecarId   Id
	RunId       Id
	AgentId     Id
	ApprovalIds []Id
}

// Takes back, on this device of the same member, what another device of theirs asked for: the person dropped the action
// here (T35, T37). It checks and signs now, and files the cancels, each beside its request, once the function it
// answers is called, so that a caller can first write what the person decided. Only a request of the member's own vault
// that names that device, run and agent is cancelled: one that isn't there, names others or ran out is passed over, and
// never a colleague's (ErrSidecarApprovalNotEligible). An approval filed before the cancel may have been used already:
// the asking device's ledger decides, and says so.
func (self *ApprovalApprover) CancelAsked(ctx context.Context, asked *ApprovalAsked, origin SidecarActOrigin) (func(ctx context.Context) error, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	authority, _, own, err := self.standing()
	if err != nil {
		return nil, err
	}
	if requester := authority.Admission(asked.SidecarId); requester == nil || requester.MemberId == (Id{}) || requester.MemberId != own.MemberId {
		return nil, fmt.Errorf("%w: %s is no device of this member's", ErrSidecarApprovalNotEligible, asked.SidecarId)
	}
	type signedCancel struct {
		logId        Id
		storedSigned []byte
	}
	cancels := []signedCancel{}
	for _, approvalId := range asked.ApprovalIds {
		logId, request, err := self.log.VaultRequest(ctx, approvalId)
		if errors.Is(err, ErrRecordApprovalUnknown) {
			continue
		}
		if err != nil {
			return nil, err
		}
		body := request.Request
		if !bytes.Equal(body.GetRequesterSidecarId(), asked.SidecarId[:]) || !bytes.Equal(body.GetRunId(), asked.RunId[:]) ||
			!bytes.Equal(body.GetAgentId(), asked.AgentId[:]) || body.GetNotAfterMillis() <= self.sidecar.clock.Now().UnixMilli() {
			continue
		}
		storedSigned, err := self.sidecar.signApprovalCancel(approvalId)
		if err != nil {
			return nil, err
		}
		cancels = append(cancels, signedCancel{logId: logId, storedSigned: storedSigned})
	}
	return func(ctx context.Context) error {
		errs := []error{}
		for _, cancel := range cancels {
			if _, err := self.log.FileCancel(ctx, cancel.logId, cancel.storedSigned); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}, nil
}

// ApprovalCancel{approvalId} by the identity key, its Signed as stored.
func (self *Sidecar) signApprovalCancel(approvalId Id) ([]byte, error) {
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ApprovalCancel{ApprovalId: approvalId.Bytes()})
	if err != nil {
		return nil, err
	}
	signed, err := self.Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, body, nil)
	if err != nil {
		return nil, err
	}
	return proto.Marshal(signed)
}

// The request of approvalId in this member's own vault, answered or not, and that log. ErrRecordApprovalUnknown where the
// vault holds none, or this device only deposits there.
func (self *RecordApprovals) VaultRequest(ctx context.Context, approvalId Id) (Id, *StoredApprovalRequest, error) {
	route, err := self.route()
	if err != nil {
		return Id{}, nil, err
	}
	if route.deposit || !self.writer.auth().Reads(route.logId, self.writer.sidecarId) {
		return Id{}, nil, fmt.Errorf("%w: %s", ErrRecordApprovalUnknown, approvalId)
	}
	if err := self.reader.Sync(ctx, route.logId); err != nil {
		return Id{}, nil, err
	}
	entry, _, ok := self.requestEntry(route.logId, approvalId)
	if !ok {
		return Id{}, nil, fmt.Errorf("%w: %s", ErrRecordApprovalUnknown, approvalId)
	}
	request, err := ParseStoredApprovalRequest(entry.Body)
	if err != nil {
		return Id{}, nil, err
	}
	return route.logId, request, nil
}

// Files the cancel of a request this device filed and a person withdrew here, in the log the request went to and by
// the same route, a deposit where that was one: its Signed as stored.
func (self *RecordApprovals) FileWithdrawal(request *StoredApprovalRequest, storedSigned []byte) (*RecordEntryRef, error) {
	return self.fileOwn(request, RecordKindApprovalCancel, storedSigned)
}
