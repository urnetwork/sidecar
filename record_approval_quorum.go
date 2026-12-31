//go:build !ios_extension

// §16.6's k approvers while a request gathers them. A rule may ask for more than one approver, and a grant that touches
// others needs an admin among them (§8.6), so one approval need not settle a request. Both sides count the approvals so
// far as the authorization log will count them (SpendRule; acl_grant.go's grantQuorum):
//
//	approver   a request stays on the list of each named approver whose approval would still help, until the set is
//	           whole, someone denies or cancels it, or it expires (ApprovalApprover.waiting). An approver who has
//	           answered is not asked again on any device, unless the one that signed is revoked before the approval was
//	           used: it counts for nothing then, as one in a member's name that never checked does, and the member's
//	           devices ask again (approvalTally.lapsed). A request whose grant the network's log holds is answered,
//	           wherever its answer was filed, and waits for nobody: so a member's device hears of an admin's approval
//	           in the team record, which it does not read
//	requester  a request that lacks an approval stays pending: the inbox goes on asking its log, keeps each approver's
//	           decision and passes over what comes once the set is whole, so a late denial takes nothing back
//	           (ApprovalInbox.lacking). An approval kept from a device revoked since is set aside for the one that
//	           its approver gives instead (approvalSpendDecisions). A denial or a cancel stands though its device was
//	           revoked since: it opens nothing, and the approvers' lists hold the request no more
//	           (approvalByFormerDevice)
//
// A device that holds no verified state counts nothing, and takes a request's first answer as the last.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The approvals a request's log holds, for the approver's side. RecordApprovals implements it; with a log that does not,
// a request's first answer settles it for its approvers, and an activation embeds this device's approval alone.
type approverApprovals interface {
	// The requests an approval stands on, which nobody denied, cancelled or used and which have not expired, as this device
	// last read the logs: Pending leaves them out.
	approved() ([]*RecordPendingApproval, error)
	// Each decision approving approvalId in logId, its Signed as stored, in the log's order.
	approvals(logId Id, approvalId Id) [][]byte
	// Whether sidecarId reads logId, and so finds there what its approvers file.
	reads(logId Id, sidecarId Id) bool
}

var _ approverApprovals = (*RecordApprovals)(nil)

// See approverApprovals.
func (self *RecordApprovals) approved() ([]*RecordPendingApproval, error) {
	logIds, err := self.approvalLogs()
	if err != nil {
		return nil, err
	}
	undecided := []*RecordPendingApproval{}
	unsent := self.writer.unsentAnswers()
	answers := self.answersIn(logIds...)
	held := map[string]bool{}
	for _, logId := range logIds {
		undecided = append(undecided, self.undecidedIn(logId, held, unsent, answers)...)
	}
	return slices.DeleteFunc(undecided, func(waiting *RecordPendingApproval) bool { return !waiting.Approved }), nil
}

// See approverApprovals, over the entries this device's reader holds.
func (self *RecordApprovals) approvals(logId Id, approvalId Id) [][]byte {
	entries, _ := self.reader.EntriesOfKinds(logId, 0, RecordKindApprovalDecision)
	approvals := [][]byte{}
	for _, entry := range entries {
		if answered, ok := recordAnswerApprovalId(entry); ok && answered == approvalId && recordEntryApproves(entry) {
			approvals = append(approvals, bytes.Clone(entry.Body))
		}
	}
	return approvals
}

// See approverApprovals.
func (self *RecordApprovals) reads(logId Id, sidecarId Id) bool {
	return self.writer.auth().Reads(logId, sidecarId)
}

// Whether the approvals of approverIds make the set rule asks for: its count of approvers it names, and §8.6's admin
// clause (spendableLocalSet's last two steps).
func approvalSetWhole(rule SpendRule, approverIds []Id) bool {
	return approvalNamedCount(rule, approverIds) >= rule.ApproverCount() && rule.AdminClauseMet(approverIds)
}

// How many of approverIds rule names.
func approvalNamedCount(rule SpendRule, approverIds []Id) int {
	namedCount := 0
	for _, approverId := range approverIds {
		if rule.Names(approverId) {
			namedCount += 1
		}
	}
	return namedCount
}

// The approvals of one request that the rule governing it counts.
type approvalTally struct {
	rule SpendRule
	// each its Signed as stored, in the order given, an approver's first alone, with its approver and the device that
	// signed it beside it
	counted     [][]byte
	approverIds []Id
	signerIds   []Id
	// every member the log holds an approval in the name of, counted or not, but a lapsed one: each member answers once
	answeredIds []Id
	// An approval does not check, its device revoked or its member's consent gone, or never did: it counts for nothing,
	// and its approver may answer again
	lapsed bool
	// The one counted is the asking computer's own unlock, which spends alone (spendUnlockAlone): whoever else approved
	// is left out
	unlocked bool
}

// Counts the approvals among decisions, each its Signed as stored, for request under the rule that governs it at state
// now. Nil where no rule there takes the request.
func approvalTallyOf(state SpendState, request *StoredApprovalRequest, decisions [][]byte, now time.Time) *approvalTally {
	requesterId := recordIdOf(request.Request.GetRequesterSidecarId())
	rule, err := state.Govern(request.Action, requesterId, now)
	if err != nil {
		return nil
	}
	tally := &approvalTally{rule: rule}
	evidence := rule.Evidence()
	for _, storedSigned := range decisions {
		decision, err := ParseStoredApprovalDecision(storedSigned)
		if err != nil || protocol.ApprovalVerdict(decision.Decision.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE {
			continue
		}
		approverId := recordIdOf(decision.Decision.GetApproverMemberId())
		if approvalLapsed(decision, request, state, requesterId) {
			tally.lapsed = true
			continue
		}
		tally.answeredIds = append(tally.answeredIds, approverId)
		if slices.Contains(tally.approverIds, approverId) || !decision.Binds(request) || approvalVerifyDecision(decision, state, requesterId) != nil {
			continue
		}
		if tally.unlocked {
			continue
		}
		signerId, _ := IdFromBytes(decision.Signed.GetSignerId())
		if approvalChannelUnlock(decision) {
			if approvalUnlockWhole(state, request.Action, rule, approverId) {
				tally.unlocked = true
				tally.counted, tally.approverIds, tally.signerIds = [][]byte{storedSigned}, []Id{approverId}, []Id{signerId}
			}
			continue
		}
		if slices.Contains(evidence, protocol.ApprovalChannel(decision.Decision.GetChannel())) && (rule.Names(approverId) || rule.ClauseAdmin(approverId)) {
			tally.counted = append(tally.counted, storedSigned)
			tally.approverIds = append(tally.approverIds, approverId)
			tally.signerIds = append(tally.signerIds, signerId)
		}
	}
	return tally
}

// Whether a person's decision on request does not check at state: the device that signed it is the approver's no more,
// revoked or its consent gone, or it never was the approver's word on these bytes, which whoever writes the log could
// put there in another's name. A harness's decision and an automatic one are the requester's own, as a presence decision
// may be, and end with it.
func approvalLapsed(decision *StoredApprovalDecision, request *StoredApprovalRequest, state SpendState, requesterId Id) bool {
	switch protocol.ApprovalChannel(decision.Decision.GetChannel()) {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE:
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE:
		signerId, err := IdFromBytes(decision.Signed.GetSignerId())
		if err == nil && signerId == requesterId && !state.ApprovalCapable(signerId, recordIdOf(decision.Decision.GetApproverMemberId())) {
			return false
		}
	default:
		return false
	}
	return !decision.Binds(request) || approvalVerifyDecision(decision, state, requesterId) != nil
}

// What a SpendState may also answer: whether sidecarId was admitted as memberId's own approving device, whether or not
// it was revoked, suspended or lost its consent since.
type approvalFormerDevices interface {
	onceApprovalCapable(sidecarId Id, memberId Id) bool
}

var _ approvalFormerDevices = (*ConfigSpendState)(nil)

// See approvalFormerDevices.
func (self *ConfigSpendState) onceApprovalCapable(sidecarId Id, memberId Id) bool {
	sidecar := self.acl.sidecarState(sidecarId)
	return aclConfigSignerAdmission(sidecar) && sidecar.memberId == memberId
}

// Whether signed, of signedType, checks as the word of a device that was approverId's, whatever became of it since. Good
// for a denial and a cancel alone, which take uses away and never give one.
func approvalByFormerDevice(signed *bridge.Signed, signedType bridge.SignedType, approverId Id, states SpendState) bool {
	devices, ok := states.(approvalFormerDevices)
	signerId, err := IdFromBytes(signed.GetSignerId())
	if !ok || err != nil || len(signed.GetKeyId()) != 0 || !devices.onceApprovalCapable(signerId, approverId) {
		return false
	}
	identityKey := states.IdentityKey(signerId)
	return identityKey != nil && bridge.VerifySigned(signed, ApprovalPurpose, signedType, bridge.SignedKeyAlgSigning, identityKey) == nil
}

// Whether decision is a person's denial by such a device: the approvers' lists hold the request no more, so a requester
// that did not take it would wait for an answer nobody is asked for.
func approvalFormerDenial(decision *StoredApprovalDecision, states SpendState) bool {
	switch protocol.ApprovalChannel(decision.Decision.GetChannel()) {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE:
	default:
		return false
	}
	return protocol.ApprovalVerdict(decision.Decision.GetDecision()) == protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY &&
		approvalByFormerDevice(decision.Signed, bridge.SignedType_SIGNED_APPROVAL_DECISION, recordIdOf(decision.Decision.GetApproverMemberId()), states)
}

// Whether the approvals make the set.
func (self *approvalTally) whole() bool {
	return approvalSetWhole(self.rule, self.approverIds)
}

// Whether the rule asks for more than any one approver's answer: more than one approver, or an admin beside the one.
func (self *approvalTally) asksMany() bool {
	return 1 < self.rule.ApproverCount() || !self.rule.AdminClauseMet(nil)
}

// Whether an approval may be missing though one was given: the rule asks for more than one, or one lapsed.
func (self *approvalTally) gathers() bool {
	return self.asksMany() || self.lapsed
}

// Whether memberId has not answered and its approval would bring the set nearer: as one of the approvers still missing,
// or for the admin clause. Where any one approver settles the request, the first answer has, unless it lapsed.
func (self *approvalTally) wants(memberId Id) bool {
	if !self.gathers() || slices.Contains(self.answeredIds, memberId) || self.whole() {
		return false
	}
	if self.rule.Names(memberId) && approvalNamedCount(self.rule, self.approverIds) < self.rule.ApproverCount() {
		return true
	}
	return !self.rule.AdminClauseMet(self.approverIds) && self.rule.AdminClauseMet(append(slices.Clone(self.approverIds), memberId))
}

// P as this device counts a request's approvals: the installed gate's, and in an app with none, the verified state its
// config follower holds. Nil where neither stands, or where the projection forked.
func (self *ApprovalApprover) countingState() SpendState {
	if state, err := self.sidecar.approvalSpendState(); err == nil && state != nil {
		if state.Forked() {
			return nil
		}
		return state
	}
	if _, err := self.sidecar.ApprovalGate(); err == nil {
		// a gate that holds no state speaks for this device
		return nil
	}
	follower := self.sidecar.ConfigFollower()
	if follower == nil {
		return nil
	}
	_, client := follower.StandingPolicy()
	if client == nil || client.Fork() != nil || client.State() == nil {
		return nil
	}
	state, err := NewConfigSpendState(client.State(), false)
	if err != nil {
		return nil
	}
	return state
}

// The requests that wait for this device's member: the log's unanswered ones, and those an approval stands on whose rule
// still wants this member's. None whose grant the network's log holds: its answer was filed where this device does not
// read, and the grant is what it asked for. Where the store gives no answer, what record_approval_away.go says.
func (self *ApprovalApprover) waiting(ctx context.Context) ([]*RecordPendingApproval, error) {
	pending, isSilent, err := self.pendingInLog(ctx)
	if err != nil {
		if isSilent {
			if away := self.waitingAway(); 0 < len(away) {
				return away, nil
			}
		}
		return nil, err
	}
	log, ok := self.log.(approverApprovals)
	if !ok {
		return pending, nil
	}
	_, _, own, err := self.standing()
	state := self.countingState()
	if err != nil || state == nil {
		return pending, nil
	}
	granted := func(waiting *RecordPendingApproval) bool {
		grants, ok := state.(approvalGrants)
		if !ok || waiting.Request == nil {
			return false
		}
		grantId := AclGrantId(waiting.Request.ApprovalId(), waiting.Request.Action.PayloadSha256())
		return grants.holdsGrant(grantId[:])
	}
	pending = slices.DeleteFunc(pending, granted)
	approved, err := log.approved()
	if err != nil {
		// Pending read the same logs, and says why none can be
		return pending, nil
	}
	for _, waiting := range approved {
		if waiting.Request == nil || granted(waiting) || slices.ContainsFunc(pending, func(listed *RecordPendingApproval) bool {
			return listed.Request != nil && listed.Request.ApprovalId() == waiting.Request.ApprovalId()
		}) {
			continue
		}
		if tally := approvalTallyOf(state, waiting.Request, waiting.Approvals, self.sidecar.clock.Now()); tally != nil && tally.wants(own.MemberId) {
			pending = append(pending, waiting)
		}
	}
	return pending, nil
}

// What an ApprovalLog may also answer: every decision on an approval, in its log's order up to a cancel, for a request
// that more than one approver answers. Decision's errors.
type ApprovalDecisionsLog interface {
	Decisions(ctx context.Context, approvalId Id) ([]*StoredApprovalDecision, error)
}

var _ ApprovalDecisionsLog = (*RecordApprovals)(nil)

// The decisions the log holds on approvalId, the first alone from a log that answers no more.
func (self *ApprovalInbox) logDecisions(ctx context.Context, approvalId Id) ([]*StoredApprovalDecision, error) {
	if log, ok := self.args.Approvals.(ApprovalDecisionsLog); ok {
		return log.Decisions(ctx, approvalId)
	}
	decision, err := self.args.Approvals.Decision(ctx, approvalId)
	if err != nil {
		return nil, err
	}
	return []*StoredApprovalDecision{decision}, nil
}

// Keeps the decisions a poll read, in the log's order, until the request is settled: what comes after a set its rule
// asks for, or after a denial, changes nothing. An approval that a rule asking for more than one answer does not count
// is passed over, since the spend check would refuse the whole set with it, and so is one that lapsed.
func (self *ApprovalInbox) receiveDecisions(ctx context.Context, approvalId Id, decisions []*StoredApprovalDecision) error {
	for _, decision := range decisions {
		storedSigned, err := proto.Marshal(decision.Signed)
		if err != nil {
			return err
		}
		if !self.passedOver(approvalId, storedSigned) {
			if err := self.receivePolled(ctx, approvalId, storedSigned); err != nil {
				return err
			}
		}
		if self.settled(approvalId) {
			return nil
		}
	}
	return nil
}

// Whether storedSigned approves approvalId under a rule that asks for more than one answer and does not count it, or
// lapsed.
func (self *ApprovalInbox) passedOver(approvalId Id, storedSigned []byte) bool {
	state, err := self.args.Ledger.State(approvalId)
	if err != nil || state.Request == nil {
		return false
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil {
		return false
	}
	states, err := self.args.states()
	if err != nil {
		return false
	}
	tally := approvalTallyOf(states, request, [][]byte{storedSigned}, self.args.Clock.Now())
	return tally != nil && (tally.lapsed || tally.asksMany() && 0 < len(tally.answeredIds) && len(tally.counted) == 0)
}

// Whether a decision on a request is kept.
func (self *ApprovalInbox) decided(approvalId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	indexed, ok := self.approvalIdRequests[approvalId]
	return ok && indexed.decided
}

// Whether a request has its answer: a decision is kept, and no approver is still to be asked.
func (self *ApprovalInbox) settled(approvalId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	indexed, ok := self.approvalIdRequests[approvalId]
	return ok && indexed.decided && !indexed.lacking
}

// The count of an approval, whose rows are state, that would spend but for an approver its rule still asks for, or asks
// again. Nil for any other, and where no verified state says so: the spend check decides then. An approval that lapsed
// after a use is not asked for again, since its approvers read that it was used.
func (self *ApprovalInbox) lacking(state *ApprovalLedgerState, request *StoredApprovalRequest, now time.Time) *approvalTally {
	if !approvalUsable(state, self.logCancelled(state.ApprovalId), now) {
		return nil
	}
	states, err := self.args.states()
	if err != nil {
		return nil
	}
	tally := approvalTallyOf(states, request, state.Decisions, now)
	if tally == nil || !tally.gathers() || tally.whole() || tally.lapsed && 0 < len(state.Reserves) {
		return nil
	}
	return tally
}

// The kept decisions that a use spends: approvalKeptDecisions' own, and where one lapsed and the others still make the
// set, with what its approver signed since, those others alone, since the spend check refuses a set with a revoked
// device's in it. An unlock that counts is spent alone, whoever approved beside it. setAside is then the SHA-256 of each approval left out, for the use's Reserve.
func approvalSpendDecisions(states SpendState, state *ApprovalLedgerState, request *StoredApprovalRequest, now time.Time) (spends []*approvalKeptDecision, setAside [][]byte) {
	kept, _ := approvalKeptDecisions(state)
	tally := approvalTallyOf(states, request, state.Decisions, now)
	if tally == nil || !tally.lapsed && !tally.unlocked || !tally.whole() {
		return kept, nil
	}
	for _, storedSigned := range state.Decisions {
		decision, err := ParseStoredApprovalDecision(storedSigned)
		if err != nil || protocol.ApprovalVerdict(decision.Decision.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE {
			continue
		}
		if slices.ContainsFunc(tally.counted, func(counted []byte) bool { return bytes.Equal(counted, storedSigned) }) {
			spends = append(spends, &approvalKeptDecision{decision: decision, stored: storedSigned})
			continue
		}
		storedSha256 := sha256.Sum256(storedSigned)
		setAside = append(setAside, storedSha256[:])
	}
	return spends, setAside
}

// state as a use would find it now: an approval that lapsed is set aside where the others make the set, so the uses left,
// and on whose word, are the others' to say. A use reserved says itself what it set aside.
func (self *ApprovalInbox) standingState(state *ApprovalLedgerState, request *StoredApprovalRequest, now time.Time) *ApprovalLedgerState {
	states, err := self.args.states()
	if err != nil || len(state.Reserves) != 0 {
		return state
	}
	_, setAside := approvalSpendDecisions(states, state, request, now)
	if len(setAside) == 0 {
		return state
	}
	standing := *state
	standing.SetAside = setAside
	return &standing
}

// approvalKeptDecisions of what a use of state would find now, those that its status counts (standingState).
func (self *ApprovalInbox) standingDecisions(state *ApprovalLedgerState, request *StoredApprovalRequest) ([]*approvalKeptDecision, bool) {
	return approvalKeptDecisions(self.standingState(state, request, self.args.Clock.Now()))
}

// Whether an approval that uses were reserved on lapsed since, with none in its place: the spend check refuses the uses
// it has left, and its approvers read that it was used, so an action that would spend one asks afresh.
func (self *ApprovalInbox) lapsedInUse(state *ApprovalLedgerState, request *StoredApprovalRequest, now time.Time) bool {
	if len(state.Reserves) == 0 {
		return false
	}
	states, err := self.args.states()
	if err != nil {
		return false
	}
	tally := approvalTallyOf(states, request, state.Decisions, now)
	return tally != nil && tally.lapsed && !tally.whole()
}

// Notes whether the approval lacks an approver as its rows stand now, for the polls (waits, Poll), and answers it.
func (self *ApprovalInbox) noteLacking(approvalId Id) bool {
	state, err := self.args.Ledger.State(approvalId)
	if err != nil || state.Request == nil {
		return false
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil {
		return false
	}
	lacking := self.lacking(state, request, self.args.Clock.Now()) != nil
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if indexed, ok := self.approvalIdRequests[approvalId]; ok {
		indexed.lacking = lacking
		if !lacking {
			indexed.askedAgainCount = 0
		}
	}
	return lacking
}

// What an ApprovalLog may also do: have the approvers' other devices told that a request waits for them again.
type approvalAgainLog interface {
	AskAgain(approvalId Id)
}

var _ approvalAgainLog = (*RecordApprovals)(nil)

// How many of decisions are approvals of approvalId that count for nothing (approvalLapsed), kept or not. Zero where no
// verified state or no rule says so, since nobody is asked then.
func (self *ApprovalInbox) lapsedCount(approvalId Id, decisions []*StoredApprovalDecision) int {
	state, err := self.args.Ledger.State(approvalId)
	if err != nil || state.Request == nil {
		return 0
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil {
		return 0
	}
	states, err := self.args.states()
	if err != nil {
		return 0
	}
	requesterId := recordIdOf(request.Request.GetRequesterSidecarId())
	if _, err := states.Govern(request.Action, requesterId, self.args.Clock.Now()); err != nil {
		return 0
	}
	lapsedCount := 0
	for _, decision := range decisions {
		if protocol.ApprovalVerdict(decision.Decision.GetDecision()) == protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE &&
			approvalLapsed(decision, request, states, requesterId) {
			lapsedCount += 1
		}
	}
	return lapsedCount
}

// Has the approvers' devices told, once for each approval more that counts for nothing, that approvalId waits for them
// again. decisions are what its log holds, just read, one that this device passed over among them, and do not settle the
// request: told before the log is read, they would be woken for a request that one of them has answered meanwhile. The
// device whose approval counts for nothing said that the request was decided, and nothing else wakes an app that is closed.
func (self *ApprovalInbox) askAgain(approvalId Id, decisions []*StoredApprovalDecision) {
	log, ok := self.args.Approvals.(approvalAgainLog)
	if !ok {
		return
	}
	lapsedCount := self.lapsedCount(approvalId, decisions)
	due := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		indexed, ok := self.approvalIdRequests[approvalId]
		if !ok || lapsedCount <= indexed.askedAgainCount {
			return false
		}
		indexed.askedAgainCount = lapsedCount
		return true
	}()
	if due {
		log.AskAgain(approvalId)
	}
}

// approvalStatusOf for one of this inbox's requests: pending while it lacks an approver.
func (self *ApprovalInbox) statusOf(state *ApprovalLedgerState, request *StoredApprovalRequest, now time.Time) *ApprovalStatus {
	status := approvalStatusOf(self.standingState(state, request, now), request, self.logCancelled(state.ApprovalId), now)
	if status.State == ApprovalStatusApproved && self.lacking(state, request, now) != nil {
		status.State = ApprovalStatusPending
	}
	return status
}

// The refusal err of an approval's spend, as *ApprovalPendingError beside it where the approval only lacks an approver:
// its caller waits as for any request, and the refusal says what for, a revoked device's approval among them.
func (self *ApprovalInbox) lackingRefusal(state *ApprovalLedgerState, request *StoredApprovalRequest, now time.Time, err error) error {
	tally := self.lacking(state, request, now)
	if tally == nil {
		return err
	}
	if code := SpendRefusalCodeOf(err); code != SpendRefusalQuorum && !(tally.lapsed && code == SpendRefusalSigner) {
		return err
	}
	return errors.Join(&ApprovalPendingError{ApprovalId: state.ApprovalId}, err)
}
