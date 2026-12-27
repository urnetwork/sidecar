//go:build !ios_extension

// §16.6's requester half (MCP-M3-05; R-MCP-6, R-MCP-7, R-MCP-9, D-MCP-4, D-MCP-12, I-8), on RECORD-M3-07's
// RecordApprovals, which picks the log a request goes to and reads a decision back, so this file holds no second
// route table:
//
//	file    ApprovalRouter: the approvers P names for the action (ApprovalStates.Approvers: the members the governing
//	        rule names, and its Owners and Admins only where §8.6's admin clause needs one none of those meets), then
//	        the ApprovalRequest,
//	        tainted as the run file reads at this moment and not_after ApprovalRequestTimeout away, or the action's
//	        own expiry where sooner (MCP.md's reading 3), written as stored into the ledger and fsynced before
//	        FileRequest files it; a filed row then notes that the log took it, so a request the log refused (no team
//	        record, say) stays pending and is filed again at the next retry
//	find    the same action, run and agent while a request of theirs waits answer that request, through a fresh MCP
//	        session too, so a retry files nothing; a tainted run finds only a request it filed tainted (TS1)
//	intake  ApprovalInbox: a decision from the log's poll or handed to Receive is kept only once it names a request
//	        this ledger holds by its stored bytes and verifies under the keys P names for its channel, a presence
//	        decision the deciding device's identity signature first and the countersignature of a presence key
//	        registered to its approver beside it (D-MCP-43); then its Signed is fsynced as a decision row and the
//	        update callbacks run, ur://approval/{id}'s resources/updated. A decision for a request this ledger never
//	        held is ignored, never trusted, and one that does not verify is not kept. Whether a kept decision spends
//	        is §16.6's spend check, at the gate.
//	cancel  ReceiveCancel keeps an approver's ApprovalCancel once CheckApprovalCancel passes against a kept decision:
//	        the poll asks the log for one on each approval it holds a decision for and that has a use left; a cancel
//	        the log reports before any decision, which no kept decision checks, stops new uses without a ledger row,
//	        the closed direction
//	withdraw what a stopped run or a dropped call still asked for is taken back: a Cancel row of the requester's own,
//	        and where a person did it, an ApprovalCancel in the request's log (record_approval_withdraw.go)
//	use     after each Outcome, FileUse: the approval_use entry carries the use's action_id, which links it to the
//	        decision entry whose header names the channel, so a receipt names its evidence (R-MCP-7)
//	status  pending, approved, denied, cancelled, expired, spent, uncertain (ApprovalStatus)
//
// summary is the agent's text and stays only that: nothing here logs it, a preview or a recipient, and
// ApprovalPendingError carries the id alone. A deposit-only requester's non-grant decision stays pending, since the log
// answers it undeliverable until the owner's ApprovalDelivery delta is built (plan-RECORD-deposit-only-decisions); its
// grant decisions arrive as §8.8's GrantActivate deltas, which ACL-M4-02 files.
//
// Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret; the ledger's barriers sit at its
// own fsyncs. Safe for concurrent use. On every leg but the ios_extension legs, whose forwarding role files nothing.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// No request with that approval id is in this sidecar's ledger: a decision naming it is ignored, never trusted.
	ErrApprovalUnknown = errors.New("approval unknown")
	// A decision or cancel that does not name its request by its stored bytes, or does not verify under the key P
	// names for its channel: not kept.
	ErrApprovalRefused = errors.New("approval answer refused")
	// No verified state answers for approvals: none installed, or it failed, so no request is filed and no decision
	// is kept.
	ErrApprovalNoState = errors.New("no verified state for approvals")
)

// What the requester's daemon reads of its network at each approval step: P as §16.6's spend check reads it, and who
// approves an action there. NewConfigApprovalStates answers from §7.9's verified state and the compiled policy. Answers
// never change for one value, and a value is safe for concurrent use.
type ApprovalStates interface {
	SpendState
	// The members who approve action for requester at P at time now (§8.6's approvers, ApprovalRequest.approvers):
	// every member the governing rule names, a role autogroup's members listed out, and the Owners and Admins whose
	// decision meets §8.6's admin clause only where the clause needs one and no member the rule names is an admin,
	// sorted (owner decision 471), so the flow asks no one for a decision the log would not count. An error where a
	// rule should govern and none takes the action, or where the rule names no member.
	Approvers(action *StoredCanonicalAction, requester Id, now time.Time) ([]Id, error)
	// Whether the requests rule governing action names harness in its own evidence list, the one place a harness
	// decision counts in a tainted run (owner decision 142): false for an action no rule names, and where the state
	// cannot tell.
	RuleNamesHarness(action *StoredCanonicalAction) bool
}

// ApprovalStates over §7.9's S(n) and the policy the daemon compiled from it (ACL-M2-04's AclLocalPolicy).
type ConfigApprovalStates struct {
	*ConfigSpendState
	// nil where no document compiled
	local *AclLocalPolicy
}

// The approval states of config: forked as NewConfigSpendState takes it, local the policy compiled at config's head,
// nil for none, which names harness in no rule.
func NewConfigApprovalStates(config *ConfigState, forked bool, local *AclLocalPolicy) (*ConfigApprovalStates, error) {
	spendState, err := NewConfigSpendState(config, forked)
	if err != nil {
		return nil, err
	}
	return &ConfigApprovalStates{ConfigSpendState: spendState, local: local}, nil
}

// The members of the state the governing rule names, and its admins where the clause needs one, sorted.
func (self *ConfigApprovalStates) Approvers(action *StoredCanonicalAction, requester Id, now time.Time) ([]Id, error) {
	rule, err := self.Govern(action, requester, now)
	if err != nil {
		return nil, err
	}
	return approvalEligibleMembers(rule, self.config.MemberIds())
}

// The compiled requests rule's own list, from its detail.
func (self *ConfigApprovalStates) RuleNamesHarness(action *StoredCanonicalAction) bool {
	if action == nil || action.Action == nil || len(action.Action.GetRuleId()) == 0 {
		return false
	}
	request := self.local.Request(action.Action.GetRuleId())
	return request != nil && request.NamesHarness
}

// The members of memberIds rule names, and the Owners and Admins among memberIds whose decision meets §8.6's admin
// clause only where the named ones cannot meet it themselves, rule.AdminClauseMet over them failing: the clause
// applies, none of them is an admin, and none is the destinations' one owner named as autogroup:dst-owner for reach to
// its own devices (owner decision 180). Sorted and once each, or an error where the rule names no member, since no set
// could then make its k and an admin asked alone would approve nothing the log counts.
func approvalEligibleMembers(rule SpendRule, memberIds []Id) ([]Id, error) {
	named := []Id{}
	clauseAdmins := []Id{}
	for _, memberId := range memberIds {
		switch {
		case rule.Names(memberId):
			named = append(named, memberId)
		case rule.ClauseAdmin(memberId):
			clauseAdmins = append(clauseAdmins, memberId)
		}
	}
	slices.SortFunc(named, Id.Cmp)
	named = slices.Compact(named)
	if len(named) == 0 {
		return nil, fmt.Errorf("%w: no member the rule names approves the action", ErrAclRequestNoMatch)
	}
	if rule.AdminClauseMet(named) {
		return named, nil
	}
	approvers := slices.Concat(named, clauseAdmins)
	slices.SortFunc(approvers, Id.Cmp)
	return slices.Compact(approvers), nil
}

// The approval family's log as the requester uses it: RecordApprovals (RECORD-M3-07), or a test's.
type ApprovalLog interface {
	// Files the request, as the ledger stores it, in the log its approver reads.
	FileRequest(request *StoredApprovalRequest) (*RecordEntryRef, error)
	// The first decision on the approval in its request's log: ErrRecordApprovalPending while none is,
	// ErrRecordApprovalCancelled once a cancel is, ErrRecordApprovalUndeliverable to a deposit-only requester.
	Decision(ctx context.Context, approvalId Id) (*StoredApprovalDecision, error)
	// Every cancel on the approval in its request's log, each its Signed as stored, a decision before it or not:
	// ErrRecordApprovalPending while none is.
	Cancels(ctx context.Context, approvalId Id) ([][]byte, error)
	// Files one use's approval_use entry after its Outcome.
	FileUse(use *protocol.ApprovalUseBody, runId *Id, actionId []byte) (*RecordEntryRef, error)
	// Files the cancel of a request filed here, its Signed as stored, where the request went (record_approval_withdraw.go).
	FileWithdrawal(request *StoredApprovalRequest, storedSigned []byte) (*RecordEntryRef, error)
	// Files that this device no longer waits for a request filed here (record_approval_retired.go).
	FileRetired(request *StoredApprovalRequest) (*RecordEntryRef, error)
}

var _ ApprovalLog = (*RecordApprovals)(nil)

// An approval log that keeps what it files on this device until it is sent.
type approvalFiledSender interface {
	// Sends it now; what fails goes again with the log's own sends.
	sendFiled(ctx context.Context) error
}

var _ approvalFiledSender = (*RecordApprovals)(nil)

// What the requester's approval state runs on, which Sidecar.ApprovalArgs fills from the sidecar's own state and a test
// from fakes.
type ApprovalArgs struct {
	// s: this sidecar, which files every request and spends every decision.
	SidecarId Id
	Ledger    *ApprovalLedger
	// The approval family's log: Sidecar.Record's Approvals.
	Approvals ApprovalLog
	// Each run's taint, failing closed: the Sidecar.
	Runs RecordRunView
	// P now. Nil, or one answering an error, files no request and keeps no decision.
	States   func() (ApprovalStates, error)
	Clock    Clock
	Settings *SidecarMcpSettings
	// The spend check's; DefaultSpendSettings when nil.
	Spend *SpendSettings
	Log   Logger
	// This device's ApprovalCancel of a request a person withdrew, its Signed as stored. Nil tells no approver of one.
	SignCancel func(approvalId Id) ([]byte, error)
}

// Refuses args missing what every approval step needs.
func (self *ApprovalArgs) check() error {
	if self == nil || self.Ledger == nil || self.Approvals == nil || self.Runs == nil || self.Settings == nil {
		return fmt.Errorf("%w: approvals need a ledger, a log, a run view and settings", errInvalidSettings)
	}
	return nil
}

// P now, or ErrApprovalNoState.
func (self *ApprovalArgs) states() (ApprovalStates, error) {
	if self.States == nil {
		return nil, ErrApprovalNoState
	}
	states, err := self.States()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrApprovalNoState, err)
	}
	if states == nil {
		return nil, ErrApprovalNoState
	}
	return states, nil
}

// The spend check's settings.
func (self *ApprovalArgs) spendSettings() *SpendSettings {
	if self.Spend == nil {
		return DefaultSpendSettings()
	}
	return self.Spend
}

// Where an approval stands for its requester (§16.6's status, ur://approval/{id}).
type ApprovalStatusState string

const (
	// Filed, and no decision kept yet.
	ApprovalStatusPending ApprovalStatusState = "pending"
	// An approving decision is kept, with uses left and before its not_after.
	ApprovalStatusApproved ApprovalStatusState = "approved"
	// An approver denied it, or its person here (ApprovalCancelRow.Refused).
	ApprovalStatusDenied ApprovalStatusState = "denied"
	// An approver cancelled it: no new use is taken.
	ApprovalStatusCancelled ApprovalStatusState = "cancelled"
	// Past its not_after with no use left to take.
	ApprovalStatusExpired ApprovalStatusState = "expired"
	// Every use is reserved, each with its outcome.
	ApprovalStatusSpent ApprovalStatusState = "spent"
	// A reserved use's effect is not known to have happened or not: a retry of the same action completes it (AU3).
	ApprovalStatusUncertain ApprovalStatusState = "uncertain"
)

// One approval as its requester holds it: ids, counts, channels and times, never a summary, a preview or a recipient,
// so an agent reading ur://approval/{id} learns where its request stands and nothing an approver wrote (I-13).
type ApprovalStatus struct {
	ApprovalId Id
	State      ApprovalStatusState
	// The request's action_id: §16.6's one id from proposal to execution for uses = 1 (R-MCP-6).
	ActionId []byte
	// Whether the request was filed in a tainted run.
	Tainted bool
	// The earliest kept approving decision's not_after, else the request's.
	NotAfter time.Time
	// The uses the kept approving decisions grant, the smallest of them; 0 before any.
	Uses uint32
	// Uses reserved, each consumed for good.
	UsedCount int
	// The channel of each kept approving decision, in the order kept: the evidence a use spends on (R-MCP-7).
	Channels []protocol.ApprovalChannel
}

// The status of an approval's rows: request its first request row parsed, logCancelled whether its log reported a
// cancel, at time now.
func approvalStatusOf(state *ApprovalLedgerState, request *StoredApprovalRequest, logCancelled bool, now time.Time) *ApprovalStatus {
	status := &ApprovalStatus{
		ApprovalId: state.ApprovalId,
		ActionId:   bytes.Clone(request.Request.GetActionId()),
		Tainted:    request.Request.GetTainted(),
		NotAfter:   time.UnixMilli(request.Request.GetNotAfterMillis()),
		UsedCount:  len(state.Reserves),
	}
	approves, denied := approvalKeptDecisions(state)
	for i, kept := range approves {
		decision := kept.decision.Decision
		if i == 0 || decision.GetUses() < status.Uses {
			status.Uses = decision.GetUses()
		}
		if notAfter := time.UnixMilli(decision.GetNotAfterMillis()); i == 0 || notAfter.Before(status.NotAfter) {
			status.NotAfter = notAfter
		}
		status.Channels = append(status.Channels, protocol.ApprovalChannel(decision.GetChannel()))
	}
	uncertain := false
	for _, reserve := range state.Reserves {
		if outcome := state.Outcome(reserve.ActionId); outcome == nil || !outcome.State.final() {
			uncertain = true
		}
	}
	switch {
	case uncertain:
		status.State = ApprovalStatusUncertain
	case 0 < len(approves) && status.Uses <= uint32(len(state.Reserves)):
		status.State = ApprovalStatusSpent
	case state.Cancel != nil && state.Cancel.Refused:
		status.State = ApprovalStatusDenied
	case state.Cancel != nil || logCancelled:
		status.State = ApprovalStatusCancelled
	case denied:
		status.State = ApprovalStatusDenied
	case now.After(status.NotAfter):
		status.State = ApprovalStatusExpired
	case 0 < len(approves):
		status.State = ApprovalStatusApproved
	default:
		status.State = ApprovalStatusPending
	}
	return status
}

// Whether an approval has a use left for a new action at now: an approving decision kept, none denying, no cancel,
// fewer Reserves than the smallest uses and before the earliest not_after. An uncertain use of another action does not
// stop it, since that use stays its own (AU3); the spend check decides the rest.
func approvalUsable(state *ApprovalLedgerState, logCancelled bool, now time.Time) bool {
	approves, denied := approvalKeptDecisions(state)
	if len(approves) == 0 || denied || state.Cancel != nil || logCancelled {
		return false
	}
	uses := approves[0].decision.Decision.GetUses()
	notAfterMillis := approves[0].decision.Decision.GetNotAfterMillis()
	for _, kept := range approves[1:] {
		uses = min(uses, kept.decision.Decision.GetUses())
		notAfterMillis = min(notAfterMillis, kept.decision.Decision.GetNotAfterMillis())
	}
	return uint32(len(state.Reserves)) < uses && now.UnixMilli() <= notAfterMillis
}

// One kept decision, parsed, with its Signed as stored.
type approvalKeptDecision struct {
	decision *StoredApprovalDecision
	stored   []byte
}

// The kept decisions of an approval's rows that parse: each approving one, its approver's first only, so a set never
// holds an approver twice, and whether any denies. A kept row that no longer parses counts for nothing.
func approvalKeptDecisions(state *ApprovalLedgerState) ([]*approvalKeptDecision, bool) {
	approves := []*approvalKeptDecision{}
	approverIds := []Id{}
	denied := false
	for _, storedSigned := range state.Decisions {
		decision, err := ParseStoredApprovalDecision(storedSigned)
		if err != nil {
			continue
		}
		if protocol.ApprovalVerdict(decision.Decision.GetDecision()) == protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY {
			denied = true
			continue
		}
		approver := recordIdOf(decision.Decision.GetApproverMemberId())
		if slices.Contains(approverIds, approver) {
			continue
		}
		approverIds = append(approverIds, approver)
		approves = append(approves, &approvalKeptDecision{decision: decision, stored: storedSigned})
	}
	return approves, denied
}

// A ledger row noting that the approval family's log took the request, so a retry files it again only until one has.
const ApprovalLedgerFiled ApprovalLedgerRowKind = "filed"

// Where FileRequest put the request.
type ApprovalFiledRow struct {
	// The log and entry, zero while the entry waits in the spool.
	LogId   Id    `json:"log_id"`
	EntryId Id    `json:"entry_id"`
	Spooled bool  `json:"spooled,omitempty"`
	Millis  int64 `json:"millis"`
}

// See ApprovalLedgerRowBody.
func (self *ApprovalFiledRow) ApprovalLedgerRowKind() ApprovalLedgerRowKind {
	return ApprovalLedgerFiled
}

// Called with an approval's id whenever what its requester holds of it changes: a decision or a cancel kept, a cancel
// the log reported, a use's outcome. ur://approval/{id}'s resources/updated hangs on it (MCP-M3-14). It runs on the
// caller's goroutine with no lock held, and must not block.
type ApprovalUpdateFunction func(approvalId Id)

// One request the ledger holds, as the inbox indexes it.
type approvalIndexed struct {
	request *StoredApprovalRequest
	// the request's run and agent, the zero Id for none
	runId   Id
	agentId Id
	// whether the approval family's log took it
	filed bool
	// whether a decision is kept for it, approving or denying, the person's no on this sidecar among them
	decided bool
	// whether a Cancel row is kept for it
	cancelled bool
	// whether that Cancel takes the request back, and whether its approvers have yet to hear of it
	withdrawn bool
	untold    bool
	// where no person did it, whether the log has yet to say that nobody waits for it (record_approval_retired.go)
	unretired bool
}

// The index entry of a stored request, filed and decided as its rows say.
func newApprovalIndexed(request *StoredApprovalRequest, state *ApprovalLedgerState) *approvalIndexed {
	indexed := &approvalIndexed{request: request}
	if runId := request.Request.GetRunId(); len(runId) != 0 {
		indexed.runId = recordIdOf(runId)
	}
	if agentId := request.Request.GetAgentId(); len(agentId) != 0 {
		indexed.agentId = recordIdOf(agentId)
	}
	if state != nil {
		indexed.cancelled = state.Cancel != nil
		indexed.withdrawn = indexed.cancelled && state.Cancel.Withdrawn
		indexed.untold = indexed.cancelled && state.Cancel.Person
		indexed.decided = 0 < len(state.Decisions) || indexed.cancelled && state.Cancel.Refused
		indexed.unretired = indexed.withdrawn && !state.Cancel.Person && !indexed.decided
		for _, row := range state.Rows {
			switch row.Kind {
			case ApprovalLedgerFiled:
				indexed.filed = true
			case ApprovalLedgerWithdrawalFiled:
				indexed.untold, indexed.unretired = false, false
			}
		}
	}
	return indexed
}

// The zero Id for nil, else the id.
func approvalIdOrZero(id *Id) Id {
	if id == nil {
		return Id{}
	}
	return *id
}

// The requester's inbox: every request this sidecar filed, as its ledger holds them, and the decisions and cancels
// that come back for them. One per approval state. Safe for concurrent use.
type ApprovalInbox struct {
	args      *ApprovalArgs
	log       Logger
	callbacks *CallbackList[ApprovalUpdateFunction]
	// one intake at a time, held across the ledger's read and its decision row's fsync, so one decision is kept once
	// and a set never holds an approver twice: never stateLock
	intakeLock sync.Mutex

	stateLock sync.Mutex
	// whether approvalIdRequests holds every request the ledger did when it was read
	loaded             bool
	approvalIdRequests map[Id]*approvalIndexed
	// approvals whose log reported a cancel, which no kept cancel verified: they take no new use
	logCancelledApprovalIds map[Id]bool
	// a request was withdrawn whose approvers have yet to hear of it, which Run tells at once
	withdrawals chan struct{}
	// the requests this device's own approver decided since Run last looked, and that there are any
	decidedHere  map[Id]bool
	decisionHere chan struct{}
	// the requests whose no a person's press was answered with, since this inbox opened
	pressesAnswered map[Id]bool
}

// An inbox over args.
func NewApprovalInbox(args *ApprovalArgs) (*ApprovalInbox, error) {
	if err := args.check(); err != nil {
		return nil, err
	}
	return &ApprovalInbox{
		args:                    args,
		log:                     loggerOrDefault(args.Log),
		callbacks:               NewCallbackList[ApprovalUpdateFunction](),
		approvalIdRequests:      map[Id]*approvalIndexed{},
		logCancelledApprovalIds: map[Id]bool{},
		withdrawals:             make(chan struct{}, 1),
		decidedHere:             map[Id]bool{},
		decisionHere:            make(chan struct{}, 1),
		pressesAnswered:         map[Id]bool{},
	}, nil
}

// Whether the no to the request approvalId answers the person's press at hand, which the caller then tells it (owner
// decision 1482): one that waited on that request, or, where its ctx doesn't say, the first press that comes to it. passed
// says that a press after the no has filed a newer request.
func (self *ApprovalInbox) answersPress(ctx context.Context, approvalId Id, passed bool) bool {
	waits := personWaits(ctx)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	answers := slices.Contains(waits, approvalId) || waits == nil && !passed && !self.pressesAnswered[approvalId]
	if answers {
		self.pressesAnswered[approvalId] = true
	}
	return answers
}

// Calls callback with each approval whose state changes from now on; the answer removes it.
func (self *ApprovalInbox) AddUpdateCallback(callback ApprovalUpdateFunction) func() {
	callbackId := self.callbacks.Add(callback)
	var once sync.Once
	return func() {
		once.Do(func() {
			self.callbacks.Remove(callbackId)
		})
	}
}

// Runs each update callback for approvalId.
func (self *ApprovalInbox) notify(approvalId Id) {
	for _, callback := range self.callbacks.Get() {
		callback(approvalId)
	}
}

// Reads every request the ledger holds into the index, once. A file that fails to read indexes nothing: no decision
// for it is kept and nothing spends from it (D-CORE-15).
func (self *ApprovalInbox) ensureLoaded() error {
	loaded := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.loaded
	}()
	if loaded {
		return nil
	}
	approvalIds, err := self.args.Ledger.approvalIds()
	if err != nil {
		return err
	}
	read := map[Id]*approvalIndexed{}
	for _, approvalId := range approvalIds {
		state, err := self.args.Ledger.State(approvalId)
		if err != nil {
			self.log.Warningf("[approval]approval %s does not read, and nothing spends from it: %s", approvalId, err)
			continue
		}
		if state.Request == nil {
			continue
		}
		request, err := ParseStoredApprovalRequest(state.Request)
		if err != nil {
			self.log.Warningf("[approval]approval %s holds a request that does not parse: %s", approvalId, err)
			continue
		}
		read[approvalId] = newApprovalIndexed(request, state)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.loaded {
		for approvalId, indexed := range read {
			// an entry indexed meanwhile, by a filing, is newer than the read
			if _, ok := self.approvalIdRequests[approvalId]; !ok {
				self.approvalIdRequests[approvalId] = indexed
			}
		}
		self.loaded = true
	}
	return nil
}

// Adds a request this sidecar just wrote to its ledger.
func (self *ApprovalInbox) index(indexed *approvalIndexed) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.approvalIdRequests[indexed.request.ApprovalId()] = indexed
}

// Notes that the log took the request.
func (self *ApprovalInbox) markFiled(approvalId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if indexed, ok := self.approvalIdRequests[approvalId]; ok {
		indexed.filed = true
	}
}

// Notes that a decision is kept for the request, answering whether it was not noted before.
func (self *ApprovalInbox) markDecided(approvalId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	indexed, ok := self.approvalIdRequests[approvalId]
	if !ok || indexed.decided {
		return false
	}
	indexed.decided = true
	return true
}

// A private decision cannot join the active spend through a second caller's explicit presentation.
func (self *ApprovalInbox) completionOnly(approvalId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	indexed := self.approvalIdRequests[approvalId]
	return indexed != nil && indexed.request.Request.GetVersion() == approvalRequestVersion3
}

// Notes that a Cancel row is kept for the request.
func (self *ApprovalInbox) markCancelled(approvalId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if indexed, ok := self.approvalIdRequests[approvalId]; ok {
		indexed.cancelled = true
	}
}

// Whether the approval's log reported a cancel.
func (self *ApprovalInbox) logCancelled(approvalId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.logCancelledApprovalIds[approvalId]
}

// The requests for this action in this run by this agent, newest first: the action itself, or a template
// (scope = true) the action falls inside (§16.6's multi-use row), whose socket_name, local_port, weight and alpn are
// the ones detail binds, since a decision signs its request's and spends on no other (QD-740, QD-772).
func (self *ApprovalInbox) candidates(action *StoredCanonicalAction, detail *SidecarActionDetail, runId *Id, agentId *Id) []*approvalIndexed {
	run := approvalIdOrZero(runId)
	agent := approvalIdOrZero(agentId)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	candidates := []*approvalIndexed{}
	for _, indexed := range self.approvalIdRequests {
		// A version-3 decision serves only the live action that filed it. A restart, edit or second call
		// cannot recover one by matching canonical bytes, even while it is waiting.
		if indexed.request.Request.GetVersion() == approvalRequestVersion3 {
			continue
		}
		if indexed.runId != run || indexed.agentId != agent || !indexed.request.Detail().Equal(detail) {
			continue
		}
		requested := indexed.request.Action
		if bytes.Equal(requested.Bytes, action.Bytes) ||
			(requested.Action.GetScope() && ActionMatchesTemplate(requested, action)) {
			copied := *indexed
			candidates = append(candidates, &copied)
		}
	}
	// ids are ULIDs, so this is newest first
	slices.SortFunc(candidates, func(a *approvalIndexed, b *approvalIndexed) int {
		return b.request.ApprovalId().Cmp(a.request.ApprovalId())
	})
	return candidates
}

// The request for exactly this action, its detail, run and agent that still waits for a decision at now: filed
// tainted when the run is tainted, since a decision on an untainted request spends nothing in a tainted run (TS1),
// and asking for uses, since an approver signs the count its request names (QD-1010), so a template asked again for
// another count, or one a version-1 request filed with none, is filed anew. Nil for none.
func (self *ApprovalInbox) waitingFor(action *StoredCanonicalAction, detail *SidecarActionDetail, runId *Id, agentId *Id, tainted bool, uses uint32, now time.Time,
	accepts func(request *StoredApprovalRequest) bool) *approvalIndexed {
	for _, candidate := range self.candidates(action, detail, runId, agentId) {
		request := candidate.request
		approvalId := request.ApprovalId()
		if !bytes.Equal(request.Action.Bytes, action.Bytes) || candidate.decided || candidate.cancelled || self.logCancelled(approvalId) ||
			request.Request.GetTainted() != tainted || request.Request.GetNotAfterMillis() <= now.UnixMilli() {
			continue
		}
		if requestUses, named := request.Uses(); !named || requestUses != uses {
			continue
		}
		if !accepts(request) {
			continue
		}
		return candidate
	}
	return nil
}

// Takes a decision the log or a hint delivered, its Signed as stored, and answers its approval id: kept, and the
// update callbacks run, once it names a request this ledger holds by its stored bytes and verifies under the keys P
// names for its channel (approvalVerifyDecision). ErrApprovalUnknown for a request this ledger never held, which is
// ignored; ErrApprovalRefused, or the *SpendRefusal of the check that failed, for one not kept; ErrApprovalNoState
// while no state can check it, which a later intake retries; nil, keeping nothing new, for a decision already kept.
func (self *ApprovalInbox) Receive(ctx context.Context, storedSigned []byte) (Id, error) {
	if err := ctx.Err(); err != nil {
		return Id{}, err
	}
	decision, err := ParseStoredApprovalDecision(storedSigned)
	if err != nil {
		return Id{}, fmt.Errorf("%w: %w", ErrApprovalRefused, err)
	}
	approvalId := recordIdOf(decision.Decision.GetApprovalId())
	kept, err := self.intake(decision, storedSigned)
	if err != nil {
		return approvalId, err
	}
	// kept now, or kept by an earlier intake whose row was appended and whose answer was lost: the request is decided
	// either way, so a decision on disk never waits for a restart to count, and its waiters hear of it
	newlyDecided := self.markDecided(approvalId)
	if kept || newlyDecided {
		self.notify(approvalId)
	}
	return approvalId, nil
}

// Checks and keeps one decision, answering whether a new row was written: the request and the binding read, and the
// row appended, under the intake lock; the decision verified between, outside it, since P's state is read there. A
// duplicate verified meanwhile is caught again under the lock.
func (self *ApprovalInbox) intake(decision *StoredApprovalDecision, storedSigned []byte) (bool, error) {
	approvalId := recordIdOf(decision.Decision.GetApprovalId())
	// whether the decision binds a request this ledger holds, and is not kept already
	checkWithLock := func() (bool, error) {
		state, err := self.args.Ledger.State(approvalId)
		if err != nil {
			return false, err
		}
		if state.Request == nil {
			return false, fmt.Errorf("%w: %s", ErrApprovalUnknown, approvalId)
		}
		request, err := ParseStoredApprovalRequest(state.Request)
		if err != nil {
			return false, err
		}
		if request.Request.GetVersion() == approvalRequestVersion3 {
			if !approvalPersonChannel(protocol.ApprovalChannel(decision.Decision.GetChannel())) {
				return false, fmt.Errorf("%w: completion requires a person's decision", ErrApprovalRefused)
			}
		}
		if request.Request.GetEarlier() != nil && !approvalPersonChannel(protocol.ApprovalChannel(decision.Decision.GetChannel())) {
			return false, fmt.Errorf("%w: an act that may already have been done needs a person's decision", ErrApprovalRefused)
		}
		if approvalChannelUnlock(decision) {
			if err := approvalUnlockHere(request.Action, self.args.SidecarId, state.Person); err != nil {
				return false, fmt.Errorf("%w: %w", ErrApprovalRefused, err)
			}
		}
		if approvalPersonAlone(SidecarActionKind(request.Action.Action.GetKind())) && !approvalPersonDecision(decision) {
			return false, fmt.Errorf("%w: this action needs the person's own decision", ErrApprovalRefused)
		}
		if !decision.Binds(request) {
			return false, fmt.Errorf("%w: a decision that does not name its request's stored bytes", ErrApprovalRefused)
		}
		if requestUses, named := request.Uses(); named && requestUses < decision.Decision.GetUses() {
			// an approver signs the count its request names or a smaller one, never more than was asked (QD-1010)
			return false, fmt.Errorf("%w: a decision for %d uses on a request for %d", ErrApprovalRefused, decision.Decision.GetUses(), requestUses)
		}
		for _, keptSigned := range state.Decisions {
			if kept, err := ParseStoredApprovalDecision(keptSigned); err == nil && bytes.Equal(kept.Bytes, decision.Bytes) {
				return false, nil
			}
		}
		return true, nil
	}
	fresh, err := func() (bool, error) {
		self.intakeLock.Lock()
		defer self.intakeLock.Unlock()
		return checkWithLock()
	}()
	if err != nil || !fresh {
		return false, err
	}
	states, err := self.args.states()
	if err != nil {
		return false, err
	}
	if err := approvalVerifyDecision(decision, states, self.args.SidecarId); err != nil {
		return false, err
	}
	self.intakeLock.Lock()
	defer self.intakeLock.Unlock()
	if fresh, err := checkWithLock(); err != nil || !fresh {
		return false, err
	}
	if err := self.args.Ledger.Append(approvalId, &ApprovalDecisionRow{Decision: bytes.Clone(storedSigned)}); err != nil {
		return false, err
	}
	return true, nil
}

// That a decision is its channel's at P, as spendable's signer steps judge it: verified under the keys the channel
// names, the identity key of its signer on every channel and, for presence, the countersignature beside it of a key
// registered to the approver (D-MCP-43), and that signer the channel's (a device: an approval-capable device of the
// approver other than the spender; harness: the spender itself, an approval-capable device of the approver; unlock:
// the same; presence: an approval-capable device of the approver, the spender included), so an approver's decision is
// never crowded out by one its signer could not give. No signCount is compared (§16.6's countersign row). Nil, or the
// *SpendRefusal of the step that failed.
func approvalVerifyDecision(decision *StoredApprovalDecision, states SpendState, spender Id) error {
	approver := recordIdOf(decision.Decision.GetApproverMemberId())
	channel := protocol.ApprovalChannel(decision.Decision.GetChannel())
	signerId, refusal := spendDecisionSigner(decision, states)
	if refusal != nil {
		return refusal
	}
	if channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO {
		// the spender itself, auto_capable for the approver (DESIGN-COMPUTE §27.9; approval_compute_auto.go)
		if refusal := spendAutoSigner(states, signerId, spender, approver); refusal != nil {
			return refusal
		}
		return nil
	}
	switch {
	case channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE && signerId == spender:
		return spendRefuse(SpendRefusalSigner, errors.New("a device decision the requester signed itself"))
	case channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS && signerId != spender:
		return spendRefuse(SpendRefusalSigner, errors.New("a harness decision another sidecar signed"))
	case channel == ApprovalChannelUnlock && signerId != spender:
		return spendRefuse(SpendRefusalSigner, errors.New("an unlock's decision another sidecar signed"))
	case !states.ApprovalCapable(signerId, approver):
		return spendRefuse(SpendRefusalSigner, fmt.Errorf("sidecar %s is no approval-capable device of member %s", signerId, approver))
	}
	return nil
}

// Takes an approver's ApprovalCancel, its Signed as stored, and answers its approval id: a Cancel row appended under
// the approval's hold, and the update callbacks run, once CheckApprovalCancel passes against a decision this ledger
// keeps. A use reserved before it still completes (§16.6's cancel row). ErrApprovalUnknown for a request this ledger
// never held or one with no decision kept, whose cancel has nothing to take away; a *SpendRefusal for one not kept;
// nil, writing nothing, when a Cancel is kept already.
func (self *ApprovalInbox) ReceiveCancel(ctx context.Context, storedSigned []byte) (Id, error) {
	if err := ctx.Err(); err != nil {
		return Id{}, err
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(storedSigned, signed); err != nil {
		return Id{}, fmt.Errorf("%w: a cancel that does not parse", ErrApprovalRefused)
	}
	cancel := &protocol.ApprovalCancel{}
	if err := proto.Unmarshal(signed.GetBody(), cancel); err != nil || len(cancel.GetApprovalId()) != recordIdByteCount {
		return Id{}, fmt.Errorf("%w: a cancel's body", ErrApprovalRefused)
	}
	approvalId := recordIdOf(cancel.GetApprovalId())
	// the approval's hold serializes cancels, and its barrier must see no lock of the inbox's held
	written, err := func() (bool, error) {
		state, err := self.args.Ledger.State(approvalId)
		if err != nil {
			return false, err
		}
		if state.Request == nil || len(state.Decisions) == 0 {
			return false, fmt.Errorf("%w: %s", ErrApprovalUnknown, approvalId)
		}
		states, err := self.args.states()
		if err != nil {
			return false, err
		}
		var checkErr error
		verified := false
		for _, keptSigned := range state.Decisions {
			decision, err := ParseStoredApprovalDecision(keptSigned)
			if err != nil {
				continue
			}
			if checkErr = CheckApprovalCancel(signed, decision, states); checkErr == nil {
				verified = true
				break
			}
		}
		if !verified {
			if checkErr == nil {
				checkErr = fmt.Errorf("%w: no kept decision to check the cancel against", ErrApprovalRefused)
			}
			return false, checkErr
		}
		signerId := Id{}
		if len(signed.GetKeyId()) == 0 {
			signerId, _ = IdFromBytes(signed.GetSignerId())
		}
		hold := self.args.Ledger.Hold(approvalId)
		defer hold.Release()
		held, err := hold.State()
		if err != nil {
			return false, err
		}
		if held.Cancel != nil {
			return false, nil
		}
		return true, hold.Cancel(signerId)
	}()
	if err != nil {
		return approvalId, err
	}
	self.markCancelled(approvalId)
	if written {
		self.notify(approvalId)
	}
	return approvalId, nil
}

// Asks the approval family's log for the decision of each request still waiting, keeping each that checks, and notes
// each the log reports cancelled; and for a cancel on each approval with a decision kept and a use left, keeping one
// that checks. A request the log has no decision for, or will not deliver to a deposit-only requester, stays pending.
// Answers the errors of the asks that failed, the rest having run.
func (self *ApprovalInbox) Poll(ctx context.Context) error {
	if err := self.ensureLoaded(); err != nil {
		return err
	}
	now := self.args.Clock.Now()
	waiting, decided := func() ([]Id, []Id) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		waiting := []Id{}
		decided := []Id{}
		for approvalId, indexed := range self.approvalIdRequests {
			switch {
			case indexed.cancelled || self.logCancelledApprovalIds[approvalId]:
			case indexed.decided:
				decided = append(decided, approvalId)
			case now.UnixMilli() < indexed.request.Request.GetNotAfterMillis():
				waiting = append(waiting, approvalId)
			}
		}
		slices.SortFunc(waiting, Id.Cmp)
		slices.SortFunc(decided, Id.Cmp)
		return waiting, decided
	}()
	errs := []error{self.tellWithdrawn(ctx)}
	for _, approvalId := range waiting {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := self.pollOne(ctx, approvalId); err != nil {
			errs = append(errs, err)
		}
	}
	for _, approvalId := range decided {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := self.pollCancel(ctx, approvalId, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Asks the log for a cancel on a decided approval with a use left, or whose use still lifts a spending limit here, keeping
// one that checks.
func (self *ApprovalInbox) pollCancel(ctx context.Context, approvalId Id, now time.Time) error {
	state, err := self.args.Ledger.State(approvalId)
	if err != nil {
		return err
	}
	if !approvalUsable(state, false, now) && !approvalStandsAfterUse(state, now) {
		return nil
	}
	storedCancels, err := self.args.Approvals.Cancels(ctx, approvalId)
	switch {
	case err == nil:
		// one that isn't kept hides none that comes after it
		for _, storedSigned := range storedCancels {
			_, err := self.ReceiveCancel(ctx, storedSigned)
			if err == nil || errors.Is(err, ErrApprovalNoState) {
				return err
			}
			self.log.Warningf("[approval]a cancel of approval %s was not kept: %s", approvalId, err)
		}
		return nil
	case errors.Is(err, ErrRecordApprovalPending), errors.Is(err, ErrRecordApprovalUndeliverable),
		errors.Is(err, ErrRecordApprovalUnknown), errors.Is(err, ErrRecordApprovalTeamRoute):
		return nil
	}
	return err
}

// Whether a use that was done still has its effect here, which a cancel then ends: a higher spending limit, until it is over
// (computeBudgetRaisesOf).
func approvalStandsAfterUse(state *ApprovalLedgerState, now time.Time) bool {
	if state == nil || state.Cancel != nil {
		return false
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil || approvalStartAgent(request.Action.Action) == (Id{}) {
		return false
	}
	actionId := request.Action.ActionId(state.ApprovalId)
	outcome := state.Outcome(actionId[:])
	if outcome == nil || outcome.State != ApprovalOutcomeDone {
		return false
	}
	answer := &protocol.ComputeBudgetRaiseAnswer{}
	return proto.Unmarshal(outcome.EffectRef, answer) == nil && !answer.GetDeviceOnly() && now.UnixMilli() < answer.GetExpireMs()
}

// Asks the log for one approval's decision, as Poll does.
func (self *ApprovalInbox) pollOne(ctx context.Context, approvalId Id) error {
	decision, err := self.args.Approvals.Decision(ctx, approvalId)
	if err == nil {
		// both arrived while this device was away: the action hasn't run, so the person's cancel holds
		cancelled, cancelErr := self.cancelsDecision(ctx, approvalId, decision)
		if cancelErr != nil {
			return cancelErr
		}
		if cancelled {
			err = ErrRecordApprovalCancelled
		}
	}
	switch {
	case err == nil:
		storedSigned, err := proto.Marshal(decision.Signed)
		if err != nil {
			return err
		}
		if _, err := self.Receive(ctx, storedSigned); err != nil {
			if errors.Is(err, ErrApprovalNoState) {
				return err
			}
			// a decision that does not check is not kept, and the request keeps waiting for one that does
			self.log.Warningf("[approval]a decision on approval %s was not kept: %s", approvalId, err)
		}
		return nil
	case errors.Is(err, ErrRecordApprovalCancelled):
		changed := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.logCancelledApprovalIds[approvalId] {
				return false
			}
			self.logCancelledApprovalIds[approvalId] = true
			return true
		}()
		if changed {
			self.notify(approvalId)
		}
		return nil
	case errors.Is(err, ErrRecordApprovalPending), errors.Is(err, ErrRecordApprovalUndeliverable),
		errors.Is(err, ErrRecordApprovalUnknown), errors.Is(err, ErrRecordApprovalTeamRoute):
		return nil
	}
	return err
}

// Whether the log holds a cancel of approvalId that takes back decision, which this device hasn't taken up yet.
func (self *ApprovalInbox) cancelsDecision(ctx context.Context, approvalId Id, decision *StoredApprovalDecision) (bool, error) {
	storedCancels, err := self.args.Approvals.Cancels(ctx, approvalId)
	switch {
	case errors.Is(err, ErrRecordApprovalPending), errors.Is(err, ErrRecordApprovalUndeliverable),
		errors.Is(err, ErrRecordApprovalUnknown), errors.Is(err, ErrRecordApprovalTeamRoute):
		return false, nil
	case err != nil:
		return false, err
	}
	states, err := self.args.states()
	if err != nil {
		return false, err
	}
	for _, storedSigned := range storedCancels {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(storedSigned, signed); err != nil {
			continue
		}
		if err := CheckApprovalCancel(signed, decision, states); err != nil {
			self.log.Warningf("[approval]a cancel of approval %s was not kept: %s", approvalId, err)
			continue
		}
		return true, nil
	}
	return false, nil
}

// Hears from this device's own approver that a decision on approvalId was filed, which Run then reads at once rather
// than at its next poll. The id is all it takes: what the log holds is checked as in any poll, and a request that
// doesn't wait here is nobody's to read.
func (self *ApprovalInbox) decidedOnThisDevice(approvalId Id) {
	waits := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.waitsWithLock(approvalId) {
			return false
		}
		self.decidedHere[approvalId] = true
		return true
	}()
	if waits {
		select {
		case self.decisionHere <- struct{}{}:
		default:
		}
	}
}

// Whether approvalId is a request a decision may still come for, as Poll chooses those it asks about.
func (self *ApprovalInbox) waitsWithLock(approvalId Id) bool {
	indexed, ok := self.approvalIdRequests[approvalId]
	return ok && !indexed.cancelled && !indexed.decided && !self.logCancelledApprovalIds[approvalId] &&
		self.args.Clock.Now().UnixMilli() < indexed.request.Request.GetNotAfterMillis()
}

// Whether any request waits for a decision here.
func (self *ApprovalInbox) anyWaits() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for approvalId := range self.approvalIdRequests {
		if self.waitsWithLock(approvalId) {
			return true
		}
	}
	return false
}

// Sends what this device's record still holds, a decision made here among it, and answers once it is out, once it didn't
// go, or after ApprovalSendTimeout: the log is read where every device reads it, and a long send of something else holds
// no poll back for longer.
func (self *ApprovalInbox) sendFiled(ctx context.Context) {
	record, ok := self.args.Approvals.(approvalFiledSender)
	if !ok {
		return
	}
	sendCtx, cancel := context.WithTimeout(ctx, self.args.Settings.ApprovalSendTimeout)
	sent := make(chan error, 1)
	go func() {
		defer cancel()
		sent <- record.sendFiled(sendCtx)
	}()
	var err error
	select {
	case err = <-sent:
	case <-sendCtx.Done():
		err = sendCtx.Err()
	}
	if err != nil && ctx.Err() == nil && self.log.V(1).Enabled() {
		self.log.Infof("[approval]what this device filed waits to be sent: %s", err)
	}
}

// Reads the decisions this device's own approver filed. One that can't be read yet is left to the polls.
func (self *ApprovalInbox) readDecidedHere(ctx context.Context) {
	approvalIds := func() []Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		approvalIds := []Id{}
		for approvalId := range self.decidedHere {
			if self.waitsWithLock(approvalId) {
				approvalIds = append(approvalIds, approvalId)
			}
		}
		clear(self.decidedHere)
		return approvalIds
	}()
	if len(approvalIds) == 0 {
		return
	}
	self.sendFiled(ctx)
	slices.SortFunc(approvalIds, Id.Cmp)
	for _, approvalId := range approvalIds {
		if err := self.pollOne(ctx, approvalId); err != nil && ctx.Err() == nil && self.log.V(1).Enabled() {
			self.log.Infof("[approval]a decision made here waits for the next poll: %s", err)
		}
	}
}

// Polls every ApprovalPollInterval until ctx ends: the poll behind ur://approval/{id} until the record's hints reach
// the inbox (RECORD-M3-07's review item). A decision made on this device is read between two polls, which stay.
//
// A person who decided and closed the app finds it decided when they open it again: their decision is in this device's
// journal then, so a request that waits at the start is polled again as soon as the record has sent what it held, and,
// where that took longer, a few times more in the first seconds (ApprovalStartPollInterval).
func (self *ApprovalInbox) Run(ctx context.Context) {
	poll := func() {
		if err := self.Poll(ctx); err != nil && ctx.Err() == nil && self.log.V(1).Enabled() {
			self.log.Infof("[approval]a poll of the approval log failed: %s", err)
		}
	}
	poll()
	if self.anyWaits() {
		self.sendFiled(ctx)
		poll()
	}
	settings := self.args.Settings
	startAt, sinceStart := settings.ApprovalStartPollInterval, time.Duration(0)
	for starts := settings.ApprovalStartPollCount; ; starts -= 1 {
		interval := settings.ApprovalPollInterval
		if 0 < starts && self.anyWaits() {
			interval = startAt - sinceStart
			startAt, sinceStart = 2*startAt, startAt
		} else {
			starts = 0
		}
		if !self.awaitPoll(ctx, interval) {
			return
		}
		poll()
	}
}

// Reads what is decided on this device until the next poll is due, after interval or at a withdrawal, and answers false
// where ctx ended first.
func (self *ApprovalInbox) awaitPoll(ctx context.Context, interval time.Duration) bool {
	due := self.args.Clock.After(interval)
	for {
		select {
		case <-ctx.Done():
			return false
		case <-self.decisionHere:
			self.readDecidedHere(ctx)
		case <-self.withdrawals:
			return true
		case <-due:
			return true
		}
	}
}

// The requests that this sidecar filed and named takes, by their ids, which are in the order of their filing.
func (self *ApprovalInbox) Filed(named func(request *StoredApprovalRequest) bool) ([]*StoredApprovalRequest, error) {
	if err := self.ensureLoaded(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	requests := []*StoredApprovalRequest{}
	for _, indexed := range self.approvalIdRequests {
		if named(indexed.request) {
			requests = append(requests, indexed.request)
		}
	}
	slices.SortFunc(requests, func(a, b *StoredApprovalRequest) int { return a.ApprovalId().Cmp(b.ApprovalId()) })
	return requests, nil
}

// Where the approval stands now, from its ledger rows. ErrApprovalUnknown for a request this ledger never held.
func (self *ApprovalInbox) Status(approvalId Id) (*ApprovalStatus, error) {
	state, err := self.args.Ledger.State(approvalId)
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
	return approvalStatusOf(state, request, self.logCancelled(approvalId), self.args.Clock.Now()), nil
}

// Whether a use of the approval did what it was for.
func (self *ApprovalInbox) usedDone(approvalId Id) (bool, error) {
	state, err := self.args.Ledger.State(approvalId)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(state.Reserves, func(reserve *ApprovalReserve) bool {
		outcome := state.Outcome(reserve.ActionId)
		return outcome != nil && outcome.State == ApprovalOutcomeDone
	}), nil
}

// The requester's router: §16.6's find-or-file, and each use's approval_use entry. One per approval state. Safe for
// concurrent use.
type ApprovalRouter struct {
	args  *ApprovalArgs
	inbox *ApprovalInbox
	log   Logger
	// one filing at a time, held across the ledger's fsync and FileRequest, so two callers of one action file once:
	// never stateLock
	fileLock sync.Mutex
}

// A router over args, indexing what it files in inbox.
func NewApprovalRouter(args *ApprovalArgs, inbox *ApprovalInbox) (*ApprovalRouter, error) {
	if err := args.check(); err != nil {
		return nil, err
	}
	if inbox == nil {
		return nil, fmt.Errorf("%w: a router needs its inbox", errInvalidSettings)
	}
	return &ApprovalRouter{args: args, inbox: inbox, log: loggerOrDefault(args.Log)}, nil
}

// §16.6's request for action, found or filed: the request for the same action, run and agent that still waits, else
// a new one, written into the ledger and filed in the approval family's log. Its taint is the run's now. Answers the
// request as stored; the caller answers *ApprovalPendingError with its id.
func (self *ApprovalRouter) FindOrFile(ctx context.Context, action *SidecarAction) (*StoredApprovalRequest, error) {
	if action == nil {
		return nil, ErrSidecarActionInvalid
	}
	stored, err := ParseStoredCanonicalAction(action.Canonical)
	if err != nil {
		return nil, err
	}
	tainted := action.readerTarget || action.RunId != nil && self.args.Runs.RunTainted(*action.RunId)
	return self.findOrFile(ctx, action, stored, tainted)
}

// FindOrFile, with the action parsed and the run's taint read.
func (self *ApprovalRouter) findOrFile(ctx context.Context, action *SidecarAction, stored *StoredCanonicalAction, tainted bool) (*StoredApprovalRequest, error) {
	version := approvalRequestVersion2
	if action.earlier != nil {
		version = approvalRequestVersion4
	}
	return self.fileVersion(ctx, action, stored, tainted, version)
}

// Version 3 always gets a new id. Nothing else can join a person's in-memory action.
func (self *ApprovalRouter) fileVersion(ctx context.Context, action *SidecarAction, stored *StoredCanonicalAction, tainted bool, version uint32) (*StoredApprovalRequest, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := self.inbox.ensureLoaded(); err != nil {
		return nil, err
	}
	uses, err := approvalActionUses(action, stored)
	if err != nil {
		return nil, err
	}
	// an act that lasts and that the person starts asks anew beside a request nobody can say that of
	starts := personStarts(ctx, action) && approvalUnlockStarts(stored, self.args.SidecarId) == nil
	self.fileLock.Lock()
	defer self.fileLock.Unlock()
	if version != approvalRequestVersion3 {
		waiting := self.inbox.waitingFor(stored, action.Detail, action.RunId, action.AgentId, tainted, uses, self.args.Clock.Now(),
			func(request *StoredApprovalRequest) bool {
				return approvalAnswersEarlier(action, request, self.args.SidecarId) && (!starts || self.inbox.startedByPerson(request)) &&
					self.inbox.askedSince(action.takenBack, stored, request)
			})
		if waiting != nil {
			if _, exact := action.Effect.(approvalToolLaunch); exact {
				// The original sealed launch already has an invocation. Its
				// continuation uses that id directly, never this filing path.
				return nil, ErrApprovalRefused
			}
			if !waiting.filed {
				self.fileToLog(waiting.request)
			}
			return waiting.request, nil
		}
	}
	request, err := self.newRequest(action, stored, tainted, uses, version)
	if err != nil {
		return nil, err
	}
	if err := self.args.Ledger.Append(request.ApprovalId(), &ApprovalRequestRow{Request: request.Bytes, Person: starts, Millis: self.args.Clock.Now().UnixMilli()}); err != nil {
		return nil, err
	}
	self.inbox.index(newApprovalIndexed(request, nil))
	self.fileToLog(request)
	return request, nil
}

// How many distinct actions action asks its approval to cover, as its request names it (QD-1010; §16.6's multi-use
// row): action.Uses, 2 or more, for a template, and 1 for any other action, whose Uses is 0 or 1. ErrApprovalUses for
// a count above 1 on an action that is no template, or a template asking for fewer than 2, which no decision could
// spend.
func approvalActionUses(action *SidecarAction, stored *StoredCanonicalAction) (uint32, error) {
	uses := max(1, action.Uses)
	if (1 < uses) != stored.Action.GetScope() {
		return 0, fmt.Errorf("%w: uses %d, scope %t", ErrApprovalUses, uses, stored.Action.GetScope())
	}
	return uses, nil
}

// A new ApprovalRequest for action, as stored: §16.8's fields at the filing version, the approvers P names, not_after reading
// 3's, the action's daemon-built detail as socket_name, local_port, weight and alpn (QD-740, QD-772), which the parse
// holds to the action's kind, a listen's name to its action's grant_dst as far as no key is needed, and uses, the
// count approvalActionUses answered for it (QD-1010), which the parse holds to the action's scope.
func (self *ApprovalRouter) newRequest(action *SidecarAction, stored *StoredCanonicalAction, tainted bool, uses uint32, version uint32) (*StoredApprovalRequest, error) {
	states, err := self.args.states()
	if err != nil {
		return nil, err
	}
	now := self.args.Clock.Now()
	approvers, err := states.Approvers(stored, self.args.SidecarId, now)
	if err != nil {
		return nil, err
	}
	notAfterMillis := now.Add(self.args.Settings.ApprovalRequestTimeout).UnixMilli()
	if action.Kind == SidecarActionDeliveryReview {
		review, err := parseDeliveryReviewAction(stored.Action.GetDeviceAction())
		if err != nil || action.RunId == nil || *action.RunId != review.RunId || review.CreatedMillis > now.UnixMilli() {
			return nil, ErrCanonicalActionInvalid
		}
		notAfterMillis = review.ExpiresMillis
	}
	if expiresMillis := stored.Action.GetExpiresMillis(); 0 < expiresMillis && expiresMillis < notAfterMillis {
		notAfterMillis = expiresMillis
	}
	if notAfterMillis <= now.UnixMilli() {
		return nil, errors.New("the action's own expiry has passed, so no decision could activate it")
	}
	approvalId := NewId()
	actionId := stored.ActionId(approvalId)
	payloadSha256 := stored.PayloadSha256()
	request := &protocol.ApprovalRequest{
		ApprovalId:         approvalId.Bytes(),
		ActionId:           actionId[:],
		CanonicalAction:    stored.Bytes,
		PayloadSha256:      payloadSha256[:],
		Summary:            action.Summary,
		Risk:               uint32(action.Risk),
		RequesterSidecarId: self.args.SidecarId.Bytes(),
		Tainted:            tainted,
		NotAfterMillis:     notAfterMillis,
		Version:            version,
		Uses:               uses,
	}
	if version == approvalRequestVersion4 {
		request.Earlier = action.earlier.proto(self.args.SidecarId)
	}
	if action.RunId != nil {
		request.RunId = action.RunId.Bytes()
	}
	if action.AgentId != nil {
		request.AgentId = action.AgentId.Bytes()
	}
	if detail := action.Detail; detail != nil {
		request.SocketName = detail.SocketName
		request.LocalPort = detail.LocalPort
		request.Weight = detail.Weight
		request.Alpn = slices.Clone(detail.Alpn)
	}
	for _, approver := range approvers {
		request.Approvers = append(request.Approvers, approver.Bytes())
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil {
		return nil, err
	}
	return ParseStoredApprovalRequest(encoded)
}

// Files request in the approval family's log and notes that it took it. A refusal leaves it pending, filed again at
// the next retry: in a network with no team record, a request whose approver is not the author stays pending, failing
// closed (RECORD-M3-07).
func (self *ApprovalRouter) fileToLog(request *StoredApprovalRequest) {
	approvalId := request.ApprovalId()
	ref, err := self.args.Approvals.FileRequest(request)
	if err != nil {
		self.log.Warningf("[approval]approval %s waits for a log that takes it: %s", approvalId, err)
		return
	}
	filed := &ApprovalFiledRow{Spooled: ref.Spooled, Millis: self.args.Clock.Now().UnixMilli()}
	if !ref.Spooled {
		filed.LogId = ref.LogId
		filed.EntryId = ref.EntryId
	}
	if err := self.args.Ledger.Append(approvalId, filed); err != nil {
		// the log has it: a retry files it once more, which its approver reads as one request
		self.log.Warningf("[approval]approval %s was filed and its row was not kept: %s", approvalId, err)
		return
	}
	self.inbox.markFiled(approvalId)
}

// §16.8's approval_use for one use whose Outcome is in the ledger, in the requester's route, then the update
// callbacks. Its action_id links it to the decision entry, whose header names the channel the use spent (R-MCP-7).
func (self *ApprovalRouter) FileUse(approvalId Id, reserve *ApprovalReserve, outcome *ApprovalOutcome, runId *Id) error {
	defer self.inbox.notify(approvalId)
	use := &protocol.ApprovalUseBody{
		ApprovalId:     approvalId.Bytes(),
		UseIndex:       reserve.UseIndex,
		PayloadSha256:  bytes.Clone(reserve.PayloadSha256),
		EffectKey:      bytes.Clone(reserve.EffectKey),
		State:          approvalUseState(outcome.State),
		EffectRef:      bytes.Clone(outcome.EffectRef),
		ReservedMillis: reserve.ReservedMillis,
		OutcomeMillis:  outcome.Millis,
	}
	_, err := self.args.Approvals.FileUse(use, runId, reserve.ActionId)
	return err
}

// ApprovalUseBody.state's number for an Outcome's state: 1 done, 2 not_done, 3 uncertain.
func approvalUseState(state ApprovalOutcomeState) uint32 {
	switch state {
	case ApprovalOutcomeDone:
		return 1
	case ApprovalOutcomeNotDone:
		return 2
	}
	return 3
}
