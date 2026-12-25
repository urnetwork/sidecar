//go:build !ios_extension

// §16.8's return of a requested grant to a requester that reads no vault (R-ACL-5, R-MCP-9, D-ACL-7, D-MCP-12): "admin
// approvals, and all for deposit-only requesters, activate requested grants once, as §8.8 GrantActivate deltas, which
// every admitted sidecar reads". A cloud VM is tagged and ephemeral (§16.9): it deposits its request into its sponsor's
// vault and never reads the decision filed beside it there.
//
//	activate  ApprovalApprover.activateGrant: after an approver's device files its approval of a deposit-only
//	          requester's grant, it files the GrantActivate itself, under the grant_id the approval fixes, embedding the
//	          approvals its log holds on the request. No verifier asks who signs a GrantActivate but for a Harness grant
//	          (AclState.CheckGrantActivate): its authority is the approvals it embeds, so the approver's device gives
//	          nothing the requester could not have filed. Under a rule asking k approvers the last one's device files it.
//	          So it is for an admin's approval of a member's device's grant, filed in the team record, which that device
//	          does not read
//	again     grantActivationWatch: two approvers who answer at once each see their own approval alone, and a device can
//	          stop between its filing and its activation. Any device that signed one of a whole set's approvals so files
//	          the activation once the log has shown the set for a poll interval and still holds no such grant. While it
//	          holds none, as after a refusal by a state that moves on, the device files it again after
//	          ApprovalActivateRetryWait, doubled each time up to ApprovalActivateRetryLimit, until the request expires;
//	          and it looks again after as long where it may sign nothing yet, as while it is suspended, its log is held or
//	          its store locked
//	take      ApprovalInbox.pollActivation: the requester's poll, answered undeliverable by the record, reads those
//	          approvals back out of the activation its verified log holds, and each is kept by the inbox's own intake,
//	          verified as one from the vault is. The approval then spends as any other: the grant component finds its
//	          grant_id in the log and files nothing (aclGrantEffect.Run)
//
// A denial, a cancel and a decision on an action that carries no grant activate nothing: the approver's device seals them
// to such a requester (record_approval_deliver.go). Nothing here creates, derives or unwraps a key. Safe for
// concurrent use.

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

// The approver's device filed its approval, and the network refused the activation of the grant it gives.
var ErrApprovalNotActivated = errors.New("the approval is filed and its grant was not activated")

// Whether requester reads no vault its approver files a decision in: a tagged sidecar, or an ephemeral one its member
// has not consented to (§16.8).
func approvalDepositOnly(authority SidecarAuthority, requesterId Id, requester *AclSidecar) bool {
	if requester == nil {
		return false
	}
	return 0 < len(requester.TagIds) || (requester.Ephemeral && !authority.Consented(requesterId, requester.MemberId))
}

// The grant that request, in logId, asks for and its approvers' devices activate: its requester finds no decision filed
// there, since it reads no vault or the log is the team record and it reads that no more than any member's device does.
// Nil for a requester that reads logId and spends its approvals itself, an action that asks no grant, and a grant only
// its requester may activate.
func (self *ApprovalApprover) activatedAsk(authority SidecarAuthority, logId Id, request *StoredApprovalRequest) *AclGrantAsk {
	requesterId := recordIdOf(request.Request.GetRequesterSidecarId())
	log, ok := self.log.(approverApprovals)
	if !approvalDepositOnly(authority, requesterId, authority.Admission(requesterId)) && (!ok || log.reads(logId, requesterId)) {
		return nil
	}
	if request.Action.Action.GetScope() {
		return nil
	}
	ask, err := ParseAclGrantAction(request.Action.Action)
	if err != nil || ask.Subject != requesterId || ask.harnessRequest() {
		return nil
	}
	return ask
}

// Activates the grant that request, in logId, asks for with the approvals its log holds, each its Signed as stored,
// where its requester does not read them (activatedAsk). Nil for every other request, and while the rule that governs
// it still asks for another approver, whose device activates it then. An activation whose post did not land is kept and
// posted again with the same bytes, so it is no error here; one the network refused is ErrApprovalNotActivated.
func (self *ApprovalApprover) activateGrant(ctx context.Context, authority SidecarAuthority, logId Id, request *StoredApprovalRequest, approvals [][]byte) error {
	if self.activatedAsk(authority, logId, request) == nil {
		return nil
	}
	if state := self.countingState(); state != nil {
		if tally := approvalTallyOf(state, request, approvals, self.sidecar.clock.Now()); tally != nil && tally.whole() {
			approvals = tally.counted
		} else if tally != nil && tally.asksMany() {
			return nil
		}
		// else the network says why one approval does not give the grant, to the person who gave it
	}
	grantId := AclGrantId(request.ApprovalId(), request.Action.PayloadSha256())
	activate := &protocol.GrantActivate{GrantId: grantId[:], CanonicalAction: bytes.Clone(request.Action.Bytes)}
	for _, approval := range approvals {
		decision := &bridge.Signed{}
		if err := proto.Unmarshal(approval, decision); err != nil {
			return err
		}
		activate.Decisions = append(activate.Decisions, decision)
	}
	act, err := self.sidecar.newAct(SidecarActUnconfirmed)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrApprovalNotActivated, err)
	}
	if err := act.Add(bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate); err != nil {
		return fmt.Errorf("%w: %w", ErrApprovalNotActivated, err)
	}
	if _, err := act.Run(ctx, nil); err != nil && !errors.Is(err, ErrSidecarActPending) {
		return fmt.Errorf("%w: %w", ErrApprovalNotActivated, err)
	}
	return nil
}

// Files again what an approver's device left (the file header's again row). One per record; safe for concurrent use.
type grantActivationWatch struct {
	sidecar  *Sidecar
	reader   *RecordReader
	approver func() (*ApprovalApprover, error)
	retry    sidecarRetryLoop

	stateLock sync.Mutex
	// how far each log was read
	logIdRead map[Id]int
	// the approvals that ask a grant, and those that this device signed one of
	asksGrant map[Id]bool
	signed    map[Id]bool
	// the rounds an activation has waited, and how this device last filed it
	waited map[Id]int
	filed  map[Id]*grantActivationFiling
	// the wait before the next look of a device that could not file (wakeKept), zero once it can
	keptWait time.Duration
	// ends the wait for the next time one is filed again, nil while none waits
	stopWake func() bool
}

// One activation as this device last filed it, or left it to its pending statement.
type grantActivationFiling struct {
	// how many approvals it held: one more has it filed at once
	approvalCount int
	// when it is filed again where the log holds no such grant by then, and how long after this filing that is
	againAt time.Time
	wait    time.Duration
}

// A watch over what reader reads, which files through approver.
func newGrantActivationWatch(sidecar *Sidecar, reader *RecordReader, approver func() (*ApprovalApprover, error)) *grantActivationWatch {
	return &grantActivationWatch{
		sidecar: sidecar, reader: reader, approver: approver, logIdRead: map[Id]int{}, asksGrant: map[Id]bool{}, signed: map[Id]bool{},
		waited: map[Id]int{}, filed: map[Id]*grantActivationFiling{},
	}
}

// Watches this record's logs for the activations sidecar's approvals leave, from now for the record's life; a second
// call changes nothing.
func (self *SidecarRecord) watchGrantActivations(sidecar *Sidecar) {
	watch := func() *grantActivationWatch {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.activating != nil {
			return nil
		}
		watch := newGrantActivationWatch(sidecar, self.reader, sidecar.ApprovalApprover)
		self.activating = watch
		return watch
	}()
	if watch != nil {
		self.reader.addSyncHook(func(ctx context.Context, logId Id) { watch.read(logId) })
	}
}

// Reads what a sync brought of one log, and has the rounds run where that may leave an activation (gained).
func (self *grantActivationWatch) read(logId Id) {
	identity := self.sidecar.currentIdentity()
	if identity != nil && self.gained(logId, identity.SidecarId) {
		self.start()
	}
}

// Has the rounds run, the first a poll interval from now.
func (self *grantActivationWatch) start() {
	self.retry.start(self.sidecar, self.sidecar.settings.Mcp.ApprovalPollInterval, self.round)
}

// Has the rounds run again once the clock reaches at, in place of the time set before; a zero at sets none.
func (self *grantActivationWatch) wakeAt(at time.Time) {
	var stopWake func() bool
	if !at.IsZero() {
		stopWake = ClockAfterFuncAt(self.sidecar.clock, at, self.start)
	}
	stopBefore := func() func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		stopBefore := self.stopWake
		self.stopWake = stopWake
		return stopBefore
	}()
	if stopBefore != nil {
		stopBefore()
	}
}

// Has the rounds run again where owed says that this device may owe an activation it cannot file now, after a wait twice
// as long as the one before; with none owed, no more.
func (self *grantActivationWatch) wakeKept(owed bool) {
	settings := self.sidecar.settings.Mcp
	at := func() time.Time {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !owed {
			self.keptWait = 0
			return time.Time{}
		}
		self.keptWait = max(settings.ApprovalActivateRetryWait, min(2*self.keptWait, settings.ApprovalActivateRetryLimit))
		return self.sidecar.clock.Now().Add(self.keptWait)
	}()
	self.wakeAt(at)
}

// Whether the entries read of a log since the last call hold an approval, or the request, of a grant that sidecarId's
// device approved: its own approval, or one beside it.
func (self *grantActivationWatch) gained(logId Id, sidecarId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entries, read := self.reader.EntriesOfKinds(logId, self.logIdRead[logId], RecordKindApproval, RecordKindApprovalDecision)
	self.logIdRead[logId] = read
	touched := map[Id]bool{}
	for _, entry := range entries {
		if entry.Body == nil {
			continue
		}
		if entry.Kind() == RecordKindApproval {
			if request, err := ParseStoredApprovalRequest(entry.Body); err == nil && len(request.Action.Action.GetRuleId()) != 0 {
				self.asksGrant[request.ApprovalId()] = true
				touched[request.ApprovalId()] = true
			}
			continue
		}
		decision, err := ParseStoredApprovalDecision(entry.Body)
		if err != nil {
			continue
		}
		approvalId := recordIdOf(decision.Decision.GetApprovalId())
		touched[approvalId] = true
		if bytes.Equal(decision.Signed.GetSignerId(), sidecarId.Bytes()) {
			self.signed[approvalId] = true
		}
	}
	for approvalId := range touched {
		if self.asksGrant[approvalId] && self.signed[approvalId] {
			return true
		}
	}
	return false
}

// One round: files each activation that is still owed, the approvers' devices taking turns, a round each, so that the
// network is not asked twice. Whether one is left for another round. The rounds run again by themselves when one filed
// is to be filed again (wakeAt).
func (self *grantActivationWatch) round(ctx context.Context) (bool, error) {
	approver, err := self.approver()
	if err != nil {
		// no record to read, as while the store is locked, says nothing of what is owed
		self.wakeKept(!errors.Is(err, ErrSidecarNoIdentity))
		return false, nil
	}
	authority, identity, _, err := approver.standing()
	if errors.Is(err, ErrSidecarActNoAuthority) {
		// a start that has not verified the authorization log yet
		return true, nil
	}
	if authority == nil {
		// a held log names no identity either (standing)
		identity = self.sidecar.currentIdentity()
	}
	log, ok := approver.log.(approverApprovals)
	if identity == nil || !ok {
		return false, nil
	}
	approved, approvedErr := log.approved()
	if err != nil || approvedErr != nil {
		// a suspension or a consent that is missing now may end, as a hold does with an update or the network's next
		// base, and a log that does not read now may later, while the requester still waits
		self.wakeKept(approvedErr != nil || slices.ContainsFunc(approved, func(waiting *RecordPendingApproval) bool {
			return waiting.Request != nil && (authority == nil || approver.activatedAsk(authority, waiting.LogId, waiting.Request) != nil) &&
				slices.ContainsFunc(waiting.Approvals, func(storedSigned []byte) bool { return approvalSignedBy(storedSigned, identity.SidecarId) })
		}))
		return false, nil
	}
	self.wakeKept(false)
	state := approver.countingState()
	left := false
	wakeAt := time.Time{}
	for _, waiting := range approved {
		if waiting.Request == nil || approver.activatedAsk(authority, waiting.LogId, waiting.Request) == nil {
			continue
		}
		if state == nil {
			// nothing says yet whether the grant stands
			left = true
			continue
		}
		approvalId := waiting.Request.ApprovalId()
		tally := approvalTallyOf(state, waiting.Request, waiting.Approvals, self.sidecar.clock.Now())
		if tally == nil || !tally.whole() || !slices.Contains(tally.signerIds, identity.SidecarId) {
			continue
		}
		grantId := AclGrantId(approvalId, waiting.Request.Action.PayloadSha256())
		if grants, ok := state.(approvalGrants); ok && grants.holdsGrant(grantId[:]) {
			continue
		}
		pending, err := self.sidecar.activationPending(grantId[:])
		if err != nil {
			// what this device signed already does not read now, and may at the next look
			if againAt := self.sidecar.clock.Now().Add(self.sidecar.settings.Mcp.ApprovalActivateRetryWait); wakeAt.IsZero() || againAt.Before(wakeAt) {
				wakeAt = againAt
			}
			continue
		}
		turn := 0
		for _, signerId := range tally.signerIds {
			if signerId.Cmp(identity.SidecarId) < 0 {
				turn += 1
			}
		}
		due, againAt := self.due(approvalId, len(tally.counted), turn)
		if againAt.IsZero() {
			left = true
			continue
		}
		if wakeAt.IsZero() || againAt.Before(wakeAt) {
			wakeAt = againAt
		}
		if !due || pending {
			// one signed already goes again by itself, and is looked after here in case the network refuses it then
			continue
		}
		if err := approver.activateGrant(ctx, authority, waiting.LogId, waiting.Request, tally.counted); err != nil {
			self.sidecar.log.Warningf("[approval]the grant of approval %s: %s", approvalId, err)
		}
	}
	self.wakeAt(wakeAt)
	return left, nil
}

// Whether this device files an activation of approvalCount approvals now, which it notes, and when it files it again: at
// first, with one approval more, and once the wait since the last filing is over. A zero time while the devices of the
// turn approvers before this one have their rounds.
func (self *grantActivationWatch) due(approvalId Id, approvalCount int, turn int) (bool, time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.sidecar.clock.Now()
	settings := self.sidecar.settings.Mcp
	wait := settings.ApprovalActivateRetryWait
	if filing := self.filed[approvalId]; filing != nil && filing.approvalCount == approvalCount {
		if now.Before(filing.againAt) {
			return false, filing.againAt
		}
		wait = min(2*filing.wait, settings.ApprovalActivateRetryLimit)
	}
	if self.waited[approvalId] < turn {
		self.waited[approvalId] += 1
		return false, time.Time{}
	}
	self.filed[approvalId] = &grantActivationFiling{approvalCount: approvalCount, againAt: now.Add(wait), wait: wait}
	return true, now.Add(wait)
}

// What a SpendState may also answer: whether the authorization log holds a grant.
type approvalGrants interface {
	holdsGrant(grantId []byte) bool
}

var _ approvalGrants = (*ConfigSpendState)(nil)

// Whether P holds a grant_id: an active rule, or a spent id, as AclEngine.holdsGrant reads its installed state.
func (self *ConfigSpendState) holdsGrant(grantId []byte) bool {
	return self.acl.spentGrant(grantId) != nil || self.acl.grantRule(grantId) != nil
}

// Whether a GrantActivate of grantId is signed here and has not landed yet.
func (self *Sidecar) activationPending(grantId []byte) (bool, error) {
	pendings, err := self.pendingStatements()
	if err != nil {
		return false, err
	}
	for _, pending := range pendings {
		signed := &bridge.Signed{}
		if proto.Unmarshal(pending.signed, signed) != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_GRANT_ACTIVATE {
			continue
		}
		activate := &protocol.GrantActivate{}
		if proto.Unmarshal(signed.GetBody(), activate) == nil && bytes.Equal(activate.GetGrantId(), grantId) {
			return true, nil
		}
	}
	return false, nil
}

// The approvals a requester that reads no vault takes from its network's log (the file header's take row). Safe for
// concurrent use.
type ApprovalActivations interface {
	// The approvals the GrantActivate of approvalId's grant on action embeds, each Signed as the log carries it; none
	// while this device's installed state does not hold that grant.
	ActivationApprovals(ctx context.Context, approvalId Id, action *StoredCanonicalAction) [][]byte
}

// What an ApprovalActivations may also do: say when to look for an activation again.
type approvalActivationWake interface {
	// Closes as the network's log next moves this device's installed state, nil where nothing will say.
	nextActivation() <-chan struct{}
}

// The activations of one network as its device reads them: a grant counts once the engine that enforces it holds it, and
// its approvals come from the log client beside it.
type AclGrantActivations struct {
	engine *AclEngine
	client *ConfigClient
}

var _ ApprovalActivations = (*AclGrantActivations)(nil)

// The activations client's log holds, as engine enforces them.
func NewAclGrantActivations(engine *AclEngine, client *ConfigClient) *AclGrantActivations {
	return &AclGrantActivations{engine: engine, client: client}
}

// See approvalActivationWake.
func (self *AclGrantActivations) nextActivation() <-chan struct{} {
	if self == nil || self.engine == nil {
		return nil
	}
	_, installed := self.engine.installWake.Get()
	return installed
}

// See ApprovalActivations.
func (self *AclGrantActivations) ActivationApprovals(ctx context.Context, approvalId Id, action *StoredCanonicalAction) [][]byte {
	if self == nil || self.engine == nil || self.client == nil || action == nil {
		return nil
	}
	grantId := AclGrantId(approvalId, action.PayloadSha256())
	if !self.engine.holdsGrant(grantId[:]) {
		return nil
	}
	return self.client.grantApprovals(ctx, grantId[:])
}

// The approvals the GrantActivate of grantId embeds: from the entries this client keeps, else from the records its
// base's head folded, nil where neither holds it or the head does not read. It waits for no follow, which may have the
// log for up to FollowTimeout while the requester's run waits: nil at worst until the page under way is kept.
func (self *ConfigClient) grantApprovals(ctx context.Context, grantId []byte) [][]byte {
	log := self.configLog.Load()
	if log == nil {
		return nil
	}
	approvals, state := log.grantApprovals(grantId), self.KeptState()
	if approvals != nil || state == nil || state.Base() == nil || self.args.Heads == nil {
		return approvals
	}
	head, err := self.args.Heads.ReadConfigHead(ctx, state.Base().GetConfigVersion(), state.Base().GetConfigHeadSha256())
	if err != nil {
		return nil
	}
	return configHeadGrantApprovals(head, grantId)
}

// The approvals of grantId's activation among the entries the log keeps, nil where it keeps none.
func (self *ConfigLog) grantApprovals(grantId []byte) [][]byte {
	for _, kept := range self.keptEntries() {
		if kept.statement == nil || kept.statement.signedType != bridge.SignedType_SIGNED_GRANT_ACTIVATE || !kept.verdict.Accepted() {
			continue
		}
		if approvals := aclGrantApprovals(kept.statement.bodyBytes, grantId); approvals != nil {
			return approvals
		}
	}
	return nil
}

// The approvals of grantId's activation among the records a head folded, nil where it folded none or a fold does not
// read.
func configHeadGrantApprovals(head *ConfigHead, grantId []byte) [][]byte {
	var approvals [][]byte
	_ = head.eachRecord(func(record *protocol.ConfigRecord) bool {
		if record.GetKind() != bridge.AuthEntryKindStatement {
			return true
		}
		signed := &bridge.Signed{}
		if proto.Unmarshal(record.GetBody(), signed) == nil && signed.GetType() == uint32(bridge.SignedType_SIGNED_GRANT_ACTIVATE) {
			approvals = aclGrantApprovals(signed.GetBody(), grantId)
		}
		return approvals == nil
	})
	return approvals
}

// The approvals a GrantActivate's body embeds where it activates grantId, each Signed encoded; nil for another grant's
// and for a body that does not parse.
func aclGrantApprovals(body []byte, grantId []byte) [][]byte {
	activate := &protocol.GrantActivate{}
	if proto.Unmarshal(body, activate) != nil || !bytes.Equal(activate.GetGrantId(), grantId) {
		return nil
	}
	approvals := [][]byte{}
	for _, decision := range activate.GetDecisions() {
		storedSigned, err := proto.Marshal(decision)
		if err != nil {
			return nil
		}
		approvals = append(approvals, storedSigned)
	}
	return approvals
}

// Whether the installed state holds a grant_id: an active rule, or a spent id, which every activation and revocation
// leaves (plan-ACL-folded-grant-state #3).
func (self *AclEngine) holdsGrant(grantId []byte) bool {
	state := self.State()
	if state == nil {
		return false
	}
	return state.spentGrant(grantId) != nil || state.grantRule(grantId) != nil
}

// Keeps the approvals of a grant the network's log activated for a request whose decision the record does not deliver
// here (the file header's take row). Nothing where no activation is known.
func (self *ApprovalInbox) pollActivation(ctx context.Context, approvalId Id) error {
	if self.args.Activations == nil {
		return nil
	}
	state, err := self.args.Ledger.State(approvalId)
	if err != nil || state.Request == nil {
		return err
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil {
		return err
	}
	for _, storedSigned := range self.args.Activations.ActivationApprovals(ctx, approvalId, request.Action) {
		if err := self.receivePolled(ctx, approvalId, storedSigned); err != nil {
			return err
		}
	}
	return nil
}
