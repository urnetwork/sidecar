//go:build !ios_extension && !sidecar_http

// Continue a lost machine's open native runs, once per successful card
// takeover. Run ownership, card identity and context are independent
// proofs. The successor only creates an idle conversation.
package sidecar

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"sync"
)

// One active measured service, enrollment, store and verified generation.
type sessionEnclaveSuccessor struct {
	owner     *Sidecar
	role      harnessCrossingRole
	vault     *sessionClaimVault
	continues *SessionContinue
	agents    *AgentsClient
	pair      sessionEnclaveAdmissionPair
}

// Private startup capability. No remote command can construct one.
type sessionEnclaveTransfer struct {
	host         *sessionEnclaveSuccessor
	held         *sessionEnclaveRun
	card         enclaveCardTransfer
	claimVersion uint64
	heldVersion  uint64
	lease        *harnessSessionLease
	tip          Id
	model        string
}

// One incarnation's takeover of its enclave's cards. The join tries it again while a key is missing, and a card an
// earlier try took names this sidecar and gives no second receipt, so the receipts stay here until every card is taken.
type enclaveCardTakeover struct {
	stateLock sync.Mutex
	transfers map[AgentName]enclaveCardTransfer
}

// One try, answering the receipts of every try so far once no card is left. The caller owns what it answers.
func (self *enclaveCardTakeover) take(ctx context.Context, agents *AgentsClient) (map[AgentName]enclaveCardTransfer, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.transfers == nil {
		self.transfers = map[AgentName]enclaveCardTransfer{}
	}
	if _, err := agents.takeOverEnclaveCards(ctx, self.transfers); err != nil {
		return nil, err
	}
	transfers := self.transfers
	self.transfers = nil
	return transfers, nil
}

// A program name is presentation only. Keep its id and the prior launch
// ceiling, and propagate no prior attempt, approval, or scheduled work.
func (self *sessionEnclaveRun) spec() *HarnessAgentSpec {
	return &HarnessAgentSpec{
		Name: string(self.Name), Model: self.Model, Profile: HarnessProfileEnclave,
		Parent: harnessProgramCopy(self.ParentAgent), Program: harnessProgramCopy(self.Program),
		Tools: slices.Clone(self.Tools), Budget: self.Budget, MaxTurnCount: self.MaxTurnCount,
		Deadline: self.Deadline, PlanFirst: self.PlanFirst, SingleAttempt: self.SingleAttempt, Hedge: HarnessHedgeOff,
	}
}

// Retired and recycled names, changed grouping and unrelated holders
// cannot inherit a run. A standing claim is necessary even when idle.
func (self *sessionEnclaveRun) matches(pair sessionEnclaveAdmissionPair, card enclaveCardTransfer, claim *sessionClaim) bool {
	old, next := card.previous, card.current
	if claim == nil || claim.Released || self.Restricted || self.Claim != sessionEnclaveClaim(*claim) ||
		claim.Holder != self.Holder || claim.RunId != self.Run || self.Member != pair.Member ||
		self.Enclave != pair.Previous.EnclaveId || self.Incarnation != pair.Previous.Incarnation ||
		self.Holder != pair.Previous.SidecarId || old.SidecarId != self.Holder || old.AgentId != self.Card ||
		old.IsRetired() || old.Person() || old.Name != self.Name || old.Parent != self.Parent ||
		!old.Started.Equal(self.Started) || card.version == 0 || next.SidecarId != pair.Current.SidecarId ||
		next.AgentId == (Id{}) || next.AgentId == old.AgentId || self.Program == nil && old.Program != (Id{}) ||
		self.Program != nil && (*self.Program == (Id{}) || old.Program != *self.Program) {
		return false
	}
	next.SidecarId, next.AgentId = old.SidecarId, old.AgentId
	return old == next
}

// Read the exact pair of sealed paths before waiting. A release, a
// replacement or interruption of the observation leaves no usable proof.
func (self *sessionEnclaveSuccessor) candidate(ctx context.Context, id Id, transfers map[AgentName]enclaveCardTransfer) *sessionEnclaveTransfer {
	claims := self.continues.harness.sessionClaims
	held, heldVersion, err := self.vault.enclaveRun(ctx, id, claims.settings.SessionEnclaveRunByteCount)
	if err != nil || held == nil {
		return nil
	}
	card, ok := transfers[held.Name]
	if !ok {
		return nil
	}
	claim, version, err := self.vault.read(ctx, id, claims.settings)
	if err != nil || !held.matches(self.pair, card, claim) {
		return nil
	}
	_, observed, err := claims.observe(ctx, self.vault, id)
	if err != nil || observed != version {
		return nil
	}
	return &sessionEnclaveTransfer{host: self, held: held, card: card, claimVersion: version,
		heldVersion: heldVersion}
}

// Waits until none of these sessions' claims, each at the version given, can still be its holder's, or until ctx ends.
// One wait is a term, and another follows only where the store was read-only during it, or may have been. A claim that
// moved on, or that can't be read, is waited for no more, and is its taker's to judge.
func (self *harnessSessionClaims) awaitLapse(ctx context.Context, vault *sessionClaimVault, runIdVersions map[Id]uint64) error {
	held := maps.Clone(runIdVersions)
	for 0 < len(held) {
		runIds := slices.Collect(maps.Keys(held))
		if err := self.startWaits(ctx, vault, runIds...); err != nil && ctx.Err() == nil {
			vault.repo.Client().log.Warningf("[harness]the store did not take a write before a wait for a session's claim: %v", err)
		}
		select {
		case <-self.clock.After(self.waitsLeft(runIds...)):
		case <-ctx.Done():
			return ctx.Err()
		}
		for _, runId := range runIds {
			if holder, version, err := self.observe(ctx, vault, runId); err != nil || holder == (Id{}) || version != held[runId] {
				delete(held, runId)
			}
		}
	}
	return ctx.Err()
}

// Wait for the longest candidate term, outside daemon readiness, and on
// only where the store was read-only meanwhile.
// Each contender must still pass the ordinary elapsed-time observation
// and the exact predecessor version CAS. No failed effect is retried.
func (self *Harness) reopenEnclaveRuns(ctx context.Context, role harnessCrossingRole, agents *AgentsClient, transfers map[AgentName]enclaveCardTransfer) {
	if self.sessionClaims == nil || self.profile() != HarnessProfileEnclave || ctx.Err() != nil {
		return
	}
	view, err := role.crossingView(ctx)
	if err != nil || !view.valid() {
		return
	}
	continues, err := view.owner.SessionContinue()
	if err != nil || continues == nil || continues.harness != self {
		return
	}
	vault, err := self.sessionClaims.openCurrent()
	if err != nil || !vault.current(true) || vault.attached != nil {
		return
	}
	host := &sessionEnclaveSuccessor{owner: view.owner, role: role, vault: vault, continues: continues, agents: agents}
	host.pair, err = host.admission(ctx)
	if err != nil {
		return
	}
	list, err := vault.repo.List(ctx, &EvsReadArgs{Path: sessionEnclaveDirectory, Fresh: true, NoWait: true})
	if err != nil || list == nil || list.Offline != nil || !vault.current(true) {
		return
	}
	var pending []*sessionEnclaveTransfer
	claimed := map[Id]uint64{}
	for _, child := range list.Entries {
		if child == nil || child.Held || ctx.Err() != nil {
			continue
		}
		id, err := ParseId(string(child.Name))
		if err != nil || id.String() != string(child.Name) {
			continue
		}
		if transfer := host.candidate(ctx, id, transfers); transfer != nil {
			if len(pending) >= self.settings.SessionClaimObservationCount {
				return
			}
			pending = append(pending, transfer)
			claimed[id] = transfer.claimVersion
		}
	}
	if len(pending) == 0 {
		return
	}
	if err := self.sessionClaims.awaitLapse(ctx, vault, claimed); err != nil {
		return
	}
	for _, transfer := range pending {
		if ctx.Err() != nil {
			return
		}
		if _, err := transfer.reopen(ctx); err != nil && ctx.Err() == nil {
			self.log.Warningf("[harness]an enclave run could not be continued after loss")
		}
	}
}

// Verify the exact activated card and generation, including the current
// device's write, rather than claiming the same name a second time.
func (self *sessionEnclaveTransfer) current(ctx context.Context) bool {
	host := self.host
	pair, err := host.admission(ctx)
	if err != nil || pair != host.pair {
		return false
	}
	held, version, err := host.vault.enclaveRun(ctx, self.held.Run, host.continues.harness.settings.SessionEnclaveRunByteCount)
	if err != nil || held == nil || version != self.heldVersion || held.Claim != self.held.Claim {
		return false
	}
	card := self.card.current
	view, err := sessionStandingCard(ctx, host.agents, card.Name, card.SidecarId, card.AgentId)
	return err == nil && view.Version == self.card.version && *view.Card == card && host.vault.current(true) &&
		(self.lease == nil || self.lease.verify(ctx))
}

// No fallback registration or alias is permissible. The predecessor's
// runtime agent keeps its id, the new device bills the card it took over.
func (self *sessionEnclaveTransfer) register(ctx context.Context, harness *Harness, registration *HarnessAgentRegistration) (string, error) {
	skill, ok := harness.skill.(*AgentsHarnessSkill)
	card := self.card.current
	if !ok || skill == nil || self.host.continues.harness != harness || self.lease == nil ||
		registration.AgentId != self.held.Agent || registration.RunId == self.held.Run ||
		registration.Name != string(card.Name) || registration.Model != self.model ||
		registration.Profile != HarnessProfileEnclave || !self.history(ctx, nil) || !self.current(ctx) {
		return "", ErrSessionContinueRefused
	}
	got := &AgentRegistration{Name: card.Name, AgentId: card.AgentId, Card: &card, CardVersion: self.card.version}
	return skill.rememberCard(registration, got, card.Model), nil
}

// Check all direct nodes against one snapshot of the verified record
// headers. A repeated or missing identity cannot name a unique agent.
func (self *RecordReader) sessionEnclaveAgent(held *sessionEnclaveRun, nodes []*SessionReadNode) bool {
	pending := make(map[Id]bool, len(nodes))
	for _, node := range nodes {
		if node == nil || node.Body == nil || node.State != RecordEntryLive || node.Invalid != nil ||
			node.WriterSidecarId != held.Holder || node.Source != RecordSourceObserved ||
			node.EntryId == (Id{}) || pending[node.EntryId] {
			return false
		}
		pending[node.EntryId] = true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[held.Vault]
	if log == nil || len(pending) == 0 {
		return false
	}
	count := 0
	for _, entry := range log.ordered {
		fresh, wanted := pending[entry.EntryId]
		if !wanted {
			continue
		}
		if !fresh || entry.State != RecordEntryLive || !sessionEntryOfRun(entry, held.Run) ||
			entry.Kind() != RecordKindSessionEntry || !bytes.Equal(entry.Header.Header.GetAgentId(), held.Agent.Bytes()) {
			return false
		}
		pending[entry.EntryId] = false
		count++
	}
	return count == len(nodes)
}

// Check every direct session writer, the full path and the native tip.
// Preserve even marks on ancestors outside the rendered context.
func (self *sessionEnclaveTransfer) history(ctx context.Context, work *sessionContinueWork) bool {
	held := self.held
	reader := self.host.continues.reader
	view, err := reader.Open(ctx, held.Vault, held.Run)
	if err != nil || view == nil || view.unheld || len(view.Nodes) == 0 {
		return false
	}
	tip, err := sessionContinueTip(view)
	if err != nil || tip.EntryId != self.tip {
		return false
	}
	if !reader.record.reader.sessionEnclaveAgent(held, view.Nodes) {
		return false
	}
	if work == nil {
		return true
	}
	plan := work.plan
	if plan.RunId != held.Run || plan.AgentId != held.Agent || plan.WriterSidecarId != held.Holder ||
		plan.Model == "" || plan.EntryId != self.tip ||
		plan.Cut || plan.PrunedPartCount != 0 || plan.Live || work.liveErr != nil ||
		(work.program == nil) != (held.Program == nil) || held.Program != nil && *held.Program != *work.program {
		return false
	}
	plan.Tainted = plan.Tainted || held.Tainted
	marks := held.Marks
	for _, node := range work.path {
		if len(node.pruned) != 0 {
			return false
		}
		plan.Tainted = plan.Tainted || node.read.Flagged || node.read.Untrusted || node.untrusted
		marks |= HarnessMark(node.read.Body.GetMarks() | node.itemNode.Body.GetMarks())
	}
	plan.Private = plan.Private || marks&HarnessMarkPrivate != 0
	plan.LimitedUse = plan.LimitedUse || marks&HarnessMarkLimitedUse != 0
	return marks & ^harnessMarkAll == 0
}

// A failure after CAS cannot revive the old claim. No prompt is issued,
// not even one interrupted between its admission and first response.
func (self *sessionEnclaveTransfer) reopen(ctx context.Context) (*SessionContinued, error) {
	host, held := self.host, self.held
	claims := host.continues.harness.sessionClaims
	// The latest recorded model may differ from the one this agent
	// started on. A successor never chooses a replacement model.
	spec := &SessionContinueSpec{RunId: held.Run, Name: string(held.Name)}
	work, err := host.continues.plan(ctx, spec)
	if err != nil {
		return nil, err
	}
	self.tip = work.plan.EntryId
	self.model = work.plan.Model
	if !self.history(ctx, work) || !self.current(ctx) {
		return nil, ErrSessionContinueRefused
	}
	lease, err := claims.acquireVersion(ctx, held.Run, host.vault, self.claimVersion)
	if err != nil {
		return nil, err
	}
	defer lease.release()
	lease.enclaveVersion = self.heldVersion
	self.lease = lease
	work.reopen = self
	return host.continues.start(ctx, spec, work)
}

// Revalidate after any blocking startup work. Local resume and ordinary
// person-confirmed continuations receive no transfer capability.
func (self *Harness) publishClaimedAgent(ctx context.Context, agent *harnessAgent, continuation *HarnessContinuation) error {
	if err := agent.bindEnclaveRun(ctx); err != nil {
		return err
	}
	if continuation != nil && continuation.reopen != nil {
		transfer := continuation.reopen
		if !transfer.history(ctx, nil) || !transfer.current(ctx) {
			return ErrSessionContinueRefused
		}
	}
	return self.publishSessionAgent(agent)
}
