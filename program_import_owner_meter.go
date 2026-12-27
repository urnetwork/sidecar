//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The member's sealed billing identity survives a replacement. The statement
// counts settled work once. A local tally can restrict, never add a charge.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var _ ProgramImportMeter = (*programImportOwner)(nil)

// One verified lineage includes every replaced machine but no other copy.
type programImportInstall struct {
	receipt    *ProgramImportProgress
	enclaveIds map[Id]bool
}

// Require one complete chain. Even a valid competing child could have
// spent on an enclave outside the selected history.
func importLineage(history programHistory, entryId Id) (*ProgramVersion, map[Id]bool, error) {
	lineage := programVersionLineage(history)
	head := lineage[entryId]
	if head == nil || head.version == nil || head.version.Program.Kind != ProgramKindImport {
		return nil, nil, ErrProgramImportChanged
	}
	programId := head.version.Program.Id
	if programId == (Id{}) || history.unavailable[programId] {
		return nil, nil, ErrProgramImportChanged
	}
	enclaveIds := map[Id]bool{}
	for entry := head; ; {
		if entry == nil || entry.version == nil || entry.version.Source != RecordSourceApprover ||
			entry.version.Program.Id != programId || entry.version.Program.Kind != ProgramKindImport {
			return nil, nil, ErrProgramImportChanged
		}
		ref := entry.version.Program.Import
		if !ref.installed() || ref.Removed {
			return nil, nil, ErrProgramImportChanged
		}
		id, err := ParseId(ref.Enclave)
		if err != nil || enclaveIds[id] {
			return nil, nil, ErrProgramImportChanged
		}
		enclaveIds[id] = true
		if entry.replaces == nil {
			if ref.Fields.UpdateOf != "" {
				return nil, nil, ErrProgramImportChanged
			}
			break
		}
		entry = lineage[*entry.replaces]
	}
	count := 0
	for _, e := range history.entries {
		if e == nil || e.version == nil {
			continue
		}
		p := e.version.Program
		if p.Id == programId {
			count++
		} else if p.Kind == ProgramKindImport && p.Import != nil && !p.Import.Removed {
			id, err := ParseId(p.Import.Enclave)
			if err != nil || enclaveIds[id] {
				return nil, nil, ErrProgramImportChanged
			}
		}
	}
	if count != len(enclaveIds) {
		return nil, nil, ErrProgramImportChanged
	}
	return head.version, enclaveIds, nil
}

// Pin the selected approval and receipt to the same verified vault view.
// Resolve by installed entry or by the current enclave and snapshot pair.
func (self *programImportOwner) installation(ctx context.Context, entryId, enclaveId Id, snapshot ProgramSha256) (*programImportInstall, error) {
	if err := self.liveCurrent(ctx); err != nil {
		return nil, err
	}
	view, err := self.definitions(ctx)
	if err != nil || view == nil || view.Cursor.scope != self.scope {
		return nil, ErrProgramImportChanged
	}
	var selected *ProgramVersion
	for _, v := range view.Versions {
		if v == nil || v.Program == nil {
			return nil, ErrProgramImportChanged
		}
		ref := v.Program.Import
		if v.Program.Kind != ProgramKindImport || ref == nil || ref.Removed {
			continue
		}
		if entryId != (Id{}) && v.EntryId != entryId || entryId == (Id{}) && ref.Enclave != enclaveId.String() {
			continue
		}
		if selected != nil || v.EntryId == (Id{}) || entryId == (Id{}) && ref.Snapshot != snapshot.String() {
			return nil, ErrProgramImportChanged
		}
		selected = v
	}
	if selected == nil {
		return nil, ErrProgramImportChanged
	}
	// The record's place alone: view proved the history whole, and a read of the vault cut off since then moves nothing.
	moved := false
	if err := self.store.record.Reader().viewSynced(ctx, self.scope.vaultId, nil, func(log *recordReadLog) {
		moved = log == nil || log.searchRevision != view.Cursor.revision
	}); err != nil {
		return nil, ErrProgramImportChanged
	}
	if moved {
		return nil, importMoved("its record", nil)
	}
	v, ids, err := importLineage(view.history, selected.EntryId)
	if err != nil {
		return nil, err
	}
	receipt, err := self.importReceiptIn(ctx, v, view)
	if err != nil || receipt == nil || receipt.installedEntryId != v.EntryId || receipt.programId != v.Program.Id ||
		receipt.billingAgentId == (Id{}) || receipt.billingAgentId == receipt.programId || !receipt.Reference.installed() ||
		receipt.Reference.Removed || receipt.Seal == (ProgramSha256{}) {
		return nil, ErrProgramImportChanged
	}
	expected, err := v.Program.Import.reviewIdentity()
	actual, readErr := receipt.Reference.reviewIdentity()
	if err != nil || readErr != nil || expected != actual {
		return nil, ErrProgramImportChanged
	}
	return &programImportInstall{receipt: receipt, enclaveIds: ids}, self.liveCurrent(ctx)
}

// The statement has exactly one row per day and billing dimensions.
// Day rows already include refunds and every incarnation in that day.
type programImportDay struct {
	day       string
	kind      ComputeChargeKind
	sidecarId Id
	enclaveId Id
	agentId   Id
	catalog   string
	provider  int16
}

// Only the authenticated monthly statement can prove a zero. The recent
// spend card can truncate an active month and has no complete agent total.
func (self *programImportInstall) applyStatement(charges *ProgramImportCharges, statement *ComputeStatementView, now time.Time) error {
	if statement == nil || statement.Rows == nil || statement.Month != charges.Period || statement.Month != now.UTC().Format("2006-01") {
		return ErrProgramImportChanged
	}
	today := now.UTC().Format(time.DateOnly)
	var running, model int64
	seen := map[programImportDay]bool{}
	for _, named := range statement.Rows {
		if named == nil || named.Row == nil {
			return ErrProgramImportChanged
		}
		row := named.Row
		enclave := row.EnclaveId != nil && self.enclaveIds[*row.EnclaveId]
		agent := row.AgentId != nil && *row.AgentId == charges.BillingAgentId
		if !enclave && !agent {
			continue
		}
		if row.MemberId == nil || *row.MemberId != charges.MemberId || row.Day > today || !computeDayValid(row.Day) ||
			row.Day[:len(statement.Month)] != statement.Month || row.SidecarId == (Id{}) || row.RefundedNanoUsd < 0 {
			return ErrProgramImportChanged
		}
		var amount *int64
		switch row.Kind {
		case ComputeChargeKindEnclaveRun:
			if !enclave || row.AgentId != nil && !agent {
				return ErrProgramImportChanged
			}
			amount = &running
		case ComputeChargeKindInference:
			if !agent || row.EnclaveId != nil && !enclave {
				return ErrProgramImportChanged
			}
			amount = &model
		default:
			if agent {
				return ErrProgramImportChanged
			}
			continue
		}
		key := programImportDay{day: row.Day, kind: row.Kind, sidecarId: row.SidecarId, catalog: row.CatalogId, provider: row.Provider}
		if row.EnclaveId != nil {
			key.enclaveId = *row.EnclaveId
		}
		if row.AgentId != nil {
			key.agentId = *row.AgentId
		}
		if seen[key] || row.AmountNanoUsd > 0 && *amount > math.MaxInt64-row.AmountNanoUsd ||
			row.AmountNanoUsd < 0 && *amount < math.MinInt64-row.AmountNanoUsd {
			return ErrProgramImportChanged
		}
		seen[key] = true
		*amount += row.AmountNanoUsd
	}
	if running < 0 || model < 0 || running > math.MaxInt64-model {
		return ErrProgramImportChanged
	}
	machineNanoUsd, modelNanoUsd := uint64(running), uint64(model)
	charges.RunningNanoUsd, charges.ModelNanoUsd = &machineNanoUsd, &modelNanoUsd
	return nil
}

// Merge holds by the call the two authorities reserved. The device's
// settled counters affect its ordinary limits only, never the statement.
func (self *BudgetLedger) importHolds(now time.Time, agentId Id, budgets []*ComputeBudget, active map[Id]uint64) (uint64, bool, error) {
	if active == nil || agentId == (Id{}) {
		return 0, false, ErrProgramImportChanged
	}
	held := maps.Clone(active)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runBudgetRetired || self.runBudgetNeedsCommit || self.state == nil || validateBudgetLedgerLegacy(self.state) != nil {
		return 0, false, ErrBudgetLedgerUnreadable
	}
	month := &ComputeBudget{Name: ComputeBudgetNameAgent, SubjectId: agentId, Period: ComputeBudgetPeriodMonth}
	window, _ := budgetLedgerWindow(month, now)
	key := budgetLedgerTallyKey(month.Key(), window)
	for _, hold := range self.state.Holds {
		if !slices.Contains(hold.Tallies, key) {
			continue
		}
		raw, err := hex.DecodeString(hold.Call)
		id, parseErr := IdFromBytes(raw)
		if err != nil || parseErr != nil || id == (Id{}) || hold.Call != hex.EncodeToString(raw) {
			return 0, false, ErrBudgetLedgerUnreadable
		}
		if prior, ok := held[id]; ok && prior != hold.AmountNanoUsd {
			return 0, false, ErrProgramImportChanged
		}
		held[id] = hold.AmountNanoUsd
	}
	var total uint64
	for id, amount := range held {
		if id == (Id{}) || amount > math.MaxUint64-total {
			return 0, false, ErrProgramImportChanged
		}
		total += amount
	}
	for _, budget := range budgets {
		if budget.DeviceCounts && self.state.room(budget, now) == 0 {
			return total, true, nil
		}
	}
	return total, false, nil
}

// A personal increase can only reuse the verified result of a completed
// kind 21 use. A request, an expired month or an unrelated raise has no effect.
func (self *ApprovalGate) importRaise(state *ApprovalLedgerState, agentId Id, now time.Time) *protocol.BudgetFields {
	if state == nil || state.Cancel != nil || len(state.Reserves) != 1 || self.inbox.logCancelled(state.ApprovalId) {
		return nil
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil || request.ApprovalId() != state.ApprovalId || len(request.Request.GetRunId()) != 0 || len(request.Request.GetAgentId()) != 0 ||
		recordIdOf(request.Request.GetRequesterSidecarId()) != self.args.SidecarId || request.Action.Action.GetKind() != uint32(SidecarActionComputeBudgetRaise) {
		return nil
	}
	fields := request.Action.Action.GetBudget()
	if fields.GetPeriod() != uint32(ComputeBudgetPeriodMonth) || !bytes.Equal(fields.AgentId, agentId.Bytes()) ||
		fields.Amount <= fields.Current || fields.Amount > math.MaxInt64 {
		return nil
	}
	id := request.Action.ActionId(state.ApprovalId)
	key := ApprovalEffectKey(state.ApprovalId, id)
	payload := sha256.Sum256(request.Action.Bytes)
	reserve, result := state.FindReserve(id[:]), state.Outcome(id[:])
	if reserve == nil || result == nil || result.State != ApprovalOutcomeDone || !bytes.Equal(reserve.EffectKey, key[:]) ||
		!bytes.Equal(reserve.PayloadSha256, payload[:]) || !bytes.Equal(reserve.Canonical, request.Action.Bytes) ||
		reserve.ReservedMillis > result.Millis || result.Millis > now.UnixMilli() ||
		time.UnixMilli(reserve.ReservedMillis).UTC().Format("2006-01") != now.UTC().Format("2006-01") {
		return nil
	}
	answer, err := ParseComputeBudgetRaiseReference(result.EffectRef)
	if err != nil || answer.DeviceOnly || answer.UseIndex != reserve.UseIndex || !bytes.Equal(answer.ApprovalId, state.ApprovalId.Bytes()) ||
		answer.Period != fields.Period || answer.Amount != fields.Amount || !bytes.Equal(answer.SubjectId, fields.AgentId) || answer.ExpireMs <= now.UnixMilli() {
		return nil
	}
	approvals, denied := approvalKeptDecisions(state)
	if denied || len(approvals) == 0 {
		return nil
	}
	var decisions []*StoredApprovalDecision
	for _, kept := range approvals {
		decisions = append(decisions, kept.decision)
	}
	current, err := self.args.states()
	if err != nil {
		return nil
	}
	input := &SpendInput{Action: request.Action, Spender: self.args.SidecarId, Now: now, Reserved: true}
	usage, err := spendableLocalSet(decisions, input, current, self.args.spendSettings().decisionSkew(), request, nil)
	if err != nil || usage.ApprovalId != state.ApprovalId || usage.RequestSha256 != request.Sha256() || usage.Uses != 1 ||
		reserve.ReservedMillis > usage.NotAfterMillis {
		return nil
	}
	return fields
}

// Restrict lookup to this approved agent in the current enrollment's
// approval index. Ambiguous successors leave the prior cap unchanged.
func (self *programImportOwner) importRaises(ctx context.Context, agentId Id, approved uint64, now time.Time) ([]*protocol.BudgetFields, bool) {
	gate, err := self.member.ApprovalGate()
	if err != nil || gate.args.SidecarId != self.deviceId || gate.inbox.ensureLoaded() != nil {
		return nil, false
	}
	ids := func() []Id {
		gate.inbox.stateLock.Lock()
		defer gate.inbox.stateLock.Unlock()
		var ids []Id
		for id, item := range gate.inbox.approvalIdRequests {
			fields := item.request.Action.Action.GetBudget()
			if fields.GetPeriod() == uint32(ComputeBudgetPeriodMonth) && bytes.Equal(fields.AgentId, agentId.Bytes()) {
				ids = append(ids, id)
			}
		}
		return ids
	}()
	successors := map[uint64]*protocol.BudgetFields{}
	for _, id := range ids {
		if ctx.Err() != nil {
			return nil, false
		}
		state, err := gate.args.Ledger.State(id)
		if err != nil {
			return nil, false
		}
		if raise := gate.importRaise(state, agentId, now); raise != nil {
			if _, exists := successors[raise.Current]; exists {
				return nil, false
			}
			successors[raise.Current] = raise
		}
	}
	var raises []*protocol.BudgetFields
	for next := successors[approved]; next != nil; next = successors[next.Amount] {
		raises = append(raises, next)
	}
	return raises, true
}

// Resolve the exact member's UTC month on every admission. Recheck the
// provider and signed version after both reads, including a concurrent wake.
func (self *programImportOwner) ImportCharges(ctx context.Context, enclaveId Id, snapshot ProgramSha256) (*ProgramImportCharges, error) {
	if enclaveId == (Id{}) || snapshot == (ProgramSha256{}) {
		return nil, ErrProgramImportChanged
	}
	install, err := self.installation(ctx, Id{}, enclaveId, snapshot)
	if err != nil {
		return nil, err
	}
	receipt := install.receipt
	now := self.importClock().Now().UTC()
	charges := &ProgramImportCharges{MemberId: self.scope.memberId, ProgramId: receipt.programId, BillingAgentId: receipt.billingAgentId,
		EnclaveId: enclaveId, Snapshot: snapshot, Period: now.Format("2006-01"), Community: self.member.RestrictedSessions()}
	before, err := self.importFacts(ctx, receipt, charges.Period)
	if err != nil {
		return nil, err
	}
	client, err := self.member.ComputeClient()
	if err != nil {
		return nil, err
	}
	statement, err := client.Statement(ctx, charges.Period)
	if err != nil {
		return nil, err
	}
	if err := install.applyStatement(charges, statement, now); err != nil {
		return nil, err
	}
	call, err := self.member.computeBudgetCall(&charges.BillingAgentId, now)
	if err != nil || call.Tagged || call.MemberId != charges.MemberId || call.SidecarId != self.deviceId {
		return nil, ErrProgramImportChanged
	}
	if !charges.Community {
		charges.Raises, charges.MayRaise = self.importRaises(ctx, charges.BillingAgentId, receipt.Reference.Fields.BudgetMonth, now)
	}
	ledger, err := self.member.BudgetLedger()
	if err != nil {
		return nil, err
	}
	budgets := ComputeBudgetsFor(call, self.member.settings.Budget, now)
	other := false
	charges.HeldNanoUsd, other, err = ledger.importHolds(now, charges.BillingAgentId, budgets, before.observation.holds)
	if err != nil {
		return nil, err
	}
	if other {
		charges.limited = ErrProgramImportBudgetOther
	}
	if before.observation.silent {
		// what a silent import's own calls hold is not known, so nothing more is paid from its budget
		charges.limited = ErrProgramImportUnavailable
	}
	after, err := self.importFacts(ctx, receipt, charges.Period)
	if err != nil {
		return nil, importMoved("its enclave, as its charges were read", err)
	}
	if before.target != after.target || before.observation.revision != after.observation.revision || before.observation.silent != after.observation.silent ||
		!maps.Equal(before.observation.holds, after.observation.holds) {
		return nil, importMoved(importReportMoved(before.observation.report(), after.observation.report()), nil)
	}
	if self.importClock().Now().UTC().Format("2006-01") != charges.Period ||
		charges.Community != self.member.RestrictedSessions() {
		return nil, ErrProgramImportChanged
	}
	if err := self.checkLiveEntry(ctx, receipt); err != nil {
		return nil, err
	}
	return charges, nil
}

// One parked kind 21 request per installation. Re-sealing its detail
// would produce different action bytes and leave the decision unusable.
type programImportRaiseReview struct {
	gate    *ApprovalGate
	id      Id
	request []byte
	budget  ProgramImportBudget
	amount  uint64
}

// Rotate the review even on denial. Editing the total or the displayed
// month, limit or usage abandons the old request before filing another.
func (self *programImportLiveRegistry) takeRaise(b *programImportBinding, budget ProgramImportBudget, amount uint64) (*programImportRaiseReview, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	control := self.programIdControls[b.ProgramId]
	if control == nil {
		return nil, ErrProgramImportChanged
	}
	review := control.raise
	if err := control.claim(*b, "raise"); err != nil {
		return nil, err
	}
	b.Revision = control.revision
	if review != nil && review.budget == budget && review.amount == amount {
		return review, nil
	}
	return nil, nil
}

// A changed installation cannot receive a late reply from the gate.
func (self *programImportLiveRegistry) keepRaise(b programImportBinding, review *programImportRaiseReview) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	control := self.programIdControls[b.ProgramId]
	if control == nil || control.pending || control.revision != b.Revision || control.raise != nil {
		return ErrProgramImportChanged
	}
	control.raise = review
	return nil
}

// Reopen only the original request, never another raise with similar
// terms. The ordinary gate still checks every signed decision on use.
func (self *programImportRaiseReview) action(ctx context.Context, gate *ApprovalGate, agent Id) (*StoredCanonicalAction, bool, error) {
	if gate == nil || self.gate != gate || self.id == (Id{}) || self.budget.Period != gate.args.Clock.Now().UTC().Format("2006-01") {
		return nil, false, ErrProgramImportChanged
	}
	if _, err := gate.inbox.freshStatus(ctx, self.id); err != nil {
		return nil, false, err
	}
	state, err := gate.args.Ledger.State(self.id)
	if err != nil || state == nil || !bytes.Equal(state.Request, self.request) || len(state.Reserves) != 0 {
		return nil, false, ErrProgramImportChanged
	}
	req, err := ParseStoredApprovalRequest(state.Request)
	if err != nil || req.ApprovalId() != self.id || req.Action.Action.GetKind() != uint32(SidecarActionComputeBudgetRaise) ||
		req.Action.Action.GetScope() || recordIdOf(req.Request.GetRequesterSidecarId()) != gate.args.SidecarId ||
		len(req.Request.GetRunId()) != 0 || len(req.Request.GetAgentId()) != 0 || req.Request.GetTainted() {
		return nil, false, ErrProgramImportChanged
	}
	fields := req.Action.Action.GetBudget()
	uses, named := req.Uses()
	if !named || uses != 1 || fields.GetPeriod() != uint32(ComputeBudgetPeriodMonth) || !bytes.Equal(fields.AgentId, agent.Bytes()) ||
		fields.Current != self.budget.LimitNanoUsd || fields.Amount != self.amount {
		return nil, false, ErrProgramImportChanged
	}
	status := gate.inbox.statusOf(state, req, gate.args.Clock.Now())
	if status.State != ApprovalStatusPending && (status.State != ApprovalStatusApproved || status.Uses != 1) {
		return nil, false, ErrApprovalRefused
	}
	return req.Action, status.State == ApprovalStatusApproved, ctx.Err()
}

// Submit only a new personal monthly total through the ordinary kind 21
// gate. A pending response carries no authority and does not resume work.
func (self *programImportOwner) raiseImport(ctx context.Context, b programImportBinding, shown ProgramImportBudget, amount uint64) (string, error) {
	if amount <= shown.LimitNanoUsd || amount > math.MaxInt64 || !self.live.mutation.TryLock() {
		return "", ErrProgramImportChanged
	}
	defer self.live.mutation.Unlock()
	_, receipt, err := self.currentControl(ctx, b)
	if err != nil {
		return "", err
	}
	charges, err := self.ImportCharges(ctx, b.EnclaveId, b.Snapshot)
	if err != nil {
		return "", err
	}
	budget, err := charges.budget(self.importClock().Now(), b.EnclaveId, b.Snapshot, receipt.Reference.Fields.BudgetMonth)
	if err != nil || charges.BillingAgentId != b.BillingAgentId || !charges.MayRaise || charges.Community ||
		budget.BillingAgentId != b.BillingAgentId.String() || shown.BillingAgentId != "" {
		return "", ErrProgramImportChanged
	}
	budget.BillingAgentId = ""
	if *budget != shown {
		return "", ErrProgramImportChanged
	}
	client, err := self.member.ComputeClient()
	if err != nil {
		return "", err
	}
	if err := self.checkLiveEntry(ctx, receipt); err != nil {
		return "", err
	}
	if self.member.RestrictedSessions() || self.importClock().Now().UTC().Format("2006-01") != shown.Period {
		return "", ErrProgramImportChanged
	}
	gate, err := self.member.ApprovalGate()
	if err != nil || gate.args.SidecarId != self.deviceId || client.isClosed() || computeBudgetRaiseEffectSource == nil {
		return "", ErrProgramImportChanged
	}
	review, err := self.live.takeRaise(&b, shown, amount)
	if err != nil {
		return "", err
	}
	var stored *StoredCanonicalAction
	var effect SidecarEffect
	if review == nil {
		stored, effect, err = client.BudgetRaiseAction(ctx, &ComputeBudgetRaiseArgs{AgentId: &b.BillingAgentId, Period: "month",
			CurrentNanoUsd: int64(shown.LimitNanoUsd), AmountNanoUsd: int64(amount)})
		if err != nil {
			return "", err
		}
	} else {
		var approved bool
		stored, approved, err = review.action(ctx, gate, b.BillingAgentId)
		if err != nil {
			return "", err
		}
		if !approved {
			return ComputeBudgetRaisePending, self.live.keepRaise(b, review)
		}
		effect = computeBudgetRaiseEffectSource(client, stored)
	}
	action, err := NewSidecarAction(stored, SidecarRiskNormal, SidecarRiskNormal, nil, nil)
	if err != nil || effect == nil {
		return "", ErrProgramImportChanged
	}
	action.Effect, action.Uses = effect, 1
	action.mayReserve = func(id Id) bool {
		return id != (Id{}) && (review == nil || review.id == id) && ctx.Err() == nil &&
			self.importClock().Now().UTC().Format("2006-01") == shown.Period
	}
	if _, _, err := self.currentControl(ctx, b); err != nil {
		return "", err
	}
	if current, err := self.member.ApprovalGate(); err != nil || current != gate || self.member.RestrictedSessions() {
		return "", ErrProgramImportChanged
	}
	if err := self.member.Authorize(ctx, action, nil); err != nil {
		var waiting *ApprovalPendingError
		if !errors.As(err, &waiting) || review != nil {
			return "", err
		}
		state, err := gate.args.Ledger.State(waiting.ApprovalId)
		if err != nil || state == nil {
			return "", ErrProgramImportChanged
		}
		pending := &programImportRaiseReview{gate: gate, id: waiting.ApprovalId, request: bytes.Clone(state.Request), budget: shown, amount: amount}
		actual, _, err := pending.action(ctx, gate, b.BillingAgentId)
		if err != nil || !bytes.Equal(actual.Bytes, stored.Bytes) {
			return "", ErrProgramImportChanged
		}
		return ComputeBudgetRaisePending, self.live.keepRaise(b, pending)
	}
	if action.Outcome == nil || action.Outcome.State != ApprovalOutcomeDone {
		return "", ErrProgramImportChanged
	}
	return ComputeBudgetRaiseDone, nil
}
