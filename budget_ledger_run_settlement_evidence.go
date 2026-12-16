//go:build !ios_extension && !sidecar_http && !js

// Projects private run accounting from exact reservations and verified terminal facts. The projection
// owns no ledger, provider, evidence source or authority to commit its result.

package sidecar

import (
	"cmp"
	"errors"
	"slices"
)

// The supplied receipts, operation bindings, history or scope totals do not agree.
var errBudgetRunSettlementEvidence = errors.New("compute budget settlement evidence does not match its snapshot")

// An operation is unique under its verified issuer. Network and route are binding checks.
type budgetRunSettlementKey struct {
	authorityId Id
	operationId Id
}

// The originating actor and charge kind in a verified broker observation.
type budgetRunSettlementSubject struct {
	networkId  Id
	sidecarId  Id
	agentId    Id
	route      ComputeRemoteOperation
	chargeKind ComputeChargeKind
}

// The subject the verified operation must have for this exact local receipt.
func budgetRunSettlementSubjectOf(receipt budgetLedgerRunReceipt) budgetRunSettlementSubject {
	kind := ComputeChargeKindInference
	if receipt.Attempt.Operation == ComputeRemoteSearch {
		kind = ComputeChargeKindWebSearch
	}
	return budgetRunSettlementSubject{
		networkId:  receipt.Owner.NetworkId,
		sidecarId:  receipt.Owner.SidecarId,
		agentId:    receipt.Attempt.AgentId,
		route:      receipt.Attempt.Operation,
		chargeKind: kind,
	}
}

// The separately verified association to all fields of an acknowledged receipt.
type budgetRunSettlementBinding struct {
	key     budgetRunSettlementKey
	receipt budgetLedgerRunReceipt
}

// The two committed broker terminal states. Zero means no observed or applied fact.
type budgetRunSettlementKind uint8

const (
	// A committed network charge, including an explicit zero.
	budgetRunSettlementCharged budgetRunSettlementKind = iota + 1
	// A committed void with no charge.
	budgetRunSettlementVoid
)

// The private V3 format uses the broker's exact individual charge range.
// Issuance and replay use this same format independently of caller budget settings.
type budgetRunSettlementFormatSettings struct {
	chargeMaxNanoUsd uint64
}

// The format's defaults, the only place one is set: the most one charge may be, 2^53 - 1 nano-USD, the largest the
// broker's JSON number carries exactly.
func defaultBudgetRunSettlementFormatSettings() budgetRunSettlementFormatSettings {
	return budgetRunSettlementFormatSettings{chargeMaxNanoUsd: 1<<53 - 1}
}

// The normalized final fact. Only a charged proof can supply an amount.
type budgetRunSettlementOutcome struct {
	kind          budgetRunSettlementKind
	amountNanoUsd uint64
}

// Whether this is one of the normalized terminal facts.
func (self budgetRunSettlementOutcome) valid(format budgetRunSettlementFormatSettings) bool {
	return self.kind == budgetRunSettlementCharged && self.amountNanoUsd <= format.chargeMaxNanoUsd ||
		self.kind == budgetRunSettlementVoid && self.amountNanoUsd == 0
}

// Orders evidence history independently of arrival while leaving disputes unresolved.
func compareBudgetRunSettlementOutcomes(a, b budgetRunSettlementOutcome) int {
	if kind := cmp.Compare(a.kind, b.kind); kind != 0 {
		return kind
	}
	return cmp.Compare(a.amountNanoUsd, b.amountNanoUsd)
}

// Evidence from an already verified source. Only the synthetic verifier in tests mints it here.
type budgetRunSettlementVerifiedFact struct {
	key     budgetRunSettlementKey
	subject budgetRunSettlementSubject
	outcome budgetRunSettlementOutcome
}

// One outstanding membership of an attempt, identified by its containing receipt and this run.
type budgetRunSettlementHold struct {
	runId         Id
	amountNanoUsd uint64
}

// Keeps binding history even after a hold ends. Distinct observed terminal facts mean a dispute.
// An observed fact can remain unapplied when its full scoped charge cannot be represented.
type budgetRunSettlementAttempt struct {
	receipt budgetLedgerRunReceipt
	holds   []budgetRunSettlementHold
	// The observed binding owns the authenticated operation and subject under the exact original receipt.
	observedBinding *budgetRunSettlementBinding
	observed        []budgetRunSettlementOutcome
	accounted       budgetRunSettlementOutcome
}

// One scope's balances and the settled amount independently known before this history began.
type budgetRunSettlementScope struct {
	tally               budgetLedgerRunTally
	priorSettledNanoUsd uint64
}

// Complete immutable input and output for the pure projection. Retained bindings and attempts are
// included on every repeat, with terminal observations carried in the same snapshot.
type budgetRunSettlementState struct {
	owner    budgetLedgerRunOwner
	scopes   []budgetRunSettlementScope
	attempts []budgetRunSettlementAttempt
	bindings []budgetRunSettlementBinding
}

// Projected room and settled overrun in one run, with uncertainty distinct from exhausted room.
type budgetRunSettlementRoom struct {
	runId               Id
	roomNanoUsd         uint64
	spentOverrunNanoUsd uint64
	available           bool
}

// A proposed snapshot and its room view. Neither acknowledges a durable write.
type budgetRunSettlementResult struct {
	state budgetRunSettlementState
	rooms []budgetRunSettlementRoom
}

// The canonical positions of a run and an operation in a verified snapshot.
type budgetRunSettlementIndexes struct {
	runIdIndexes     map[Id]int
	operationIndexes map[budgetRunSettlementKey]int
}

// Verifies complete identities, per-attempt memberships and both directions of the operation binding.
func (self budgetRunSettlementState) indexes(format budgetRunSettlementFormatSettings) (budgetRunSettlementIndexes, error) {
	indexes := budgetRunSettlementIndexes{
		runIdIndexes:     make(map[Id]int, len(self.scopes)),
		operationIndexes: make(map[budgetRunSettlementKey]int, len(self.bindings)),
	}
	if !self.owner.valid() || len(self.scopes) == 0 {
		return indexes, errBudgetRunSettlementEvidence
	}
	// The V2 representation lists parents before children.
	heldAmounts := make([]uint64, len(self.scopes))
	settledAmounts := make([]uint64, len(self.scopes))
	for index, scope := range self.scopes {
		descriptor := scope.tally.Scope
		_, duplicate := indexes.runIdIndexes[descriptor.RunId]
		_, parent := indexes.runIdIndexes[descriptor.ParentRunId]
		if descriptor.RunId == (Id{}) || descriptor.AgentId == (Id{}) || descriptor.BudgetId == (Id{}) || descriptor.CapNanoUsd == 0 ||
			duplicate || descriptor.ParentRunId != (Id{}) && !parent {
			return indexes, errBudgetRunSettlementEvidence
		}
		indexes.runIdIndexes[descriptor.RunId] = index
		settledAmounts[index] = scope.priorSettledNanoUsd
	}
	attemptIdIndexes := make(map[Id]int, len(self.attempts))
	for index, attempt := range self.attempts {
		receipt := attempt.receipt
		if _, duplicate := attemptIdIndexes[receipt.Attempt.AttemptId]; duplicate || receipt.Owner != self.owner || !receipt.Attempt.valid() {
			return indexes, errBudgetRunSettlementEvidence
		}
		attemptIdIndexes[receipt.Attempt.AttemptId] = index
		if err := self.checkAttempt(format, indexes.runIdIndexes, attempt, heldAmounts, settledAmounts); err != nil {
			return indexes, err
		}
	}
	for index, scope := range self.scopes {
		if scope.tally.HeldNanoUsd != heldAmounts[index] || scope.tally.SettledNanoUsd != settledAmounts[index] {
			return indexes, errBudgetRunSettlementEvidence
		}
	}
	boundAttempts := make([]bool, len(self.attempts))
	for _, binding := range self.bindings {
		index, ok := attemptIdIndexes[binding.receipt.Attempt.AttemptId]
		_, duplicate := indexes.operationIndexes[binding.key]
		if !ok || duplicate || boundAttempts[index] || binding.key.authorityId == (Id{}) || binding.key.operationId == (Id{}) ||
			!sameBudgetRunSettlementReceipt(binding.receipt, self.attempts[index].receipt) {
			return indexes, errBudgetRunSettlementEvidence
		}
		if past := self.attempts[index].observedBinding; past != nil &&
			(past.key != binding.key || !sameBudgetRunSettlementReceipt(past.receipt, binding.receipt)) {
			return indexes, errBudgetRunSettlementEvidence
		}
		boundAttempts[index] = true
		indexes.operationIndexes[binding.key] = index
	}
	for index, attempt := range self.attempts {
		if attempt.observedBinding != nil && !boundAttempts[index] {
			return indexes, errBudgetRunSettlementEvidence
		}
	}
	return indexes, nil
}

// Matches every acknowledged field. The scope hash alone does not bind the held amount.
func sameBudgetRunSettlementReceipt(a, b budgetLedgerRunReceipt) bool {
	return a.Owner == b.Owner && a.Attempt == b.Attempt && a.ScopeSha256 == b.ScopeSha256 && slices.Equal(a.RunIds, b.RunIds)
}

// Checks one canonical chain, its own memberships or accounted result, and contributes its totals.
func (self budgetRunSettlementState) checkAttempt(format budgetRunSettlementFormatSettings, runIdIndexes map[Id]int, attempt budgetRunSettlementAttempt, heldAmounts, settledAmounts []uint64) error {
	receipt := attempt.receipt
	if len(receipt.RunIds) == 0 || len(self.scopes) < len(receipt.RunIds) ||
		(len(attempt.observed) == 0) != (attempt.observedBinding == nil) {
		return errBudgetRunSettlementEvidence
	}
	for index, outcome := range attempt.observed {
		if !outcome.valid(format) || index > 0 && compareBudgetRunSettlementOutcomes(attempt.observed[index-1], outcome) >= 0 {
			return errBudgetRunSettlementEvidence
		}
	}
	pending := attempt.accounted == (budgetRunSettlementOutcome{})
	if pending {
		if len(attempt.holds) != len(receipt.RunIds) {
			return errBudgetRunSettlementEvidence
		}
	} else if len(attempt.holds) != 0 || !slices.Contains(attempt.observed, attempt.accounted) {
		return errBudgetRunSettlementEvidence
	}
	nextRunId := receipt.Attempt.RunId
	descriptors := make([]budgetLedgerRunScope, 0, len(receipt.RunIds))
	for index, runId := range receipt.RunIds {
		position, ok := runIdIndexes[runId]
		if !ok || runId != nextRunId {
			return errBudgetRunSettlementEvidence
		}
		descriptor := self.scopes[position].tally.Scope
		if index == 0 && descriptor.AgentId != receipt.Attempt.AgentId {
			return errBudgetRunSettlementEvidence
		}
		if pending {
			hold := attempt.holds[index]
			if hold.runId != runId || hold.amountNanoUsd != receipt.Attempt.AmountNanoUsd || ^uint64(0)-heldAmounts[position] < hold.amountNanoUsd {
				return errBudgetRunSettlementEvidence
			}
			heldAmounts[position] += hold.amountNanoUsd
		} else {
			if ^uint64(0)-settledAmounts[position] < attempt.accounted.amountNanoUsd {
				return errBudgetRunSettlementEvidence
			}
			settledAmounts[position] += attempt.accounted.amountNanoUsd
		}
		descriptors = append(descriptors, descriptor)
		nextRunId = descriptor.ParentRunId
	}
	hash, err := budgetLedgerRunScopeHash(descriptors)
	if err != nil || nextRunId != (Id{}) || hash != receipt.ScopeSha256 {
		return errBudgetRunSettlementEvidence
	}
	return nil
}

// The result owns its slices, including the receipt paths returned to its caller.
func (self budgetRunSettlementState) copy() budgetRunSettlementState {
	self.scopes = slices.Clone(self.scopes)
	self.attempts = slices.Clone(self.attempts)
	for index := range self.attempts {
		attempt := &self.attempts[index]
		attempt.receipt.RunIds = slices.Clone(attempt.receipt.RunIds)
		attempt.holds = slices.Clone(attempt.holds)
		attempt.observed = slices.Clone(attempt.observed)
		if attempt.observedBinding != nil {
			binding := attempt.observedBinding.copy()
			attempt.observedBinding = &binding
		}
	}
	self.bindings = slices.Clone(self.bindings)
	for index := range self.bindings {
		self.bindings[index] = self.bindings[index].copy()
	}
	return self
}

// Keeps a binding independent of the receipt path in the input snapshot.
func (self budgetRunSettlementBinding) copy() budgetRunSettlementBinding {
	self.receipt.RunIds = slices.Clone(self.receipt.RunIds)
	return self
}

// Validates and collects all observations before applying any. Unknown liability has no terminal fact;
// a conflict already in the snapshot cannot be erased by a later partial or silent observation set.
func reduceBudgetRunSettlement(format budgetRunSettlementFormatSettings, state budgetRunSettlementState, facts []budgetRunSettlementVerifiedFact) (budgetRunSettlementResult, error) {
	indexes, err := state.indexes(format)
	if err != nil {
		return budgetRunSettlementResult{}, err
	}
	next := state.copy()
	for _, fact := range facts {
		index, ok := indexes.operationIndexes[fact.key]
		if !ok || !fact.outcome.valid(format) {
			return budgetRunSettlementResult{}, errBudgetRunSettlementEvidence
		}
		attempt := &next.attempts[index]
		if fact.subject != budgetRunSettlementSubjectOf(attempt.receipt) {
			return budgetRunSettlementResult{}, errBudgetRunSettlementEvidence
		}
		if attempt.observedBinding == nil {
			binding := (budgetRunSettlementBinding{key: fact.key, receipt: attempt.receipt}).copy()
			attempt.observedBinding = &binding
		}
		if !slices.Contains(attempt.observed, fact.outcome) {
			attempt.observed = append(attempt.observed, fact.outcome)
			slices.SortFunc(attempt.observed, compareBudgetRunSettlementOutcomes)
		}
	}
	next.account(indexes.runIdIndexes)
	return budgetRunSettlementResult{state: next, rooms: next.rooms(indexes.runIdIndexes)}, nil
}

// Checks all new charges for a root together before updating any of its scopes. An overflowing
// group keeps every hold and observed fact while disjoint roots can be accounted independently.
func (self *budgetRunSettlementState) account(runIdIndexes map[Id]int) {
	proposedSettled := make([]uint64, len(self.scopes))
	for index, scope := range self.scopes {
		proposedSettled[index] = scope.tally.SettledNanoUsd
	}
	overflowedRoots := make(map[Id]bool)
	candidateIndexes := []int{}
	for index, attempt := range self.attempts {
		if attempt.accounted != (budgetRunSettlementOutcome{}) || len(attempt.observed) != 1 {
			continue
		}
		rootId := attempt.receipt.RunIds[len(attempt.receipt.RunIds)-1]
		if overflowedRoots[rootId] {
			continue
		}
		candidateIndexes = append(candidateIndexes, index)
		amount := attempt.observed[0].amountNanoUsd
		for _, hold := range attempt.holds {
			position := runIdIndexes[hold.runId]
			if ^uint64(0)-proposedSettled[position] < amount {
				overflowedRoots[rootId] = true
				break
			}
			proposedSettled[position] += amount
		}
	}
	for _, index := range candidateIndexes {
		attempt := &self.attempts[index]
		rootId := attempt.receipt.RunIds[len(attempt.receipt.RunIds)-1]
		if overflowedRoots[rootId] {
			continue
		}
		for _, hold := range attempt.holds {
			position := runIdIndexes[hold.runId]
			self.scopes[position].tally.HeldNanoUsd -= hold.amountNanoUsd
			self.scopes[position].tally.SettledNanoUsd = proposedSettled[position]
		}
		attempt.accounted = attempt.observed[0]
		attempt.holds = nil
	}
}

// A disputed or observed-but-unapplied fact leaves its exact scopes unavailable. Outstanding holds
// still count against room and only settled charges count as spent overrun.
func (self budgetRunSettlementState) rooms(runIdIndexes map[Id]int) []budgetRunSettlementRoom {
	unavailable := make([]bool, len(self.scopes))
	for _, attempt := range self.attempts {
		if len(attempt.observed) > 1 || len(attempt.observed) == 1 && attempt.accounted == (budgetRunSettlementOutcome{}) {
			for _, runId := range attempt.receipt.RunIds {
				unavailable[runIdIndexes[runId]] = true
			}
		}
	}
	rooms := make([]budgetRunSettlementRoom, len(self.scopes))
	for index, scope := range self.scopes {
		tally := scope.tally
		room := budgetRunSettlementRoom{
			runId:               tally.Scope.RunId,
			spentOverrunNanoUsd: tally.SettledNanoUsd - min(tally.Scope.CapNanoUsd, tally.SettledNanoUsd),
			available:           !unavailable[index],
		}
		if room.available {
			left := tally.roomBeforeHolds()
			room.roomNanoUsd = left - min(left, tally.HeldNanoUsd)
		}
		rooms[index] = room
	}
	return rooms
}
