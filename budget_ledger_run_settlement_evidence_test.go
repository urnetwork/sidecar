//go:build !ios_extension && !sidecar_http && !js

// Pure settlement fixtures. Signed synthetic facts use an in-memory test authority.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

// The fixture authority and two acknowledged attempts against distinct children and their shared parent.
type budgetRunSettlementFixture struct {
	state       budgetRunSettlementState
	key         ed25519.PrivateKey
	authorityId Id
}

// Creates complete receipts and their exact held balances in memory. Parent order matches V2.
func newBudgetRunSettlementFixture(t *testing.T, cap, prior, firstHold, secondHold uint64) budgetRunSettlementFixture {
	t.Helper()
	family := newBudgetLedgerTestRunFamily()
	family.parent.CapNanoUsd = cap
	family.first.CapNanoUsd = 200
	family.second.CapNanoUsd = 200
	seed := sha256.Sum256([]byte("synthetic run settlement facts"))
	fixture := budgetRunSettlementFixture{
		authorityId: NewId(),
		key:         ed25519.NewKeyFromSeed(seed[:]),
		state: budgetRunSettlementState{
			owner: family.owner,
			scopes: []budgetRunSettlementScope{
				{tally: budgetLedgerRunTally{Scope: family.parent, HeldNanoUsd: firstHold + secondHold, SettledNanoUsd: prior}, priorSettledNanoUsd: prior},
				{tally: budgetLedgerRunTally{Scope: family.first, HeldNanoUsd: firstHold}},
				{tally: budgetLedgerRunTally{Scope: family.second, HeldNanoUsd: secondHold}},
			},
		},
	}
	for _, child := range []struct {
		scope  budgetLedgerRunScope
		amount uint64
	}{{scope: family.first, amount: firstHold}, {scope: family.second, amount: secondHold}} {
		fixture.addAttempt(t, child.amount, child.scope, family.parent)
	}
	return fixture
}

// Adds an exact acknowledged attempt and binding for a leaf-to-root descriptor chain. Its scopes
// and aggregate balances are seeded independently by the fixture.
func (self *budgetRunSettlementFixture) addAttempt(t *testing.T, amount uint64, scopes ...budgetLedgerRunScope) {
	t.Helper()
	hash, err := budgetLedgerRunScopeHash(scopes)
	if err != nil {
		t.Fatal(err)
	}
	runIds := make([]Id, len(scopes))
	holds := make([]budgetRunSettlementHold, len(scopes))
	for index, scope := range scopes {
		runIds[index] = scope.RunId
		holds[index] = budgetRunSettlementHold{runId: scope.RunId, amountNanoUsd: amount}
	}
	receipt := budgetLedgerRunReceipt{
		Owner: self.state.owner, Attempt: testBudgetLedgerRunAttempt(scopes[0], amount),
		RunIds: runIds, ScopeSha256: hash,
	}
	self.state.attempts = append(self.state.attempts, budgetRunSettlementAttempt{receipt: receipt, holds: holds})
	self.state.bindings = append(self.state.bindings, budgetRunSettlementBinding{
		key: budgetRunSettlementKey{authorityId: self.authorityId, operationId: NewId()}, receipt: receipt,
	})
}

// The signed shape is private to the test authority. Amount presence differs from zero.
type budgetRunSettlementTestMessage struct {
	AuthorityId          Id                     `json:"authority_id"`
	OperationId          Id                     `json:"operation_id"`
	NetworkId            Id                     `json:"network_id"`
	SidecarId            Id                     `json:"sidecar_id"`
	AgentId              Id                     `json:"agent_id"`
	Route                ComputeRemoteOperation `json:"route"`
	ChargeKind           ComputeChargeKind      `json:"charge_kind"`
	Source               string                 `json:"source"`
	Final                string                 `json:"final"`
	AmountNanoUsd        *int64                 `json:"amount_nano_usd,omitempty"`
	BrokerOverrunNanoUsd int64                  `json:"broker_overrun_nano_usd,omitempty"`
}

// The matching claims for one fixture operation. A booked row and a committed operation can attest
// the same normalized charge.
func (self budgetRunSettlementFixture) message(index int, source, final string, amount *int64) budgetRunSettlementTestMessage {
	binding := self.state.bindings[index]
	subject := budgetRunSettlementSubjectOf(binding.receipt)
	return budgetRunSettlementTestMessage{
		AuthorityId: binding.key.authorityId, OperationId: binding.key.operationId, NetworkId: subject.networkId,
		SidecarId: subject.sidecarId, AgentId: subject.agentId, Route: subject.route, ChargeKind: subject.chargeKind,
		Source: source, Final: final, AmountNanoUsd: amount,
	}
}

// Produces a test signature over the explicit claims, including absent amount.
func signBudgetRunSettlementTestMessage(t *testing.T, key ed25519.PrivateKey, message budgetRunSettlementTestMessage) ([]byte, []byte) {
	t.Helper()
	payload, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	return payload, ed25519.Sign(key, payload)
}

// Authenticates the synthetic authority and mints only explicit final facts. The booked charge's
// overrun field is evidence about its amount, which is already whole.
func (self budgetRunSettlementFixture) verify(payload, signature []byte) (budgetRunSettlementVerifiedFact, error) {
	if !ed25519.Verify(self.key.Public().(ed25519.PublicKey), payload, signature) {
		return budgetRunSettlementVerifiedFact{}, errBudgetRunSettlementEvidence
	}
	var message budgetRunSettlementTestMessage
	if err := json.Unmarshal(payload, &message); err != nil {
		return budgetRunSettlementVerifiedFact{}, err
	}
	canonical, err := json.Marshal(message)
	if err != nil || !bytes.Equal(payload, canonical) || message.AuthorityId != self.authorityId || message.OperationId == (Id{}) {
		return budgetRunSettlementVerifiedFact{}, errBudgetRunSettlementEvidence
	}
	fact := budgetRunSettlementVerifiedFact{
		key: budgetRunSettlementKey{authorityId: message.AuthorityId, operationId: message.OperationId},
		subject: budgetRunSettlementSubject{
			networkId: message.NetworkId, sidecarId: message.SidecarId, agentId: message.AgentId, route: message.Route, chargeKind: message.ChargeKind,
		},
	}
	switch message.Final {
	case "settled":
		if message.Source != "operation" && message.Source != "booked_charge" {
			return budgetRunSettlementVerifiedFact{}, errBudgetRunSettlementEvidence
		}
		if message.AmountNanoUsd == nil || *message.AmountNanoUsd < 0 ||
			message.BrokerOverrunNanoUsd < 0 || *message.AmountNanoUsd < message.BrokerOverrunNanoUsd {
			return budgetRunSettlementVerifiedFact{}, errBudgetRunSettlementEvidence
		}
		fact.outcome = budgetRunSettlementOutcome{kind: budgetRunSettlementCharged, amountNanoUsd: uint64(*message.AmountNanoUsd)}
	case "void":
		if message.Source != "operation" || message.AmountNanoUsd != nil || message.BrokerOverrunNanoUsd != 0 {
			return budgetRunSettlementVerifiedFact{}, errBudgetRunSettlementEvidence
		}
		fact.outcome = budgetRunSettlementOutcome{kind: budgetRunSettlementVoid}
	default:
		return budgetRunSettlementVerifiedFact{}, errBudgetRunSettlementEvidence
	}
	if !fact.outcome.valid(defaultBudgetRunSettlementFormatSettings()) {
		return budgetRunSettlementVerifiedFact{}, errBudgetRunSettlementEvidence
	}
	return fact, nil
}

// Exercises the mint with signed fixture input before passing the typed fact to the reducer.
func (self budgetRunSettlementFixture) fact(t *testing.T, message budgetRunSettlementTestMessage) budgetRunSettlementVerifiedFact {
	t.Helper()
	payload, signature := signBudgetRunSettlementTestMessage(t, self.key, message)
	fact, err := self.verify(payload, signature)
	if err != nil {
		t.Fatal(err)
	}
	return fact
}

// Applies the pure function and requires that no input bytes or slices have changed.
func requireBudgetRunSettlement(t *testing.T, state budgetRunSettlementState, facts ...budgetRunSettlementVerifiedFact) budgetRunSettlementResult {
	t.Helper()
	before := state.copy()
	result, err := reduceBudgetRunSettlement(defaultBudgetRunSettlementFormatSettings(), state, facts)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, state) {
		t.Fatal("the reducer changed its input")
	}
	return result
}

// An invalid snapshot or misbound signed observation produces no proposed result.
func requireBudgetRunSettlementRefusal(t *testing.T, state budgetRunSettlementState, facts ...budgetRunSettlementVerifiedFact) {
	t.Helper()
	before := state.copy()
	result, err := reduceBudgetRunSettlement(defaultBudgetRunSettlementFormatSettings(), state, facts)
	if !errors.Is(err, errBudgetRunSettlementEvidence) || !reflect.DeepEqual(result, budgetRunSettlementResult{}) ||
		!reflect.DeepEqual(before, state) {
		t.Fatalf("invalid evidence produced an effect: %v", err)
	}
}

// Checks one scope's underlying counters and its projection.
func requireBudgetRunSettlementScope(t *testing.T, result budgetRunSettlementResult, index int, held, settled, room, overrun uint64, available bool) {
	t.Helper()
	tally := result.state.scopes[index].tally
	want := budgetRunSettlementRoom{runId: tally.Scope.RunId, roomNanoUsd: room, spentOverrunNanoUsd: overrun, available: available}
	if tally.HeldNanoUsd != held || tally.SettledNanoUsd != settled || result.rooms[index] != want {
		t.Fatalf("scope %d held=%d settled=%d room=%+v, want held=%d settled=%d room=%+v",
			index, tally.HeldNanoUsd, tally.SettledNanoUsd, result.rooms[index], held, settled, want)
	}
}

// Binding equality includes the acknowledged amount, and aggregate room cannot supply a missing membership.
func TestBudgetRunSettlementEvidenceRequiresExactReceipt(t *testing.T) {
	fixture := newBudgetRunSettlementFixture(t, 100, 0, 30, 40)
	charge := int64(20)
	fact := fixture.fact(t, fixture.message(0, "operation", "settled", &charge))
	for _, alter := range []func(*budgetRunSettlementState){
		func(state *budgetRunSettlementState) { state.bindings[0].receipt.Attempt.AmountNanoUsd++ },
		func(state *budgetRunSettlementState) { state.bindings[0].receipt.Owner.GenerationId = NewId() },
		func(state *budgetRunSettlementState) { state.bindings[0].receipt.Attempt.AgentId = NewId() },
		func(state *budgetRunSettlementState) {
			state.bindings[0].receipt.Attempt.AdmissionSha256 = state.bindings[0].receipt.Attempt.RequestSha256
		},
		func(state *budgetRunSettlementState) {
			state.bindings[0].receipt.Attempt.RequestSha256 = state.bindings[0].receipt.Attempt.AdmissionSha256
		},
		func(state *budgetRunSettlementState) { state.scopes[0].tally.Scope.CapNanoUsd++ },
		func(state *budgetRunSettlementState) {
			// The sibling's 40 is sufficient as an aggregate, but the first attempt's parent hold is absent.
			state.attempts[0].holds = state.attempts[0].holds[:1]
			state.scopes[0].tally.HeldNanoUsd = 40
		},
		func(state *budgetRunSettlementState) {
			state.attempts[0].holds = state.attempts[0].holds[1:]
			state.scopes[1].tally.HeldNanoUsd = 0
		},
		func(state *budgetRunSettlementState) {
			siblingId := state.scopes[2].tally.Scope.RunId
			state.attempts[0].holds = append(state.attempts[0].holds, budgetRunSettlementHold{runId: siblingId, amountNanoUsd: 30})
			state.scopes[2].tally.HeldNanoUsd += 30
		},
	} {
		state := fixture.state.copy()
		alter(&state)
		requireBudgetRunSettlementRefusal(t, state, fact)
	}
	for _, alter := range []func(*budgetRunSettlementTestMessage){
		func(message *budgetRunSettlementTestMessage) { message.NetworkId = NewId() },
		func(message *budgetRunSettlementTestMessage) { message.SidecarId = NewId() },
		func(message *budgetRunSettlementTestMessage) { message.AgentId = NewId() },
		func(message *budgetRunSettlementTestMessage) { message.OperationId = NewId() },
		func(message *budgetRunSettlementTestMessage) { message.Route = ComputeRemoteModelCallTee },
		func(message *budgetRunSettlementTestMessage) { message.ChargeKind = ComputeChargeKindWebSearch },
	} {
		message := fixture.message(0, "operation", "settled", &charge)
		alter(&message)
		requireBudgetRunSettlementRefusal(t, fixture.state, fixture.fact(t, message))
	}
}

// Both directions of the binding stay unique across pending and retained terminal attempts.
func TestBudgetRunSettlementEvidenceBindsEachOperationOnce(t *testing.T) {
	fixture := newBudgetRunSettlementFixture(t, 100, 0, 30, 40)
	// A logical request's commitment can be reused by two actual attempts.
	request := fixture.state.bindings[0].receipt.Attempt.RequestSha256
	fixture.state.attempts[1].receipt.Attempt.RequestSha256 = request
	fixture.state.bindings[1].receipt.Attempt.RequestSha256 = request
	amount := int64(20)
	fact := fixture.fact(t, fixture.message(0, "operation", "settled", &amount))
	accounted := requireBudgetRunSettlement(t, fixture.state, fact)
	requireBudgetRunSettlementScope(t, accounted, 0, 40, 20, 40, 0, true)
	if accounted.state.attempts[1].accounted != (budgetRunSettlementOutcome{}) {
		t.Fatal("a different operation using the same request was settled")
	}
	for _, base := range []budgetRunSettlementState{fixture.state, accounted.state} {
		twoOperations := base.copy()
		binding := twoOperations.bindings[0]
		binding.key.operationId = NewId()
		twoOperations.bindings = append(twoOperations.bindings, binding)
		requireBudgetRunSettlementRefusal(t, twoOperations)

		twoAttempts := base.copy()
		twoAttempts.bindings[1].key = twoAttempts.bindings[0].key
		twoAttempts.bindings[1].receipt.Attempt.Operation = ComputeRemoteSearch
		twoAttempts.attempts[1].receipt.Attempt.Operation = ComputeRemoteSearch
		requireBudgetRunSettlementRefusal(t, twoAttempts)
	}
	void := fixture.fact(t, fixture.message(0, "operation", "void", nil))
	disputed := requireBudgetRunSettlement(t, fixture.state, fact, void)
	for _, retained := range []budgetRunSettlementState{accounted.state, disputed.state} {
		rekeyed := retained.copy()
		rekeyed.bindings[0].key.operationId = NewId()
		requireBudgetRunSettlementRefusal(t, rekeyed)
		// Both keys remain unique after the transfer. The original history must still reject it.
		rekeyed.bindings[1].key = retained.bindings[0].key
		requireBudgetRunSettlementRefusal(t, rekeyed)
	}
	replacedReceipt := accounted.state.copy()
	replacedReceipt.attempts[0].receipt.Attempt.AmountNanoUsd++
	replacedReceipt.bindings[0].receipt.Attempt.AmountNanoUsd++
	requireBudgetRunSettlementRefusal(t, replacedReceipt)
}

// Only an explicit authenticated whole amount or a committed void can settle an attempt.
func TestBudgetRunSettlementEvidenceDistinguishesZeroVoidAndUnknown(t *testing.T) {
	fixture := newBudgetRunSettlementFixture(t, 100, 0, 30, 40)
	zero, negative, aboveBrokerMaximum := int64(0), int64(-1), int64(1<<53)
	provenZero := fixture.fact(t, fixture.message(0, "operation", "settled", &zero))
	provenVoid := fixture.fact(t, fixture.message(0, "operation", "void", nil))
	for _, fact := range []budgetRunSettlementVerifiedFact{provenZero, provenVoid} {
		result := requireBudgetRunSettlement(t, fixture.state, fact)
		requireBudgetRunSettlementScope(t, result, 0, 40, 0, 60, 0, true)
		if got := result.state.attempts[0].accounted; got != fact.outcome {
			t.Fatalf("lost the explicit terminal kind: %+v", got)
		}
	}

	for _, message := range []budgetRunSettlementTestMessage{
		fixture.message(0, "operation", "RELEASED", nil),
		fixture.message(0, "operation", "SETTLED", nil),
		fixture.message(0, "operation", "settled", nil),
		fixture.message(0, "operation", "settled", &negative),
		fixture.message(0, "operation", "settled", &aboveBrokerMaximum),
		fixture.message(0, "operation", "void", &zero),
		fixture.message(0, "booked_charge", "void", nil),
	} {
		payload, signature := signBudgetRunSettlementTestMessage(t, fixture.key, message)
		if _, err := fixture.verify(payload, signature); !errors.Is(err, errBudgetRunSettlementEvidence) {
			t.Fatalf("ambiguous signed observation was minted: %v", err)
		}
		unknown := requireBudgetRunSettlement(t, fixture.state)
		requireBudgetRunSettlementScope(t, unknown, 0, 70, 0, 30, 0, true)
	}
	untrustedSeed := sha256.Sum256([]byte("different synthetic fixture signer"))
	untrustedKey := ed25519.NewKeyFromSeed(untrustedSeed[:])
	payload, signature := signBudgetRunSettlementTestMessage(t, untrustedKey, fixture.message(0, "operation", "void", nil))
	if _, err := fixture.verify(payload, signature); !errors.Is(err, errBudgetRunSettlementEvidence) {
		t.Fatalf("wrong signer minted a void: %v", err)
	}
	unknown := requireBudgetRunSettlement(t, fixture.state)
	requireBudgetRunSettlementScope(t, unknown, 0, 70, 0, 30, 0, true)
}

// Missing evidence retains a restored hold. Replaying equivalent evidence uses the accounted result.
func TestBudgetRunSettlementEvidencePreservesPendingAcrossRestore(t *testing.T) {
	fixture := newBudgetRunSettlementFixture(t, 100, 0, 30, 40)
	restored := requireBudgetRunSettlement(t, fixture.state.copy())
	restored = requireBudgetRunSettlement(t, restored.state)
	requireBudgetRunSettlementScope(t, restored, 0, 70, 0, 30, 0, true)
	charge := int64(20)
	operation := fixture.fact(t, fixture.message(0, "operation", "settled", &charge))
	booked := fixture.fact(t, fixture.message(0, "booked_charge", "settled", &charge))
	first := requireBudgetRunSettlement(t, restored.state, operation, booked)
	requireBudgetRunSettlementScope(t, first, 0, 40, 20, 40, 0, true)
	repeat := requireBudgetRunSettlement(t, first.state, booked)
	silent := requireBudgetRunSettlement(t, repeat.state)
	if !reflect.DeepEqual(first, repeat) || !reflect.DeepEqual(first, silent) {
		t.Fatal("equivalent and missing observations changed the accounted result")
	}
	// Capture values rather than comparing two snapshots that might both share the mutated slice.
	type witness struct {
		receiptRunId  Id
		bindingRunId  Id
		observedRunId Id
		heldNanoUsd   uint64
		parentHeld    uint64
		outcome       budgetRunSettlementOutcome
	}
	capture := func(state budgetRunSettlementState) witness {
		attempt := state.attempts[0]
		return witness{
			receiptRunId: attempt.receipt.RunIds[0], bindingRunId: state.bindings[0].receipt.RunIds[0],
			observedRunId: attempt.observedBinding.receipt.RunIds[0], heldNanoUsd: state.attempts[1].holds[0].amountNanoUsd,
			parentHeld: state.scopes[0].tally.HeldNanoUsd, outcome: attempt.observed[0],
		}
	}
	firstBefore, silentBefore := capture(first.state), capture(silent.state)
	restoredRunId := restored.state.attempts[0].receipt.RunIds[0]
	repeat.state.attempts[0].receipt.RunIds[0] = NewId()
	repeat.state.attempts[0].observed[0] = budgetRunSettlementOutcome{}
	repeat.state.attempts[0].observedBinding.receipt.RunIds[0] = NewId()
	repeat.state.attempts[1].holds[0].amountNanoUsd = 0
	repeat.state.bindings[0].receipt.RunIds[0] = NewId()
	repeat.state.scopes[0].tally.HeldNanoUsd = 0
	if capture(first.state) != firstBefore || capture(silent.state) != silentBefore ||
		restored.state.attempts[0].receipt.RunIds[0] != restoredRunId || restored.state.bindings[0].receipt.RunIds[0] != restoredRunId ||
		restored.state.attempts[1].holds[0].amountNanoUsd != 40 || restored.state.scopes[0].tally.HeldNanoUsd != 70 {
		t.Fatal("the replay result shares mutable state with another snapshot")
	}
}

// Unordered contradictions remain disputed through partial or silent future deliveries.
func TestBudgetRunSettlementEvidenceRejectsConflictingFacts(t *testing.T) {
	fixture := newBudgetRunSettlementFixture(t, 100, 0, 30, 40)
	amount, different := int64(20), int64(21)
	settled := fixture.fact(t, fixture.message(0, "operation", "settled", &amount))
	changedAmount := fixture.fact(t, fixture.message(0, "booked_charge", "settled", &different))
	void := fixture.fact(t, fixture.message(0, "operation", "void", nil))
	for _, other := range []budgetRunSettlementVerifiedFact{changedAmount, void} {
		first := requireBudgetRunSettlement(t, fixture.state, settled, other)
		backward := requireBudgetRunSettlement(t, fixture.state, other, settled)
		if !reflect.DeepEqual(first, backward) || len(first.state.attempts[0].observed) != 2 ||
			first.state.attempts[0].accounted != (budgetRunSettlementOutcome{}) {
			t.Fatal("contradictory facts selected a winner or lost evidence")
		}
		requireBudgetRunSettlementScope(t, first, 0, 70, 0, 0, 0, false)
		current := first
		for _, facts := range [][]budgetRunSettlementVerifiedFact{{other}, {settled}, nil} {
			current = requireBudgetRunSettlement(t, current.state, facts...)
			if !reflect.DeepEqual(current, first) {
				t.Fatal("a partial or silent repeat erased the pending dispute")
			}
		}
	}

	accounted := requireBudgetRunSettlement(t, fixture.state, settled)
	disputed := requireBudgetRunSettlement(t, accounted.state, void)
	requireBudgetRunSettlementScope(t, disputed, 0, 40, 20, 0, 0, false)
	if disputed.state.attempts[0].accounted != settled.outcome {
		t.Fatal("the later contradiction replaced an accepted fact")
	}
	repeat := requireBudgetRunSettlement(t, disputed.state, settled)
	silent := requireBudgetRunSettlement(t, repeat.state)
	if !reflect.DeepEqual(disputed, repeat) || !reflect.DeepEqual(disputed, silent) {
		t.Fatal("ordinary replay restored room in already-accounted disputed history")
	}
}

// The full network debit includes the broker's overrun, distinct from local estimate and run overruns.
func TestBudgetRunSettlementEvidenceCountsCumulativeOverrun(t *testing.T) {
	fixture := newBudgetRunSettlementFixture(t, 100, 0, 30, 40)
	amount, brokerReservation, laterAmount := int64(120), int64(50), int64(20)
	message := fixture.message(0, "booked_charge", "settled", &amount)
	message.BrokerOverrunNanoUsd = amount - brokerReservation
	first := requireBudgetRunSettlement(t, fixture.state, fixture.fact(t, message))
	requireBudgetRunSettlementScope(t, first, 0, 40, 120, 0, 20, true)
	requireBudgetRunSettlementScope(t, first, 1, 0, 120, 80, 0, true)
	requireBudgetRunSettlementScope(t, first, 2, 40, 0, 160, 0, true)
	if localExcess := uint64(amount) - first.state.attempts[0].receipt.Attempt.AmountNanoUsd; localExcess != 90 ||
		message.BrokerOverrunNanoUsd != 70 || first.rooms[0].spentOverrunNanoUsd != 20 {
		t.Fatal("the three overrun figures differ from the exact fixture")
	}
	if len(first.state.attempts[1].holds) != 2 || first.state.attempts[1].accounted != (budgetRunSettlementOutcome{}) {
		t.Fatal("the overrun erased the sibling's existing reservation")
	}
	second := requireBudgetRunSettlement(t, first.state, fixture.fact(t, fixture.message(1, "operation", "settled", &laterAmount)))
	requireBudgetRunSettlementScope(t, second, 0, 0, 140, 0, 40, true)
	requireBudgetRunSettlementScope(t, second, 2, 0, 20, 180, 0, true)
	void := requireBudgetRunSettlement(t, first.state, fixture.fact(t, fixture.message(1, "operation", "void", nil)))
	requireBudgetRunSettlementScope(t, void, 0, 0, 120, 0, 20, true)
	requireBudgetRunSettlementScope(t, void, 2, 0, 0, 200, 0, true)
}

// A legitimate observed charge can exceed the representable cumulative total without being applied.
func TestBudgetRunSettlementEvidenceRejectsArithmeticOverflow(t *testing.T) {
	maxAmount := ^uint64(0)
	fixture := newBudgetRunSettlementFixture(t, maxAmount, maxAmount-10, 6, 4)
	charge := int64(20)
	fact := fixture.fact(t, fixture.message(0, "operation", "settled", &charge))
	result := requireBudgetRunSettlement(t, fixture.state, fact)
	requireBudgetRunSettlementScope(t, result, 0, 10, maxAmount-10, 0, 0, false)
	requireBudgetRunSettlementScope(t, result, 1, 6, 0, 0, 0, false)
	requireBudgetRunSettlementScope(t, result, 2, 4, 0, 196, 0, true)
	attempt := result.state.attempts[0]
	if attempt.accounted != (budgetRunSettlementOutcome{}) || !reflect.DeepEqual(attempt.observed, []budgetRunSettlementOutcome{fact.outcome}) ||
		!reflect.DeepEqual(attempt.holds, fixture.state.attempts[0].holds) {
		t.Fatal("overflow applied the observation or lost the exact liability")
	}
	replayed := requireBudgetRunSettlement(t, result.state)
	if !reflect.DeepEqual(result, replayed) {
		t.Fatal("silence erased the verified but unapplied observation")
	}
	rekeyed := result.state.copy()
	rekeyed.bindings[0].key.operationId = NewId()
	requireBudgetRunSettlementRefusal(t, rekeyed)

	within := newBudgetRunSettlementFixture(t, maxAmount, 0, 6, 4)
	// The current broker's maximum individually representable charge, without overflowing the local total.
	large := int64(1<<53 - 1)
	settled := requireBudgetRunSettlement(t, within.state, within.fact(t, within.message(0, "operation", "settled", &large)))
	requireBudgetRunSettlementScope(t, settled, 0, 4, uint64(large), maxAmount-uint64(large)-4, 0, true)
	planted := settled.state.copy()
	planted.attempts[0].accounted.amountNanoUsd++
	planted.attempts[0].observed[0].amountNanoUsd++
	planted.scopes[0].tally.SettledNanoUsd++
	planted.scopes[1].tally.SettledNanoUsd++
	requireBudgetRunSettlementRefusal(t, planted)

	// A shared root's candidates can fit independently but overflow together. Neither may win by order.
	oneAmount, otherAmount := int64(6), int64(5)
	one := fixture.fact(t, fixture.message(0, "operation", "settled", &oneAmount))
	other := fixture.fact(t, fixture.message(1, "operation", "settled", &otherAmount))
	flipped := fixture.state.copy()
	flipped.attempts[0], flipped.attempts[1] = flipped.attempts[1], flipped.attempts[0]
	for _, batch := range []struct {
		before budgetRunSettlementState
		facts  []budgetRunSettlementVerifiedFact
	}{{before: fixture.state, facts: []budgetRunSettlementVerifiedFact{one, other}},
		{before: flipped, facts: []budgetRunSettlementVerifiedFact{other, one}}} {
		blocked := requireBudgetRunSettlement(t, batch.before, batch.facts...)
		requireBudgetRunSettlementScope(t, blocked, 0, 10, maxAmount-10, 0, 0, false)
		for _, attempt := range blocked.state.attempts {
			if len(attempt.observed) != 1 || attempt.accounted != (budgetRunSettlementOutcome{}) || len(attempt.holds) != 2 {
				t.Fatal("the overflowing root partially accounted a candidate")
			}
		}
	}

	// Disjoint roots can account a charge or void despite the first root's overflow.
	siblingRoot := budgetLedgerRunScope{RunId: NewId(), AgentId: NewId(), BudgetId: NewId(), CapNanoUsd: 100}
	fixture.state.scopes = append(fixture.state.scopes, budgetRunSettlementScope{
		tally: budgetLedgerRunTally{Scope: siblingRoot, HeldNanoUsd: 7},
	})
	fixture.addAttempt(t, 7, siblingRoot)
	disjointAmount := int64(9)
	for _, candidate := range []budgetRunSettlementVerifiedFact{
		fixture.fact(t, fixture.message(2, "operation", "settled", &disjointAmount)),
		fixture.fact(t, fixture.message(2, "operation", "void", nil)),
	} {
		first := requireBudgetRunSettlement(t, fixture.state, fact, candidate)
		reverse := requireBudgetRunSettlement(t, fixture.state, candidate, fact)
		silent := requireBudgetRunSettlement(t, reverse.state)
		if !reflect.DeepEqual(first, reverse) || !reflect.DeepEqual(first, silent) {
			t.Fatal("an independent root's accounting depended on observation order or replay")
		}
		requireBudgetRunSettlementScope(t, first, 0, 10, maxAmount-10, 0, 0, false)
		requireBudgetRunSettlementScope(t, first, 3, 0, candidate.outcome.amountNanoUsd, 100-candidate.outcome.amountNanoUsd, 0, true)
		if first.state.attempts[2].accounted != candidate.outcome {
			t.Fatal("overflow of an unrelated root blocked a verified terminal update")
		}
	}
}
