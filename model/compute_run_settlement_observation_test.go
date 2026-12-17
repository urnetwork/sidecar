package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// One committed Direct row with a separate expected identity and original outcome encoding.
func testComputeRunSettlementOperation(t *testing.T, amount int64) (computeRunSettlementIdentity, ComputeOp, []byte) {
	t.Helper()
	identity := computeRunSettlementIdentity{
		operationId: operator.Id{1}, requestId: operator.Id{2}, networkId: operator.Id{3},
		sidecarId: operator.Id{4}, agentId: operator.Id{5}, memberId: &operator.Id{6},
		provider: 2, catalogId: "fixture-direct", catalogVersion: 7, priceRead: 1_796_472_000_000,
		startTime: time.Date(2026, time.December, 5, 12, 0, 0, 0, time.UTC),
	}
	agent, member := identity.agentId, *identity.memberId
	catalog, version, priceRead := identity.catalogId, identity.catalogVersion, identity.priceRead
	costliest := int64(80)
	outcome := &ComputeOpOutcome{
		Units: ComputeUnits{InputTokens: 12, OutputTokens: 6, CachedTokens: 2}, AmountNanoUsd: amount, CostNanoUsd: 17,
		EndTime: identity.startTime.Add(time.Minute), SettleTime: identity.startTime.Add(2 * time.Minute),
	}
	data, err := outcome.Json()
	if err != nil {
		t.Fatal(err)
	}
	op := ComputeOp{
		OpKey: identity.operationId, SubjectRef: identity.requestId, NetworkId: identity.networkId, SidecarId: identity.sidecarId,
		AgentId: &agent, MemberId: &member, Provider: identity.provider, CatalogId: &catalog, CatalogVersion: &version,
		PriceRead: &priceRead, StartTime: identity.startTime, State: ComputeOpStateSettled, Kind: ComputeChargeKindInference,
		HoldNanoUsd: 30, ReserveNanoUsd: 50, CostliestNanoUsd: &costliest, Outcome: outcome,
	}
	return identity, op, data
}

// Invalid rows never produce a candidate, including when the input carries a typed default.
func requireComputeRunSettlementRefusal(t *testing.T, name string, identity computeRunSettlementIdentity, op *ComputeOp, raw []byte, booked *ComputeCharge) {
	t.Helper()
	observation, err := observeComputeRunSettlement(DefaultComputeLedgerSettings(), identity, op, raw, booked)
	if observation != (computeRunSettlementObservation{}) || !errors.Is(err, ErrComputeOpArgs) {
		t.Fatalf("%s produced a candidate or returned the wrong refusal: %+v, %v", name, observation, err)
	}
}

// Returns the whole amount from the original row under both committed charged states.
func TestComputeRunSettlementObservationPresentOperation(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	for _, amount := range []int64{0, 120, computeLuaMaxExactInteger} {
		identity, op, data := testComputeRunSettlementOperation(t, amount)
		for _, state := range []ComputeOpState{ComputeOpStateSettled, ComputeOpStateApplied} {
			op.State = state
			got, err := observeComputeRunSettlement(settings, identity, &op, data, nil)
			if err != nil || got.kind != computeRunSettlementObservedCharge || got.amountNanoUsd != amount {
				t.Fatalf("%v amount %d yielded %+v, %v", state, amount, got, err)
			}
		}
	}

	identity, op, _ := testComputeRunSettlementOperation(t, 0)
	identity.memberId, op.MemberId = nil, nil
	// The same stored object can be read in another key order, with space and no typed adapter.
	op.Outcome = nil
	reordered := []byte(`{
		"settle_time": "2026-12-05T12:02:00Z",
		"cost_nano_usd": 17,
		"end_time": "2026-12-05T12:01:00Z",
		"amount_nano_usd": 0,
		"units": {"input_tokens": 12, "output_tokens": 6, "cached_tokens": 2},
		"absorbed_nano_usd": 0
	}`)
	got, err := observeComputeRunSettlement(settings, identity, &op, reordered, nil)
	if err != nil || got != (computeRunSettlementObservation{kind: computeRunSettlementObservedCharge}) {
		t.Fatalf("explicit charged zero in reordered JSON yielded %+v, %v", got, err)
	}
}

// Verifies that the original encoding supplies the exact amount field and valid committed values.
func TestComputeRunSettlementObservationRequiresExplicitAmount(t *testing.T) {
	identity, op, raw := testComputeRunSettlementOperation(t, 120)
	alter := func(from, to string) []byte {
		t.Helper()
		source := string(raw)
		changed := strings.Replace(source, from, to, 1)
		if changed == source {
			t.Fatalf("fixture did not contain %s", from)
		}
		return []byte(changed)
	}
	originalAmount := `"amount_nano_usd":120`
	for _, test := range []struct {
		name string
		data []byte
	}{
		{name: "missing amount", data: alter(originalAmount+",", "")},
		{name: "null amount", data: alter(originalAmount, `"amount_nano_usd":null`)},
		{name: "uppercase only", data: alter(originalAmount, `"AMOUNT_NANO_USD":120`)},
		{name: "conflicting case alias", data: alter(originalAmount, originalAmount+`,"AMOUNT_NANO_USD":0`)},
		{name: "duplicate visible key", data: alter(originalAmount, originalAmount+`,"amount_nano_usd":0`)},
		{name: "negative amount", data: alter(originalAmount, `"amount_nano_usd":-1`)},
		{name: "above maximum", data: alter(originalAmount, `"amount_nano_usd":9007199254740992`)},
		{name: "amount is text", data: alter(originalAmount, `"amount_nano_usd":"120"`)},
		{name: "nonzero absorbed", data: alter(`"absorbed_nano_usd":0`, `"absorbed_nano_usd":12`)},
		{name: "negative cost", data: alter(`"cost_nano_usd":17`, `"cost_nano_usd":-1`)},
		{name: "invalid units", data: alter(`"input_tokens":12`, `"input_tokens":-1`)},
		{name: "null unit count", data: alter(`"input_tokens":12`, `"input_tokens":null`)},
		{name: "duplicate unit count", data: alter(`"input_tokens":12`, `"input_tokens":7,"input_tokens":12`)},
		{name: "duplicate unit count hides null", data: alter(`"input_tokens":12`, `"input_tokens":null,"input_tokens":12`)},
		{name: "unit case alias", data: alter(`"input_tokens":12`, `"input_tokens":12,"INPUT_TOKENS":12`)},
		{name: "null units", data: alter(`"units":{"input_tokens":12,"output_tokens":6,"cached_tokens":2,"cache_write_tokens":0,"seconds":0,"egress_bytes":0,"searches":0}`, `"units":null`)},
		{name: "missing end time", data: alter(`"end_time":"2026-12-05T12:01:00Z",`, "")},
		{name: "zero end time", data: alter(`"end_time":"2026-12-05T12:01:00Z"`, `"end_time":"0001-01-01T00:00:00Z"`)},
		{name: "zero settle time", data: alter(`"settle_time":"2026-12-05T12:02:00Z"`, `"settle_time":"0001-01-01T00:00:00Z"`)},
		{name: "non-SQL JSON null", data: []byte("null")},
		{name: "typed outcome without source"},
	} {
		// A copied typed value cannot rescue an invalid original. For the raw controls,
		// omit the typed value so a typed/raw disagreement cannot mask a missed check.
		row := op
		if test.data != nil {
			row.Outcome = nil
		}
		requireComputeRunSettlementRefusal(t, test.name, identity, &row, test.data, nil)
	}
	withAlias := alter(originalAmount, originalAmount+`,"AMOUNT_NANO_USD":0`)
	if decoded, err := ParseComputeOpOutcome(withAlias); err != nil || decoded.AmountNanoUsd != 0 {
		t.Fatalf("the alias fixture did not reproduce the typed-zero ambiguity: %+v, %v", decoded, err)
	}
	changed := *op.Outcome
	changed.AmountNanoUsd = 0
	op.Outcome = &changed
	requireComputeRunSettlementRefusal(t, "typed outcome differs from raw", identity, &op, raw, nil)
}

// Only the exact committed void row with a SQL NULL outcome supplies a void.
func TestComputeRunSettlementObservationNeverInfersVoid(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	identity, charged, raw := testComputeRunSettlementOperation(t, 120)
	operation := charged
	operation.Outcome = nil
	if got, err := observeComputeRunSettlement(settings, identity, nil, nil, nil); err != nil || got != (computeRunSettlementObservation{}) {
		t.Fatalf("absent operation yielded %+v, %v", got, err)
	}
	requireComputeRunSettlementRefusal(t, "no operation for raw outcome", identity, nil, raw, nil)

	for _, state := range []ComputeOpState{ComputeOpStateOpen, ComputeOpStateVoid} {
		operation.State = state
		expected := computeRunSettlementObservation{}
		if state == ComputeOpStateVoid {
			expected.kind = computeRunSettlementObservedVoid
		}
		got, err := observeComputeRunSettlement(settings, identity, &operation, nil, nil)
		if err != nil || got != expected {
			t.Fatalf("SQL NULL outcome for %v yielded %+v, %v", state, got, err)
		}
		for _, nonNull := range [][]byte{raw, []byte("null"), []byte{}, []byte("{")} {
			requireComputeRunSettlementRefusal(t, "non-NULL payload on "+state.String(), identity, &operation, nonNull, nil)
		}
		typed := operation
		typed.Outcome = charged.Outcome
		requireComputeRunSettlementRefusal(t, "typed outcome on "+state.String(), identity, &typed, nil, nil)
	}
	crossed := operation
	crossed.State, crossed.EnclaveId = ComputeOpStateVoid, &operator.Id{10}
	requireComputeRunSettlementRefusal(t, "crossed enclave on void", identity, &crossed, nil, nil)
	operation.State = ComputeOpState(99)
	requireComputeRunSettlementRefusal(t, "invalid state", identity, &operation, nil, nil)
}

// Neither a nearby row nor an unproved identity can stand for this admitted operation.
func TestComputeRunSettlementObservationBindsCompleteSubject(t *testing.T) {
	identity, op, raw := testComputeRunSettlementOperation(t, 120)
	for _, test := range []struct {
		name   string
		change func(*ComputeOp)
	}{
		{name: "operation", change: func(row *ComputeOp) { row.OpKey = operator.Id{10} }},
		{name: "request", change: func(row *ComputeOp) { row.SubjectRef = operator.Id{10} }},
		{name: "network", change: func(row *ComputeOp) { row.NetworkId = operator.Id{10} }},
		{name: "sidecar", change: func(row *ComputeOp) { row.SidecarId = operator.Id{10} }},
		{name: "agent", change: func(row *ComputeOp) { row.AgentId = &operator.Id{10} }},
		{name: "absent agent", change: func(row *ComputeOp) { row.AgentId = nil }},
		{name: "member", change: func(row *ComputeOp) { row.MemberId = &operator.Id{10} }},
		{name: "absent member", change: func(row *ComputeOp) { row.MemberId = nil }},
		{name: "provider", change: func(row *ComputeOp) { row.Provider++ }},
		{name: "catalog", change: func(row *ComputeOp) { id := "other"; row.CatalogId = &id }},
		{name: "catalog version", change: func(row *ComputeOp) { version := *row.CatalogVersion + 1; row.CatalogVersion = &version }},
		{name: "exposure read instant", change: func(row *ComputeOp) { read := *row.PriceRead + 1; row.PriceRead = &read }},
		{name: "missing exposure read instant", change: func(row *ComputeOp) { row.PriceRead = nil }},
		{name: "original start", change: func(row *ComputeOp) { row.StartTime = row.StartTime.Add(time.Second) }},
		{name: "charge kind", change: func(row *ComputeOp) { row.Kind = ComputeChargeKindWebSearch }},
		{name: "TEE path", change: func(row *ComputeOp) { row.CostliestNanoUsd = nil }},
		{name: "provider reference", change: func(row *ComputeOp) { ref := "ref"; row.ProviderRef = &ref }},
		{name: "search attempt", change: func(row *ComputeOp) { attempt := int16(1); row.Attempt = &attempt }},
		{name: "enclave attribution", change: func(row *ComputeOp) { row.EnclaveId = &operator.Id{10} }},
		{name: "negative hold", change: func(row *ComputeOp) { row.HoldNanoUsd = -1 }},
		{name: "negative reserve", change: func(row *ComputeOp) { row.ReserveNanoUsd = -1 }},
		{name: "hold past reserve", change: func(row *ComputeOp) { row.HoldNanoUsd = row.ReserveNanoUsd + 1 }},
		{name: "reserve past costliest", change: func(row *ComputeOp) { row.ReserveNanoUsd = *row.CostliestNanoUsd + 1 }},
		{name: "costliest past maximum", change: func(row *ComputeOp) { value := computeLuaMaxExactInteger + 1; row.CostliestNanoUsd = &value }},
	} {
		row := op
		test.change(&row)
		requireComputeRunSettlementRefusal(t, test.name, identity, &row, raw, nil)
	}
	identity.agentId = operator.Id{}
	requireComputeRunSettlementRefusal(t, "incomplete expected identity", identity, nil, nil, nil)
}

// The canonical booked row corroborates the still-present operation, retaining the whole charge.
func TestComputeRunSettlementObservationChecksBookedContinuity(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	identity, op, raw := testComputeRunSettlementOperation(t, 120)
	op.State = ComputeOpStateApplied
	booked, err := ComputeChargeOf(&op)
	if err != nil || booked.AmountNanoUsd != 120 || booked.OverrunNanoUsd != 70 {
		t.Fatalf("the canonical booked fixture did not preserve the whole charge and excess: %+v, %v", booked, err)
	}
	// Recorded instants denote the same values even if they are supplied in another zone.
	zone := time.FixedZone("fixture", 3600)
	booked.StartTime = booked.StartTime.In(zone)
	booked.EndTime, booked.SettleTime = booked.EndTime.In(zone), booked.SettleTime.In(zone)
	got, err := observeComputeRunSettlement(settings, identity, &op, raw, booked)
	if err != nil || got != (computeRunSettlementObservation{kind: computeRunSettlementObservedCharge, amountNanoUsd: 120}) {
		t.Fatalf("canonical booked continuity yielded %+v, %v", got, err)
	}
	if got, err := observeComputeRunSettlement(settings, identity, nil, nil, booked); err != nil || got != (computeRunSettlementObservation{}) {
		t.Fatalf("booked-only supplied a terminal candidate: %+v, %v", got, err)
	}
}

// Booking truncates submicrosecond JSON times to the instants stored in PostgreSQL.
func TestComputeRunSettlementObservationMatchesBookedTimestampPrecision(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	identity, op, _ := testComputeRunSettlementOperation(t, 120)
	op.State = ComputeOpStateApplied
	op.Outcome.EndTime = op.Outcome.EndTime.Add(123456789 * time.Nanosecond)
	op.Outcome.SettleTime = op.Outcome.SettleTime.Add(654321999 * time.Nanosecond)
	raw, err := op.Outcome.Json()
	if err != nil {
		t.Fatal(err)
	}
	booked, err := ComputeChargeOf(&op)
	if err != nil {
		t.Fatal(err)
	}
	booked.EndTime = op.StartTime.Add(time.Minute + 123456*time.Microsecond)
	booked.SettleTime = op.StartTime.Add(2*time.Minute + 654321*time.Microsecond)
	got, err := observeComputeRunSettlement(settings, identity, &op, raw, booked)
	if err != nil || got != (computeRunSettlementObservation{kind: computeRunSettlementObservedCharge, amountNanoUsd: 120}) {
		t.Fatalf("booked timestamps at the persisted precision yielded %+v, %v", got, err)
	}

	wrongEnd := *booked
	wrongEnd.EndTime = wrongEnd.EndTime.Add(time.Microsecond)
	requireComputeRunSettlementRefusal(t, "booked end moved by one microsecond", identity, &op, raw, &wrongEnd)
	wrongSettle := *booked
	wrongSettle.SettleTime = wrongSettle.SettleTime.Add(time.Microsecond)
	requireComputeRunSettlementRefusal(t, "booked settlement moved by one microsecond", identity, &op, raw, &wrongSettle)
}

// Any disagreement with the derived booked row leaves accounting without a terminal candidate.
func TestComputeRunSettlementObservationRefusesConflictingRows(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	identity, op, raw := testComputeRunSettlementOperation(t, 0)
	op.State = ComputeOpStateApplied
	booked, err := ComputeChargeOf(&op)
	if err != nil {
		t.Fatal(err)
	}
	input := func() []byte {
		snapshot, err := json.Marshal([]any{op, booked, raw})
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	original := input()
	for _, test := range []struct {
		name   string
		change func(*ComputeCharge)
	}{
		{name: "operation", change: func(row *ComputeCharge) { row.ChargeId = operator.Id{11} }},
		{name: "network", change: func(row *ComputeCharge) { row.NetworkId = operator.Id{11} }},
		{name: "actor", change: func(row *ComputeCharge) { row.SidecarId = operator.Id{11} }},
		{name: "request", change: func(row *ComputeCharge) { row.SubjectRef = operator.Id{11} }},
		{name: "kind", change: func(row *ComputeCharge) { row.Kind = ComputeChargeKindWebSearch }},
		{name: "missing agent", change: func(row *ComputeCharge) { row.AgentId = nil }},
		{name: "wrong member", change: func(row *ComputeCharge) { row.MemberId = &operator.Id{11} }},
		{name: "missing member", change: func(row *ComputeCharge) { row.MemberId = nil }},
		{name: "unexpected enclave", change: func(row *ComputeCharge) { row.EnclaveId = &operator.Id{11} }},
		{name: "missing catalog", change: func(row *ComputeCharge) { row.CatalogId = nil }},
		{name: "different catalog", change: func(row *ComputeCharge) { id := "other"; row.CatalogId = &id }},
		{name: "provider", change: func(row *ComputeCharge) { row.Provider++ }},
		{name: "units", change: func(row *ComputeCharge) { row.Units.CachedTokens++ }},
		{name: "amount", change: func(row *ComputeCharge) { row.AmountNanoUsd++ }},
		{name: "provider cost", change: func(row *ComputeCharge) { row.CostNanoUsd++ }},
		{name: "absorbed", change: func(row *ComputeCharge) { row.AbsorbedNanoUsd++ }},
		{name: "overrun", change: func(row *ComputeCharge) { row.OverrunNanoUsd++ }},
		{name: "start time", change: func(row *ComputeCharge) { row.StartTime = row.StartTime.Add(time.Second) }},
		{name: "end time", change: func(row *ComputeCharge) { row.EndTime = row.EndTime.Add(time.Second) }},
		{name: "settle time", change: func(row *ComputeCharge) { row.SettleTime = row.SettleTime.Add(time.Second) }},
	} {
		row := *booked
		test.change(&row)
		requireComputeRunSettlementRefusal(t, test.name, identity, &op, raw, &row)
	}
	crossed := op
	crossed.EnclaveId = &operator.Id{11}
	crossedBooked, err := ComputeChargeOf(&crossed)
	if err != nil || crossedBooked.EnclaveId == nil || *crossedBooked.EnclaveId != *crossed.EnclaveId {
		t.Fatalf("the crossed fixture did not book the same enclave: %+v, %v", crossedBooked, err)
	}
	requireComputeRunSettlementRefusal(t, "matching operation and booked charge with crossed enclave", identity, &crossed, raw, crossedBooked)
	for _, state := range []ComputeOpState{ComputeOpStateOpen, ComputeOpStateVoid} {
		historical := op
		historical.State, historical.Outcome = state, nil
		requireComputeRunSettlementRefusal(t, "zero booked amount with "+state.String(), identity, &historical, nil, booked)
	}
	for range 2 {
		got, err := observeComputeRunSettlement(settings, identity, &op, raw, booked)
		if err != nil || got != (computeRunSettlementObservation{kind: computeRunSettlementObservedCharge}) {
			t.Fatalf("equivalent committed zero yielded %+v, %v", got, err)
		}
	}
	if !bytes.Equal(original, input()) {
		t.Fatal("observation changed an input snapshot")
	}
}
