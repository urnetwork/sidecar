// A read-only projection over a coherent, committed Direct settlement snapshot.

package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// The broker's independently expected identity for one admitted operation.
type computeRunSettlementIdentity struct {
	operationId    operator.Id
	requestId      operator.Id
	networkId      operator.Id
	sidecarId      operator.Id
	agentId        operator.Id
	memberId       *operator.Id
	provider       int16
	catalogId      string
	catalogVersion int64
	// The provider exposure record's original read instant, in Unix milliseconds.
	priceRead int64
	startTime time.Time
}

// Whether the expected identity supplies both the actor and the operation's committed price pin.
func (self computeRunSettlementIdentity) valid() bool {
	zero := operator.Id{}
	return self.operationId != zero && self.requestId != zero && self.networkId != zero && self.sidecarId != zero &&
		self.agentId != zero && (self.memberId == nil || *self.memberId != zero) && 0 < self.provider &&
		self.catalogId != "" && 0 < self.catalogVersion && 0 < self.priceRead && !self.startTime.IsZero()
}

// The identity carried by an operation before and after settlement, with nil member for a network-owned line.
func (self computeRunSettlementIdentity) matches(op *ComputeOp) bool {
	return op.OpKey == self.operationId && op.SubjectRef == self.requestId && op.NetworkId == self.networkId &&
		op.SidecarId == self.sidecarId && op.AgentId != nil && *op.AgentId == self.agentId &&
		reflect.DeepEqual(op.MemberId, self.memberId) && op.Provider == self.provider &&
		op.CatalogId != nil && *op.CatalogId == self.catalogId &&
		op.CatalogVersion != nil && *op.CatalogVersion == self.catalogVersion &&
		op.PriceRead != nil && *op.PriceRead == self.priceRead && op.StartTime.Equal(self.startTime)
}

// Which final state the supplied rows can support. Its zero value means no terminal candidate.
type computeRunSettlementObservationKind uint8

const (
	computeRunSettlementObservedCharge computeRunSettlementObservationKind = iota + 1
	computeRunSettlementObservedVoid
)

// The candidate final state, with the whole original network amount only when charged.
type computeRunSettlementObservation struct {
	kind          computeRunSettlementObservationKind
	amountNanoUsd int64
}

// Projects the supplied committed snapshot without reading storage. The owner supplies the exact
// expected identity, row fields and original outcome JSON from one trusted read, with nil for SQL
// NULL. If present, booked comes from that same snapshot. The result carries no independent proof.
func observeComputeRunSettlement(settings *ComputeLedgerSettings, expected computeRunSettlementIdentity, op *ComputeOp, outcomeJSON []byte, booked *ComputeCharge) (computeRunSettlementObservation, error) {
	empty := computeRunSettlementObservation{}
	if settings == nil || !expected.valid() {
		return empty, fmt.Errorf("%w: incomplete expected direct settlement identity", ErrComputeOpArgs)
	}
	if op == nil {
		if outcomeJSON != nil {
			return empty, fmt.Errorf("%w: a settlement outcome has no operation", ErrComputeOpArgs)
		}
		// After operation cleanup, the booked row cannot supply the missing Direct identity.
		return empty, nil
	}
	if !expected.matches(op) || op.Kind != ComputeChargeKindInference || op.CostliestNanoUsd == nil ||
		op.ProviderRef != nil || op.Attempt != nil || op.EnclaveId != nil {
		return empty, fmt.Errorf("%w: the row does not match the admitted direct operation", ErrComputeOpArgs)
	}
	if err := ComputeOpCheck(settings, op); err != nil {
		return empty, err
	}

	switch op.State {
	case ComputeOpStateOpen, ComputeOpStateVoid:
		if outcomeJSON != nil || op.Outcome != nil || booked != nil {
			return empty, fmt.Errorf("%w: an open or void direct operation has settlement evidence", ErrComputeOpArgs)
		}
		if op.State == ComputeOpStateVoid {
			return computeRunSettlementObservation{kind: computeRunSettlementObservedVoid}, nil
		}
		return empty, nil
	case ComputeOpStateSettled, ComputeOpStateApplied:
	default:
		return empty, fmt.Errorf("%w: unsupported direct operation state", ErrComputeOpArgs)
	}

	outcome, err := parseComputeRunSettlementOutcome(outcomeJSON)
	if err != nil {
		return empty, err
	}
	if outcome.ServedId != "" && !computeOpTokenValid(outcome.ServedId, settings.CatalogIdMaxByteCount) {
		return empty, fmt.Errorf("%w: invalid served model", ErrComputeOpArgs)
	}
	if op.Outcome != nil {
		stored := *op.Outcome
		stored.EndTime, stored.SettleTime = stored.EndTime.UTC(), stored.SettleTime.UTC()
		if stored != *outcome {
			return empty, fmt.Errorf("%w: the typed outcome and original stored outcome differ", ErrComputeOpArgs)
		}
	}
	if booked != nil {
		settled := *op
		settled.Outcome = outcome
		canonical, err := ComputeChargeOf(&settled)
		if err != nil {
			return empty, err
		}
		// Booking encodes these instants as PostgreSQL timestamptz, at microsecond precision.
		// The operation outcome still carries its original JSON timestamps.
		canonical.EndTime = canonical.EndTime.Truncate(time.Microsecond)
		canonical.SettleTime = canonical.SettleTime.Truncate(time.Microsecond)
		observed := *booked
		observed.StartTime = observed.StartTime.UTC()
		observed.EndTime, observed.SettleTime = observed.EndTime.UTC(), observed.SettleTime.UTC()
		if !reflect.DeepEqual(&observed, canonical) {
			return empty, fmt.Errorf("%w: the booked charge differs from the committed direct operation", ErrComputeOpArgs)
		}
	}
	return computeRunSettlementObservation{kind: computeRunSettlementObservedCharge, amountNanoUsd: outcome.AmountNanoUsd}, nil
}

// Reads one object without collapsing duplicate visible keys, including when one value is null.
func computeRunSettlementObject(data []byte) (map[string]json.RawMessage, bool) {
	if !json.Valid(data) {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, false
	}
	fields := map[string]json.RawMessage{}
	for decoder.More() {
		field, err := decoder.Token()
		name, named := field.(string)
		if _, duplicate := fields[name]; err != nil || !named || duplicate {
			return nil, false
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		fields[name] = value
	}
	return fields, true
}

// Checks the raw units object before the typed decoder can give a present null count a zero value.
// An absent count in a sparse object retains its existing zero default.
func validComputeRunSettlementUnitsEncoding(data []byte) bool {
	fields, ok := computeRunSettlementObject(data)
	if !ok {
		return false
	}
	for _, count := range fields {
		if bytes.Equal(bytes.TrimSpace(count), []byte("null")) {
			return false
		}
	}
	return true
}

// Checks visible canonical JSON keys before the existing outcome decoder, which otherwise accepts
// case-insensitive field names. The storage read can change key order and whitespace.
func parseComputeRunSettlementOutcome(data []byte) (*ComputeOpOutcome, error) {
	malformed := fmt.Errorf("%w: invalid direct settlement outcome encoding", ErrComputeOpArgs)
	fields, ok := computeRunSettlementObject(data)
	if !ok {
		return nil, malformed
	}
	for name := range fields {
		switch name {
		case "served_id", "units", "amount_nano_usd", "cost_nano_usd", "absorbed_nano_usd", "end_time", "settle_time":
		default:
			return nil, malformed
		}
	}
	if !validComputeRunSettlementUnitsEncoding(fields["units"]) {
		return nil, malformed
	}
	outcome, err := ParseComputeOpOutcome(data)
	if err != nil {
		return nil, malformed
	}
	if _, present := fields["served_id"]; present && outcome.ServedId == "" {
		return nil, malformed
	}
	if outcome.AmountNanoUsd < 0 || computeLuaMaxExactInteger < outcome.AmountNanoUsd || outcome.CostNanoUsd < 0 ||
		outcome.AbsorbedNanoUsd != 0 || outcome.EndTime.IsZero() || outcome.SettleTime.IsZero() {
		return nil, fmt.Errorf("%w: invalid committed direct settlement values", ErrComputeOpArgs)
	}
	return outcome, nil
}
