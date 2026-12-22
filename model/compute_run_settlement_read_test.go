package model

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"
)

type testRunSettlementReadEnv struct {
	operator.Env
	db operator.Db
}

func (self testRunSettlementReadEnv) Db() (operator.Db, error) {
	return self.db, nil
}

type testRunSettlementOperationRow struct {
	op  ComputeOp
	raw *string
}

type testRunSettlementSnapshot struct {
	operations  []testRunSettlementOperationRow
	bookings    []ComputeCharge
	bookedUnits *string
}

// Each callback receives the snapshot that stood at its start. The test can publish a successor
// when the operation query closes, or retry after a callback returned a candidate.
type testRunSettlementReadDb struct {
	t              *testing.T
	current        testRunSettlementSnapshot
	afterOperation func()
	beforeCommit   func() error
}

func (self *testRunSettlementReadDb) Db(context.Context, func(operator.DbConn) error, ...operator.DbOption) error {
	return errors.New("settlement read opened a connection outside its transaction")
}

func (self *testRunSettlementReadDb) Tx(ctx context.Context, callback func(operator.DbTx) error, options ...operator.DbOption) error {
	self.t.Helper()
	if !slices.Equal(options, []operator.DbOption{operator.DbIsolationRepeatableRead, operator.DbReadOnly}) {
		self.t.Fatalf("transaction options %v, want read-only repeatable read", options)
	}
	for range 2 {
		tx := &testRunSettlementReadTx{snapshot: self.current, afterOperation: self.afterOperation}
		err := callback(tx)
		if tx.rows != nil && !tx.rows.closed {
			self.t.Fatal("reader returned with rows still open")
		}
		if err != nil || self.beforeCommit == nil {
			return err
		}
		if err := self.beforeCommit(); !errors.Is(err, operator.ErrDbRerun) {
			return err
		}
	}
	self.t.Fatal("fixture exhausted its transaction attempts")
	return nil
}

type testRunSettlementReadTx struct {
	operator.DbTx
	snapshot       testRunSettlementSnapshot
	afterOperation func()
	rows           *testRunSettlementReadRows
}

func (self *testRunSettlementReadTx) Query(ctx context.Context, sql string, args ...any) (operator.DbRows, error) {
	rows := &testRunSettlementReadRows{}
	switch sql {
	case `SELECT ` + computeOpColumns + ` FROM compute_op WHERE op_key = $1 AND network_id = $2`:
		if self.rows != nil || len(args) != 2 {
			return nil, errors.New("operation query must be first and name one operation and network")
		}
		rows.onClose = self.afterOperation
		for _, row := range self.snapshot.operations {
			op := row.op
			if op.OpKey == args[0] && op.NetworkId == args[1] {
				rows.values = append(rows.values, []any{
					op.OpKey, op.NetworkId, op.Shard, int16(op.State), int16(op.Kind), op.SubjectRef, op.Attempt,
					op.SidecarId, op.AgentId, op.MemberId, op.EnclaveId, op.CatalogId, op.CatalogVersion, op.Provider,
					op.PriceRead, op.ProviderRef, op.HoldNanoUsd, op.ReserveNanoUsd, op.CostliestNanoUsd, op.StartTime, row.raw, op.ProjectionDropped, op.BindingBudget,
				})
			}
		}
	case `SELECT ` + computeChargeColumns + ` FROM compute_charge WHERE charge_id = $1 AND network_id = $2 AND start_time = $3`:
		if self.rows == nil || !self.rows.closed || len(args) != 3 {
			return nil, errors.New("booking query must follow the operation and name the exact charge, network and start")
		}
		start, ok := args[2].(time.Time)
		if !ok {
			return nil, errors.New("booking query requires a persisted start instant")
		}
		for _, charge := range self.snapshot.bookings {
			if charge.ChargeId == args[0] && charge.NetworkId == args[1] && charge.StartTime.Equal(start) {
				var units string
				if self.snapshot.bookedUnits != nil {
					units = *self.snapshot.bookedUnits
				} else {
					data, err := charge.Units.Json()
					if err != nil {
						return nil, err
					}
					units = string(data)
				}
				rows.values = append(rows.values, []any{
					charge.ChargeId, charge.NetworkId, int16(charge.Kind), charge.SubjectRef, charge.SidecarId,
					charge.AgentId, charge.MemberId, charge.EnclaveId, charge.CatalogId, charge.Provider, units,
					charge.AmountNanoUsd, charge.CostNanoUsd, charge.AbsorbedNanoUsd, charge.OverrunNanoUsd, charge.StartTime,
					charge.EndTime, charge.SettleTime, charge.DeclaredId, charge.BindingBudget,
				})
			}
		}
	default:
		return nil, fmt.Errorf("unexpected settlement query %q", sql)
	}
	self.rows = rows
	return rows, nil
}

type testRunSettlementReadRows struct {
	values  [][]any
	next    int
	closed  bool
	onClose func()
}

func (self *testRunSettlementReadRows) Next() bool {
	self.next++
	return self.next <= len(self.values)
}

func (self *testRunSettlementReadRows) Scan(dest ...any) error {
	values := self.values[self.next-1]
	if len(dest) != len(values) {
		return fmt.Errorf("scanned %d columns, want %d", len(dest), len(values))
	}
	for i, value := range values {
		target := reflect.ValueOf(dest[i]).Elem()
		source := reflect.ValueOf(value)
		if source.Type() != target.Type() {
			return fmt.Errorf("column %d scans into %v, want %v", i, target.Type(), source.Type())
		}
		target.Set(source)
	}
	return nil
}

func (self *testRunSettlementReadRows) Err() error {
	return nil
}

func (self *testRunSettlementReadRows) Close() {
	if !self.closed && self.onClose != nil {
		self.onClose()
	}
	self.closed = true
}

func (self *testRunSettlementReadDb) read(expected computeRunSettlementIdentity) (computeRunSettlementObservation, error) {
	return readComputeRunSettlement(testRunSettlementReadEnv{db: self}, self.t.Context(), DefaultComputeLedgerSettings(), expected)
}

func TestComputeRunSettlementReadKeepsOneSnapshot(t *testing.T) {
	expected, operation, raw := testComputeRunSettlementOperation(t, 120)
	operation.State = ComputeOpStateApplied
	booked, err := ComputeChargeOf(&operation)
	if err != nil {
		t.Fatal(err)
	}
	open := operation
	open.State, open.Outcome = ComputeOpStateOpen, nil
	db := &testRunSettlementReadDb{
		t:       t,
		current: testRunSettlementSnapshot{operations: []testRunSettlementOperationRow{{op: open}}},
	}
	bookedSnapshot := testRunSettlementSnapshot{
		operations: []testRunSettlementOperationRow{{op: operation, raw: new(string(raw))}},
		bookings:   []ComputeCharge{*booked},
	}
	db.afterOperation = func() {
		db.current = bookedSnapshot
		db.afterOperation = nil
	}
	if got, err := db.read(expected); err != nil || got != (computeRunSettlementObservation{}) {
		t.Fatalf("booking during the open snapshot yielded %+v, %v", got, err)
	}
	if got, err := db.read(expected); err != nil || got != (computeRunSettlementObservation{kind: computeRunSettlementObservedCharge, amountNanoUsd: 120}) {
		t.Fatalf("fresh snapshot after booking yielded %+v, %v", got, err)
	}
}

func TestComputeRunSettlementReadScopesNetworkAndCharge(t *testing.T) {
	expected, operation, raw := testComputeRunSettlementOperation(t, 120)
	operation.State = ComputeOpStateApplied
	booked, err := ComputeChargeOf(&operation)
	if err != nil {
		t.Fatal(err)
	}
	otherNetwork := operation
	otherNetwork.NetworkId = operator.Id{11}
	otherCharge := *booked
	otherCharge.ChargeId = operator.Id{12}
	otherStart := *booked
	otherStart.StartTime = otherStart.StartTime.Add(time.Microsecond)
	crossedCharge := *booked
	crossedCharge.NetworkId = otherNetwork.NetworkId
	// The exact booking key in a different network supplies no part of this observation,
	// and the booking in the requested network cannot substitute for its missing operation.
	db := &testRunSettlementReadDb{t: t, current: testRunSettlementSnapshot{
		operations: []testRunSettlementOperationRow{{op: otherNetwork, raw: new(string(raw))}},
		bookings:   []ComputeCharge{*booked, crossedCharge},
	}}
	if got, err := db.read(expected); err != nil || got != (computeRunSettlementObservation{}) {
		t.Fatalf("cross-network operation and booked-only charge yielded %+v, %v", got, err)
	}
	db.current.operations = []testRunSettlementOperationRow{{op: operation, raw: new(string(raw))}}
	db.current.bookings = []ComputeCharge{otherCharge, otherStart, crossedCharge, *booked}
	if got, err := db.read(expected); err != nil || got != (computeRunSettlementObservation{kind: computeRunSettlementObservedCharge, amountNanoUsd: 120}) {
		t.Fatalf("exact booking among wrong-key rows yielded %+v, %v", got, err)
	}
	db.current.bookings[3].SubjectRef = operator.Id{13}
	if got, err := db.read(expected); !errors.Is(err, ErrComputeOpArgs) || got != (computeRunSettlementObservation{}) {
		t.Fatalf("exact key with the wrong booked subject yielded %+v, %v", got, err)
	}
	expected.startTime = expected.startTime.Add(time.Microsecond)
	if got, err := db.read(expected); !errors.Is(err, ErrComputeOpArgs) || got != (computeRunSettlementObservation{}) {
		t.Fatalf("wrong expected start yielded %+v, %v", got, err)
	}
}

func TestComputeRunSettlementReadPreservesNullableOutcome(t *testing.T) {
	expected, operation, raw := testComputeRunSettlementOperation(t, 0)
	void := operation
	void.State, void.Outcome = ComputeOpStateVoid, nil
	db := &testRunSettlementReadDb{t: t}
	for _, test := range []struct {
		name string
		row  testRunSettlementOperationRow
		kind computeRunSettlementObservationKind
		err  error
	}{
		{name: "committed void with SQL NULL", row: testRunSettlementOperationRow{op: void}, kind: computeRunSettlementObservedVoid},
		{name: "void with JSON null", row: testRunSettlementOperationRow{op: void, raw: new("null")}, err: ErrComputeOpArgs},
		{name: "settled with SQL NULL", row: testRunSettlementOperationRow{op: operation}, err: ErrComputeOpArgs},
		{name: "explicit zero amount", row: testRunSettlementOperationRow{op: operation, raw: new(string(raw))}, kind: computeRunSettlementObservedCharge},
		{name: "case-alias amount", row: testRunSettlementOperationRow{
			op: operation, raw: new(strings.Replace(string(raw), "amount_nano_usd", "AMOUNT_NANO_USD", 1)),
		}, err: ErrComputeOpArgs},
	} {
		db.current.operations = []testRunSettlementOperationRow{test.row}
		want := computeRunSettlementObservation{kind: test.kind}
		if got, err := db.read(expected); !errors.Is(err, test.err) || got != want {
			t.Errorf("%s yielded %+v, %v, want %+v, %v", test.name, got, err, want, test.err)
		}
	}
}

func TestComputeRunSettlementReadRequiresBookedUnitsObject(t *testing.T) {
	expected, operation, _ := testComputeRunSettlementOperation(t, 0)
	operation.State = ComputeOpStateApplied
	operation.Outcome.Units = ComputeUnits{}
	raw, err := operation.Outcome.Json()
	if err != nil {
		t.Fatal(err)
	}
	booked, err := ComputeChargeOf(&operation)
	if err != nil {
		t.Fatal(err)
	}
	db := &testRunSettlementReadDb{t: t, current: testRunSettlementSnapshot{
		operations: []testRunSettlementOperationRow{{op: operation, raw: new(string(raw))}},
		bookings:   []ComputeCharge{*booked},
	}}
	for _, test := range []struct {
		units string
		err   error
	}{
		{units: `{}`},
		{units: `{ "input_tokens": 0 }`},
		{units: `null`, err: ErrComputeOpArgs},
		{units: `{"input_tokens":null}`, err: ErrComputeOpArgs},
		{units: `[]`, err: ErrComputeOpArgs},
		{units: `{"input_tokens":"0"}`, err: ErrComputeOpArgs},
	} {
		db.current.bookedUnits = &test.units
		want := computeRunSettlementObservation{}
		if test.err == nil {
			want.kind = computeRunSettlementObservedCharge
		}
		if got, err := db.read(expected); !errors.Is(err, test.err) || got != want {
			t.Errorf("booked units %q yielded %+v, %v, want %+v, %v", test.units, got, err, want, test.err)
		}
	}
}

func TestComputeRunSettlementReadDiscardsUncommittedAndRetriedResults(t *testing.T) {
	expected, operation, raw := testComputeRunSettlementOperation(t, 120)
	db := &testRunSettlementReadDb{t: t, current: testRunSettlementSnapshot{
		operations: []testRunSettlementOperationRow{{op: operation, raw: new(string(raw))}},
	}}
	commitFailed := errors.New("synthetic transaction commit failed")
	db.beforeCommit = func() error { return commitFailed }
	if got, err := db.read(expected); !errors.Is(err, commitFailed) || got != (computeRunSettlementObservation{}) {
		t.Fatalf("failed transaction yielded %+v, %v", got, err)
	}
	db.beforeCommit = func() error {
		db.beforeCommit = nil
		db.current = testRunSettlementSnapshot{}
		return operator.ErrDbRerun
	}
	if got, err := db.read(expected); err != nil || got != (computeRunSettlementObservation{}) {
		t.Fatalf("successful retry without an operation yielded %+v, %v", got, err)
	}
}

// A substitution may also pass a reservation. The observer must retain the
// admitted identity and verify both details against the final charge.
func TestComputeRunSettlementReadOverrunDetails(t *testing.T) {
	expected, op, _ := testComputeRunSettlementOperation(t, 120)
	op.State = ComputeOpStateApplied
	op.ProjectionDropped = true
	op.Outcome.ServedId = "fixture-substitute"
	op.BindingBudget = new("agent_day")
	raw, err := op.Outcome.Json()
	if err != nil {
		t.Fatal(err)
	}
	booked, err := ComputeChargeOf(&op)
	if err != nil {
		t.Fatal(err)
	}
	db := &testRunSettlementReadDb{t: t, current: testRunSettlementSnapshot{
		operations: []testRunSettlementOperationRow{{op: op, raw: new(string(raw))}},
		bookings:   []ComputeCharge{*booked},
	}}
	if got, err := db.read(expected); err != nil || got.kind != computeRunSettlementObservedCharge || got.amountNanoUsd != 120 {
		t.Fatalf("substitution %+v %v", got, err)
	}
	for _, change := range []func(*ComputeCharge){
		func(c *ComputeCharge) { c.DeclaredId = nil },
		func(c *ComputeCharge) { c.CatalogId = new("wrong") },
		func(c *ComputeCharge) { c.BindingBudget = new("agent_month") },
	} {
		db.current.bookings[0] = *booked
		change(&db.current.bookings[0])
		if got, err := db.read(expected); !errors.Is(err, ErrComputeOpArgs) || got != (computeRunSettlementObservation{}) {
			t.Fatalf("conflicting overrun %+v %v", got, err)
		}
	}
}
