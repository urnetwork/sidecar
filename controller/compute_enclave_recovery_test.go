//go:build !sidecar_http && !ios_extension

package controller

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

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

func TestComputeRequestedIntervalRetriesAmbiguousStores(t *testing.T) {
	env := newTestEnclaveStoreEnv()
	ctx := context.Background()
	settings := model.DefaultComputeLedgerSettings()
	request := testEnclaveIntervalHold(env.clock.now, model.ComputeIntervalHoldRequested)

	// PostgreSQL committed the first open row but its reply was lost.
	env.store.lostCommitReply = true
	first, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || first == nil || first.Admitted || first.Finished || first.Refusal == nil ||
		first.Refusal.Reason != ComputeRefusalCapacity || env.store.inserts != 1 ||
		!slices.Equal(env.redis.calls, []string{"compute-hold-interval"}) {
		t.Fatalf("ambiguous first write: %+v, %v, inserts %d, Redis %v", first, err, env.store.inserts, env.redis.calls)
	}
	second, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || second == nil || !second.Admitted || second.OpKey != first.OpKey || env.store.inserts != 1 {
		t.Fatalf("retry of first write: %+v, %v, inserts %d", second, err, env.store.inserts)
	}

	// The same key now reuses a confirmed hold even if the claim read times out.
	env.redis.calls = nil
	env.store.claimError = context.DeadlineExceeded
	retry, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || retry == nil || retry.Admitted || retry.Finished || retry.Refusal == nil ||
		retry.Refusal.Reason != ComputeRefusalCapacity || !slices.Equal(env.redis.calls, []string{"compute-hold-interval"}) {
		t.Fatalf("ambiguous read of confirmed hold: %+v, %v, Redis %v", retry, err, env.redis.calls)
	}

	// Losing the confirm reply also leaves the original SQL row open and the hold reusable.
	env.store.claimError = nil
	delete(env.redis.replies, "compute-projection-confirm")
	retry, err = ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || retry == nil || retry.Admitted || retry.Finished || retry.Refusal == nil ||
		retry.Refusal.Reason != ComputeRefusalCapacity || env.store.rows[first.OpKey][3] != int16(model.ComputeOpStateOpen) {
		t.Fatalf("ambiguous confirmation: %+v, %v, row %v", retry, err, env.store.rows[first.OpKey])
	}
	env.redis.replies["compute-projection-confirm"] = []string{"confirmed"}
	again, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || again == nil || !again.Admitted || again.OpKey != first.OpKey || env.store.inserts != 1 {
		t.Fatalf("retry after recovery: %+v, %v, inserts %d", again, err, env.store.inserts)
	}
}

func TestComputeCanceledIntervalRemainsTerminalPastMemoExpiry(t *testing.T) {
	env := newTestEnclaveStoreEnv()
	ctx := context.Background()
	settings := model.DefaultComputeLedgerSettings()
	request := testEnclaveIntervalHold(env.clock.now, model.ComputeIntervalHoldRequested)
	first, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || first == nil || !first.Admitted {
		t.Fatalf("first hold: %+v, %v", first, err)
	}
	if state, err := ComputeReleaseInterval(env, ctx, settings, request.Source, request.At); err != nil || state != ComputeReleaseReleased {
		t.Fatalf("cancel: %s, %v", state, err)
	}
	callKey := testOpKeyId(0x44)
	call := slices.Clone(env.store.rows[first.OpKey])
	call[0], call[4] = callKey, int16(model.ComputeChargeKindInference)
	env.store.rows[callKey] = call

	env.clock.now = first.StartTime.Add(settings.ProjectionMemoTtl + time.Second)
	recovered, err := ComputeRecover(env, ctx, settings)
	retained := env.store.rows[first.OpKey]
	if err != nil || recovered == nil || recovered.VoidDeletedCount != 1 || env.store.rows[callKey] != nil ||
		retained == nil || retained[3] != int16(model.ComputeOpStateVoid) || retained[16] != int64(0) {
		t.Fatalf("void recovery: %+v, %v, retained %v", recovered, err, retained)
	}

	// Redis has no memo for the canceled slot. A new tentative hold must meet the original cancellation in SQL.
	again, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || again == nil || again.Admitted || !again.Finished || again.OpKey != first.OpKey || env.store.inserts != 1 {
		t.Fatalf("canceled interval reopened: %+v, %v, inserts %d", again, err, env.store.inserts)
	}
	env.clock.now = first.StartTime.Add(settings.ChargeRetention)
	recovered, err = ComputeRecover(env, ctx, settings)
	if err != nil || recovered == nil || recovered.VoidDeletedCount != 0 || env.store.rows[first.OpKey] == nil {
		t.Fatalf("cancellation removed at the retention boundary: %+v, %v", recovered, err)
	}
	env.clock.now = env.clock.now.Add(time.Second)
	recovered, err = ComputeRecover(env, ctx, settings)
	if err != nil || recovered == nil || recovered.VoidDeletedCount != 1 || env.store.rows[first.OpKey] != nil {
		t.Fatalf("expired cancellation retained: %+v, %v", recovered, err)
	}
	expired, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || expired == nil || expired.Admitted || env.store.inserts != 1 {
		t.Fatalf("expired slot reopened: %+v, %v, inserts %d", expired, err, env.store.inserts)
	}
}

func TestComputeRequestedIntervalCancelCanPrecedeAdmissionRow(t *testing.T) {
	env := newTestEnclaveStoreEnv()
	ctx := context.Background()
	settings := model.DefaultComputeLedgerSettings()
	request := testEnclaveIntervalHold(env.clock.now, model.ComputeIntervalHoldRequested)
	if state, err := ComputeReleaseInterval(env, ctx, settings, request.Source, request.At); err != nil || state != ComputeReleaseReleased {
		t.Fatalf("cancel before first admission: %s, %v", state, err)
	}
	late, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || late == nil || late.Admitted || !late.Finished || env.store.inserts != 1 {
		t.Fatalf("late admission after cancellation: %+v, %v, inserts %d", late, err, env.store.inserts)
	}
}

func TestComputeEgressHourFitsProjectionAmount(t *testing.T) {
	const maxExactNanoUsd = 1<<53 - 1
	env := newTestEnclaveStoreEnv()
	ctx := context.Background()
	settings := model.DefaultComputeLedgerSettings()
	request := &ComputeEgressHourRequest{
		Source: testEnclaveIntervalHold(env.clock.now, model.ComputeIntervalHoldRequested).Source,
		At:     env.clock.now.Add(-time.Hour), Mode: sidecar.EnclaveEgressDirect, ProviderBilled: true,
		EgressByteCount: 1 << 30, PricePerGibNanoUsd: maxExactNanoUsd + 1,
	}
	answer, err := ComputeWriteEgressHour(env, ctx, settings, request)
	if !errors.Is(err, model.ErrComputeOpArgs) || answer != nil || env.store.inserts != 0 || len(env.redis.calls) != 0 {
		t.Fatalf("oversized egress reached a store: %+v, %v, inserts %d, Redis %v", answer, err, env.store.inserts, env.redis.calls)
	}
	request.PricePerGibNanoUsd = maxExactNanoUsd
	answer, err = ComputeWriteEgressHour(env, ctx, settings, request)
	if err != nil || answer == nil || !answer.Written || answer.Outcome.AmountNanoUsd != maxExactNanoUsd ||
		env.store.inserts != 1 || !slices.Equal(env.redis.calls, []string{"compute-projection-settle"}) {
		t.Fatalf("exact bound was refused: %+v, %v, inserts %d, Redis %v", answer, err, env.store.inserts, env.redis.calls)
	}
}

// A PostgreSQL stand-in for interval operation rows, in the column order used by the insert and readers.
type testEnclaveStoreEnv struct {
	*testLedgerEnv
	store *testEnclaveStore
}

func (self *testEnclaveStoreEnv) Db() (operator.Db, error) {
	return self.store, nil
}

func newTestEnclaveStoreEnv() *testEnclaveStoreEnv {
	env := newTestLedgerEnv()
	env.redis.replies = map[string][]string{
		"compute-hold-interval":      {"taken", "0", "1764000000000", "6000"},
		"compute-projection-confirm": {"confirmed"},
		"compute-projection-void":    {"void"},
		"compute-projection-settle":  {"settled"},
	}
	return &testEnclaveStoreEnv{
		testLedgerEnv: env,
		store:         &testEnclaveStore{rows: map[operator.Id][]any{}},
	}
}

type testEnclaveStore struct {
	operator.DbTx
	rows            map[operator.Id][]any
	inserts         int
	lostCommitReply bool
	claimError      error
}

func (self *testEnclaveStore) Db(ctx context.Context, callback func(operator.DbConn) error, options ...operator.DbOption) error {
	return callback(self)
}

func (self *testEnclaveStore) Tx(ctx context.Context, callback func(operator.DbTx) error, options ...operator.DbOption) error {
	err := callback(self)
	if err == nil && self.lostCommitReply {
		self.lostCommitReply = false
		return context.DeadlineExceeded
	}
	return err
}

func (self *testEnclaveStore) Query(ctx context.Context, sql string, args ...any) (operator.DbRows, error) {
	rows := &testEnclaveStoreRows{}
	switch {
	case strings.Contains(sql, "FROM compute_op WHERE op_key ="):
		if self.claimError != nil {
			return nil, self.claimError
		}
		if row := self.rows[args[0].(operator.Id)]; row != nil && row[1] == args[1] {
			rows.values = append(rows.values, row)
		}
	case strings.Contains(sql, "UPDATE compute_op SET state = $3, provider_ref = NULL"):
		if row := self.rows[args[0].(operator.Id)]; row != nil && row[1] == args[1] && row[3] == args[3] {
			row[3] = args[2]
			rows.values = append(rows.values, row)
		}
	case strings.Contains(sql, "WHERE state = $1 AND kind <> $2 AND start_time < $3"):
		if !strings.Contains(sql, "kind <> $4 OR hold_nano_usd > 0 OR start_time < $5") {
			return nil, fmt.Errorf("void recovery query omitted the retention predicate")
		}
		for _, row := range self.rows {
			start := row[19].(time.Time)
			if row[3] == args[0] && row[4] != args[1] && start.Before(args[2].(time.Time)) &&
				(row[4] != args[3] || row[16].(int64) > 0 || start.Before(args[4].(time.Time))) {
				rows.values = append(rows.values, row)
			}
		}
	case strings.Contains(sql, "WHERE state = $1 AND start_time < $2"), strings.Contains(sql, "FROM compute_charge"):
	default:
		return nil, fmt.Errorf("unexpected interval query %s", sql)
	}
	return rows, nil
}

func (self *testEnclaveStore) Exec(ctx context.Context, sql string, args ...any) (operator.DbResult, error) {
	switch {
	case strings.Contains(sql, "pg_advisory_xact_lock"):
		return operator.DbResult{}, nil
	case strings.Contains(sql, "INSERT INTO compute_op"):
		self.inserts++
		self.rows[args[0].(operator.Id)] = slices.Clone(args)
	case strings.Contains(sql, "UPDATE compute_op SET state = $3, outcome = $4::jsonb"):
		row := self.rows[args[0].(operator.Id)]
		if row == nil || row[1] != args[1] || row[3] != args[4] {
			return operator.DbResult{}, nil
		}
		outcome := args[3].(string)
		row[3], row[20] = args[2], &outcome
	case strings.Contains(sql, "DELETE FROM compute_op"):
		if !strings.Contains(sql, "kind <> $3 OR start_time < $4") || !strings.Contains(sql, "SET hold_nano_usd = 0, reserve_nano_usd = 0") {
			return operator.DbResult{}, fmt.Errorf("void recovery would discard a retained interval")
		}
		var deleted int64
		for key, row := range self.rows {
			if row[3] != args[1] || !slices.Contains(args[0].([]string), key.String()) {
				continue
			}
			if row[4] == args[2] && !row[19].(time.Time).Before(args[3].(time.Time)) {
				row[16], row[17] = int64(0), int64(0)
			} else {
				delete(self.rows, key)
				deleted++
			}
		}
		return operator.DbResult{RowsAffected: deleted}, nil
	default:
		return operator.DbResult{}, fmt.Errorf("unexpected interval statement %s", sql)
	}
	return operator.DbResult{RowsAffected: 1}, nil
}

type testEnclaveStoreRows struct {
	values [][]any
	at     int
}

func (self *testEnclaveStoreRows) Next() bool {
	self.at++
	return self.at <= len(self.values)
}

func (self *testEnclaveStoreRows) Scan(dest ...any) error {
	for i, value := range self.values[self.at-1] {
		reflect.ValueOf(dest[i]).Elem().Set(reflect.ValueOf(value))
	}
	return nil
}

func (self *testEnclaveStoreRows) Err() error { return nil }

func (self *testEnclaveStoreRows) Close() {}
