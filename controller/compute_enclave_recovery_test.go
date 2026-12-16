//go:build !sidecar_http && !ios_extension

package controller

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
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
	delete(env.redis.replies, "compute-confirm-interval")
	retry, err = ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || retry == nil || retry.Admitted || retry.Finished || retry.Refusal == nil ||
		retry.Refusal.Reason != ComputeRefusalCapacity || env.store.rows[first.OpKey][3] != int16(model.ComputeOpStateOpen) {
		t.Fatalf("ambiguous confirmation: %+v, %v, row %v", retry, err, env.store.rows[first.OpKey])
	}
	env.redis.replies["compute-confirm-interval"] = []string{"confirmed"}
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
	if !errors.Is(err, ErrComputeLedgerArgs) || expired != nil || env.store.inserts != 1 {
		t.Fatalf("expired slot reopened: %+v, %v, inserts %d", expired, err, env.store.inserts)
	}
}

func TestComputeExpiredRunningIntervalCannotConfirmDuringSqlOutage(t *testing.T) {
	env := newTestEnclaveStoreEnv()
	ctx := context.Background()
	settings := model.DefaultComputeLedgerSettings()
	request := testEnclaveIntervalHold(env.clock.now, model.ComputeIntervalHoldRunning)
	env.clock.now = env.clock.now.Add(settings.ChargeRetention + time.Second)
	env.store.claimError = context.DeadlineExceeded
	answer, err := ComputeHoldInterval(env, ctx, settings, request)
	if !errors.Is(err, ErrComputeLedgerArgs) || answer != nil || len(env.redis.calls) != 0 {
		t.Fatalf("past-retention interval reached Redis: %+v, %v, calls %v", answer, err, env.redis.calls)
	}
}

func TestComputeRunningIntervalRestoresDurablePartialAfterSweep(t *testing.T) {
	for _, balance := range []int64{6000, 0} {
		t.Run(strconv.FormatInt(balance, 10), func(t *testing.T) {
			env := newTestEnclaveStoreEnv()
			projection := env.useReplayProjection(3901)
			ctx := context.Background()
			settings := model.DefaultComputeLedgerSettings()
			request := testEnclaveIntervalHold(env.clock.now, model.ComputeIntervalHoldRunning)
			projection.confirmUnavailable = true
			first, err := ComputeHoldInterval(env, ctx, settings, request)
			if err != nil || first == nil || first.Admitted || env.store.inserts != 1 ||
				projection.held != 3901 || projection.confirmed {
				t.Fatalf("first partial hold: %+v, %v, Redis %+v", first, err, projection)
			}

			projection.held = 0 // The original tentative reservation aged out before the retry.
			projection.balance = balance
			projection.confirmUnavailable = false
			replayed, err := ComputeHoldInterval(env, ctx, settings, request)
			if err != nil || replayed == nil || !replayed.Admitted || replayed.IntervalRowPending ||
				!replayed.BalanceLimited || replayed.AffordableSeconds != 390 || replayed.ReserveNanoUsd != 3901 ||
				projection.held != 3901 || !projection.confirmed || env.store.inserts != 1 {
				t.Fatalf("durable partial was lost after room changed: %+v, %v, Redis %+v", replayed, err, projection)
			}
		})
	}
}

func TestComputeRequestedIntervalRestoresLiabilityAndWaitsForRoom(t *testing.T) {
	env := newTestEnclaveStoreEnv()
	projection := env.useReplayProjection(6000)
	ctx := context.Background()
	settings := model.DefaultComputeLedgerSettings()
	request := testEnclaveIntervalHold(env.clock.now, model.ComputeIntervalHoldRequested)
	projection.confirmUnavailable = true
	first, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || first == nil || first.Admitted || env.store.inserts != 1 {
		t.Fatalf("first requested hold: %+v, %v", first, err)
	}
	projection.held = 0
	projection.balance = 0
	projection.confirmUnavailable = false
	retained, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || retained == nil || retained.Admitted || retained.Refusal == nil ||
		retained.Refusal.Reason != ComputeRefusalHeld || projection.held != 6000 || !projection.confirmed {
		t.Fatalf("requested liability not restored with forwarding held: %+v, %v, Redis %+v", retained, err, projection)
	}
	projection.balance = 6000
	funded, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || funded == nil || !funded.Admitted || env.store.inserts != 1 || projection.held != 6000 {
		t.Fatalf("funded retry: %+v, %v, Redis %+v", funded, err, projection)
	}
}

func TestComputeBookedRunningIntervalClearsConfirmedReplayHold(t *testing.T) {
	env := newTestEnclaveStoreEnv()
	projection := env.useReplayProjection(7500)
	ctx := context.Background()
	settings := model.DefaultComputeLedgerSettings()
	request := testEnclaveIntervalHold(env.clock.now, model.ComputeIntervalHoldRunning)
	source := request.Source
	opKey, start, err := computeEnclaveIntervalKey(settings, source, request.At)
	if err != nil {
		t.Fatal(err)
	}
	end := start.Add(settings.EnclaveInterval)
	env.store.bookedCharge = []any{
		opKey, source.NetworkId, int16(model.ComputeChargeKindEnclaveRun), source.EnclaveId,
		source.SidecarId, (*operator.Id)(nil), source.MemberId, &source.EnclaveId, &source.CatalogId,
		source.Provider, `{"seconds":600}`, int64(6000), int64(0), int64(0), int64(0), start, end, end,
	}
	env.store.account = []any{int64(2), int64(7500), int64(0), int16(model.ComputeAccountStateActive), int64(0)}
	env.clock.now = end.Add(settings.ProjectionMemoTtl + time.Second)
	env.store.claimError = context.DeadlineExceeded
	pending, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || pending == nil || !pending.Admitted || !pending.IntervalRowPending ||
		pending.OpKey != opKey || !projection.confirmed || projection.held != 6000 || env.store.inserts != 0 {
		t.Fatalf("initial replay during outage: %+v, %v, Redis %+v", pending, err, projection)
	}

	env.store.claimError = nil
	projection.dropUnavailable = true
	retry, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || retry == nil || retry.Finished || retry.Admitted || retry.Refusal == nil ||
		retry.Refusal.Reason != ComputeRefusalCapacity || projection.held != 6000 {
		t.Fatalf("failed booked drop must retry: %+v, %v, Redis %+v", retry, err, projection)
	}
	projection.dropUnavailable = false
	finished, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || finished == nil || !finished.Finished || finished.Admitted || projection.held != 0 ||
		projection.confirmed || projection.droppedAmount != 6000 || projection.balance != 7500 ||
		env.store.inserts != 0 || len(env.store.rows) != 0 {
		t.Fatalf("booked retry left a hold or duplicate operation: %+v, %v, Redis %+v", finished, err, projection)
	}
}

func TestComputeCanceledRunningIntervalClearsConfirmedReplayHold(t *testing.T) {
	env := newTestEnclaveStoreEnv()
	projection := env.useReplayProjection(6000)
	ctx := context.Background()
	settings := model.DefaultComputeLedgerSettings()
	request := testEnclaveIntervalHold(env.clock.now, model.ComputeIntervalHoldRequested)
	first, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || first == nil || !first.Admitted {
		t.Fatalf("first hold: %+v, %v", first, err)
	}
	if state, err := ComputeReleaseInterval(env, ctx, settings, request.Source, request.At); err != nil ||
		state != ComputeReleaseReleased || projection.held != 0 {
		t.Fatalf("initial cancellation did not drop the hold: %s, %v, Redis %+v", state, err, projection)
	}
	env.clock.now = first.StartTime.Add(settings.ProjectionMemoTtl + time.Second)
	recovered, err := ComputeRecover(env, ctx, settings)
	if err != nil || recovered == nil || recovered.VoidDeletedCount != 0 ||
		env.store.rows[first.OpKey][16] != int64(0) {
		t.Fatalf("void claim did not survive recovery: %+v, %v", recovered, err)
	}

	projection.memo = ""
	request.Mode = model.ComputeIntervalHoldRunning
	env.store.claimError = context.DeadlineExceeded
	pending, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || pending == nil || !pending.Admitted || !pending.IntervalRowPending ||
		pending.OpKey != first.OpKey || !projection.confirmed || projection.held != 6000 {
		t.Fatalf("initial replay during outage: %+v, %v, Redis %+v", pending, err, projection)
	}
	env.store.claimError = nil
	projection.voidUnavailable = true
	retry, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || retry == nil || retry.Finished || retry.Admitted || retry.Refusal == nil ||
		retry.Refusal.Reason != ComputeRefusalCapacity || projection.held != 6000 {
		t.Fatalf("outage during the void must retry: %+v, %v, Redis %+v", retry, err, projection)
	}
	projection.voidUnavailable = false
	finished, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || finished == nil || !finished.Finished || finished.Admitted || projection.held != 0 ||
		projection.confirmed || projection.balance != 6000 || env.store.inserts != 1 ||
		env.store.rows[first.OpKey][3] != int16(model.ComputeOpStateVoid) {
		t.Fatalf("canceled retry left an outstanding hold: %+v, %v, Redis %+v", finished, err, projection)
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
	store      *testEnclaveStore
	projection *testEnclaveReplayProjection
}

func (self *testEnclaveStoreEnv) Db() (operator.Db, error) {
	return self.store, nil
}

func (self *testEnclaveStoreEnv) Redis() (operator.Redis, error) {
	if self.projection != nil {
		return self.projection, nil
	}
	return self.testLedgerEnv.Redis()
}

func (self *testEnclaveStoreEnv) useReplayProjection(balance int64) *testEnclaveReplayProjection {
	self.projection = &testEnclaveReplayProjection{testLedgerRedis: self.redis, balance: balance}
	return self.projection
}

func newTestEnclaveStoreEnv() *testEnclaveStoreEnv {
	env := newTestLedgerEnv()
	env.redis.replies = map[string][]string{
		"compute-hold-interval":     {"taken", "0", "1764000000000", "6000"},
		"compute-confirm-interval":  {"confirmed"},
		"compute-projection-void":   {"void"},
		"compute-projection-settle": {"settled"},
	}
	return &testEnclaveStoreEnv{
		testLedgerEnv: env,
		store:         &testEnclaveStore{rows: map[operator.Id][]any{}},
	}
}

type testEnclaveStore struct {
	operator.DbTx
	rows            map[operator.Id][]any
	bookedCharge    []any
	account         []any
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
	case strings.Contains(sql, "WHERE state = $1 AND projection_dropped IS NOT TRUE") && strings.Contains(sql, "ORDER BY start_time, op_key"):
		if !strings.Contains(sql, "kind <> $4 OR hold_nano_usd > 0 OR start_time < $5") {
			return nil, fmt.Errorf("void recovery query omitted the retention predicate")
		}
		for _, row := range self.rows {
			start := row[19].(time.Time)
			if row[3] == args[0] && !testEnclaveRowDropped(row) && (row[4] == args[1] || start.Before(args[2].(time.Time)) &&
				(row[4] != args[3] || row[16].(int64) > 0 || start.Before(args[4].(time.Time)))) {
				rows.values = append(rows.values, row)
			}
		}
	case strings.Contains(sql, "WHERE network_id = $1 AND op_key = ANY($2::uuid[]) AND state = $3 AND projection_dropped IS NOT TRUE"):
		for key, row := range self.rows {
			if row[1] == args[0] && slices.Contains(args[1].([]string), key.String()) && row[3] == args[2] && !testEnclaveRowDropped(row) {
				rows.values = append(rows.values, row)
			}
		}
		slices.SortFunc(rows.values, func(a, b []any) int {
			return strings.Compare(a[0].(operator.Id).String(), b[0].(operator.Id).String())
		})
	case strings.Contains(sql, "FROM compute_charge"):
		if self.bookedCharge != nil && args[0] == self.bookedCharge[0] {
			rows.values = append(rows.values, self.bookedCharge)
		}
	case strings.Contains(sql, "FROM compute_account a WHERE"):
		if self.account != nil {
			rows.values = append(rows.values, self.account)
		}
	case strings.Contains(sql, "WHERE state = $1 AND start_time < $2"):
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
	case strings.Contains(sql, "UPDATE compute_op SET projection_dropped = true WHERE op_key = ANY($1::uuid[]) AND state = $2"):
		var marked int64
		for key, row := range self.rows {
			if row[3] == args[1] && !testEnclaveRowDropped(row) && slices.Contains(args[0].([]string), key.String()) {
				self.rows[key] = append(row[:21:21], true)
				marked++
			}
		}
		return operator.DbResult{RowsAffected: marked}, nil
	case strings.Contains(sql, "DELETE FROM compute_op") && args[1] == int16(model.ComputeOpStateApplied):
		for key, row := range self.rows {
			if row[3] == args[1] && slices.Contains(args[0].([]string), key.String()) {
				delete(self.rows, key)
			}
		}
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

// Whether a stand-in row's projection drop was acknowledged. The insert leaves that column unset, so a row has it
// only once marked.
func testEnclaveRowDropped(row []any) bool {
	return len(row) > 21 && row[21] == true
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

// Tracks one Redis interval through a sweep or lost memo so the caller must repair its actual reservation.
type testEnclaveReplayProjection struct {
	*testLedgerRedis
	balance            int64
	held               int64
	droppedAmount      int64
	confirmed          bool
	confirmUnavailable bool
	dropUnavailable    bool
	voidUnavailable    bool
	memo               string
}

func (self *testEnclaveReplayProjection) RunScript(ctx context.Context, script *operator.RedisScript, keys, args []string) (*operator.RedisReply, error) {
	switch script.Name {
	case "compute-hold-interval":
		if self.memo != "" {
			self.replies[script.Name] = []string{self.memo, "0", "0", "0"}
			break
		}
		if self.held == 0 {
			amount, err := strconv.ParseInt(args[2], 10, 64)
			if err != nil {
				return nil, err
			}
			if self.balance <= 0 || (args[3] == "requested" && self.balance < amount) {
				self.replies[script.Name] = []string{"balance", "0", "1764000000000", "0"}
				break
			}
			self.held = min(amount, self.balance)
		}
		self.replies[script.Name] = []string{"taken", "0", "1764000000000", strconv.FormatInt(self.held, 10)}
	case "compute-confirm-interval":
		if self.confirmUnavailable {
			return nil, context.DeadlineExceeded
		}
		amount, err := strconv.ParseInt(args[2], 10, 64)
		if err != nil {
			return nil, err
		}
		restore := args[4] == "1"
		if !restore && self.held != amount {
			self.replies[script.Name] = []string{"absent"}
			break
		}
		self.held = amount
		self.confirmed = true
		if args[3] == "requested" && self.balance < amount {
			self.replies[script.Name] = []string{"held"}
		} else {
			self.replies[script.Name] = []string{"confirmed"}
		}
	case "compute-projection-drop":
		if self.dropUnavailable {
			return nil, context.DeadlineExceeded
		}
		dropped, err := strconv.ParseInt(args[10], 10, 64)
		if err != nil {
			return nil, err
		}
		balance, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return nil, err
		}
		self.droppedAmount = dropped
		self.balance = balance
		self.held = 0
		self.confirmed = false
		self.memo = "dropped"
		self.replies[script.Name] = []string{"dropped", "0", "0"}
	case "compute-projection-void":
		if self.voidUnavailable {
			return nil, context.DeadlineExceeded
		}
		self.held = 0
		self.confirmed = false
		self.memo = "void"
	}
	return self.testLedgerRedis.RunScript(ctx, script, keys, args)
}
