//go:build !sidecar_http && !ios_extension

package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

func TestComputeFirstIntervalTransferPreservesExactReservation(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	ctx := context.Background()
	before := slices.Clone(env.sql.rows[env.sourceKey])
	answer, err := ComputeTransferFirstInterval(env, ctx, settings, request)
	if err != nil || answer == nil || answer.State != model.ComputeFirstIntervalTransferred ||
		answer.OpKey != env.destinationKey || answer.HoldNanoUsd != 6000 || env.projection.mark != "" {
		t.Fatalf("transfer: %+v, %v", answer, err)
	}
	want := slices.Clone(before)
	want[0], want[19] = env.destinationKey, answer.StartTime
	if !slices.Equal(env.sql.rows[env.destinationKey], want) ||
		env.sql.rows[env.sourceKey][3] != int16(model.ComputeOpStateVoid) ||
		!env.projection.exact(env.destinationKey, 6000) || env.projection.amount(env.sourceKey) != 0 ||
		env.projection.available() != 0 {
		t.Fatalf("changed amount, attribution or available credit: SQL %v, Redis %+v", env.sql.rows, env.projection)
	}
	if !slices.Equal(env.sql.transferOrder, []string{"lock open source", "fence", "insert destination", "void source", "swap", "commit"}) {
		t.Fatalf("lock and commit order: %v", env.sql.transferOrder)
	}
	// A projection rebuilt from the committed rows needs no second hold.
	repeat, err := ComputeTransferFirstInterval(env, ctx, settings, request)
	if err != nil || repeat == nil || repeat.State != model.ComputeFirstIntervalTransferred || env.sql.inserts != 2 ||
		env.projection.available() != 0 || !env.projection.exact(env.destinationKey, 6000) {
		t.Fatalf("repeat: %+v, %v, inserts %d", repeat, err, env.sql.inserts)
	}
}

func TestComputeFirstIntervalTransferKeepsSameSlot(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	request.RunningFrom = request.RequestedAt.Add(time.Second)
	answer, err := ComputeTransferFirstInterval(env, context.Background(), settings, request)
	if err != nil || answer == nil || answer.State != model.ComputeFirstIntervalTransferred ||
		answer.OpKey != env.sourceKey || env.sql.inserts != 1 || len(env.sql.rows) != 1 ||
		env.sql.rows[env.sourceKey][3] != int16(model.ComputeOpStateOpen) ||
		!env.projection.exact(env.sourceKey, 6000) || env.projection.available() != 0 {
		t.Fatalf("same-slot result: %+v, %v", answer, err)
	}
}

func TestComputeFirstIntervalTransferLeavesConflictingClaimsHeld(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	ctx := context.Background()
	env.projection.mark = "1"
	answer, err := ComputeTransferFirstInterval(env, ctx, settings, request)
	if err != nil || answer == nil || answer.State != model.ComputeFirstIntervalHeld ||
		env.projection.mark != "1" || !env.projection.exact(env.sourceKey, 6000) || env.sql.inserts != 1 {
		t.Fatalf("independent rebuild mark allowed a transfer: %+v, %v", answer, err)
	}
	env.projection.mark = ""
	oldSponsor := request.Source.MemberId
	newSponsor := testOpKeyId(0x52)
	request.Source.MemberId = &newSponsor
	answer, err = ComputeTransferFirstInterval(env, ctx, settings, request)
	if answer != nil || !errors.Is(err, model.ErrComputeOpArgs) || env.sql.inserts != 1 || env.projection.mark != "" {
		t.Fatalf("different attribution reused the hold: %+v, %v", answer, err)
	}
	request.Source.MemberId = oldSponsor
	env.projection.holds[testFirstIntervalKey(env.destinationKey)] = 1000
	answer, err = ComputeTransferFirstInterval(env, ctx, settings, request)
	if err != nil || answer == nil || answer.State != model.ComputeFirstIntervalHeld || env.sql.inserts != 1 ||
		!env.projection.exact(env.sourceKey, 6000) || !env.projection.exact(env.destinationKey, 1000) {
		t.Fatalf("different destination hold was reused: %+v, %v", answer, err)
	}
}

func TestComputeFirstIntervalTransferRecoversAmbiguousWrites(t *testing.T) {
	ctx := context.Background()
	for _, fault := range []string{"redis-reply", "sql-rollback", "sql-commit-reply"} {
		env, settings, request := newTestFirstInterval(t)
		if fault == "redis-reply" {
			env.projection.loseSwapReply = true
		} else {
			env.sql.commitFault = fault
		}
		first, err := ComputeTransferFirstInterval(env, ctx, settings, request)
		if !errors.Is(err, context.DeadlineExceeded) || first != nil || env.projection.mark == "" ||
			!env.projection.exact(env.destinationKey, 6000) || env.projection.available() != 0 {
			t.Fatalf("%s lost acknowledgement: %+v, %v, Redis %+v", fault, first, err, env.projection)
		}
		committed := fault == "sql-commit-reply"
		if got := env.sql.rows[env.destinationKey] != nil; got != committed {
			t.Fatalf("%s committed = %v, expected %v", fault, got, committed)
		}
		retry, err := ComputeTransferFirstInterval(env, ctx, settings, request)
		if err != nil || retry == nil || retry.State != model.ComputeFirstIntervalTransferred || env.projection.mark != "" ||
			env.sql.inserts != 2 || env.projection.available() != 0 || !env.projection.exact(env.destinationKey, 6000) {
			t.Fatalf("%s retry: %+v, %v, SQL %v, Redis %+v", fault, retry, err, env.sql.rows, env.projection)
		}
	}
}

func TestComputeFirstIntervalTransferRejectsDelayedRollbackAfterTakeover(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	ctx := context.Background()
	env.projection.loseSwapReply = true
	if _, err := ComputeTransferFirstInterval(env, ctx, settings, request); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("initial swap: %v", err)
	}
	firstOwner := env.projection.mark
	projection, err := model.ComputeProjectionRead(env, ctx, request.Source.NetworkId)
	if err != nil || projection.IntervalTransfer == nil {
		t.Fatalf("initial transfer ownership: %+v, %v", projection, err)
	}
	env.projection.delayRepair = true
	repaired, err := model.ComputeReconcileIntervalTransfer(env, ctx, settings, request.Source.NetworkId, projection.IntervalTransfer)
	if repaired || !errors.Is(err, context.DeadlineExceeded) || env.projection.delayedRepair == nil {
		t.Fatalf("delayed rollback: repaired %v, %v", repaired, err)
	}

	env.projection.beforeSwap = func() {
		if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
			t.Fatal(err)
		}
	}
	held, err := ComputeTransferFirstInterval(env, ctx, settings, request)
	if err != nil || held == nil || held.State != model.ComputeFirstIntervalHeld ||
		env.projection.mark != "1:"+firstOwner || env.sql.rows[env.destinationKey] != nil {
		t.Fatalf("takeover ignored a changed mark: %+v, %v, Redis %+v", held, err, env.projection)
	}
	env.sql.afterTransferCommit = func() {
		if env.sql.rows[env.sourceKey][3] != int16(model.ComputeOpStateVoid) || env.sql.rows[env.destinationKey] == nil {
			t.Fatalf("SQL move did not commit before delayed rollback: %v", env.sql.rows)
		}
		owner := env.projection.mark
		if !strings.HasPrefix(owner, "1:interval:") || owner == "1:"+firstOwner {
			t.Fatalf("adoption did not rotate the queued owner: %q", owner)
		}
		if env.projection.delayedRepair() || env.projection.mark != owner || env.projection.amount(env.sourceKey) != 0 ||
			!env.projection.exact(env.destinationKey, 6000) {
			t.Fatalf("a stale rollback changed the committed move: Redis %+v", env.projection)
		}
	}
	retry, err := ComputeTransferFirstInterval(env, ctx, settings, request)
	if err != nil || retry == nil || retry.State != model.ComputeFirstIntervalTransferred || env.projection.mark != "1" ||
		!env.projection.exact(env.destinationKey, 6000) || !env.projection.exact(env.pendingKey, 2000) || env.projection.available() != 0 {
		t.Fatalf("verified retry: %+v, %v, Redis %+v", retry, err, env.projection)
	}
}

func TestComputeFirstIntervalTransferMarkerFreeReplayDoesNotRestoreMissingHold(t *testing.T) {
	for _, sameSlot := range []bool{false, true} {
		env, settings, request := newTestFirstInterval(t)
		ctx := context.Background()
		key := env.destinationKey
		if sameSlot {
			request.RunningFrom = request.RequestedAt.Add(time.Second)
			key = env.sourceKey
		}
		answer, err := ComputeTransferFirstInterval(env, ctx, settings, request)
		if err != nil || answer == nil || answer.State != model.ComputeFirstIntervalTransferred || env.projection.mark != "" {
			t.Fatalf("initial transfer, same slot %v: %+v, %v", sameSlot, answer, err)
		}

		// Let the script reach Redis after the observed open claim was booked and its Redis memo expired.
		env.projection.beforeVerify = func() {
			delete(env.sql.rows, key)
			delete(env.projection.holds, testFirstIntervalKey(key))
			env.projection.settled = 7400
		}
		answer, err = ComputeTransferFirstInterval(env, ctx, settings, request)
		if err != nil || answer == nil || answer.State != model.ComputeFirstIntervalHeld ||
			env.projection.amount(key) != 0 || env.projection.mark != "" ||
			!env.projection.exact(env.pendingKey, 2000) || env.projection.available() != 5400 {
			t.Fatalf("marker-free replay, same slot %v: %+v, %v, Redis %+v", sameSlot, answer, err, env.projection)
		}
	}
}

func TestComputeFirstIntervalTransferRepairsBeforeGenericRebuild(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	ctx := context.Background()
	env.projection.loseSwapReply = true
	env.projection.afterSwap = func() {
		if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
			t.Fatal(err)
		}
	}
	if answer, err := ComputeTransferFirstInterval(env, ctx, settings, request); answer != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("transfer with lost reply: %+v, %v", answer, err)
	}
	if !strings.HasPrefix(env.projection.mark, "1:interval:") {
		t.Fatalf("generic mark erased the transfer: %q", env.projection.mark)
	}
	snapshot := &model.ComputeProjectionSnapshot{NetworkId: request.Source.NetworkId,
		Account: &model.ComputeProjectionAccount{Version: 2, State: model.ComputeAccountStateActive}}
	if err := model.ComputeProjectionRebuild(env, ctx, settings, snapshot); err == nil || env.projection.destructiveRebuilds != 0 {
		t.Fatalf("whole rebuild cleared an owned mark: %v, Redis %+v", err, env.projection)
	}
	budgets := func(context.Context, *ComputeBudgetSubjects) ([]*model.ComputeBudgetLine, error) {
		t.Fatal("pair repair attempted a full rebuild")
		return nil, nil
	}
	repaired, err := ComputeRebuild(env, ctx, settings, request.Source.NetworkId, budgets)
	if err != nil || !repaired || env.projection.mark != "1" || !env.projection.exact(env.sourceKey, 6000) ||
		!env.projection.exact(env.pendingKey, 2000) || env.projection.amount(env.destinationKey) != 0 || env.projection.available() != 0 {
		t.Fatalf("targeted rollback: repaired %v, %v, Redis %+v", repaired, err, env.projection)
	}
}

func TestComputeFirstIntervalTransferTerminalReplayKeepsDebit(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	ctx := context.Background()
	env.sql.commitFault = "sql-commit-reply"
	if _, err := ComputeTransferFirstInterval(env, ctx, settings, request); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("transfer with lost commit reply: %v", err)
	}
	env.clock.now = request.RunningFrom.Add(time.Minute)
	settled, err := ComputeSettleInterval(env, ctx, settings, &ComputeIntervalSettleRequest{
		Source: request.Source, At: request.RunningFrom, RunningFrom: request.RunningFrom, RunningUntil: env.clock.now,
		PinnedRates: func(context.Context, *model.ComputeOp) (int64, int64, error) { return 36_000, 0, nil },
	})
	if err != nil || settled == nil || settled.State != ComputeSettleSettled || !settled.Projected ||
		env.projection.mark == "" || env.projection.debits[testFirstIntervalKey(env.destinationKey)] != 600 {
		t.Fatalf("terminal debit before repair: %+v, %v, Redis %+v", settled, err, env.projection)
	}
	terminal, err := ComputeTransferFirstInterval(env, ctx, settings, request)
	if err != nil || terminal == nil || terminal.State != model.ComputeFirstIntervalFinished ||
		env.projection.mark != "" || env.projection.debits[testFirstIntervalKey(env.destinationKey)] != 600 ||
		!env.projection.exact(env.pendingKey, 2000) || env.sql.inserts != 2 {
		t.Fatalf("terminal retry: %+v, %v, Redis %+v", terminal, err, env.projection)
	}
}

func TestComputeFirstIntervalTransferRepairsBookedDestination(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	ctx := context.Background()
	env.sql.commitFault = "sql-commit-reply"
	if _, err := ComputeTransferFirstInterval(env, ctx, settings, request); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("transfer with lost commit reply: %v", err)
	}
	oldRow := env.sql.rows[env.sourceKey]
	oldRow[16], oldRow[17] = int64(0), int64(0)
	row := env.sql.rows[env.destinationKey]
	start := row[19].(time.Time)
	end := start.Add(time.Minute)
	env.sql.bookedCharge = []any{
		row[0], row[1], row[4], row[5], row[7], row[8], row[9], row[10], row[11], row[13],
		`{"seconds":60}`, int64(600), int64(0), int64(0), int64(0), start, end, end,
	}
	env.sql.account = []any{int64(2), int64(7400), int64(0), int16(model.ComputeAccountStateActive), int64(0)}
	delete(env.sql.rows, env.destinationKey)
	terminal, err := ComputeTransferFirstInterval(env, ctx, settings, request)
	if err != nil || terminal == nil || terminal.State != model.ComputeFirstIntervalFinished ||
		env.projection.mark != "" || env.projection.amount(env.destinationKey) != 0 ||
		env.projection.available() != 5400 || !env.projection.exact(env.pendingKey, 2000) {
		t.Fatalf("booked retry: %+v, %v, Redis %+v", terminal, err, env.projection)
	}
}

func TestComputeFirstIntervalTransferRepairsCanceledSourceAfterRollback(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	ctx := context.Background()
	env.projection.loseSwapReply = true
	if _, err := ComputeTransferFirstInterval(env, ctx, settings, request); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("transfer with lost Redis reply: %v", err)
	}
	released, err := ComputeReleaseInterval(env, ctx, settings, request.Source, request.RequestedAt)
	if err != nil || released != ComputeReleaseReleased || env.projection.mark == "" ||
		!env.projection.exact(env.destinationKey, 6000) || env.projection.available() != 0 {
		t.Fatalf("source cancellation bypassed repair: %s, %v, Redis %+v", released, err, env.projection)
	}
	answer, err := ComputeTransferFirstInterval(env, ctx, settings, request)
	if answer != nil || !errors.Is(err, model.ErrComputeOpArgs) || env.sql.rows[env.destinationKey] != nil ||
		env.projection.mark != "" || env.projection.amount(env.destinationKey) != 0 ||
		!env.projection.exact(env.pendingKey, 2000) || env.projection.available() != 6000 {
		t.Fatalf("canceled source left the staged reservation: %+v, %v, Redis %+v", answer, err, env.projection)
	}
}

type testFirstIntervalEnv struct {
	*testEnclaveStoreEnv
	sql                       *testFirstIntervalStore
	projection                *testFirstIntervalProjection
	sourceKey, destinationKey operator.Id
	pendingKey                operator.Id
}

func (self *testFirstIntervalEnv) Db() (operator.Db, error)       { return self.sql, nil }
func (self *testFirstIntervalEnv) Redis() (operator.Redis, error) { return self.projection, nil }

func newTestFirstInterval(t *testing.T) (*testFirstIntervalEnv, *model.ComputeLedgerSettings, *ComputeFirstIntervalTransferRequest) {
	t.Helper()
	base := newTestEnclaveStoreEnv()
	settings := model.DefaultComputeLedgerSettings()
	initial := testEnclaveIntervalHold(base.clock.now, model.ComputeIntervalHoldRequested)
	version, priceRead := int64(9), int64(17)
	sponsor := testOpKeyId(0x45)
	initial.Source.CatalogVersion, initial.Source.PriceRead, initial.Source.MemberId = &version, &priceRead, &sponsor
	request := &ComputeFirstIntervalTransferRequest{
		Source: initial.Source, RequestedAt: initial.At,
		RunningFrom: initial.At.Add(settings.EnclaveInterval + time.Second),
	}
	to, _, err := computeEnclaveIntervalKey(settings, request.Source, request.RunningFrom)
	if err != nil {
		t.Fatal(err)
	}
	sql := &testFirstIntervalStore{testEnclaveStore: base.store, destination: to}
	projection := &testFirstIntervalProjection{
		testLedgerRedis: base.redis, sql: sql, settled: 8000,
		holds: map[string]int64{}, debits: map[string]int64{},
	}
	env := &testFirstIntervalEnv{
		testEnclaveStoreEnv: base, sql: sql, projection: projection, destinationKey: to, pendingKey: testOpKeyId(0x46),
	}
	first, err := ComputeHoldInterval(env, context.Background(), settings, initial)
	if err != nil || first == nil || !first.Admitted {
		t.Fatalf("requested admission: %+v, %v", first, err)
	}
	env.sourceKey = first.OpKey
	projection.holds[testFirstIntervalKey(env.pendingKey)] = 2000
	env.clock.now = request.RunningFrom
	return env, settings, request
}

// Commits or discards SQL stages independently of Redis. Transfer statements are traced in their lock order.
type testFirstIntervalStore struct {
	*testEnclaveStore
	destination         operator.Id
	commitFault         string
	trace               []string
	transferOrder       []string
	afterTransferCommit func()
}

func (self *testFirstIntervalStore) Tx(ctx context.Context, callback func(operator.DbTx) error, options ...operator.DbOption) error {
	before := make(map[operator.Id][]any, len(self.rows))
	for key, columns := range self.rows {
		before[key] = slices.Clone(columns)
	}
	inserts := self.inserts
	self.trace = nil
	err := callback(self)
	if err != nil {
		self.rows, self.inserts = before, inserts
		return err
	}
	if slices.Contains(self.trace, "swap") {
		switch self.commitFault {
		case "sql-rollback":
			self.rows, self.inserts = before, inserts
			self.commitFault = ""
			return context.DeadlineExceeded
		case "sql-commit-reply":
			self.commitFault = ""
			return context.DeadlineExceeded
		}
		self.transferOrder = append(slices.Clone(self.trace), "commit")
		if self.afterTransferCommit != nil {
			self.afterTransferCommit()
		}
	}
	return nil
}

func (self *testFirstIntervalStore) Query(ctx context.Context, query string, args ...any) (operator.DbRows, error) {
	if strings.Contains(query, "SELECT op_key FROM compute_op") && strings.Contains(query, "FOR UPDATE") {
		if args[2] != int16(model.ComputeOpStateOpen) || slices.Contains(self.trace, "fence") {
			return nil, fmt.Errorf("transfer took a row lock out of order")
		}
		self.trace = append(self.trace, "lock open source")
		if row := self.rows[args[1].(operator.Id)]; row != nil && row[1] == args[0] && row[3] == args[2] {
			return &testEnclaveStoreRows{values: [][]any{{row[0]}}}, nil
		}
		return &testEnclaveStoreRows{}, nil
	}
	return self.testEnclaveStore.Query(ctx, query, args...)
}

func (self *testFirstIntervalStore) Exec(ctx context.Context, query string, args ...any) (operator.DbResult, error) {
	switch {
	case strings.Contains(query, "pg_advisory_xact_lock"):
		self.trace = append(self.trace, "fence")
	case strings.Contains(query, "INSERT INTO compute_op") && args[0] == self.destination:
		self.trace = append(self.trace, "insert destination")
	case strings.Contains(query, "UPDATE compute_op SET state = $3") && strings.Contains(query, "WHERE network_id = $1"):
		self.trace = append(self.trace, "void source")
		if row := self.rows[args[1].(operator.Id)]; row != nil && row[1] == args[0] && row[3] == args[3] {
			row[3] = args[2]
			return operator.DbResult{RowsAffected: 1}, nil
		}
		return operator.DbResult{}, nil
	}
	return self.testEnclaveStore.Exec(ctx, query, args...)
}

type testFirstIntervalProjection struct {
	*testLedgerRedis
	sql                 *testFirstIntervalStore
	settled             int64
	holds               map[string]int64
	debits              map[string]int64
	mark                string
	loseSwapReply       bool
	beforeSwap          func()
	afterSwap           func()
	beforeVerify        func()
	delayRepair         bool
	delayedRepair       func() bool
	destructiveRebuilds int
}

func testFirstIntervalKey(id operator.Id) string { return fmt.Sprintf("%x", id[:]) }

func (self *testFirstIntervalProjection) amount(key operator.Id) int64 {
	return self.holds[testFirstIntervalKey(key)]
}

func (self *testFirstIntervalProjection) exact(key operator.Id, amount int64) bool {
	return self.amount(key) == amount
}

func (self *testFirstIntervalProjection) available() int64 {
	return self.settled - testFirstIntervalTotal(self.holds) - testFirstIntervalTotal(self.debits)
}

func testFirstIntervalTotal(entries map[string]int64) int64 {
	total := int64(0)
	for _, amount := range entries {
		total += amount
	}
	return total
}

func (self *testFirstIntervalProjection) HashGetAll(context.Context, string) (map[string][]byte, error) {
	return nil, nil
}

func (self *testFirstIntervalProjection) RunScript(ctx context.Context, script *operator.RedisScript, keys, args []string) (*operator.RedisReply, error) {
	replies := self.replies
	switch script.Name {
	case "compute-hold-interval":
		if self.mark != "" {
			replies[script.Name] = []string{"held", "1000", "1764000000000", "0"}
			break
		}
		amount, err := strconv.ParseInt(args[2], 10, 64)
		if err != nil {
			return nil, err
		}
		self.holds[args[0]] = amount
		replies[script.Name] = []string{"taken", "0", "1764000000000", args[2]}
	case "compute-projection-read":
		replies[script.Name] = []string{"1", self.mark, strconv.FormatInt(self.settled, 10),
			strconv.FormatInt(testFirstIntervalTotal(self.debits), 10), strconv.FormatInt(testFirstIntervalTotal(self.holds), 10),
			"0", "0", "0", "1"}
	case "compute-projection-mark":
		if strings.HasPrefix(self.mark, "interval:") {
			self.mark = "1:" + self.mark
		} else if !strings.HasPrefix(self.mark, "1:interval:") {
			self.mark = "1"
		}
		replies[script.Name] = []string{"marked"}
	case "compute-projection-rebuild":
		guard := strings.Index(script.Source, "if cmp_interval_transfer_mark(")
		if guard >= 0 && guard < strings.Index(script.Source, "redis.call('DEL'") &&
			strings.HasPrefix(strings.TrimPrefix(self.mark, "1:"), "interval:") {
			replies[script.Name] = []string{"held"}
			break
		}
		self.destructiveRebuilds++
		clear(self.holds)
		self.mark = ""
		replies[script.Name] = []string{"rebuilt"}
	case "compute-interval-transfer-swap":
		self.sql.trace = append(self.sql.trace, "swap")
		if before := self.beforeSwap; before != nil {
			self.beforeSwap = nil
			before()
		}
		amount, err := strconv.ParseInt(args[4], 10, 64)
		if err != nil {
			return nil, err
		}
		token, source, destination, previous := args[0], args[1], args[2], args[8]
		staged := self.holds[source] == 0 && self.holds[destination] == amount
		if self.mark == previous && (self.mark == "" || staged) {
			switch {
			case staged && self.mark != "":
				if strings.HasPrefix(self.mark, "1:") {
					token = "1:" + token
				}
				self.mark = token
			case self.mark == "" && self.holds[source] == amount && self.holds[destination] == 0:
				self.holds[destination] = amount
				delete(self.holds, source)
				self.mark = token
				if self.afterSwap != nil {
					self.afterSwap()
				}
			}
		}
		replies[script.Name] = []string{"held"}
		if strings.TrimPrefix(self.mark, "1:") == args[0] && self.holds[source] == 0 && self.holds[destination] == amount {
			if self.loseSwapReply {
				self.loseSwapReply = false
				return nil, context.DeadlineExceeded
			}
			replies[script.Name] = []string{"confirmed"}
		}
	case "compute-interval-transfer-verify":
		if before := self.beforeVerify; before != nil {
			self.beforeVerify = nil
			before()
		}
		destination, source := args[0], args[3]
		replies[script.Name] = []string{"held"}
		if self.mark == "" && strconv.FormatInt(self.holds[destination], 10) == args[2] &&
			self.debits[destination] == 0 && self.holds[source] == 0 && self.debits[source] == 0 {
			replies[script.Name] = []string{"confirmed"}
		}
	case "compute-interval-transfer-repair":
		amount, err := strconv.ParseInt(args[4], 10, 64)
		if err != nil {
			return nil, err
		}
		if self.delayRepair {
			self.delayRepair = false
			delayed := slices.Clone(args)
			self.delayedRepair = func() bool { return self.repair(delayed, amount) }
			return nil, context.DeadlineExceeded
		}
		if self.repair(args, amount) {
			replies[script.Name] = []string{"confirmed"}
		} else {
			replies[script.Name] = []string{"held"}
		}
	case "compute-projection-settle":
		amount, err := strconv.ParseInt(args[2], 10, 64)
		if err != nil {
			return nil, err
		}
		delete(self.holds, args[0])
		self.debits[args[0]] = amount
	case "compute-projection-void":
		delete(self.holds, args[0])
	case "compute-projection-drop":
		settled, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return nil, err
		}
		self.settled = settled
		for i := 9; i < len(args); i += 2 {
			delete(self.holds, args[i])
			delete(self.debits, args[i])
		}
		replies[script.Name] = []string{"dropped", "0", "1"}
	}
	return self.testLedgerRedis.RunScript(ctx, script, keys, args)
}

func (self *testFirstIntervalProjection) repair(args []string, amount int64) bool {
	token, source, destination, action := args[0], args[1], args[2], args[8]
	if strings.TrimPrefix(self.mark, "1:") != token || self.holds[source] != 0 {
		return false
	}
	switch action {
	case "restore":
		if self.holds[destination] != amount {
			return false
		}
		self.holds[source] = amount
		delete(self.holds, destination)
	case "open":
		if self.holds[destination] != amount {
			return false
		}
	case "settled":
		if self.holds[destination] != amount && strconv.FormatInt(self.debits[destination], 10) != args[9] {
			return false
		}
	case "discard", "void":
		if self.debits[destination] != 0 {
			return false
		}
		delete(self.holds, destination)
	default:
		return false
	}
	if strings.HasPrefix(self.mark, "1:") {
		self.mark = "1"
	} else {
		self.mark = ""
	}
	return true
}
