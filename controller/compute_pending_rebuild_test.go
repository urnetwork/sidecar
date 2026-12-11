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

func TestComputeAdmissionPreservesPendingIntervalAcrossGenericRebuild(t *testing.T) {
	env, settings, request := newTestPendingRebuild()
	ctx := context.Background()
	interval := testHoldWithUnknownRow(t, env, settings, request, false)
	key := pendingRebuildHex(interval.OpKey)
	before := env.projection.holds[key]
	if !strings.HasPrefix(before, "p|") || !strings.Contains(before, strconv.FormatInt(interval.StartTime.UnixMilli(), 10)) {
		t.Fatalf("the SQL-uncertain interval has no exact pending evidence: %q", before)
	}
	if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
		t.Fatal(err)
	}
	call := testLedgerTeeRequest(settings)
	call.NetworkId, call.HoldNanoUsd, call.ReserveNanoUsd = request.Source.NetworkId, 1000, 1000
	call.Lines, call.Budgets = nil, testPendingRebuildBudgets
	held, err := ComputeHold(env, ctx, settings, call)
	if err != nil || held == nil || held.Admitted || held.Refusal == nil || held.Refusal.Reason != ComputeRefusalHeld ||
		env.projection.publishes != 1 || env.projection.holds[key] != before || env.projection.available() != 0 {
		t.Fatalf("ordinary admission lost pending credit: %+v, %v, projection %+v", held, err, env.projection)
	}
	// An unrelated credit can be used after successful repair, while the interval's exact reservation stands.
	env.projection.settled += 1000
	admitted, err := ComputeHold(env, ctx, settings, call)
	if err != nil || admitted == nil || !admitted.Admitted || env.projection.holds[key] != before {
		t.Fatalf("ordinary funded retry was not admitted: %+v, %v, projection %+v", admitted, err, env.projection)
	}
}

func TestComputeOrdinaryAdmissionBootstrapsAbsentProjection(t *testing.T) {
	env, settings, request := newTestPendingRebuild()
	env.projection.version = ""
	call := testLedgerTeeRequest(settings)
	call.NetworkId, call.HoldNanoUsd, call.ReserveNanoUsd = request.Source.NetworkId, 1000, 1000
	call.Lines, call.Budgets = nil, testPendingRebuildBudgets
	answer, err := ComputeHold(env, context.Background(), settings, call)
	if err != nil || answer == nil || !answer.Admitted || env.projection.publishes != 1 || env.projection.available() != 5000 {
		t.Fatalf("ordinary bootstrap: %+v, %v, projection %+v", answer, err, env.projection)
	}
}

func TestComputeIntervalTimeoutDoesNotDemoteDurableConfirmation(t *testing.T) {
	env, settings, request := newTestPendingRebuild()
	ctx := context.Background()
	first, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || first == nil || !first.Admitted || first.IntervalRowPending {
		t.Fatalf("durable interval: %+v, %v", first, err)
	}
	key := pendingRebuildHex(first.OpKey)
	before := env.projection.holds[key]
	env.sql.claimError = context.DeadlineExceeded
	replay, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || replay == nil || !replay.Admitted || !replay.IntervalRowPending ||
		!strings.HasPrefix(before, "c|") || env.projection.holds[key] != before {
		t.Fatalf("timeout demoted a durable hold: %+v, %v, Redis %q", replay, err, env.projection.holds[key])
	}
}

func TestComputePendingRebuildUsesDurableIntervalClaims(t *testing.T) {
	ctx := context.Background()
	for _, state := range []model.ComputeOpState{model.ComputeOpStateOpen, model.ComputeOpStateSettled, model.ComputeOpStateVoid, model.ComputeOpStateApplied, 0} {
		env, settings, request := newTestPendingRebuild()
		interval := testHoldWithUnknownRow(t, env, settings, request, true)
		key := pendingRebuildHex(interval.OpKey)
		row := env.sql.rows[interval.OpKey]
		if state == 0 {
			env.sql.bookedCharge = []any{interval.OpKey, request.Source.NetworkId, int16(model.ComputeChargeKindEnclaveRun), interval.StartTime}
			delete(env.sql.rows, interval.OpKey)
		} else {
			row[3] = int16(state)
		}
		if state == model.ComputeOpStateOpen {
			row[16], row[17] = int64(4000), int64(4000)
		}
		if state == model.ComputeOpStateSettled {
			outcome := model.ComputeOpOutcome{Units: model.ComputeUnits{Seconds: 60}, AmountNanoUsd: 600,
				EndTime: interval.StartTime.Add(time.Minute), SettleTime: interval.StartTime.Add(time.Minute)}
			raw, err := outcome.Json()
			if err != nil {
				t.Fatal(err)
			}
			encoded := string(raw)
			row[20] = &encoded
		}
		if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
			t.Fatal(err)
		}
		rebuilt, err := ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets)
		if err != nil || !rebuilt || strings.HasPrefix(env.projection.holds[key], "p|") {
			t.Fatalf("%d: durable interval authority did not replace pending evidence: %v, %v", state, rebuilt, err)
		}
		if state == model.ComputeOpStateOpen && env.projection.available() != 2000 {
			t.Fatalf("open row's reservation was not authoritative: %+v", env.projection)
		}
		if state == model.ComputeOpStateSettled && env.projection.debits[key] != 600 {
			t.Fatalf("settled row's actual debit was not restored: %+v", env.projection)
		}
	}
}

func TestComputeRebuildKeepsUnresolvedPendingAndLegacyEvidenceHeld(t *testing.T) {
	ctx := context.Background()
	for _, fault := range []string{"aged", "legacy", "wrong-slot", "wrong-network", "lost-after-read"} {
		env, settings, request := newTestPendingRebuild()
		durable := fault == "wrong-slot" || fault == "wrong-network"
		interval := testHoldWithUnknownRow(t, env, settings, request, durable)
		key := pendingRebuildHex(interval.OpKey)
		switch fault {
		case "aged":
			env.clock.now = interval.StartTime.Add(settings.ChargeRetention + time.Second)
		case "legacy":
			env.projection.holds[key] = "c" + env.projection.holds[key][1:]
		case "wrong-slot":
			env.sql.rows[interval.OpKey][19] = interval.StartTime.Add(settings.EnclaveInterval)
		case "wrong-network":
			env.sql.rows[interval.OpKey][1] = testOpKeyId(0x70)
		case "lost-after-read":
			env.projection.beforePublish = func() { delete(env.projection.holds, key) }
		}
		if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
			t.Fatal(err)
		}
		rebuilt, err := ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets)
		if rebuilt || !errors.Is(err, model.ErrComputeRebuildHeld) || env.projection.mark == "" ||
			env.projection.publishes != 0 || (fault != "lost-after-read" && env.projection.holds[key] == "") {
			t.Fatalf("%s: unresolved authority admitted the rebuilt projection: %v, %v, %+v", fault, rebuilt, err, env.projection)
		}
		if fault == "lost-after-read" {
			if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
				t.Fatal(err)
			}
			rebuilt, err = ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets)
			if rebuilt || !errors.Is(err, model.ErrComputeRebuildHeld) || env.projection.mark != "interval-recovery" {
				t.Fatalf("a later generic dirty mark erased lost evidence: %v, %v", rebuilt, err)
			}
		}
	}
}

func TestComputeLateRebuildCannotUndoIntervalVoidOrBooking(t *testing.T) {
	ctx := context.Background()
	for _, mutation := range []string{"void", "booked-drop"} {
		env, settings, request := newTestPendingRebuild()
		interval := testHoldWithUnknownRow(t, env, settings, request, true)
		if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
			t.Fatal(err)
		}
		env.projection.delayPublish = true
		if rebuilt, err := ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets); rebuilt || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%s: expected lost publication reply: %v, %v", mutation, rebuilt, err)
		}
		old, oldArgs := env.projection.delayedScript, env.projection.delayedArgs
		switch mutation {
		case "void":
			released, err := ComputeReleaseInterval(env, ctx, settings, request.Source, request.At)
			if err != nil || released != ComputeReleaseReleased {
				t.Fatalf("void: %s, %v", released, err)
			}
			env.clock.now = interval.StartTime.Add(settings.ProjectionMemoTtl + time.Second)
			if _, err := ComputeRecover(env, ctx, settings); err != nil || env.sql.rows[interval.OpKey][16] != int64(0) {
				t.Fatalf("void recovery: %v, row %v", err, env.sql.rows[interval.OpKey])
			}
		case "booked-drop":
			row := env.sql.rows[interval.OpKey]
			row[3] = int16(model.ComputeOpStateApplied)
			env.sql.account = []any{int64(2), int64(5400), int64(0), int16(model.ComputeAccountStateActive), int64(0)}
			op := &model.ComputeOp{OpKey: interval.OpKey, NetworkId: request.Source.NetworkId,
				Kind: model.ComputeChargeKindEnclaveRun, Outcome: &model.ComputeOpOutcome{AmountNanoUsd: 600}}
			if err := computeBookDrop(env, ctx, settings, request.Source.NetworkId, []*model.ComputeOp{op}, env.clock.now); err != nil {
				t.Fatal(err)
			}
		}
		reply, err := env.projection.RunScript(ctx, old, nil, oldArgs)
		if err != nil || reply == nil || len(reply.Replies) != 1 || string(reply.Replies[0].Bulk) != "held" ||
			env.projection.holds[pendingRebuildHex(interval.OpKey)] != "" || env.projection.publishes != 0 {
			t.Fatalf("%s: stale publication changed credit without a successor rebuild: %v, %v, %+v", mutation, reply, err, env.projection)
		}
	}
}

func TestComputePendingRebuildCanRetryLostPublishReply(t *testing.T) {
	env, settings, request := newTestPendingRebuild()
	ctx := context.Background()
	interval := testHoldWithUnknownRow(t, env, settings, request, false)
	key := pendingRebuildHex(interval.OpKey)
	before := env.projection.holds[key]
	if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
		t.Fatal(err)
	}
	env.projection.losePublishReply = true
	rebuilt, err := ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets)
	if rebuilt || !errors.Is(err, context.DeadlineExceeded) || env.projection.mark != "" || env.projection.holds[key] != before {
		t.Fatalf("lost successful reply: rebuilt %v, %v, %+v", rebuilt, err, env.projection)
	}
	rebuilt, err = ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets)
	if rebuilt || err != nil || env.projection.publishes != 1 || env.projection.holds[key] != before {
		t.Fatalf("successful rebuild was replayed: rebuilt %v, %v, %+v", rebuilt, err, env.projection)
	}
}

func testPendingRebuildBudgets(context.Context, *ComputeBudgetSubjects) ([]*model.ComputeBudgetLine, error) {
	return nil, nil
}

type testPendingRebuildEnv struct {
	*testEnclaveStoreEnv
	sql        *testPendingRebuildDb
	projection *testPendingRebuildRedis
}

func (self *testPendingRebuildEnv) Db() (operator.Db, error)       { return self.sql, nil }
func (self *testPendingRebuildEnv) Redis() (operator.Redis, error) { return self.projection, nil }

func newTestPendingRebuild() (*testPendingRebuildEnv, *model.ComputeLedgerSettings, *ComputeIntervalHoldRequest) {
	base := newTestEnclaveStoreEnv()
	settings := model.DefaultComputeLedgerSettings()
	sql := &testPendingRebuildDb{testEnclaveStore: base.store}
	sql.account = []any{int64(1), int64(6000), int64(0), int16(model.ComputeAccountStateActive), int64(0)}
	projection := &testPendingRebuildRedis{
		testLedgerRedis: base.redis, version: "1", settled: 6000,
		holds: map[string]string{}, debits: map[string]int64{}, memos: map[string]string{},
	}
	env := &testPendingRebuildEnv{testEnclaveStoreEnv: base, sql: sql, projection: projection}
	return env, settings, testEnclaveIntervalHold(env.clock.now, model.ComputeIntervalHoldRunning)
}

func testHoldWithUnknownRow(t *testing.T, env *testPendingRebuildEnv, settings *model.ComputeLedgerSettings,
	request *ComputeIntervalHoldRequest, committed bool) *ComputeIntervalHoldAnswer {
	t.Helper()
	if committed {
		env.sql.lostCommitReply = true
	} else {
		env.sql.claimError = context.DeadlineExceeded
	}
	answer, err := ComputeHoldInterval(env, context.Background(), settings, request)
	env.sql.claimError = nil
	if err != nil || answer == nil || !answer.Admitted || !answer.IntervalRowPending {
		t.Fatalf("running SQL-uncertain hold: %+v, %v", answer, err)
	}
	if (env.sql.rows[answer.OpKey] != nil) != committed {
		t.Fatalf("operation commit did not match the injected fault: %v", env.sql.rows)
	}
	return answer
}

type testPendingRebuildDb struct {
	*testEnclaveStore
}

func (self *testPendingRebuildDb) Tx(ctx context.Context, callback func(operator.DbTx) error, options ...operator.DbOption) error {
	return self.testEnclaveStore.Tx(ctx, func(operator.DbTx) error { return callback(self) }, options...)
}

func (self *testPendingRebuildDb) Query(ctx context.Context, query string, args ...any) (operator.DbRows, error) {
	rows := &testEnclaveStoreRows{}
	switch {
	case strings.Contains(query, "WHERE network_id = $1 AND state IN ($2, $3)"):
		for _, row := range self.rows {
			if row[1] == args[0] && (row[3] == args[1] || row[3] == args[2]) {
				rows.values = append(rows.values, row)
			}
		}
	case strings.Contains(query, "WHERE op_key = ANY($1::uuid[])"):
		for key, row := range self.rows {
			if slices.Contains(args[0].([]string), key.String()) {
				rows.values = append(rows.values, row)
			}
		}
	case strings.Contains(query, "JOIN compute_charge AS charge") && strings.Contains(query, "charge.start_time = requested.start_time"):
		if claim := self.bookedCharge; claim != nil {
			for i, key := range args[0].([]string) {
				if key == claim[0].(operator.Id).String() && args[1].([]string)[i] == claim[3].(time.Time).Format(time.RFC3339Nano) {
					rows.values = append(rows.values, claim[:3])
				}
			}
		}
	case strings.Contains(query, "FROM compute_charge_day"), strings.Contains(query, "FROM compute_budget_raise"), strings.Contains(query, "FROM compute_terms"):
	default:
		return self.testEnclaveStore.Query(ctx, query, args...)
	}
	return rows, nil
}

type testPendingRebuildRedis struct {
	*testLedgerRedis
	version          string
	mark             string
	settled          int64
	holds            map[string]string
	debits           map[string]int64
	memos            map[string]string
	publishes        int
	beforePublish    func()
	delayPublish     bool
	losePublishReply bool
	delayedScript    *operator.RedisScript
	delayedArgs      []string
}

func pendingRebuildHex(id operator.Id) string { return fmt.Sprintf("%x", id[:]) }

func pendingRebuildAmount(value string) int64 {
	if value == "" {
		return 0
	}
	amount, _ := strconv.ParseInt(strings.Split(value, "|")[2], 10, 64)
	return amount
}

func (self *testPendingRebuildRedis) liabilities() (held, unsettled int64) {
	for _, hold := range self.holds {
		held += pendingRebuildAmount(hold)
	}
	for _, debit := range self.debits {
		unsettled += debit
	}
	return held, unsettled
}

func (self *testPendingRebuildRedis) available() int64 {
	holds, unsettled := self.liabilities()
	return self.settled - holds - unsettled
}

func (self *testPendingRebuildRedis) HashGetAll(context.Context, string) (map[string][]byte, error) {
	fields := map[string][]byte{"version": []byte(self.version), "rebuild": []byte(self.mark)}
	for key, value := range self.holds {
		fields["h:"+key] = []byte(value)
	}
	return fields, nil
}

func (self *testPendingRebuildRedis) RunScript(ctx context.Context, script *operator.RedisScript, keys, args []string) (*operator.RedisReply, error) {
	const now = "1764072000000"
	var reply []string
	switch script.Name {
	case "compute-hold-interval", "compute-projection-hold":
		if self.version != "" && self.mark == "" && self.holds[args[0]] != "" {
			reply = []string{"taken", "0", now}
			if script.Name == "compute-hold-interval" {
				reply = append(reply, strconv.FormatInt(pendingRebuildAmount(self.holds[args[0]]), 10))
			}
			break
		}
		amount, err := strconv.ParseInt(args[2], 10, 64)
		if err != nil {
			return nil, err
		}
		if self.version == "" || self.mark != "" || amount > self.available() {
			reply = []string{"held", "1000", now}
			if script.Name == "compute-hold-interval" {
				reply = append(reply, "0")
			}
			break
		}
		self.holds[args[0]] = strings.Join([]string{"u", args[1], args[2], args[2], now, "0"}, "|")
		reply = []string{"taken", "0", now}
		if script.Name == "compute-hold-interval" {
			reply = append(reply, args[2])
		}
	case "compute-confirm-interval", "compute-projection-confirm":
		hold := strings.Split(self.holds[args[0]], "|")
		if len(hold) != 6 {
			return nil, fmt.Errorf("confirm did not identify an existing test hold")
		}
		if script.Name == "compute-confirm-interval" && args[7] != "0" && hold[0] != "c" {
			hold[0], hold[4] = "p", args[7]
		} else if hold[0] != "p" {
			hold[0] = "c"
		}
		self.holds[args[0]] = strings.Join(hold, "|")
		reply = []string{"confirmed"}
	case "compute-projection-read":
		held, unsettled := self.liabilities()
		reply = []string{self.version, self.mark, strconv.FormatInt(self.settled, 10),
			strconv.FormatInt(unsettled, 10), strconv.FormatInt(held, 10), "0", "0", "0", "1"}
	case "compute-projection-mark":
		if self.mark != "interval-recovery" {
			self.mark = "1"
		}
		reply = []string{"marked"}
	case "compute-projection-begin-rebuild":
		if self.mark == "interval-recovery" || (self.mark == "" && self.version != "") {
			reply = []string{"held"}
		} else {
			self.mark = args[0]
			reply = []string{"marked"}
			for key, hold := range self.holds {
				if strings.HasPrefix(hold, "p|") || strings.HasPrefix(hold, "c|"+args[1]+"|") {
					reply = append(reply, "h:"+key, hold)
				}
			}
		}
	case "compute-projection-rebuild":
		if self.delayPublish {
			self.delayPublish = false
			self.delayedScript, self.delayedArgs = script, slices.Clone(args)
			return nil, context.DeadlineExceeded
		}
		if self.beforePublish != nil {
			self.beforePublish()
			self.beforePublish = nil
		}
		result, err := self.publish(args)
		if err != nil {
			return nil, err
		}
		if self.losePublishReply && result == "rebuilt" {
			self.losePublishReply = false
			return nil, context.DeadlineExceeded
		}
		reply = []string{result}
	case "compute-projection-void":
		self.invalidateRebuild(script)
		delete(self.holds, args[0])
		self.memos[args[0]] = "v"
		reply = []string{"void"}
	case "compute-projection-drop":
		self.invalidateRebuild(script)
		settled, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return nil, err
		}
		self.version, self.settled = args[0], settled
		for at := 9; at < len(args); at += 2 {
			delete(self.holds, args[at])
			delete(self.debits, args[at])
		}
		reply = []string{"dropped", "0", "1"}
	default:
		return nil, fmt.Errorf("unexpected rebuild fixture script %s", script.Name)
	}
	self.replies[script.Name] = reply
	return self.testLedgerRedis.RunScript(ctx, script, keys, args)
}

func (self *testPendingRebuildRedis) invalidateRebuild(script *operator.RedisScript) {
	// Require a call in the script body, beyond the definition shared by the prelude.
	if strings.HasPrefix(self.mark, "r:") && strings.Count(script.Source, "cmp_invalidate_rebuild()") > 1 {
		self.mark = "1"
	}
}

func (self *testPendingRebuildRedis) publish(args []string) (string, error) {
	count, err := strconv.Atoi(args[len(args)-1])
	if err != nil {
		return "", err
	}
	generationAt := len(args) - 2 - 3*count
	if self.mark != args[generationAt] || self.mark == "" {
		return "held", nil
	}
	holds := map[string]string{}
	for i := generationAt + 1; i < len(args)-1; i += 3 {
		if self.holds[args[i]] != args[i+1] {
			self.mark = "interval-recovery"
			return "held", nil
		}
		if args[i+2] == "1" {
			holds[args[i]] = args[i+1]
		}
	}
	holdCount, err := strconv.Atoi(args[7])
	if err != nil {
		return "", err
	}
	at := 8
	for range holdCount {
		lines, err := strconv.Atoi(args[at+6])
		if err != nil {
			return "", err
		}
		holds[args[at]] = strings.Join([]string{"c", args[at+1], args[at+2], args[at+3], args[at+5], "0"}, "|")
		at += 7 + 3*lines
	}
	chargeCount, err := strconv.Atoi(args[at])
	if err != nil {
		return "", err
	}
	at++
	debits := map[string]int64{}
	for range chargeCount {
		amount, err := strconv.ParseInt(args[at+2], 10, 64)
		if err != nil {
			return "", err
		}
		debits[args[at]] = amount
		at += 3
	}
	settled, err := strconv.ParseInt(args[1], 10, 64)
	if err != nil {
		return "", err
	}
	self.holds, self.debits = holds, debits
	self.mark, self.version, self.settled = "", args[0], settled
	self.publishes++
	return "rebuilt", nil
}
