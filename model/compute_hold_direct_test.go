//go:build !sidecar_http && !ios_extension

package model

// The direct path's stores as far as the sidecar repo sees them (BAL-M12-21): the hold's keys on the network's slot and
// its ARGV, its replies read as the script gives them, its sources keeping the scripts' rules, the mismatch record the
// last steps of BAL's registered part but compute_charge's overrun column (QD-1476, QD-1713), what the record refuses
// before any store, and the overrun a booked charge keeps (QD-1678, QD-1713). The script's behavior, and the record's
// and the booking's on PostgreSQL, run on the private stack in server/computet3/compute_direct_t3_test.go.

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
)

// A Redis whose scripts answer from replies, by script name, recording each call's keys and args.
type testDirectRedis struct {
	operator.Redis
	replies map[string][]string
	calls   []*testProjectionCall
}

func (self *testDirectRedis) RunScript(ctx context.Context, script *operator.RedisScript, keys []string, args []string) (*operator.RedisReply, error) {
	self.calls = append(self.calls, &testProjectionCall{name: script.Name, keys: keys, args: args})
	values, ok := self.replies[script.Name]
	if !ok {
		return nil, errors.New("no reply for the script")
	}
	reply := &operator.RedisReply{Kind: operator.RedisReplyArray}
	for _, value := range values {
		element := &operator.RedisReply{Kind: operator.RedisReplyBulk, Bulk: []byte(value)}
		if value == "" {
			element = &operator.RedisReply{Kind: operator.RedisReplyNil}
		}
		reply.Replies = append(reply.Replies, element)
	}
	return reply, nil
}

type testDirectEnv struct {
	operator.Env
	redis *testDirectRedis
}

func (self *testDirectEnv) Redis() (operator.Redis, error) {
	return self.redis, nil
}

func newTestDirectEnv(replies map[string][]string) *testDirectEnv {
	return &testDirectEnv{redis: &testDirectRedis{replies: replies}}
}

// A direct call's hold request on fresh ids: $0.05 declared, $3 its provider's costliest, against an agent's day.
func testDirectHoldRequest(settings *ComputeLedgerSettings) *ComputeHoldRequest {
	agentId := operator.Id(sidecar.NewId())
	return &ComputeHoldRequest{
		NetworkId: operator.Id(sidecar.NewId()), OpKey: operator.Id(sidecar.NewId()), Kind: ComputeChargeKindInference,
		Path: ComputeHoldPathDirect, HoldNanoUsd: 50_000_000, ReserveNanoUsd: 3_000_000_000,
		Lines: []*ComputeBudgetLine{
			{SubjectId: agentId, Budget: ComputeBudgetAgent, Period: ComputeBudgetPeriodDay, CapNanoUsd: settings.DefaultAgentDayNanoUsd},
			{SubjectId: agentId, Budget: ComputeBudgetAgent, Period: ComputeBudgetPeriodMonth, CapNanoUsd: settings.DefaultAgentMonthNanoUsd},
		},
		ShortfallMaxNanoUsd: settings.DirectExposureNanoUsd,
	}
}

// The direct hold runs its own script on the network's slot, asking the declared worst case, the costliest, the
// exposure bound from settings and the shortfall bound the request gives; a taken reply gives the reservation, a budget
// reply its line, a held reply its retry.
func TestComputeDirectHoldAsksItsScript(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	request := testDirectHoldRequest(settings)
	env := newTestDirectEnv(map[string][]string{"compute-hold-direct": {"taken", "0", "1764072000000", "2000000000", "0"}})
	result, err := ComputeProjectionHold(env, context.Background(), settings, request)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != ComputeHoldTaken || result.Line != request.Lines[0] || result.ReserveNanoUsd != 2_000_000_000 || result.Time.UnixMilli() != 1764072000000 {
		t.Errorf("the hold came to %+v", result)
	}
	if len(env.redis.calls) != 1 {
		t.Fatalf("%d calls", len(env.redis.calls))
	}
	call := env.redis.calls[0]
	if !sidecar.RedisKeysShareTag(call.keys) || call.keys[0] != ComputeProjectionKey(request.NetworkId) || call.keys[1] != computeUnconfirmedKey(request.NetworkId) ||
		!slices.Contains(call.keys, ComputeBudgetKey(request.NetworkId, request.Lines[0].SubjectId)) || len(call.keys) != 3 {
		t.Errorf("the hold's keys: %v", call.keys)
	}
	if !slices.Equal(call.args[2:6], []string{"50000000", "3000000000", "5000000000", "5000000000"}) || call.args[10] != "2" {
		t.Errorf("the hold's args: %v", call.args)
	}
	// a budget refusal names its line, a held one its retry
	env = newTestDirectEnv(map[string][]string{"compute-hold-direct": {"budget", "0", "1764072000000", "1"}})
	if result, err := ComputeProjectionHold(env, context.Background(), settings, request); err != nil || result.Line != request.Lines[1] || result.ReserveNanoUsd != 0 {
		t.Errorf("a budget refusal: %+v, %v", result, err)
	}
	env = newTestDirectEnv(map[string][]string{"compute-hold-direct": {"held", "2000", "1764072000000"}})
	if result, err := ComputeProjectionHold(env, context.Background(), settings, request); err != nil || result.Outcome != ComputeHoldHeld || result.RetryAfter.Milliseconds() != 2000 {
		t.Errorf("a held refusal: %+v, %v", result, err)
	}
	// a settled repeat answers no reservation
	env = newTestDirectEnv(map[string][]string{"compute-hold-direct": {"taken", "0", "0", "0"}})
	if result, err := ComputeProjectionHold(env, context.Background(), settings, request); err != nil || !result.Time.IsZero() || result.ReserveNanoUsd != 0 {
		t.Errorf("a settled repeat: %+v, %v", result, err)
	}
}

// A reply the direct script never gives is an error, never a hold: a reservation below the declared worst case or past
// the costliest, a taken reply with no reservation, a line out of range.
func TestComputeDirectHoldRefusesAnUnknownReply(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	request := testDirectHoldRequest(settings)
	for _, reply := range [][]string{
		{"taken", "0", "1764072000000", "2000000000", "2"},
		{"taken", "0", "1764072000000", "2000000000", "-1"},
		{"taken", "0", "1764072000000", "49999999"},
		{"taken", "0", "1764072000000", "3000000001"},
		{"taken", "0", "1764072000000"},
		{"budget", "0", "1764072000000", "2"},
		{"balance", "0", "1764072000000", "1"},
		{"spent", "0", "1764072000000"},
	} {
		env := newTestDirectEnv(map[string][]string{"compute-hold-direct": reply})
		if _, err := ComputeProjectionHold(env, context.Background(), settings, request); !errors.Is(err, ErrComputeProjectionReply) {
			t.Errorf("%v: %v", reply, err)
		}
	}
}

// The direct sums read as the projection keeps them, absent ones zero.
func TestComputeDirectExposureRead(t *testing.T) {
	env := newTestDirectEnv(map[string][]string{"compute-direct-exposure-read": {"2950000000", ""}})
	exposure, err := ComputeDirectExposureRead(env, context.Background(), operator.Id(sidecar.NewId()))
	if err != nil {
		t.Fatal(err)
	}
	if exposure.ExposureNanoUsd != 2_950_000_000 || exposure.ShortfallNanoUsd != 0 {
		t.Errorf("the sums: %+v", exposure)
	}
}

// The direct scripts keep the projection scripts' rules: each redis.call names a key straight from KEYS, no global
// function, no number formatted by Lua, and the hold starts with the exported prelude.
func TestComputeDirectScriptsReadOnlyDeclaredKeys(t *testing.T) {
	call := regexp.MustCompile(`redis\.call\('(\w+)'(?:, ([^,)]+))?`)
	allowed := []string{"KEYS[1]", "KEYS[2]", "KEYS[i]", "KEYS[ki]"}
	for _, script := range []*operator.RedisScript{computeHoldDirectScript, computeDirectExposureReadScript} {
		if strings.Contains(script.Source, "{cmp") || strings.Contains(script.Source, ":b:' .. ARGV") {
			t.Errorf("%s builds a key from a literal", script.Name)
		}
		for _, match := range call.FindAllStringSubmatch(script.Source, -1) {
			if match[1] == "TIME" {
				continue
			}
			if !slices.Contains(allowed, match[2]) {
				t.Errorf("%s calls %s on %s", script.Name, match[1], match[2])
			}
		}
		for _, line := range strings.Split(script.Source, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "function ") {
				t.Errorf("%s declares a global function: %s", script.Name, trimmed)
			}
			if strings.Contains(trimmed, "tostring(") && !strings.Contains(trimmed, "tostring(#hold.lines)") {
				t.Errorf("%s formats a number through tostring: %s", script.Name, trimmed)
			}
		}
	}
	if !strings.HasPrefix(computeHoldDirectScript.Source, computeHoldPrelude) {
		t.Error("the direct hold does not start with the exported prelude")
	}
	// every release in the prelude takes a direct call's exposure back, and the take adds it
	for _, function := range []string{"cmp_release_unconfirmed", "cmp_release_confirmed", "cmp_take"} {
		body := computeHoldPrelude[strings.Index(computeHoldPrelude, "local function "+function+"("):]
		body = body[:strings.Index(body, "\nend\n")]
		if !strings.Contains(body, "cmp_direct_add(hold, ") {
			t.Errorf("%s leaves the direct sums as they were", function)
		}
	}
}

// BAL's part of MG-C1 ends with the mismatch record (QD-1476), the overrun column (QD-1713),
// the tier and cache steps, credit expiry (D-TIER-39), the x402 top-up lookup, suspension warnings (D-TIER-25),
// metered billing and §44's provider questions and reservation details.
// The content deletion receipt, the other plans (§48.6), the times in which nothing could spend credit (owner decision
// 1507; §48.7), the time a changed plan's month waits for (§48.6) and what reversed a lot, a chargeback or a refund (§9.11,
// §9.12), follow those steps.
// Each database must have the nine mismatch columns and the index its refusal reads.
func TestComputeDirectMismatchRecordIsBalsLastSteps(t *testing.T) {
	declared := append(ComputeDirectMismatchMigrations(), computeChargeOverrunMigrations()...)
	overrunIndex := len(declared) - 1
	declared = append(declared, computeTierLedgerMigrations()...)
	declared = append(declared, computeCreditExpiryMigrations()...)
	declared = append(declared, &operator.Migration{
		Id:  "compute_op_x402_topup",
		Sql: "CREATE INDEX compute_op_x402_topup ON compute_op (network_id, start_time) WHERE kind = 8",
	})
	declared = append(declared, computeStorageSuspendMigrations()...)
	declared = append(declared, computePaygoMigrations()...)
	declared = append(declared, computeOverrunMigrations()...)
	declared = append(declared, computeStorageDeleteMigrations()...)
	declared = append(declared, computeTierStoreSidecarMigrations()...)
	declared = append(declared, computeOtherPlanMigrations()...)
	declared = append(declared, computeCreditClosedMigrations()...)
	declared = append(declared, computeMonthlyStartMigrations()...)
	declared = append(declared, computeLotChargebackMigrations()...)
	part := ComputeMigrationPart(ComputeMigrationGroupC1, ComputeMigrationOwnerBal)
	if overrunIndex < 0 || len(part) < len(declared) {
		t.Fatalf("BAL's part holds %d steps, expected at least %d", len(part), len(declared))
	}
	last := part[len(part)-len(declared):]
	for i, step := range declared {
		if last[i].Id != step.Id || last[i].Sql != step.Sql {
			t.Errorf("BAL's migration sequence differs at step %s", step.Id)
		}
	}
	if overrun := last[overrunIndex]; overrun.Id != "compute_charge_overrun" {
		t.Errorf("BAL's part holds %s before entry 23's steps, not compute_charge's overrun column", overrun.Id)
	}
	match := testCreateTablePattern.FindStringSubmatch(declared[0].Sql)
	if match == nil || match[1] != computeDirectMismatchTable {
		t.Fatalf("the first step creates no %s: %s", computeDirectMismatchTable, declared[0].Sql)
	}
	columns := []string{}
	for _, line := range strings.Split(match[2], "\n") {
		line = strings.TrimSuffix(strings.TrimSpace(line), ",")
		if line == "" || testConstraintPattern.MatchString(line) {
			continue
		}
		columns = append(columns, strings.Fields(line)[0])
	}
	want := []string{"op_key", "network_id", "provider", "catalog_id", "served_model", "mismatch_time", "review", "review_time", "review_ref"}
	if !slices.Equal(columns, want) {
		t.Errorf("compute_direct_mismatch holds %v, want %v", columns, want)
	}
	if !strings.Contains(declared[1].Sql, "ON compute_direct_mismatch (network_id, mismatch_time)") {
		t.Errorf("the record's index is %s", declared[1].Sql)
	}
}

// What the mismatch record refuses before any store: an id missing, a model id that is no token, a review set at
// recording, no time, a review that is neither of the two, a reference past its bound, a window that is not positive,
// a deletion naming no network. The Env answers no store, so a refusal that reached one would answer something other
// than the argument error (a nil Db panics), and the record's errors name no network or model (IC-13), since the
// broker's flag alarm prints them.
func TestComputeDirectMismatchRefusesBeforeAnyStore(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	env := newTestDirectEnv(nil)
	ctx := context.Background()
	at := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	review := ComputeDirectMismatchReviewNetwork
	row := func() *ComputeDirectMismatchRow {
		return &ComputeDirectMismatchRow{
			OpKey: operator.Id(sidecar.NewId()), NetworkId: operator.Id(sidecar.NewId()), Provider: 2,
			CatalogId: "engy-glm-5.2", ServedModel: "glm-5.2-pro", MismatchTime: at,
		}
	}
	for label, change := range map[string]func(row *ComputeDirectMismatchRow){
		"no call":        func(row *ComputeDirectMismatchRow) { row.OpKey = operator.Id{} },
		"no provider":    func(row *ComputeDirectMismatchRow) { row.Provider = 0 },
		"a spaced model": func(row *ComputeDirectMismatchRow) { row.ServedModel = "summarize my mail" },
		"a long model": func(row *ComputeDirectMismatchRow) {
			row.ServedModel = strings.Repeat("m", settings.CatalogIdMaxByteCount+1)
		},
		"reviewed already":    func(row *ComputeDirectMismatchRow) { row.Review = &review },
		"no time":             func(row *ComputeDirectMismatchRow) { row.MismatchTime = time.Time{} },
		"an empty catalog id": func(row *ComputeDirectMismatchRow) { row.CatalogId = "" },
	} {
		mismatch := row()
		change(mismatch)
		_, err := ComputeDirectMismatchInsert(env, ctx, settings, mismatch)
		if !errors.Is(err, ErrComputeDirectMismatchArgs) {
			t.Errorf("%s: %v", label, err)
			continue
		}
		for _, named := range []string{mismatch.NetworkId.String(), mismatch.OpKey.String(), mismatch.ServedModel, mismatch.CatalogId} {
			if named != "" && strings.Contains(err.Error(), named) {
				t.Errorf("%s: the refusal names %q: %v", label, named, err)
			}
		}
	}
	if _, err := ComputeDirectMismatchReviewSet(env, ctx, settings, operator.Id(sidecar.NewId()), ComputeDirectMismatchReview(3), "case-1", at); !errors.Is(err, ErrComputeDirectMismatchArgs) {
		t.Errorf("a review that is neither: %v", err)
	}
	if _, err := ComputeDirectMismatchReviewSet(env, ctx, settings, operator.Id(sidecar.NewId()), ComputeDirectMismatchReviewDismissed,
		strings.Repeat("r", settings.DirectMismatchReviewRefMaxByteCount+1), at); !errors.Is(err, ErrComputeDirectMismatchArgs) {
		t.Errorf("a reference past its bound: %v", err)
	}
	// a refusal's window that is not positive, and a deletion that names no network
	if _, err := ComputeDirectRefused(env, ctx, operator.Id(sidecar.NewId()), 0); !errors.Is(err, ErrComputeDirectMismatchArgs) {
		t.Errorf("a window of zero: %v", err)
	}
	if _, err := ComputeDirectMismatchDeleteNetworkInTx(env, ctx, nil, operator.Id{}); !errors.Is(err, ErrComputeDirectMismatchArgs) {
		t.Errorf("a deletion of no network: %v", err)
	}
	// a purge of no networks deletes nothing and asks no store
	if pruned, err := ComputeDirectMismatchPruneInTx(env, ctx, nil, nil, at); pruned != 0 || err != nil {
		t.Errorf("a purge of no networks: %d, %v", pruned, err)
	}
	if len(env.redis.calls) != 0 {
		t.Errorf("a refusal reached Redis: %d calls", len(env.redis.calls))
	}
}

// A booked charge keeps what of a direct call's amount ran past its budget reservation (QD-1713): the amount less the
// row's reservation for a direct call that ran over, which its network was charged with the rest (QD-1678), and zero
// within the reservation, for a TEE call held at its worst case, for a refund and for a row not settled; absorbed is
// zero on every one.
func TestComputeChargeOfKeepsADirectOverrun(t *testing.T) {
	start := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	costliest := int64(3_000_000_000)
	row := func(direct bool, amount int64) *ComputeOp {
		op := &ComputeOp{
			OpKey: operator.Id(sidecar.NewId()), NetworkId: operator.Id(sidecar.NewId()), State: ComputeOpStateSettled,
			Kind: ComputeChargeKindInference, SubjectRef: operator.Id(sidecar.NewId()), SidecarId: operator.Id(sidecar.NewId()),
			Provider: 2, HoldNanoUsd: 50_000_000, ReserveNanoUsd: 250_000_000, StartTime: start,
			Outcome: &ComputeOpOutcome{AmountNanoUsd: amount, CostNanoUsd: max(0, amount) * 5 / 6, EndTime: start, SettleTime: start},
		}
		if direct {
			op.CostliestNanoUsd = &costliest
		} else {
			op.HoldNanoUsd, op.ReserveNanoUsd = 2_580_000_000, 2_580_000_000
		}
		return op
	}
	for _, c := range []struct {
		name    string
		op      *ComputeOp
		overrun int64
	}{
		{name: "a direct call past its reservation", op: row(true, 2_400_000_000), overrun: 2_150_000_000},
		{name: "a direct call at its reservation", op: row(true, 250_000_000), overrun: 0},
		{name: "a direct call within it", op: row(true, 20_000_000), overrun: 0},
		{name: "a TEE call", op: row(false, 1_000_000_000), overrun: 0},
		{name: "a refund", op: row(false, -1_000_000_000), overrun: 0},
	} {
		charge, err := ComputeChargeOf(c.op)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if charge.OverrunNanoUsd != c.overrun || charge.AmountNanoUsd != c.op.Outcome.AmountNanoUsd || charge.AbsorbedNanoUsd != 0 {
			t.Errorf("%s: the charge %+v, want the overrun %d", c.name, charge, c.overrun)
		}
	}
	open := row(true, 0)
	open.Outcome = nil
	if overrun := ComputeOpOverrunNanoUsd(open); overrun != 0 {
		t.Errorf("an open row's overrun %d", overrun)
	}
}
