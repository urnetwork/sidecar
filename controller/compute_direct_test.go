package controller

// The direct path's calls as far as the sidecar repo sees them (BAL-M12-21): what a direct hold refuses before any
// store, the bounds it asks its script while the mismatch record is not in the database (no shortfall), a row
// PostgreSQL refuses voiding the hold, the refusal a refused network gets, and the served model's judgment. The calls on
// real PostgreSQL and Redis, the real Lua, run in server/computet3/compute_direct_t3_test.go.

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// A Db whose connections answer the mismatch record's probe, present or not, and refuse every other statement; whose
// transactions refuse, counting every call.
type testDirectDb struct {
	present   bool
	callCount int
	sqls      []string
}

func (self *testDirectDb) Db(ctx context.Context, callback func(conn operator.DbConn) error, options ...operator.DbOption) error {
	self.callCount += 1
	return callback(&testDirectConn{db: self})
}

func (self *testDirectDb) Tx(ctx context.Context, callback func(tx operator.DbTx) error, options ...operator.DbOption) error {
	self.callCount += 1
	return errTestLedgerDbRefused
}

type testDirectConn struct {
	operator.DbConn
	db *testDirectDb
}

func (self *testDirectConn) Query(ctx context.Context, sql string, args ...any) (operator.DbRows, error) {
	self.db.sqls = append(self.db.sqls, sql)
	if strings.Contains(sql, "to_regclass") {
		return &testDirectRows{values: []bool{self.db.present}}, nil
	}
	return nil, errTestLedgerDbRefused
}

type testDirectRows struct {
	values []bool
	at     int
}

func (self *testDirectRows) Next() bool {
	self.at += 1
	return self.at <= len(self.values)
}

func (self *testDirectRows) Scan(dest ...any) error {
	*dest[0].(*bool) = self.values[self.at-1]
	return nil
}

func (self *testDirectRows) Err() error {
	return nil
}

func (self *testDirectRows) Close() {}

// An Env over a scripted Redis, the probing Db and a still clock.
type testDirectEnv struct {
	*testLedgerEnv
	db *testDirectDb
}

func (self *testDirectEnv) Db() (operator.Db, error) {
	return self.db, nil
}

func newTestDirectEnv(present bool) *testDirectEnv {
	return &testDirectEnv{testLedgerEnv: newTestLedgerEnv(), db: &testDirectDb{present: present}}
}

// A direct call's request on fresh ids: $0.05 declared, $3 its provider's costliest, against an agent's day and a
// device's ceiling.
func testDirectRequest(settings *model.ComputeLedgerSettings) *ComputeDirectHoldRequest {
	agentId := testOpKeyId(0x31)
	sidecarId := testOpKeyId(0x21)
	return &ComputeDirectHoldRequest{
		NetworkId: testOpKeyId(0x11), RequestId: testOpKeyId(0x41), SidecarId: sidecarId, AgentId: &agentId,
		CatalogId: "engy-glm-5.2", CatalogVersion: 7, Provider: 2, PriceRead: 1764000000000,
		DeclaredNanoUsd: 50_000_000, CostliestNanoUsd: 3_000_000_000,
		Lines: []*model.ComputeBudgetLine{
			{SubjectId: agentId, Budget: model.ComputeBudgetAgent, Period: model.ComputeBudgetPeriodDay, CapNanoUsd: settings.DefaultAgentDayNanoUsd},
			{SubjectId: sidecarId, Budget: model.ComputeBudgetCeiling, Period: model.ComputeBudgetPeriodDay, CapNanoUsd: settings.DefaultDeviceCeilingDayNanoUsd},
		},
	}
}

// What a direct hold refuses before any store: a costliest worst case below the declared model's, no network or
// sidecar, local inference, a prompt as its catalog id, a catalog id past its bound.
func TestComputeDirectHoldRefusesBeforeAnyStore(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	prompt := "summarize my unread mail for me"
	cases := []struct {
		name   string
		change func(request *ComputeDirectHoldRequest)
		want   error
	}{
		{name: "a costliest worst case below the declared", change: func(request *ComputeDirectHoldRequest) { request.CostliestNanoUsd = request.DeclaredNanoUsd - 1 }, want: ErrComputeLedgerArgs},
		{name: "no network", change: func(request *ComputeDirectHoldRequest) { request.NetworkId = operator.Id{} }, want: ErrComputeLedgerArgs},
		{name: "no sidecar", change: func(request *ComputeDirectHoldRequest) { request.SidecarId = operator.Id{} }, want: ErrComputeLedgerArgs},
		{name: "no request id", change: func(request *ComputeDirectHoldRequest) { request.RequestId = operator.Id{} }, want: ErrComputeLedgerArgs},
		{name: "local inference", change: func(request *ComputeDirectHoldRequest) { request.Provider = 0 }, want: ErrComputeLedgerArgs},
		{name: "a prompt as the catalog id", change: func(request *ComputeDirectHoldRequest) { request.CatalogId = prompt }, want: model.ErrComputeOpArgs},
		{name: "a long catalog id", change: func(request *ComputeDirectHoldRequest) {
			request.CatalogId = strings.Repeat("c", settings.CatalogIdMaxByteCount+1)
		}, want: model.ErrComputeOpArgs},
	}
	for _, c := range cases {
		env := newTestDirectEnv(false)
		request := testDirectRequest(settings)
		c.change(request)
		answer, err := ComputeDirectHold(env, context.Background(), settings, request)
		if !errors.Is(err, c.want) || answer != nil {
			t.Errorf("%s: %v, %+v, want %v", c.name, err, answer, c.want)
		}
		if len(env.redis.calls) != 0 || env.db.callCount != 0 {
			t.Errorf("%s reached the stores: %v and %d database calls", c.name, env.redis.calls, env.db.callCount)
		}
		if err != nil && strings.Contains(err.Error(), prompt) {
			t.Errorf("%s: the refusal repeats what it refused", c.name)
		}
	}
}

// While the mismatch record is not in the database the network's direct calls are allowed, since nothing can have been
// recorded, the hold's shortfall bound is zero, so a call is admitted only where every budget can take its provider's
// costliest worst case, and a mismatch reported meanwhile is kept nowhere and said so.
func TestComputeDirectHoldWithoutTheMismatchRecordAllowsNoShortfall(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	env := newTestDirectEnv(false)
	env.redis.replies = map[string][]string{
		"compute-hold-direct":     {"taken", "0", "1764072000000", "3000000000"},
		"compute-projection-void": {"void"},
	}
	answer, err := ComputeDirectHold(env, context.Background(), settings, testDirectRequest(settings))
	if err != nil {
		t.Fatal(err)
	}
	// the row PostgreSQL refuses: the hold voided, capacity answered, nothing forwarded
	if answer.Admitted || answer.Refusal == nil || answer.Refusal.Reason != ComputeRefusalCapacity {
		t.Fatalf("answered %+v", answer)
	}
	if !slices.Equal(env.redis.calls, []string{"compute-hold-direct", "compute-projection-void"}) {
		t.Errorf("the scripts run were %v", env.redis.calls)
	}
	allowed, err := ComputeDirectAllowed(env, context.Background(), settings, testOpKeyId(0x11))
	if err != nil || !allowed {
		t.Errorf("allowed without the record: %v, %v", allowed, err)
	}
	_, err = ComputeDirectMismatch(env, context.Background(), settings, &ComputeDirectMismatchReport{
		NetworkId: testOpKeyId(0x11), OpKey: testOpKeyId(0x51), Provider: 2, CatalogId: "engy-glm-5.2", ServedModelId: "glm-5.2-pro",
		Time: env.clock.now,
	})
	if !errors.Is(err, model.ErrComputeDirectMismatchUnkept) {
		t.Errorf("a mismatch with no record: %v", err)
	}
	for _, sql := range env.db.sqls {
		if !strings.Contains(sql, "to_regclass") {
			t.Errorf("a statement past the probe: %s", sql)
		}
	}
}

// The script's bounds: the declared model's worst case held, the provider's costliest the most a reservation takes, the
// settings' exposure bound, and the shortfall bound zero without the record and the settings' with it.
func TestComputeDirectHoldAsksTheBoundsTheRecordAllows(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	for _, present := range []bool{false, true} {
		env := newTestDirectEnv(present)
		env.redis.replies = map[string][]string{"compute-hold-direct": {"held", "2000", "1764072000000"}}
		request := testDirectRequest(settings)
		holdRequest := request.holdRequest()
		shortfallMax, err := computeHoldShortfallMax(env, context.Background(), settings, holdRequest)
		if err != nil {
			t.Fatal(err)
		}
		want := int64(0)
		if present {
			want = settings.DirectExposureNanoUsd
		}
		if shortfallMax != want {
			t.Errorf("present %v: the shortfall bound is %d, want %d", present, shortfallMax, want)
		}
		result, err := computeHoldScript(env, context.Background(), settings, holdRequest, testOpKeyId(0x61), shortfallMax)
		if err != nil || result.Outcome != model.ComputeHoldHeld {
			t.Errorf("present %v: %+v, %v", present, result, err)
		}
	}
}

// A network whose direct calls are refused gets model_refused, reason mismatch, 403, as the broker's authorization
// answers it, and no hold.
func TestComputeDirectRefusalAnswersMismatch(t *testing.T) {
	reply := ComputeRefusalAnswer(&ComputeRefusal{Reason: ComputeRefusalMismatch})
	if reply.Status != http.StatusForbidden || reply.Code != "model_refused" || reply.Reason != "mismatch" || reply.RetryAfter != 0 {
		t.Errorf("the mismatch refusal replies %+v", reply)
	}
}

// The served model's judgment: the declared id and every id the provider maps to it read as declared; an id the
// provider listed only after the call's price read is its substitution; any other is the network's mismatch, as is one
// outside the declared ids where no list was read.
func TestComputeDirectJudge(t *testing.T) {
	declared := []string{"deepseek-v4.1-flash-1017", "deepseek-v4.1-flash", "deepseek/deepseek-v4.1-flash"}
	listed := []string{"deepseek-v4.1-flash-1017", "glm-5.2", "glm-5.2-pro"}
	cases := []struct {
		served string
		listed []string
		want   ComputeDirectServed
	}{
		{served: "deepseek-v4.1-flash-1017", listed: listed, want: ComputeDirectServedDeclared},
		{served: "deepseek-v4.1-flash", listed: listed, want: ComputeDirectServedDeclared},
		{served: "deepseek/deepseek-v4.1-flash", listed: listed, want: ComputeDirectServedDeclared},
		{served: "glm-5.2-pro", listed: listed, want: ComputeDirectServedMismatch},
		{served: "glm-6-ultra", listed: listed, want: ComputeDirectServedSubstitution},
		{served: "glm-6-ultra", listed: nil, want: ComputeDirectServedMismatch},
	}
	for _, c := range cases {
		if got := ComputeDirectJudge(c.served, declared, c.listed); got != c.want {
			t.Errorf("%s with list %v: %d, want %d", c.served, c.listed, got, c.want)
		}
	}
}
