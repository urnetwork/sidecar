package controller

// The direct path's calls as far as the sidecar repo sees them (BAL-M12-21, QD-1476): what a direct hold refuses before
// any store; the mismatch record asked before every hold, a refused network answered mismatch with no hold, and a record
// that cannot say admitting nothing; the shortfall bound D-BAL-15's; a row PostgreSQL refuses voiding the hold; the
// refusal a refused network gets; and the served model's judgment. The calls on real PostgreSQL and Redis, the real Lua,
// run in server/computet3/compute_direct_t3_test.go.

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

// A Db whose connections answer the mismatch record's refusal query with refused, or refuse it where refused is nil,
// and refuse every other statement; whose transactions refuse; counting every call and keeping each statement.
type testDirectDb struct {
	refused   *bool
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
	if strings.Contains(sql, "FROM compute_direct_mismatch a") && self.db.refused != nil {
		return &testDirectRows{values: []bool{*self.db.refused}}, nil
	}
	return nil, errTestLedgerDbRefused
}

func (self *testDirectConn) Exec(ctx context.Context, sql string, args ...any) (operator.DbResult, error) {
	self.db.sqls = append(self.db.sqls, sql)
	return operator.DbResult{}, errTestLedgerDbRefused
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

// An Env over a scripted Redis, the record's Db and a still clock.
type testDirectEnv struct {
	*testLedgerEnv
	db *testDirectDb
}

func (self *testDirectEnv) Db() (operator.Db, error) {
	return self.db, nil
}

// An env whose record answers refused, nil for a record that cannot say.
func newTestDirectEnv(refused *bool) *testDirectEnv {
	return &testDirectEnv{testLedgerEnv: newTestLedgerEnv(), db: &testDirectDb{refused: refused}}
}

func testDirectRefused(refused bool) *bool {
	return &refused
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
		env := newTestDirectEnv(testDirectRefused(false))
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

// Every direct hold asks the mismatch record first: a network it finds refused is answered mismatch and holds nothing;
// one it finds allowed is held by its script, and a row PostgreSQL refuses then voids the hold and answers capacity;
// and a record that cannot say admits nothing, an error with no hold, as it does for a mismatch it cannot keep.
func TestComputeDirectHoldAsksTheMismatchRecordFirst(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()

	refused := newTestDirectEnv(testDirectRefused(true))
	answer, err := ComputeDirectHold(refused, context.Background(), settings, testDirectRequest(settings))
	if err != nil || answer.Admitted || answer.Refusal == nil || answer.Refusal.Reason != ComputeRefusalMismatch {
		t.Fatalf("a refused network: %+v, %v", answer, err)
	}
	if len(refused.redis.calls) != 0 {
		t.Errorf("a refused network's call reached Redis: %v", refused.redis.calls)
	}

	allowed := newTestDirectEnv(testDirectRefused(false))
	allowed.redis.replies = map[string][]string{
		"compute-hold-direct":     {"taken", "0", "1764072000000", "3000000000"},
		"compute-projection-void": {"void"},
	}
	answer, err = ComputeDirectHold(allowed, context.Background(), settings, testDirectRequest(settings))
	if err != nil {
		t.Fatal(err)
	}
	// the row PostgreSQL refuses: the hold voided, capacity answered, nothing forwarded
	if answer.Admitted || answer.Refusal == nil || answer.Refusal.Reason != ComputeRefusalCapacity {
		t.Fatalf("answered %+v", answer)
	}
	if !slices.Equal(allowed.redis.calls, []string{"compute-hold-direct", "compute-projection-void"}) {
		t.Errorf("the scripts run were %v", allowed.redis.calls)
	}
	if len(allowed.db.sqls) == 0 || !strings.Contains(allowed.db.sqls[0], "FROM compute_direct_mismatch") {
		t.Errorf("the hold did not ask the record first: %v", allowed.db.sqls)
	}

	unknown := newTestDirectEnv(nil)
	if answer, err := ComputeDirectHold(unknown, context.Background(), settings, testDirectRequest(settings)); !errors.Is(err, errTestLedgerDbRefused) || answer != nil {
		t.Errorf("a record that cannot say: %+v, %v", answer, err)
	}
	if len(unknown.redis.calls) != 0 {
		t.Errorf("a call the record could not judge reached Redis: %v", unknown.redis.calls)
	}
	if allowed, err := ComputeDirectAllowed(unknown, context.Background(), settings, testOpKeyId(0x11)); allowed || !errors.Is(err, errTestLedgerDbRefused) {
		t.Errorf("allowed by a record that cannot say: %v, %v", allowed, err)
	}
	_, err = ComputeDirectMismatch(unknown, context.Background(), settings, &ComputeDirectMismatchReport{
		NetworkId: testOpKeyId(0x11), OpKey: testOpKeyId(0x51), Provider: 2, CatalogId: "engy-glm-5.2", ServedModelId: "glm-5.2-pro",
		Time: unknown.clock.now,
	})
	if !errors.Is(err, errTestLedgerDbRefused) {
		t.Errorf("a mismatch the record cannot keep: %v", err)
	}
	if !slices.ContainsFunc(unknown.db.sqls, func(sql string) bool { return strings.Contains(sql, "INSERT INTO compute_direct_mismatch") }) {
		t.Errorf("the mismatch was not offered to the record: %v", unknown.db.sqls)
	}
}

// The script's bounds: the declared model's worst case held, the provider's costliest the most a reservation takes, the
// settings' exposure bound, and D-BAL-15's shortfall bound, the settings' DirectExposureNanoUsd, now that the record
// keeps the mismatches whose refusal bounds it; a TEE call's is zero, its reservation its hold.
func TestComputeDirectHoldAsksTheShortfallBound(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	request := testDirectRequest(settings).holdRequest()
	if shortfallMax := computeHoldShortfallMax(settings, request); shortfallMax != settings.DirectExposureNanoUsd || shortfallMax <= 0 {
		t.Errorf("the direct shortfall bound is %d, want %d", shortfallMax, settings.DirectExposureNanoUsd)
	}
	tee := *request
	tee.Path = model.ComputeHoldPathTee
	if shortfallMax := computeHoldShortfallMax(settings, &tee); shortfallMax != 0 {
		t.Errorf("a TEE call's shortfall bound is %d", shortfallMax)
	}
	env := newTestDirectEnv(testDirectRefused(false))
	env.redis.replies = map[string][]string{"compute-hold-direct": {"held", "2000", "1764072000000"}}
	result, err := computeHoldScript(env, context.Background(), settings, request, testOpKeyId(0x61), computeHoldShortfallMax(settings, request))
	if err != nil || result.Outcome != model.ComputeHoldHeld {
		t.Errorf("the script: %+v, %v", result, err)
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
