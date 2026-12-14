package controller

// Searches in the ledger as far as the sidecar repo sees them (BAL-M13-02): a search's hold runs the search path's own
// script under D-BAL-14's key, timed to the authorization's minute, two attempts in one minute holding under two keys
// and a repeat under one; a hold whose row PostgreSQL refuses voided and answered capacity; and what each call refuses
// before any store is asked. The search's script on real Redis, its charges, its draws past promotions and the purge on
// real PostgreSQL run in server/computet3/compute_search_t3_test.go.

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// One script a test Redis was asked to run.
type testSearchScriptCall struct {
	name string
	keys []string
	args []string
}

// A Redis whose scripts answer from replies, by script name, recording each call whole.
type testSearchRedis struct {
	operator.Redis
	replies map[string][]string
	calls   []*testSearchScriptCall
}

func (self *testSearchRedis) RunScript(ctx context.Context, script *operator.RedisScript, keys []string, args []string) (*operator.RedisReply, error) {
	self.calls = append(self.calls, &testSearchScriptCall{name: script.Name, keys: slices.Clone(keys), args: slices.Clone(args)})
	values, ok := self.replies[script.Name]
	if !ok {
		return nil, errors.New("no reply for the script")
	}
	reply := &operator.RedisReply{Kind: operator.RedisReplyArray}
	for _, value := range values {
		reply.Replies = append(reply.Replies, &operator.RedisReply{Kind: operator.RedisReplyBulk, Bulk: []byte(value)})
	}
	return reply, nil
}

// The scripts' names, in order.
func (self *testSearchRedis) names() []string {
	names := []string{}
	for _, call := range self.calls {
		names = append(names, call.name)
	}
	return names
}

// The first transaction checks for a finished operation and finds none. A subsequent row write is refused.
type testSearchDb struct {
	testLedgerDb
	checkSearch bool
}

func (self *testSearchDb) Tx(ctx context.Context, callback func(tx operator.DbTx) error, options ...operator.DbOption) error {
	if !self.checkSearch || self.callCount != 0 {
		return self.testLedgerDb.Tx(ctx, callback, options...)
	}
	self.callCount += 1
	return callback(&testSearchCheckTx{})
}

// The network fence succeeds and the query finds no operation for the test's key.
type testSearchCheckTx struct {
	operator.DbTx
}

func (self *testSearchCheckTx) Exec(ctx context.Context, sql string, args ...any) (operator.DbResult, error) {
	return operator.DbResult{}, nil
}

func (self *testSearchCheckTx) Query(ctx context.Context, sql string, args ...any) (operator.DbRows, error) {
	return &testSearchEmptyRows{}, nil
}

type testSearchEmptyRows struct {
	operator.DbRows
}

func (self *testSearchEmptyRows) Next() bool { return false }
func (self *testSearchEmptyRows) Err() error { return nil }
func (self *testSearchEmptyRows) Close()     {}

// An Env over the recording Redis and the operation check, with a still clock.
type testSearchEnv struct {
	operator.Env
	redis *testSearchRedis
	db    *testSearchDb
	clock *testLedgerClock
}

func newTestSearchEnv(replies map[string][]string) *testSearchEnv {
	_, checkSearch := replies["compute-hold-search"]
	return &testSearchEnv{
		redis: &testSearchRedis{replies: replies},
		db:    &testSearchDb{checkSearch: checkSearch},
		clock: &testLedgerClock{now: time.Date(2026, 11, 29, 12, 0, 37, 0, time.UTC)},
	}
}

func (self *testSearchEnv) Redis() (operator.Redis, error) {
	return self.redis, nil
}

func (self *testSearchEnv) Db() (operator.Db, error) {
	return self.db, nil
}

func (self *testSearchEnv) Clock() (operator.Clock, error) {
	return self.clock, nil
}

// One search's request for attempt, at $0.012 against an agent's day, authorized at 12:00:37.
func testSearchHoldRequest(settings *model.ComputeLedgerSettings, attempt int16) *ComputeSearchHoldRequest {
	agentId := testOpKeyId(0x31)
	return &ComputeSearchHoldRequest{
		NetworkId: testOpKeyId(0x11), RequestId: testOpKeyId(0x41), Attempt: attempt,
		AuthorizedAt: time.Date(2026, 11, 29, 12, 0, 37, 0, time.UTC),
		SidecarId:    testOpKeyId(0x21), AgentId: &agentId, CatalogVersion: 9, Provider: 8, HoldNanoUsd: 12_000_000,
		Lines: []*model.ComputeBudgetLine{
			{SubjectId: agentId, Budget: model.ComputeBudgetAgent, Period: model.ComputeBudgetPeriodDay, CapNanoUsd: settings.DefaultAgentDayNanoUsd},
		},
	}
}

// A search's hold runs compute-hold-search, never the TEE call's script, under the key ComputeOpKeyForSearch derives
// from its network, request id and attempt, as kind 6, holding and reserving its price; refused for the balance, it
// answers so and writes no row.
func TestSearchHoldRunsTheSearchScriptUnderItsKey(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	request := testSearchHoldRequest(settings, 2)
	env := newTestSearchEnv(map[string][]string{"compute-hold-search": {"balance", "0", "1764417637000"}})
	answer, err := ComputeSearchHold(env, context.Background(), settings, request)
	if err != nil {
		t.Fatal(err)
	}
	opKey, _, err := ComputeOpKeyForSearch(settings, request.NetworkId, request.RequestId, request.Attempt, request.AuthorizedAt)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Admitted || answer.Refusal == nil || answer.Refusal.Reason != ComputeRefusalBalance || answer.OpKey != opKey {
		t.Fatalf("answered %+v, want a balance refusal under %s", answer, opKey)
	}
	if !slices.Equal(env.redis.names(), []string{"compute-hold-search"}) {
		t.Fatalf("the scripts run were %v", env.redis.names())
	}
	call := env.redis.calls[0]
	want := []string{hex.EncodeToString(opKey[:]), strconv.Itoa(int(model.ComputeChargeKindWebSearch)), "12000000", "12000000"}
	if !slices.Equal(call.args[:4], want) {
		t.Errorf("the script's first arguments %v, want %v", call.args[:4], want)
	}
	if call.keys[0] != model.ComputeProjectionKey(request.NetworkId) || call.keys[1] != model.ComputeProjectionKey(request.NetworkId)+":u" {
		t.Errorf("the script's keys %v", call.keys)
	}
	if env.db.callCount != 1 {
		t.Errorf("a refused search made %d PostgreSQL calls, want only the operation check", env.db.callCount)
	}
}

// Two attempts in one minute hold under two keys, which two settlements charge twice; the same attempt again in that
// minute holds under its first key, which a repeated report meets settled; every key is timed to the minute.
func TestSearchAttemptsInOneMinuteHoldUnderTwoKeys(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	keys := []string{}
	for _, c := range []struct {
		attempt int16
		at      time.Time
	}{
		{attempt: 1, at: time.Date(2026, 11, 29, 12, 0, 5, 0, time.UTC)},
		{attempt: 2, at: time.Date(2026, 11, 29, 12, 0, 50, 0, time.UTC)},
		{attempt: 1, at: time.Date(2026, 11, 29, 12, 0, 59, 0, time.UTC)},
	} {
		request := testSearchHoldRequest(settings, c.attempt)
		request.AuthorizedAt = c.at
		env := newTestSearchEnv(map[string][]string{"compute-hold-search": {"held", "1000", "1764417637000"}})
		answer, err := ComputeSearchHold(env, context.Background(), settings, request)
		if err != nil || answer.Refusal == nil || answer.Refusal.Reason != ComputeRefusalHeld {
			t.Fatalf("attempt %d: %+v, %v", c.attempt, answer, err)
		}
		_, minute, err := ComputeOpKeyForSearch(settings, request.NetworkId, request.RequestId, c.attempt, c.at)
		if err != nil || !minute.Equal(time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)) {
			t.Fatalf("attempt %d is timed to %v, %v", c.attempt, minute, err)
		}
		keys = append(keys, env.redis.calls[0].args[0])
	}
	if keys[0] == keys[1] || keys[0] != keys[2] {
		t.Errorf("the keys: %v", keys)
	}
}

// A search's hold whose row PostgreSQL cannot take is voided at once and answered capacity, so no ticket reaches the
// signer (§9.7's handoff, §21.5).
func TestSearchHoldWhoseRowIsRefusedAnswersCapacity(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	env := newTestSearchEnv(map[string][]string{
		"compute-hold-search":     {"taken", "0", "1764417637000"},
		"compute-projection-void": {"void"},
	})
	answer, err := ComputeSearchHold(env, context.Background(), settings, testSearchHoldRequest(settings, 1))
	if err != nil {
		t.Fatal(err)
	}
	if answer.Admitted || answer.Refusal == nil || answer.Refusal.Reason != ComputeRefusalCapacity {
		t.Fatalf("answered %+v", answer)
	}
	if !slices.Equal(env.redis.names(), []string{"compute-hold-search", "compute-projection-void"}) || env.db.callCount != 2 {
		t.Errorf("the scripts run were %v, with %d database calls", env.redis.names(), env.db.callCount)
	}
}

// Lines left out are resolved through the caller's budgets, as the broker resolves a search's (§16.5 until CACL's
// resolver lands), and the script reserves on every line they give.
func TestSearchHoldResolvesItsLinesThroughBudgets(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	request := testSearchHoldRequest(settings, 1)
	request.Lines = nil
	asked := []*ComputeBudgetSubjects{}
	request.Budgets = func(ctx context.Context, subjects *ComputeBudgetSubjects) ([]*model.ComputeBudgetLine, error) {
		asked = append(asked, subjects)
		return model.ComputeDefaultBudgetLines(settings, &model.ComputeBudgetCaller{SidecarId: subjects.SidecarId, AgentId: subjects.AgentId})
	}
	env := newTestSearchEnv(map[string][]string{"compute-hold-search": {"balance", "0", "1764417637000"}})
	if _, err := ComputeSearchHold(env, context.Background(), settings, request); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0].Kind != model.ComputeChargeKindWebSearch || asked[0].NetworkId != request.NetworkId {
		t.Fatalf("the budgets were asked %+v", asked)
	}
	// the agent's day and month, and the device's ceiling: three lines
	if count := env.redis.calls[0].args[8]; count != "3" {
		t.Errorf("the script reserved on %s lines", count)
	}
}

// What each call refuses before any store is asked: a search's attempt below 1, a hold of no price, a hold with no
// budgets; the purge with no time or no positive limit; an override with no network or below zero.
func TestSearchCallsRefuseBeforeAnyStore(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	for label, change := range map[string]func(request *ComputeSearchHoldRequest){
		"attempt 0":     func(request *ComputeSearchHoldRequest) { request.Attempt = 0 },
		"no price":      func(request *ComputeSearchHoldRequest) { request.HoldNanoUsd = 0 },
		"no budgets":    func(request *ComputeSearchHoldRequest) { request.Lines = nil },
		"no sidecar":    func(request *ComputeSearchHoldRequest) { request.SidecarId = operator.Id{} },
		"local, unpaid": func(request *ComputeSearchHoldRequest) { request.Provider = 0 },
	} {
		env := newTestSearchEnv(nil)
		request := testSearchHoldRequest(settings, 1)
		change(request)
		if answer, err := ComputeSearchHold(env, context.Background(), settings, request); !errors.Is(err, ErrComputeLedgerArgs) || answer != nil {
			t.Errorf("%s: %+v, %v", label, answer, err)
		}
		if len(env.redis.calls) != 0 || env.db.callCount != 0 {
			t.Errorf("%s reached the stores", label)
		}
	}
	env := newTestSearchEnv(nil)
	for _, c := range []struct {
		before time.Time
		limit  int
	}{
		{before: time.Time{}, limit: 10},
		{before: env.clock.now, limit: 0},
	} {
		if _, err := ComputeDeleteSearchRows(env, context.Background(), settings, c.before, c.limit); !errors.Is(err, ErrComputeLedgerArgs) {
			t.Errorf("a purge before %v of %d: %v", c.before, c.limit, err)
		}
	}
	negative := int64(-1)
	if _, err := ComputeSetSearchCapOverride(env, context.Background(), settings, testOpKeyId(1), &negative); !errors.Is(err, ErrComputeLedgerArgs) {
		t.Errorf("a negative cap: %v", err)
	}
	if _, err := ComputeSetSearchCapOverride(env, context.Background(), settings, operator.Id{}, nil); !errors.Is(err, ErrComputeLedgerArgs) {
		t.Errorf("no network: %v", err)
	}
	if env.db.callCount != 0 {
		t.Errorf("a refused call reached PostgreSQL %d times", env.db.callCount)
	}
	// a PostgreSQL that refuses fails the purge, which deletes nothing
	if _, err := ComputeDeleteSearchRows(env, context.Background(), settings, env.clock.now, 10); !errors.Is(err, errTestLedgerDbRefused) {
		t.Errorf("the purge over a refusing PostgreSQL: %v", err)
	}
}
