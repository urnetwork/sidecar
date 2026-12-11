package computeservice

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

	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestEnclaveFirstIntervalUsesCommittedReadiness(t *testing.T) {
	fixture := newTestEnclaveFirstInterval(t)
	fixture.provider.onCreate = func() {
		sourceKey, _ := fixture.slot(t, fixture.requestedAt)
		if row := fixture.db.ops[sourceKey]; row == nil || row[3] != int16(model.ComputeOpStateOpen) ||
			!slices.Equal(fixture.projection.calls, []string{"compute-hold-interval", "compute-confirm-interval"}) {
			t.Fatalf("provider dispatch preceded the durable, confirmed first hold: %v, %v", row, fixture.projection.calls)
		}
	}
	joining := fixture.joining(t)
	if answer, err := fixture.orchestrator.TransferFirstInterval(t.Context(), joining.Ref); answer != nil ||
		!errors.Is(err, ErrEnclaveConflict) || len(fixture.projection.calls) != 2 {
		t.Fatalf("transfer before readiness: %+v, %v, %v", answer, err, fixture.projection.calls)
	}
	fixture.clock.Advance(3 * time.Second)
	running := testEnclaveAdvanceMilestones(t, fixture.orchestrator, joining, enclaveRunning)
	key, start := fixture.slot(t, fixture.requestedAt)
	if runningKey, _ := fixture.slot(t, running.StateTime); runningKey != key {
		t.Fatal("same-slot fixture crossed the grid")
	}
	fixture.clock.Advance(fixture.settings.EnclaveInterval)
	if _, err := fixture.orchestrator.Observe(t.Context(), running.Ref); err != nil {
		t.Fatal(err)
	}

	answer, err := fixture.orchestrator.TransferFirstInterval(t.Context(), running.Ref)
	if err != nil || answer == nil || answer.State != model.ComputeFirstIntervalTransferred ||
		answer.OpKey != key || !answer.StartTime.Equal(start) || answer.HoldNanoUsd != testEnclaveFirstReserve {
		t.Fatalf("same slot: %+v, %v", answer, err)
	}
	if fixture.db.inserts != 1 || len(fixture.db.ops) != 1 ||
		!slices.Equal(fixture.projection.verifyArgs, []string{fmt.Sprintf("%x", key[:]), "2", "4000000", ""}) {
		t.Fatalf("same-slot verification: inserts %d, arguments %v", fixture.db.inserts, fixture.projection.verifyArgs)
	}
}

func TestEnclaveFirstIntervalRepairsStoppedIncarnation(t *testing.T) {
	fixture := newTestEnclaveFirstInterval(t)
	joining := fixture.joining(t)
	fixture.clock.Advance(8 * time.Second)
	running := testEnclaveAdvanceMilestones(t, fixture.orchestrator, joining, enclaveRunning)
	stopped, err := fixture.orchestrator.Stop(t.Context(), running.Ref)
	if err != nil || stopped == nil || stopped.State != enclaveStopped || fixture.provider.deleteCount != 1 {
		t.Fatalf("stop preceding transfer: %+v, %v", stopped, err)
	}
	testReadEnclaveRunWindow(t, fixture.accounting.store, stopped, running.StateTime, running.StateTime)
	sourceKey, _ := fixture.slot(t, fixture.requestedAt)
	destKey, destStart := fixture.slot(t, running.StateTime)
	if sourceKey == destKey {
		t.Fatal("cross-slot fixture did not cross the grid")
	}
	if !slices.Equal(fixture.projection.calls, []string{"compute-hold-interval", "compute-confirm-interval"}) {
		t.Fatalf("stop mutated accounting before transfer: %v", fixture.projection.calls)
	}

	fixture.projection.missing = true
	firstFence := fixture.lifecycle.fence
	answer, err := fixture.orchestrator.TransferFirstInterval(t.Context(), stopped.Ref)
	if err != nil || answer == nil || answer.State != model.ComputeFirstIntervalHeld ||
		answer.OpKey != destKey || !answer.StartTime.Equal(destStart) || answer.RetryAfter != fixture.settings.HeldRetry ||
		fixture.db.ops[sourceKey][3] != int16(model.ComputeOpStateOpen) || fixture.db.ops[destKey] != nil ||
		fixture.lifecycle.fence != firstFence+1 ||
		!slices.Equal(fixture.projection.calls[2:], []string{"compute-projection-read"}) {
		t.Fatalf("held transfer changed a retained claim: %+v, %v, %v", answer, err, fixture.projection.calls)
	}

	// Model a previous owner's committed move whose acknowledgement was lost.
	original := fixture.db.ops[sourceKey]
	destination := slices.Clone(original)
	destination[0], destination[19] = destKey, destStart
	fixture.db.ops[destKey] = destination
	original[3] = int16(model.ComputeOpStateVoid)
	fixture.projection.missing = false
	fixture.clock.Advance(fixture.settings.EnclaveInterval)
	answer, err = fixture.orchestrator.TransferFirstInterval(t.Context(), stopped.Ref)
	if err != nil || answer == nil || answer.State != model.ComputeFirstIntervalTransferred ||
		answer.OpKey != destKey || answer.HoldNanoUsd != testEnclaveFirstReserve ||
		!slices.Equal(fixture.projection.verifyArgs, []string{fmt.Sprintf("%x", destKey[:]), "2", "4000000", fmt.Sprintf("%x", sourceKey[:])}) {
		t.Fatalf("replay after stop: %+v, %v, %v", answer, err, fixture.projection.verifyArgs)
	}

	destination[3] = int16(model.ComputeOpStateVoid)
	answer, err = fixture.orchestrator.TransferFirstInterval(t.Context(), stopped.Ref)
	if err != nil || answer == nil || answer.State != model.ComputeFirstIntervalFinished ||
		answer.OpKey != destKey || !answer.StartTime.Equal(destStart) || fixture.db.inserts != 1 ||
		fixture.provider.createCount != 1 || fixture.provider.deleteCount != 1 {
		t.Fatalf("terminal replay: %+v, %v, inserts %d", answer, err, fixture.db.inserts)
	}
	if err := fixture.accounting.Release(t.Context(), stopped); !errors.Is(err, ErrEnclaveConflict) {
		t.Fatalf("requested-key cancellation after a zero-length running window: %v", err)
	}
}

func TestEnclaveFirstIntervalClosesNeverReadyReservation(t *testing.T) {
	fixture := newTestEnclaveFirstInterval(t)
	fixture.projection.holdRefused = true
	failed, err := fixture.orchestrator.Create(t.Context(), fixture.request)
	if !errors.Is(err, ErrEnclaveFirstHold) || failed == nil || failed.State != enclaveFailed || fixture.provider.createCount != 0 {
		t.Fatalf("unconfirmed first hold authorized dispatch: %+v, %v", failed, err)
	}
	key, start := fixture.slot(t, fixture.requestedAt)
	canceled := fixture.db.ops[key]
	if canceled == nil || canceled[3] != int16(model.ComputeOpStateVoid) || canceled[16] != int64(0) ||
		!canceled[19].(time.Time).Equal(start) || fixture.db.inserts != 1 ||
		!slices.Equal(fixture.projection.calls, []string{"compute-hold-interval", "compute-projection-void"}) {
		t.Fatalf("failed request lacks its durable zero-reserve cancellation: %v, %v", canceled, fixture.projection.calls)
	}
	fixture.clock.Advance(fixture.settings.EnclaveInterval)
	if err := fixture.accounting.Release(t.Context(), failed); err != nil || fixture.db.inserts != 1 {
		t.Fatalf("cancellation replay: %v, inserts %d", err, fixture.db.inserts)
	}
	if answer, err := fixture.orchestrator.TransferFirstInterval(t.Context(), failed.Ref); answer != nil ||
		!errors.Is(err, ErrEnclaveConflict) {
		t.Fatalf("never-ready transfer: %+v, %v", answer, err)
	}
}

func TestEnclaveFirstIntervalRejectsUnverifiedAttribution(t *testing.T) {
	fixture := newTestEnclaveFirstInterval(t)
	running := testEnclaveAdvanceMilestones(t, fixture.orchestrator, fixture.joining(t), enclaveRunning)
	initialCalls := len(fixture.projection.calls)
	// The journal pins the sponsor Sidecar ID and the attribution resolver supplies its member.
	member := fixture.source.MemberId
	fixture.source.MemberId = nil
	if answer, err := fixture.orchestrator.TransferFirstInterval(t.Context(), running.Ref); answer != nil ||
		!errors.Is(err, ErrEnclaveConflict) || len(fixture.projection.calls) != initialCalls {
		t.Fatalf("missing sponsor attribution entered the ledger: %+v, %v", answer, err)
	}
	fixture.source.MemberId = member
	fixture.source.SidecarId = fixture.source.NetworkId
	if answer, err := fixture.orchestrator.TransferFirstInterval(t.Context(), running.Ref); answer != nil ||
		!errors.Is(err, ErrEnclaveConflict) || len(fixture.projection.calls) != initialCalls {
		t.Fatalf("foreign sponsor entered the ledger: %+v, %v", answer, err)
	}
}

const testEnclaveFirstReserve int64 = 4_000_000

type testEnclaveFirstIntervalFixture struct {
	orchestrator *EnclaveOrchestrator
	lifecycle    *testEnclaveLifecycleStore
	provider     *testEnclaveLifecycleProvider
	accounting   *EnclaveFirstIntervalAccounting
	request      *EnclaveLaunchRequest
	source       controller.ComputeEnclaveChargeSource
	settings     *model.ComputeLedgerSettings
	clock        *sidecartest.FakeClock
	requestedAt  time.Time
	db           *testEnclaveFirstIntervalDb
	projection   *testEnclaveFirstIntervalRedis
}

func newTestEnclaveFirstInterval(t *testing.T) *testEnclaveFirstIntervalFixture {
	t.Helper()
	orchestrator, lifecycle, provider, _, clock, request := newTestEnclaveLifecycle(t)
	settings := model.DefaultComputeLedgerSettings()
	requestedAt := clock.Now().Truncate(settings.EnclaveInterval).Add(settings.EnclaveInterval + 9*time.Minute + 55*time.Second)
	clock.AdvanceTo(requestedAt)
	db := &testEnclaveFirstIntervalDb{
		testEnclaveWindowDb: &testEnclaveWindowDb{t: t, lifecycle: lifecycle},
		ops:                 map[operator.Id][]any{},
	}
	memberId := operator.Id{1}
	version, read := int64(2), int64(3)
	source := controller.ComputeEnclaveChargeSource{
		EnclaveId: request.Spec.EnclaveId, Incarnation: int64(request.Spec.Incarnation), NetworkId: request.NetworkId,
		SidecarId: request.SidecarId, MemberId: &memberId, CatalogId: request.Spec.ShapeId,
		CatalogVersion: &version, Provider: int16(ComputeProviderCodeCathedral), PriceRead: &read,
	}
	projection := &testEnclaveFirstIntervalRedis{t: t, key: model.ComputeProjectionKey(source.NetworkId), now: requestedAt}
	env := &testEnclaveFirstIntervalEnv{db: db, projection: projection, clock: clock}
	fixture := &testEnclaveFirstIntervalFixture{
		orchestrator: orchestrator, lifecycle: lifecycle, provider: provider, request: request, source: source,
		settings: settings, clock: clock, requestedAt: requestedAt, db: db, projection: projection,
	}
	accounting, err := NewEnclaveFirstIntervalAccounting(env, settings, func(_ context.Context, ref EnclaveIncarnation, at time.Time) (controller.ComputeEnclaveChargeSource, error) {
		if ref.EnclaveId != source.EnclaveId || ref.NetworkId != source.NetworkId ||
			ref.Incarnation != uint64(source.Incarnation) || !at.Equal(requestedAt) {
			t.Fatalf("attribution resolution changed the request identity: %+v, %v", ref, at)
		}
		return fixture.source, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fixture.accounting, orchestrator.firstHold = accounting, accounting
	return fixture
}

func (self *testEnclaveFirstIntervalFixture) joining(t *testing.T) *EnclaveRecord {
	t.Helper()
	record, err := self.orchestrator.Create(t.Context(), self.request)
	if err != nil {
		t.Fatal(err)
	}
	return testEnclaveAdvanceMilestones(t, self.orchestrator, record, enclaveJoining)
}

func (self *testEnclaveFirstIntervalFixture) slot(t *testing.T, at time.Time) (operator.Id, time.Time) {
	t.Helper()
	key, start, err := controller.ComputeOpKeyForInterval(self.settings, self.source.EnclaveId, self.source.Incarnation, at)
	if err != nil {
		t.Fatal(err)
	}
	return key, start
}

type testEnclaveFirstIntervalEnv struct {
	operator.Env
	db         *testEnclaveFirstIntervalDb
	projection *testEnclaveFirstIntervalRedis
	clock      operator.Clock
}

func (self *testEnclaveFirstIntervalEnv) Db() (operator.Db, error)       { return self.db, nil }
func (self *testEnclaveFirstIntervalEnv) Redis() (operator.Redis, error) { return self.projection, nil }
func (self *testEnclaveFirstIntervalEnv) Clock() (operator.Clock, error) { return self.clock, nil }

// Serves the real BAL API's retained claims and records its inserts alongside the journal fixture.
type testEnclaveFirstIntervalDb struct {
	*testEnclaveWindowDb
	operator.DbTx
	ops     map[operator.Id][]any
	inserts int
}

func (self *testEnclaveFirstIntervalDb) Tx(_ context.Context, run func(operator.DbTx) error, _ ...operator.DbOption) error {
	return run(self)
}

func (self *testEnclaveFirstIntervalDb) Query(_ context.Context, sql string, args ...any) (operator.DbRows, error) {
	var values []any
	switch {
	case strings.Contains(sql, "SELECT op_key FROM compute_op"):
		if row := self.ops[args[1].(operator.Id)]; row != nil && row[1] == args[0] && row[3] == args[2] {
			values = row[:1]
		}
	case strings.Contains(sql, "FROM compute_op WHERE op_key ="):
		if row := self.ops[args[0].(operator.Id)]; row != nil && (len(args) == 1 || row[1] == args[1]) {
			values = row
		}
	case strings.Contains(sql, "UPDATE compute_op SET state = $3, provider_ref = NULL"):
		if row := self.ops[args[0].(operator.Id)]; row != nil && row[1] == args[1] && row[3] == args[3] {
			row[3] = args[2]
			values = row
		}
	case strings.Contains(sql, "FROM compute_charge WHERE"):
	default:
		self.t.Fatalf("unexpected ledger query: %s", sql)
	}
	return &testEnclaveFirstIntervalRow{values: values}, nil
}

func (self *testEnclaveFirstIntervalDb) Exec(_ context.Context, sql string, args ...any) (operator.DbResult, error) {
	switch {
	case strings.Contains(sql, "pg_advisory_xact_lock"):
		return operator.DbResult{}, nil
	case strings.Contains(sql, "INSERT INTO compute_op"):
		key := args[0].(operator.Id)
		if self.ops[key] != nil {
			self.t.Fatalf("operation %v inserted again", key)
		}
		self.ops[key] = slices.Clone(args)
		self.inserts++
	default:
		self.t.Fatalf("unexpected ledger statement: %s", sql)
	}
	return operator.DbResult{RowsAffected: 1}, nil
}

type testEnclaveFirstIntervalRow struct {
	values []any
	read   bool
}

func (self *testEnclaveFirstIntervalRow) Next() bool {
	first := !self.read
	self.read = true
	return first && len(self.values) != 0
}

func (self *testEnclaveFirstIntervalRow) Scan(dest ...any) error {
	for i, value := range self.values {
		reflect.ValueOf(dest[i]).Elem().Set(reflect.ValueOf(value))
	}
	return nil
}

func (self *testEnclaveFirstIntervalRow) Err() error { return nil }
func (self *testEnclaveFirstIntervalRow) Close()     {}

type testEnclaveFirstIntervalRedis struct {
	operator.Redis
	t           *testing.T
	key         string
	now         time.Time
	calls       []string
	verifyArgs  []string
	missing     bool
	holdRefused bool
}

func (self *testEnclaveFirstIntervalRedis) RunScript(_ context.Context, script *operator.RedisScript, keys, args []string) (*operator.RedisReply, error) {
	self.calls = append(self.calls, script.Name)
	if len(keys) == 0 || keys[0] != self.key {
		self.t.Fatalf("wrong network projection for %s: %v", script.Name, keys)
	}
	var values []string
	switch script.Name {
	case "compute-hold-interval":
		if args[2] != "4000000" || args[3] != string(model.ComputeIntervalHoldRequested) {
			self.t.Fatalf("the first hold must reserve the full requested amount: %v", args)
		}
		values = []string{"taken", "0", strconv.FormatInt(self.now.UnixMilli(), 10), args[2]}
		if self.holdRefused {
			values = []string{"held", "1000", "0", "0"}
		}
	case "compute-confirm-interval":
		values = []string{"confirmed"}
	case "compute-projection-void":
		values = []string{"void"}
	case "compute-projection-read":
		values = make([]string, 9)
		if !self.missing {
			values[0] = "1"
		}
	case "compute-interval-transfer-verify":
		self.verifyArgs = slices.Clone(args)
		values = []string{"confirmed"}
	default:
		self.t.Fatalf("unexpected accounting script: %s", script.Name)
	}
	reply := &operator.RedisReply{Kind: operator.RedisReplyArray}
	for _, value := range values {
		reply.Replies = append(reply.Replies, &operator.RedisReply{Kind: operator.RedisReplyBulk, Bulk: []byte(value)})
	}
	return reply, nil
}
