// Exercises the billing source over the fake lifecycle provider and committed snapshots.
package computeservice

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Grants the snapshot fixture as the store's database.
type testEnclaveWindowEnv struct {
	operator.Env
	db operator.Db
}

func (self *testEnclaveWindowEnv) Db() (operator.Db, error) {
	return self.db, nil
}

// Answers one scoped read from the same accepted record and event sequence.
type testEnclaveWindowDb struct {
	operator.DbConn
	t          *testing.T
	lifecycle  *testEnclaveLifecycleStore
	rowsErr    error
	queryCount int
}

func (self *testEnclaveWindowDb) Db(ctx context.Context, read func(operator.DbConn) error, options ...operator.DbOption) error {
	if len(options) != 2 || options[0] != operator.DbReadOnly || options[1] != operator.DbRetryNone {
		self.t.Fatalf("a window needs a read-only snapshot: %v", options)
	}
	self.queryCount = 0
	err := read(self)
	if self.queryCount != 1 {
		self.t.Fatalf("the record and its journal must use one statement, got %d", self.queryCount)
	}
	return err
}

func (self *testEnclaveWindowDb) Tx(context.Context, func(operator.DbTx) error, ...operator.DbOption) error {
	self.t.Fatal("the window read requested a transaction")
	return nil
}

func (self *testEnclaveWindowDb) Query(_ context.Context, sql string, args ...any) (operator.DbRows, error) {
	self.queryCount++
	for _, scope := range []string{
		"enclave.enclave_id = $1 AND enclave.incarnation = $2 AND enclave.network_id = $3",
		"enclave_id = enclave.enclave_id AND incarnation = enclave.incarnation",
		"ORDER BY state_sequence LIMIT $4",
		"ORDER BY event.state_sequence",
	} {
		if !strings.Contains(sql, scope) {
			self.t.Fatalf("the snapshot statement missed %q", scope)
		}
	}
	if len(args) != 4 || args[3] != int(enclaveFailed)+1 {
		self.t.Fatalf("unexpected window read args: %v", args)
	}
	ref := EnclaveIncarnation{EnclaveId: args[0].(sidecar.Id), Incarnation: uint64(args[1].(int64)), NetworkId: args[2].(sidecar.Id)}
	return &testEnclaveWindowRows{record: self.lifecycle.records[ref], events: self.lifecycle.events[ref], err: self.rowsErr}, nil
}

// A read steps through the joined journal. An absent journal still yields the incarnation row.
type testEnclaveWindowRows struct {
	record *EnclaveRecord
	events []enclaveRunWindowState
	index  int
	err    error
}

func (self *testEnclaveWindowRows) Next() bool {
	self.index++
	return self.record != nil && self.index <= max(1, len(self.events))
}

func (self *testEnclaveWindowRows) Scan(dest ...any) error {
	record := self.record
	provider, _ := ComputeProviderCodeOf(record.Provider)
	event := enclaveRunWindowState{at: record.CreatedTime}
	if len(self.events) != 0 {
		event = self.events[self.index-1]
	}
	*dest[0].(*sidecar.Id) = record.SponsorSidecarId
	*dest[1].(*string) = record.ShapeId
	*dest[2].(*int16) = int16(provider)
	*dest[3].(*time.Time) = record.CreatedTime
	*dest[4].(*int64) = record.PricePerHourNanoUsd
	*dest[5].(*int64) = record.stateSequence
	*dest[6].(*int16) = int16(record.State)
	*dest[7].(*int16) = int16(record.StateCause)
	*dest[8].(*time.Time) = record.StateTime
	*dest[9].(*int64) = event.sequence
	*dest[10].(*int16) = event.state
	*dest[11].(*int16) = event.cause
	*dest[12].(*time.Time) = event.at
	return nil
}

func (self *testEnclaveWindowRows) Err() error { return self.err }
func (self *testEnclaveWindowRows) Close()     {}

// Advances the normal orchestrator through the authenticated milestones to the selected state.
func testEnclaveAdvanceMilestones(t *testing.T, orchestrator *EnclaveOrchestrator, record *EnclaveRecord, to protocol.EnclaveState) *EnclaveRecord {
	t.Helper()
	for next := record.State + 1; next <= to; next++ {
		var err error
		if next == enclaveRunning {
			caller, report := testEnclaveReadiness(record)
			record, err = orchestrator.Ready(t.Context(), caller, report)
		} else {
			record, err = orchestrator.Transition(t.Context(), record.Ref, next)
		}
		if err != nil || record == nil || record.State != next {
			t.Fatalf("advance to %v: %+v, %v", next, record, err)
		}
	}
	return record
}

// Verifies both the selected incarnation's charge inputs and the exact committed time bounds.
func testReadEnclaveRunWindow(t *testing.T, store *EnclaveStore, record *EnclaveRecord, from, until time.Time) EnclaveRunWindow {
	t.Helper()
	window, err := store.ReadRunWindow(t.Context(), record.Ref)
	if err != nil || window == nil || window.Ref != record.Ref || window.SponsorSidecarId != record.SponsorSidecarId ||
		window.ShapeId != record.ShapeId || window.Provider != record.Provider || window.State != record.State ||
		window.PricePerHourNanoUsd != record.PricePerHourNanoUsd || !window.CreatedTime.Equal(record.CreatedTime) ||
		!window.RunningFrom.Equal(from) || !window.RunningUntil.Equal(until) {
		t.Fatalf("read window [%v, %v) for %+v: %+v, %v", from, until, record.Ref, window, err)
	}
	return *window
}

func TestEnclaveRunWindowReadinessAndProviderLoss(t *testing.T) {
	orchestrator, lifecycle, provider, _, clock, request := newTestEnclaveLifecycle(t)
	store := NewEnclaveStore(&testEnclaveWindowEnv{db: &testEnclaveWindowDb{t: t, lifecycle: lifecycle}})
	created, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	var noTime time.Time
	testReadEnclaveRunWindow(t, store, created, noTime, noTime)
	booted, err := orchestrator.Reconcile(t.Context(), created.Ref)
	if err != nil {
		t.Fatal(err)
	}
	testReadEnclaveRunWindow(t, store, booted, noTime, noTime)
	joining := testEnclaveAdvanceMilestones(t, orchestrator, booted, enclaveJoining)
	testReadEnclaveRunWindow(t, store, joining, noTime, noTime)

	clock.Advance(time.Second)
	running := testEnclaveAdvanceMilestones(t, orchestrator, joining, enclaveRunning)
	startedAt := clock.Now()
	started := testReadEnclaveRunWindow(t, store, running, startedAt, noTime)
	clock.Advance(time.Second)
	caller, report := testEnclaveReadiness(running)
	replayed, err := orchestrator.Ready(t.Context(), caller, report)
	if err != nil {
		t.Fatal(err)
	}
	if testReadEnclaveRunWindow(t, store, replayed, startedAt, noTime) != started {
		t.Fatal("readiness replay changed the window")
	}
	clock.Advance(orchestrator.settings.Enclave.UnreachableAfter)
	if !orchestrator.Unreachable(replayed) {
		t.Fatal("the room should be unreachable")
	}
	catalogOut, err := orchestrator.SetCatalogOut(t.Context(), running.Ref, true)
	if err != nil {
		t.Fatal(err)
	}
	testReadEnclaveRunWindow(t, store, catalogOut, startedAt, noTime)

	provider.state = ComputeVmLost
	failed, err := orchestrator.Reconcile(t.Context(), running.Ref)
	if err != nil || failed == nil || failed.State != enclaveFailed || failed.StateCause != EnclaveCauseProviderLost {
		t.Fatalf("reconcile provider loss: %+v, %v", failed, err)
	}
	endedAt := clock.Now()
	testReadEnclaveRunWindow(t, store, failed, startedAt, endedAt)
	clock.Advance(time.Second)
	removed, err := orchestrator.Delete(t.Context(), running.Ref)
	if err != nil || removed == nil || removed.State != enclaveDeleted {
		t.Fatalf("remove failed room: %+v, %v", removed, err)
	}
	testReadEnclaveRunWindow(t, store, removed, startedAt, endedAt)
}

func TestEnclaveRunWindowStopReplayAndNewIncarnation(t *testing.T) {
	orchestrator, lifecycle, provider, _, clock, request := newTestEnclaveLifecycle(t)
	store := NewEnclaveStore(&testEnclaveWindowEnv{db: &testEnclaveWindowDb{t: t, lifecycle: lifecycle}})
	created, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	running := testEnclaveAdvanceMilestones(t, orchestrator, created, enclaveRunning)
	startedAt := clock.Now()
	clock.Advance(2 * time.Second)
	provider.deletePending = true
	stopping, err := orchestrator.Stop(t.Context(), running.Ref)
	if err != nil || stopping == nil || stopping.State != enclaveStopping {
		t.Fatalf("request stop: %+v, %v", stopping, err)
	}
	testReadEnclaveRunWindow(t, store, stopping, startedAt, time.Time{})

	clock.Advance(time.Second)
	provider.state = ComputeVmDeleted
	stopped, err := orchestrator.Reconcile(t.Context(), running.Ref)
	if err != nil || stopped == nil || stopped.State != enclaveStopped {
		t.Fatalf("confirm stop: %+v, %v", stopped, err)
	}
	endedAt := clock.Now()
	closed := testReadEnclaveRunWindow(t, store, stopped, startedAt, endedAt)
	clock.Advance(time.Second)
	replayed, err := orchestrator.Stop(t.Context(), running.Ref)
	if err != nil {
		t.Fatal(err)
	}
	if testReadEnclaveRunWindow(t, store, replayed, startedAt, endedAt) != closed || !closed.CreatedTime.Equal(created.CreatedTime) {
		t.Fatal("stop replay changed the accepted window")
	}

	nextRef := running.Ref
	nextRef.Incarnation++
	nextRequest := *request
	nextRequest.Authorization = nil
	nextRequest.ApprovedAction = nil
	nextRequest.PricePerHourNanoUsd *= 2
	nextRequest.Spec = testEnclaveLaunchSpec(t, nextRef, nextRequest.SidecarId, nextRequest.Role, orchestrator.settings.Enclave.Formats)
	next, err := orchestrator.Start(t.Context(), &nextRequest)
	if err != nil {
		t.Fatal(err)
	}
	nextWindow := testReadEnclaveRunWindow(t, store, next, time.Time{}, time.Time{})
	if nextWindow.PricePerHourNanoUsd != nextRequest.PricePerHourNanoUsd || !nextWindow.CreatedTime.Equal(clock.Now()) {
		t.Fatal("new incarnation did not retain its own price and requested time")
	}
	if testReadEnclaveRunWindow(t, store, stopped, startedAt, endedAt) != closed {
		t.Fatal("new incarnation changed the predecessor's window")
	}
	foreign := nextRef
	foreign.NetworkId = sidecar.NewId()
	if window, err := store.ReadRunWindow(t.Context(), foreign); window != nil || !errors.Is(err, ErrEnclaveNotFound) {
		t.Fatalf("wrong network: %+v, %v", window, err)
	}
	future := nextRef
	future.Incarnation++
	if window, err := store.ReadRunWindow(t.Context(), future); window != nil || !errors.Is(err, ErrEnclaveNotFound) {
		t.Fatalf("unaccepted incarnation: %+v, %v", window, err)
	}
}

func TestEnclaveRunWindowDeleteUsesTerminalSequenceWhenTimesTie(t *testing.T) {
	orchestrator, lifecycle, provider, _, clock, request := newTestEnclaveLifecycle(t)
	store := NewEnclaveStore(&testEnclaveWindowEnv{db: &testEnclaveWindowDb{t: t, lifecycle: lifecycle}})
	created, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	running := testEnclaveAdvanceMilestones(t, orchestrator, created, enclaveRunning)
	provider.deletePending = true
	deleting, err := orchestrator.Delete(t.Context(), running.Ref)
	if err != nil || deleting == nil || deleting.State != enclaveDeleting {
		t.Fatalf("request removal: %+v, %v", deleting, err)
	}
	sharedTime := clock.Now()
	testReadEnclaveRunWindow(t, store, deleting, sharedTime, time.Time{})
	provider.state = ComputeVmDeleted
	deleted, err := orchestrator.Reconcile(t.Context(), running.Ref)
	if err != nil || deleted == nil || deleted.State != enclaveDeleted {
		t.Fatalf("confirm removal: %+v, %v", deleted, err)
	}
	testReadEnclaveRunWindow(t, store, deleted, sharedTime, sharedTime)
}

func TestEnclaveRunWindowNeverReady(t *testing.T) {
	orchestrator, lifecycle, _, _, clock, request := newTestEnclaveLifecycle(t)
	store := NewEnclaveStore(&testEnclaveWindowEnv{db: &testEnclaveWindowDb{t: t, lifecycle: lifecycle}})
	record, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	joining := testEnclaveAdvanceMilestones(t, orchestrator, record, enclaveJoining)
	timeout, _ := orchestrator.settings.Enclave.StateTimeout(enclaveJoining)
	clock.Advance(timeout)
	failed, err := orchestrator.Reconcile(t.Context(), joining.Ref)
	if err != nil || failed == nil || failed.State != enclaveFailed || failed.StateCause != EnclaveCauseTimeout {
		t.Fatalf("expire before readiness: %+v, %v", failed, err)
	}
	testReadEnclaveRunWindow(t, store, failed, time.Time{}, time.Time{})
	deleted, err := orchestrator.Delete(t.Context(), joining.Ref)
	if err != nil || deleted == nil || deleted.State != enclaveDeleted {
		t.Fatalf("remove pre-running room: %+v, %v", deleted, err)
	}
	testReadEnclaveRunWindow(t, store, deleted, time.Time{}, time.Time{})
}

func TestEnclaveRunWindowRejectsInvalidTransitionCauses(t *testing.T) {
	orchestrator, lifecycle, _, _, _, request := newTestEnclaveLifecycle(t)
	store := NewEnclaveStore(&testEnclaveWindowEnv{db: &testEnclaveWindowDb{t: t, lifecycle: lifecycle}})
	created, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	running := testEnclaveAdvanceMilestones(t, orchestrator, created, enclaveRunning)
	stopped, err := orchestrator.Stop(t.Context(), running.Ref)
	if err != nil || stopped == nil || stopped.State != enclaveStopped {
		t.Fatalf("stop the room: %+v, %v", stopped, err)
	}
	deleted, err := orchestrator.Delete(t.Context(), stopped.Ref)
	if err != nil || deleted == nil || deleted.State != enclaveDeleted {
		t.Fatalf("remove the room: %+v, %v", deleted, err)
	}

	ref := deleted.Ref
	events := lifecycle.events[ref]
	read := func(history []enclaveRunWindowState) (*EnclaveRunWindow, error) {
		event := history[len(history)-1]
		head := *deleted
		head.stateSequence = event.sequence
		head.State = protocol.EnclaveState(event.state)
		head.StateCause = EnclaveTransitionCause(event.cause)
		head.StateTime = event.at
		lifecycle.records[ref] = &head
		lifecycle.events[ref] = history
		return store.ReadRunWindow(t.Context(), ref)
	}
	for index, event := range events {
		history := append([]enclaveRunWindowState(nil), events[:index+1]...)
		state := protocol.EnclaveState(event.state)
		if window, err := read(history); window == nil || err != nil {
			t.Fatalf("valid %v snapshot: %+v, %v", state, window, err)
		}
		history[index].cause = int16(EnclaveCauseProvisioningRefused)
		if window, err := read(history); window != nil || !errors.Is(err, ErrEnclaveInvalid) {
			t.Fatalf("%v with a failure cause: %+v, %v", state, window, err)
		}
	}
	for _, invalid := range []struct {
		from  protocol.EnclaveState
		cause EnclaveTransitionCause
	}{
		{enclaveRequested, EnclaveCauseNone},
		{enclaveRequested, EnclaveCauseProvider},
		{enclaveRequested, EnclaveCauseProviderLost},
		{enclaveCreating, EnclaveCauseFirstHold},
		{enclaveRunning, EnclaveCauseTimeout},
	} {
		// This fixture follows every state in order through deletion, with requested at sequence 1.
		history := append([]enclaveRunWindowState(nil), events[:int(invalid.from)]...)
		last := history[len(history)-1]
		history = append(history, enclaveRunWindowState{
			sequence: last.sequence + 1, state: int16(enclaveFailed), cause: int16(invalid.cause), at: last.at,
		})
		if window, err := read(history); window != nil || !errors.Is(err, ErrEnclaveInvalid) {
			t.Fatalf("failure with cause %v after %v: %+v, %v", invalid.cause, invalid.from, window, err)
		}
	}
}

func TestEnclaveRunWindowRejectsInconsistentHistory(t *testing.T) {
	orchestrator, lifecycle, provider, _, clock, request := newTestEnclaveLifecycle(t)
	db := &testEnclaveWindowDb{t: t, lifecycle: lifecycle}
	store := NewEnclaveStore(&testEnclaveWindowEnv{db: db})
	record, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	running := testEnclaveAdvanceMilestones(t, orchestrator, record, enclaveRunning)
	provider.state = ComputeVmLost
	clock.Advance(time.Second)
	failed, err := orchestrator.Reconcile(t.Context(), running.Ref)
	if err != nil {
		t.Fatal(err)
	}

	ref := failed.Ref
	events := lifecycle.events[ref]
	head := lifecycle.records[ref]
	for _, mutation := range []struct {
		name   string
		change func(*EnclaveRecord, []enclaveRunWindowState) []enclaveRunWindowState
	}{
		{"missing history", func(_ *EnclaveRecord, events []enclaveRunWindowState) []enclaveRunWindowState {
			return nil
		}},
		{"missing terminal", func(_ *EnclaveRecord, events []enclaveRunWindowState) []enclaveRunWindowState {
			return events[:len(events)-1]
		}},
		{"different head time", func(head *EnclaveRecord, events []enclaveRunWindowState) []enclaveRunWindowState {
			head.StateTime = head.StateTime.Add(time.Second)
			return events
		}},
		{"reordered events", func(_ *EnclaveRecord, events []enclaveRunWindowState) []enclaveRunWindowState {
			events[1], events[2] = events[2], events[1]
			return events
		}},
		{"backdated readiness", func(_ *EnclaveRecord, events []enclaveRunWindowState) []enclaveRunWindowState {
			events[len(events)-2].at = events[0].at.Add(-time.Second)
			return events
		}},
		{"running followed by provisioning failure", func(head *EnclaveRecord, events []enclaveRunWindowState) []enclaveRunWindowState {
			head.StateCause = EnclaveCauseProvisioningRefused
			events[len(events)-1].cause = int16(head.StateCause)
			return events
		}},
	} {
		changedHead := *head
		lifecycle.records[ref] = &changedHead
		lifecycle.events[ref] = mutation.change(&changedHead, append([]enclaveRunWindowState(nil), events...))
		if window, err := store.ReadRunWindow(t.Context(), ref); window != nil || !errors.Is(err, ErrEnclaveInvalid) {
			t.Fatalf("%s produced a billable snapshot: %+v, %v", mutation.name, window, err)
		}
	}
	lifecycle.events[ref] = events
	lifecycle.records[ref] = head
	db.rowsErr = errors.New("synthetic interrupted snapshot")
	if window, err := store.ReadRunWindow(t.Context(), ref); window != nil || !errors.Is(err, db.rowsErr) {
		t.Fatalf("interrupted read produced a window: %+v, %v", window, err)
	}
}
