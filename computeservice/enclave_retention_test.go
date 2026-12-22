package computeservice

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

type testEnclaveRetentionDb struct {
	mu             sync.Mutex
	data           testEnclaveRetentionData
	discoveryError error
	deleteError    error
}

type testEnclaveRetentionData struct {
	lifecycle testEnclaveLifecycleStore
	fences    map[EnclaveIncarnation]int64
}

func (self *testEnclaveRetentionDb) Db(ctx context.Context, read func(operator.DbConn) error, options ...operator.DbOption) error {
	if !slices.Equal(options, []operator.DbOption{operator.DbReadOnly, operator.DbRetryNone}) {
		return fmt.Errorf("unexpected retention read options %v", options)
	}
	self.mu.Lock()
	defer self.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return read(&testEnclaveRetentionConn{db: self, data: &self.data})
}

func (self *testEnclaveRetentionDb) Tx(ctx context.Context, write func(operator.DbTx) error, options ...operator.DbOption) error {
	if !slices.Equal(options, []operator.DbOption{operator.DbIsolationReadCommitted, operator.DbReadWrite, operator.DbRetryNone}) {
		return fmt.Errorf("unexpected retention transaction options %v", options)
	}
	self.mu.Lock()
	defer self.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	next := self.data
	next.lifecycle.records = maps.Clone(next.lifecycle.records)
	next.lifecycle.events = maps.Clone(next.lifecycle.events)
	next.fences = maps.Clone(next.fences)
	if err := write(&testEnclaveRetentionConn{db: self, data: &next, writing: true}); err != nil {
		return err
	}
	self.data = next
	return nil
}

type testEnclaveRetentionConn struct {
	operator.DbTx
	db      *testEnclaveRetentionDb
	data    *testEnclaveRetentionData
	writing bool
}

func (self *testEnclaveRetentionConn) Query(_ context.Context, sql string, args ...any) (operator.DbRows, error) {
	sql = strings.TrimSpace(sql)
	missing := &testEnclaveFenceRows{}
	switch {
	case strings.HasPrefix(sql, "SELECT candidate.network_id"):
		if self.writing || strings.Contains(sql, "FOR UPDATE") ||
			!strings.Contains(sql, "candidate.removed_time <= $1 AND anchor.removed_time <= $1") ||
			!strings.Contains(sql, "anchor.network_id = candidate.network_id") ||
			!strings.Contains(sql, "live.removed_time IS NULL") ||
			!strings.Contains(sql, "ORDER BY candidate.removed_time, candidate.enclave_id, candidate.incarnation LIMIT $2") {
			return nil, fmt.Errorf("unexpected sweep discovery statement %q", sql)
		}
		if self.db.discoveryError != nil {
			return nil, self.db.discoveryError
		}
		before, limit := args[0].(time.Time), args[1].(int)
		var after *enclaveSweepCandidate
		if len(args) == 5 && strings.Contains(sql, "(candidate.removed_time, candidate.enclave_id, candidate.incarnation) > ($3, $4, $5)") {
			after = &enclaveSweepCandidate{
				ref:         EnclaveIncarnation{EnclaveId: args[3].(sidecar.Id), Incarnation: uint64(args[4].(int64))},
				removedTime: args[2].(time.Time),
			}
		} else if len(args) != 2 {
			return nil, fmt.Errorf("unexpected sweep cursor in %q", sql)
		}
		var candidates []enclaveSweepCandidate
		for ref, record := range self.data.lifecycle.records {
			anchor := ref
			anchor.Incarnation = 1
			parent := self.data.lifecycle.records[anchor]
			candidate := enclaveSweepCandidate{ref: ref, removedTime: record.RemovedTime}
			if parent != nil && !parent.RemovedTime.IsZero() && !parent.RemovedTime.After(before) &&
				self.data.expired(ref, before) && (after == nil || testEnclaveSweepOrder(candidate, *after) > 0) {
				candidates = append(candidates, candidate)
			}
		}
		slices.SortFunc(candidates, testEnclaveSweepOrder)
		return &testEnclaveSweepRows{candidates: candidates[:min(limit, len(candidates))]}, nil
	case strings.HasPrefix(sql, "SELECT anchor.lease_fence"):
		if !strings.Contains(sql, "target.enclave_id = $1 AND target.incarnation = $2 AND target.network_id = $3") ||
			!strings.Contains(sql, "target.removed_time IS NOT NULL AND anchor.removed_time IS NOT NULL") ||
			!strings.Contains(sql, "live.removed_time IS NULL") {
			return nil, fmt.Errorf("unexpected retained scope %q", sql)
		}
		ref := EnclaveIncarnation{EnclaveId: args[0].(sidecar.Id), Incarnation: uint64(args[1].(int64)), NetworkId: args[2].(sidecar.Id)}
		anchor := ref
		anchor.Incarnation = 1
		target, parent := self.data.lifecycle.records[ref], self.data.lifecycle.records[anchor]
		if target == nil || parent == nil || target.RemovedTime.IsZero() || parent.RemovedTime.IsZero() {
			return missing, nil
		}
		if self.data.hasLiveIncarnation(ref.EnclaveId) {
			return missing, nil
		}
		return &testEnclaveFenceRows{fence: self.data.fences[anchor], pending: true}, nil
	case strings.HasPrefix(sql, "UPDATE compute_enclave SET lease_fence = lease_fence + 1"):
		if !self.writing || !strings.Contains(sql, "enclave_id = $1 AND incarnation = 1 AND network_id = $2") {
			return nil, fmt.Errorf("unexpected fence update %q", sql)
		}
		ref := EnclaveIncarnation{EnclaveId: args[0].(sidecar.Id), Incarnation: 1, NetworkId: args[1].(sidecar.Id)}
		record := self.data.lifecycle.records[ref]
		removed := strings.Contains(sql, "removed_time IS NOT NULL")
		if record == nil || removed == record.RemovedTime.IsZero() {
			return missing, nil
		}
		self.data.fences[ref]++
		return &testEnclaveFenceRows{fence: self.data.fences[ref], pending: true}, nil
	case strings.HasPrefix(sql, "SELECT lease_fence FROM compute_enclave"):
		if !self.writing || !strings.Contains(sql, "incarnation = 1 AND network_id = $2 AND removed_time <= $3") ||
			!strings.Contains(sql, "FOR UPDATE SKIP LOCKED") {
			return nil, fmt.Errorf("unexpected sweep anchor %q", sql)
		}
		ref := EnclaveIncarnation{EnclaveId: args[0].(sidecar.Id), Incarnation: 1, NetworkId: args[1].(sidecar.Id)}
		record := self.data.lifecycle.records[ref]
		if record == nil || record.RemovedTime.IsZero() || record.RemovedTime.After(args[2].(time.Time)) {
			return missing, nil
		}
		return &testEnclaveFenceRows{fence: self.data.fences[ref], pending: true}, nil
	case strings.Contains(sql, "compute_enclave_event"):
		if !self.writing {
			return nil, errors.New("the accounting window must be verified in the fenced transaction")
		}
		ref := EnclaveIncarnation{EnclaveId: args[0].(sidecar.Id), Incarnation: uint64(args[1].(int64)), NetworkId: args[2].(sidecar.Id)}
		return &testEnclaveWindowRows{record: self.data.lifecycle.records[ref], events: self.data.lifecycle.events[ref]}, nil
	default:
		return nil, fmt.Errorf("unexpected retention query %q", sql)
	}
}

func (self *testEnclaveRetentionConn) Exec(_ context.Context, sql string, args ...any) (operator.DbResult, error) {
	if !self.writing || !strings.Contains(sql, "DELETE FROM compute_enclave USING expired") ||
		!strings.Contains(sql, "enclave_id = $1 AND incarnation = $2 AND network_id = $3 AND removed_time <= $4") ||
		!strings.Contains(sql, "live.removed_time IS NULL") || !strings.Contains(sql, "other.incarnation > 1") ||
		!strings.Contains(sql, "FOR UPDATE SKIP LOCKED") {
		return operator.DbResult{}, fmt.Errorf("unexpected retention mutation %q", sql)
	}
	if self.db.deleteError != nil {
		return operator.DbResult{}, self.db.deleteError
	}
	ref := EnclaveIncarnation{EnclaveId: args[0].(sidecar.Id), Incarnation: uint64(args[1].(int64)), NetworkId: args[2].(sidecar.Id)}
	if !self.data.expired(ref, args[3].(time.Time)) {
		return operator.DbResult{}, nil
	}
	delete(self.data.lifecycle.records, ref)
	delete(self.data.lifecycle.events, ref)
	delete(self.data.fences, ref)
	return operator.DbResult{RowsAffected: 1}, nil
}

func (self *testEnclaveRetentionData) expired(ref EnclaveIncarnation, before time.Time) bool {
	record := self.lifecycle.records[ref]
	if record == nil || record.RemovedTime.IsZero() || record.RemovedTime.After(before) {
		return false
	}
	if self.hasLiveIncarnation(ref.EnclaveId) {
		return false
	}
	for other := range self.lifecycle.records {
		if other.EnclaveId == ref.EnclaveId && ref.Incarnation == 1 && other.Incarnation > 1 {
			return false
		}
	}
	return true
}

func (self *testEnclaveRetentionData) hasLiveIncarnation(enclaveId sidecar.Id) bool {
	for ref, record := range self.lifecycle.records {
		if ref.EnclaveId == enclaveId && record.RemovedTime.IsZero() {
			return true
		}
	}
	return false
}

func testEnclaveSweepOrder(a, b enclaveSweepCandidate) int {
	if order := a.removedTime.Compare(b.removedTime); order != 0 {
		return order
	}
	if order := a.ref.EnclaveId.Cmp(b.ref.EnclaveId); order != 0 {
		return order
	}
	return cmp.Compare(a.ref.Incarnation, b.ref.Incarnation)
}

type testEnclaveSweepRows struct {
	candidates []enclaveSweepCandidate
	index      int
}

func (self *testEnclaveSweepRows) Next() bool {
	self.index++
	return self.index <= len(self.candidates)
}

func (self *testEnclaveSweepRows) Scan(dest ...any) error {
	candidate := self.candidates[self.index-1]
	*dest[0].(*sidecar.Id) = candidate.ref.NetworkId
	*dest[1].(*sidecar.Id) = candidate.ref.EnclaveId
	*dest[2].(*int64) = int64(candidate.ref.Incarnation)
	*dest[3].(*time.Time) = candidate.removedTime
	return nil
}

func (self *testEnclaveSweepRows) Err() error { return nil }
func (self *testEnclaveSweepRows) Close()     {}

type testEnclaveFenceRows struct {
	fence   int64
	pending bool
}

func (self *testEnclaveFenceRows) Next() bool {
	pending := self.pending
	self.pending = false
	return pending
}

func (self *testEnclaveFenceRows) Scan(dest ...any) error {
	*dest[0].(*int64) = self.fence
	return nil
}

func (self *testEnclaveFenceRows) Err() error { return nil }
func (self *testEnclaveFenceRows) Close()     {}

// Checks where lease acquisition occurs and can change a durable row between discovery and the claim.
type testEnclaveRetentionRedis struct {
	sidecar.Redis
	beforeAcquire func(string) error
}

func (self *testEnclaveRetentionRedis) SetIfAbsent(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	if self.beforeAcquire != nil {
		if err := self.beforeAcquire(key); err != nil {
			return false, err
		}
	}
	return self.Redis.SetIfAbsent(ctx, key, value, ttl)
}

func newTestEnclaveRetention(t *testing.T) (*EnclaveOrchestrator, *testEnclaveRetentionDb, *sidecartest.FakeClock, EnclaveIncarnation, EnclaveIncarnation) {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	redis := sidecartest.NewFakeRedis(t.Context(), clock, nil, nil, nil)
	t.Cleanup(redis.Close)
	settings := DefaultEnclaveOrchestratorSettings()
	anchor := EnclaveIncarnation{NetworkId: sidecar.Id{1}, EnclaveId: sidecar.Id{2}, Incarnation: 1}
	target := anchor
	target.Incarnation++
	db := &testEnclaveRetentionDb{data: testEnclaveRetentionData{fences: map[EnclaveIncarnation]int64{anchor: 7}}}
	history := &db.data.lifecycle
	ready := []protocol.EnclaveState{enclaveRequested, enclaveCreating, enclaveAttesting, enclaveProvisioned, enclaveJoining, enclaveRunning}
	created := clock.Now().Add(-settings.RemovedRetention - 24*time.Hour)
	testEnclaveProjectionCommit(history, anchor, created, slices.Concat(ready, []protocol.EnclaveState{enclaveStopping, enclaveStopped})...)
	testEnclaveProjectionCommit(history, target, created.Add(time.Hour), slices.Concat(ready, []protocol.EnclaveState{enclaveDeleting, enclaveDeleted})...)
	history.records[anchor].RemovedTime = history.records[target].RemovedTime
	orchestrator, err := NewEnclaveOrchestrator(&EnclaveOrchestratorArgs{
		Env:       &testEnclaveWindowEnv{db: db},
		Redis:     redis,
		Provider:  &ComputeProviderBase{ProviderId: ComputeProviderIdCathedral},
		FirstHold: &testEnclaveFirstHold{},
		Clock:     clock,
		Settings:  settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	orchestrator.provider, orchestrator.firstHold = nil, nil
	return orchestrator, db, clock, anchor, target
}

func TestEnclaveRetainedAccountingUsesExactClosedWindow(t *testing.T) {
	orchestrator, db, _, anchor, target := newTestEnclaveRetention(t)
	for _, ref := range []EnclaveIncarnation{anchor, target} {
		before := *db.data.lifecycle.records[ref]
		events := slices.Clone(db.data.lifecycle.events[ref])
		var window EnclaveRunWindow
		err := orchestrator.withRetainedAccounting(t.Context(), ref, func(_ context.Context, value EnclaveRunWindow, _ func() error) error {
			if !db.mu.TryLock() {
				return errors.New("accounting callback holds a SQL connection")
			}
			db.mu.Unlock()
			window = value
			return nil
		})
		if err != nil || window.Ref != ref || window.State != before.State || window.CreatedTime != before.CreatedTime ||
			window.SponsorSidecarId != before.SponsorSidecarId || window.Provider != before.Provider ||
			window.ShapeId != before.ShapeId || window.PricePerHourNanoUsd != before.PricePerHourNanoUsd ||
			window.RunningFrom != before.CreatedTime.Add(5*time.Second) || window.RunningUntil != before.StateTime {
			t.Fatalf("incorrect accounting window for %v: %+v, %v", ref, window, err)
		}
		if *db.data.lifecycle.records[ref] != before || !slices.Equal(db.data.lifecycle.events[ref], events) {
			t.Fatalf("accounting changed the lifecycle for %v", ref)
		}
	}
	if db.data.fences[anchor] != 9 {
		t.Fatalf("accounting did not advance the common anchor fence: %v", db.data.fences)
	}
	if _, err := orchestrator.own(t.Context(), target, func(context.Context, *enclaveLease) (*EnclaveRecord, error) {
		t.Fatal("ordinary lifecycle authority reached a removed enclave")
		return nil, nil
	}); !errors.Is(err, ErrEnclaveNotFound) {
		t.Fatalf("ordinary claim returned %v", err)
	}
}

func TestEnclaveRetainedAccountingRejectsWrongScope(t *testing.T) {
	for _, name := range []string{"another network", "unknown incarnation", "live root", "live target", "never ready", "open window", "invalid journal"} {
		orchestrator, db, _, anchor, target := newTestEnclaveRetention(t)
		targetRecord := db.data.lifecycle.records[target]
		want := ErrEnclaveNotFound
		wantAcquire := false
		switch name {
		case "another network":
			target.NetworkId = sidecar.Id{3}
		case "unknown incarnation":
			target.Incarnation++
		case "live root":
			db.data.lifecycle.records[anchor].RemovedTime = time.Time{}
		case "live target":
			targetRecord.RemovedTime = time.Time{}
		case "never ready", "open window":
			states := []protocol.EnclaveState{enclaveRequested, enclaveCreating, enclaveAttesting, enclaveProvisioned, enclaveJoining}
			if name == "never ready" {
				states = append(states, enclaveDeleting, enclaveDeleted)
			} else {
				states = append(states, enclaveRunning)
			}
			delete(db.data.lifecycle.events, target)
			testEnclaveProjectionCommit(&db.data.lifecycle, target, targetRecord.CreatedTime, states...)
			db.data.lifecycle.records[target].RemovedTime = targetRecord.RemovedTime
			want, wantAcquire = ErrEnclaveConflict, true
		case "invalid journal":
			db.data.lifecycle.events[target][2].sequence++
			want, wantAcquire = ErrEnclaveInvalid, true
		}
		acquired := false
		orchestrator.redis = &testEnclaveRetentionRedis{Redis: orchestrator.redis, beforeAcquire: func(string) error {
			acquired = true
			return nil
		}}
		err := orchestrator.withRetainedAccounting(t.Context(), target, func(context.Context, EnclaveRunWindow, func() error) error {
			t.Fatalf("%s: an ineligible target reached accounting", name)
			return nil
		})
		if !errors.Is(err, want) || acquired != wantAcquire || db.data.fences[anchor] != 7 {
			t.Fatalf("%s: ineligible scope returned %v, acquired %v, fence %d", name, err, acquired, db.data.fences[anchor])
		}
	}
}

func testEnclaveRetentionReceive[T any](t *testing.T, ctx context.Context, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-ctx.Done():
		t.Fatalf("did not reach the lease barrier: %v", ctx.Err())
		var zero T
		return zero
	}
}

func TestEnclaveRetainedAccountingLeaseTakeoverCancelsCallback(t *testing.T) {
	orchestrator, db, clock, anchor, target := newTestEnclaveRetention(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	firstStarted, secondStarted := make(chan struct{}), make(chan struct{})
	firstDone, secondDone := make(chan error, 1), make(chan error, 1)
	go func() {
		firstDone <- orchestrator.withRetainedAccounting(ctx, target, func(leaseCtx context.Context, _ EnclaveRunWindow, _ func() error) error {
			close(firstStarted)
			<-leaseCtx.Done()
			return context.Cause(leaseCtx)
		})
	}()
	testEnclaveRetentionReceive(t, ctx, firstStarted)
	renewAt := clock.Now().Add(orchestrator.settings.LeaseRenewInterval)
	for {
		pending, changed := clock.WatchTimers()
		if slices.Contains(pending, renewAt) {
			break
		}
		testEnclaveRetentionReceive(t, ctx, changed)
	}
	key := ComputeEnclaveRedisKey(target.EnclaveId) + ":lease"
	if err := orchestrator.redis.Delete(ctx, []string{key}); err != nil {
		t.Fatal(err)
	}
	finishSecond := make(chan struct{})
	go func() {
		secondDone <- orchestrator.withRetainedAccounting(ctx, target, func(leaseCtx context.Context, _ EnclaveRunWindow, _ func() error) error {
			close(secondStarted)
			select {
			case <-leaseCtx.Done():
				return context.Cause(leaseCtx)
			case <-finishSecond:
				return nil
			}
		})
	}()
	testEnclaveRetentionReceive(t, ctx, secondStarted)
	clock.Advance(orchestrator.settings.LeaseRenewInterval)
	if err := testEnclaveRetentionReceive(t, ctx, firstDone); !errors.Is(err, ErrEnclaveLease) {
		t.Fatalf("superseded callback returned %v", err)
	}
	if err := orchestrator.withRetainedAccounting(ctx, target, func(context.Context, EnclaveRunWindow, func() error) error {
		t.Fatal("stale release removed the successor's key")
		return nil
	}); !errors.Is(err, ErrEnclaveLease) {
		t.Fatalf("live successor returned %v", err)
	}
	close(finishSecond)
	if err := testEnclaveRetentionReceive(t, ctx, secondDone); err != nil || db.data.fences[anchor] != 9 {
		t.Fatalf("successor returned %v with fence %d", err, db.data.fences[anchor])
	}
}

func TestEnclaveRetainedAccountingRechecksDurableFence(t *testing.T) {
	orchestrator, db, _, anchor, target := newTestEnclaveRetention(t)
	operationErr := errors.New("synthetic accounting result unavailable")
	err := orchestrator.withRetainedAccounting(t.Context(), target, func(context.Context, EnclaveRunWindow, func() error) error {
		db.mu.Lock()
		db.data.fences[anchor]++
		db.mu.Unlock()
		return operationErr
	})
	if !errors.Is(err, ErrEnclaveLease) || !errors.Is(err, operationErr) {
		t.Fatalf("lost fence and callback result were not both returned: %v", err)
	}
}

func TestEnclaveSweepSkipsRetainedAccountingOwner(t *testing.T) {
	orchestrator, db, _, anchor, target := newTestEnclaveRetention(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started, finish := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- orchestrator.withRetainedAccounting(ctx, target, func(leaseCtx context.Context, _ EnclaveRunWindow, _ func() error) error {
			close(started)
			select {
			case <-leaseCtx.Done():
				return context.Cause(leaseCtx)
			case <-finish:
				return nil
			}
		})
	}()
	testEnclaveRetentionReceive(t, ctx, started)
	count, err := orchestrator.SweepRemoved(ctx)
	if err != nil || count != 0 || len(db.data.lifecycle.records) != 2 || len(db.data.lifecycle.events) != 2 {
		t.Fatalf("sweep passed the active accounting lease: count %d, error %v", count, err)
	}
	close(finish)
	if err := testEnclaveRetentionReceive(t, ctx, done); err != nil {
		t.Fatal(err)
	}
	count, err = orchestrator.SweepRemoved(ctx)
	if err != nil || count != 1 || db.data.lifecycle.records[anchor] == nil || db.data.lifecycle.records[target] != nil ||
		len(db.data.lifecycle.events[target]) != 0 || db.data.fences[anchor] != 9 {
		t.Fatalf("sweep did not delete the child with its journal first: count %d, error %v", count, err)
	}
	count, err = orchestrator.SweepRemoved(ctx)
	if err != nil || count != 1 || len(db.data.lifecycle.records) != 0 || len(db.data.lifecycle.events) != 0 {
		t.Fatalf("sweep did not delete the now-childless anchor: count %d, error %v", count, err)
	}
}

func TestEnclaveSweepContinuesPastBusyCandidates(t *testing.T) {
	for _, busyCount := range []int{1, 2} {
		orchestrator, db, _, oldest, child := newTestEnclaveRetention(t)
		history := &db.data.lifecycle
		delete(history.records, child)
		delete(history.events, child)
		orchestrator.settings.SweepMaxCount = 1
		unrelated := oldest
		for i := range busyCount {
			unrelated.EnclaveId = sidecar.Id{byte(3 + i)}
			record := *history.records[oldest]
			record.Ref = unrelated
			history.records[unrelated] = &record
			history.events[unrelated] = slices.Clone(history.events[oldest])
		}
		if busyCount == 2 {
			key := ComputeEnclaveRedisKey(sidecar.Id{3}) + ":lease"
			if err := orchestrator.redis.Set(t.Context(), key, []byte("synthetic-owner"), orchestrator.settings.LeaseLifetime); err != nil {
				t.Fatalf("%d busy enclaves: %v", busyCount, err)
			}
		}
		err := orchestrator.withRetainedAccounting(t.Context(), oldest, func(ctx context.Context, _ EnclaveRunWindow, _ func() error) error {
			if busyCount == 2 {
				count, err := orchestrator.SweepRemoved(ctx)
				if err != nil || count != 0 || db.data.lifecycle.records[unrelated] == nil {
					return fmt.Errorf("sweep exceeded two busy candidate pages: count %d, error %v", count, err)
				}
			}
			count, err := orchestrator.SweepRemoved(ctx)
			if err != nil || count != 1 || db.data.lifecycle.records[oldest] == nil ||
				db.data.lifecycle.records[unrelated] != nil || db.data.lifecycle.events[unrelated] != nil {
				return fmt.Errorf("sweep did not progress while the oldest lease held: count %d, error %v", count, err)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("%d busy enclaves: %v", busyCount, err)
		}
		count, err := orchestrator.SweepRemoved(t.Context())
		if err != nil || count != 1 || db.data.lifecycle.records[oldest] != nil {
			t.Fatalf("%d busy enclaves: sweep did not return to the skipped oldest enclave: count %d, error %v", busyCount, count, err)
		}
	}
}

func TestEnclaveSweepRevalidatesExpiredCandidate(t *testing.T) {
	for _, name := range []string{"target renewed", "anchor renewed", "live enclave", "new child"} {
		orchestrator, db, clock, anchor, target := newTestEnclaveRetention(t)
		acquired := false
		orchestrator.redis = &testEnclaveRetentionRedis{Redis: orchestrator.redis, beforeAcquire: func(key string) error {
			acquired = true
			if !db.mu.TryLock() {
				return errors.New("sweep began Redis acquisition inside SQL")
			}
			defer db.mu.Unlock()
			if key != ComputeEnclaveRedisKey(target.EnclaveId)+":lease" {
				return fmt.Errorf("unexpected sweep key %q", key)
			}
			switch name {
			case "target renewed":
				db.data.lifecycle.records[target].RemovedTime = clock.Now()
			case "anchor renewed":
				db.data.lifecycle.records[anchor].RemovedTime = clock.Now()
			case "new child":
				record := *db.data.lifecycle.records[anchor]
				record.Ref = target
				db.data.lifecycle.records[target] = &record
			}
			return nil
		}}
		if name == "live enclave" {
			db.data.lifecycle.records[target].RemovedTime = time.Time{}
		} else if name == "new child" {
			delete(db.data.lifecycle.records, target)
		}
		count, err := orchestrator.SweepRemoved(t.Context())
		if err != nil || count != 0 || acquired != (name != "live enclave") || len(db.data.lifecycle.records) != 2 || db.data.fences[anchor] != 7 {
			t.Fatalf("%s: sweep failed revalidation: count %d, error %v, acquired %v", name, count, err, acquired)
		}
	}
}

func TestEnclaveSweepPreservesErrors(t *testing.T) {
	orchestrator, db, _, anchor, target := newTestEnclaveRetention(t)
	broken := errors.New("synthetic store unavailable")
	db.discoveryError = broken
	if count, err := orchestrator.SweepRemoved(t.Context()); count != 0 || !errors.Is(err, broken) {
		t.Fatalf("sweep discovery returned %d, %v", count, err)
	}
	db.discoveryError = nil
	redis := orchestrator.redis
	orchestrator.redis = &testEnclaveRetentionRedis{Redis: redis, beforeAcquire: func(string) error { return broken }}
	if count, err := orchestrator.SweepRemoved(t.Context()); count != 0 || !errors.Is(err, broken) || !errors.Is(err, ErrEnclaveLease) {
		t.Fatalf("sweep acquisition returned %d, %v", count, err)
	}
	orchestrator.redis = redis
	db.deleteError = broken
	if count, err := orchestrator.SweepRemoved(t.Context()); count != 0 || !errors.Is(err, broken) ||
		db.data.lifecycle.records[target] == nil || db.data.fences[anchor] != 7 {
		t.Fatalf("sweep delete returned %d, %v", count, err)
	}
	db.deleteError = nil
	if count, err := orchestrator.SweepRemoved(t.Context()); count != 1 || err != nil {
		t.Fatalf("sweep retry returned %d, %v", count, err)
	}
}

// An installed broker erases removed enclaves past their retention as it starts and every SweepInterval from then on,
// and none while the recovery quarantine holds.
func TestEnclaveLoopsSweepRemovedEnclaves(t *testing.T) {
	for _, held := range []bool{false, true} {
		orchestrator, db, clock, _, _ := newTestEnclaveRetention(t)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		engine := &ComputeEngine{ctx: ctx, clock: clock, log: sidecar.NewNoopLogger(), draining: make(chan struct{}), deps: &ComputeEngineDeps{
			enclaves: &EnclaveBroker{rooms: orchestrator}, EnclaveRecoveryHeld: func(context.Context) bool { return held },
		}}
		orchestrator.installation = &enclaveBrokerInstallation{engine: engine}
		engine.startEnclaveLoops()
		// a pass erases an enclave's later incarnation, and the next its first
		for _, kept := range []int{1, 0} {
			if held {
				kept = 2
			}
			next := clock.Now().Add(orchestrator.settings.SweepInterval)
			for {
				pending, changed := clock.WatchTimers()
				if slices.Contains(pending, next) {
					break
				}
				testEnclaveRetentionReceive(t, ctx, changed)
			}
			db.mu.Lock()
			count := len(db.data.lifecycle.records)
			db.mu.Unlock()
			if count != kept {
				t.Fatalf("held %v: %d removed incarnations are kept, want %d", held, count, kept)
			}
			clock.Advance(orchestrator.settings.SweepInterval)
		}
		cancel()
	}
}
