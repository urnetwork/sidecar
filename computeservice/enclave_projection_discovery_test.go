// Exercises projection discovery against a supplied transaction fixture and committed journals.
package computeservice

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Serves retained keys separately from journals so a fixture can model either read failing.
type testEnclaveProjectionQuerier struct {
	operator.DbQuerier
	t           *testing.T
	journal     *testEnclaveWindowDb
	retained    []EnclaveIncarnation
	journalRefs []EnclaveIncarnation
	keyQueries  int
	keyRowsOpen bool
	foreign     *EnclaveIncarnation
}

func (self *testEnclaveProjectionQuerier) Query(ctx context.Context, sql string, args ...any) (operator.DbRows, error) {
	if self.keyRowsOpen {
		self.t.Fatal("journal query started before the key rows closed")
	}
	if !strings.HasPrefix(strings.TrimSpace(sql), "SELECT ") || strings.Contains(strings.ToUpper(sql), "FOR ") {
		self.t.Fatalf("the supplied transaction must use plain reads: %q", sql)
	}
	if strings.Contains(sql, "compute_enclave_event") {
		ref := EnclaveIncarnation{EnclaveId: args[0].(sidecar.Id), Incarnation: uint64(args[1].(int64)), NetworkId: args[2].(sidecar.Id)}
		self.journalRefs = append(self.journalRefs, ref)
		return self.journal.Query(ctx, sql, args...)
	}
	self.keyQueries++
	for _, part := range []string{
		"FROM compute_enclave", "WHERE network_id = $1 AND (enclave_id, incarnation) > ($2, $3)",
		"ORDER BY enclave_id, incarnation", "LIMIT $4",
	} {
		if !strings.Contains(sql, part) {
			self.t.Fatalf("the key query lost %q", part)
		}
	}
	for _, filter := range []string{"state", "removed_time", "last_seen_time", "compute_op"} {
		if strings.Contains(sql, filter) {
			self.t.Fatalf("discovery filtered by %q", filter)
		}
	}
	if len(args) != 4 {
		self.t.Fatalf("unexpected key query args: %v", args)
	}
	networkId, enclaveId := args[0].(sidecar.Id), args[1].(sidecar.Id)
	incarnation, limit := uint64(args[2].(int64)), args[3].(int)
	refs := &testEnclaveProjectionKeyRows{onClose: func() { self.keyRowsOpen = false }}
	for _, ref := range self.retained {
		order := ref.EnclaveId.Cmp(enclaveId)
		if ref.NetworkId != networkId || order < 0 || order == 0 && ref.Incarnation <= incarnation {
			continue
		}
		refs.refs = append(refs.refs, ref)
		if len(refs.refs) == limit {
			break
		}
	}
	if self.foreign != nil {
		refs.refs[len(refs.refs)-1] = *self.foreign
	}
	self.keyRowsOpen = true
	return refs, nil
}

type testEnclaveProjectionKeyRows struct {
	refs    []EnclaveIncarnation
	index   int
	onClose func()
}

func (self *testEnclaveProjectionKeyRows) Next() bool {
	self.index++
	return self.index <= len(self.refs)
}

func (self *testEnclaveProjectionKeyRows) Scan(dest ...any) error {
	ref := self.refs[self.index-1]
	*dest[0].(*sidecar.Id) = ref.NetworkId
	*dest[1].(*sidecar.Id) = ref.EnclaveId
	*dest[2].(*int64) = int64(ref.Incarnation)
	return nil
}

func (self *testEnclaveProjectionKeyRows) Err() error { return nil }
func (self *testEnclaveProjectionKeyRows) Close()     { self.onClose() }

// Records a lifecycle prefix with matching committed head and request time.
func testEnclaveProjectionCommit(lifecycle *testEnclaveLifecycleStore, ref EnclaveIncarnation, createdTime time.Time, states ...protocol.EnclaveState) {
	if lifecycle.records == nil {
		lifecycle.records = map[EnclaveIncarnation]*EnclaveRecord{}
		lifecycle.events = map[EnclaveIncarnation][]enclaveRunWindowState{}
	}
	record := &EnclaveRecord{
		Ref: ref, CreatedTime: createdTime, SponsorSidecarId: sidecar.Id{9}, ShapeId: "cpu-2",
		Provider: ComputeProviderIdCathedral, PricePerHourNanoUsd: 24_000_000,
	}
	for index, state := range states {
		record.stateSequence = int64(index + 1)
		record.State = state
		record.StateTime = createdTime.Add(time.Duration(index) * time.Second)
		lifecycle.appendEvent(record)
	}
	if record.State == enclaveDeleted {
		record.RemovedTime = record.StateTime
	}
	lifecycle.records[ref] = record
}

func TestEnclaveProjectionPageRetainsProvisioningAndTerminal(t *testing.T) {
	networkId := sidecar.Id{1}
	stopped := EnclaveIncarnation{NetworkId: networkId, EnclaveId: sidecar.Id{1}, Incarnation: 1}
	joining := stopped
	joining.Incarnation++
	foreign := EnclaveIncarnation{NetworkId: sidecar.Id{2}, EnclaveId: sidecar.Id{2}, Incarnation: 1}
	deleted := EnclaveIncarnation{NetworkId: networkId, EnclaveId: sidecar.Id{3}, Incarnation: 1}
	created := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	running := []protocol.EnclaveState{enclaveRequested, enclaveCreating, enclaveAttesting, enclaveProvisioned, enclaveJoining, enclaveRunning}
	lifecycle := &testEnclaveLifecycleStore{}
	testEnclaveProjectionCommit(lifecycle, stopped, created, slices.Concat(running, []protocol.EnclaveState{enclaveStopping, enclaveStopped})...)
	testEnclaveProjectionCommit(lifecycle, joining, created.Add(time.Hour), running[:len(running)-1]...)
	testEnclaveProjectionCommit(lifecycle, foreign, created, running...)
	testEnclaveProjectionCommit(lifecycle, deleted, created, slices.Concat(running, []protocol.EnclaveState{enclaveDeleting, enclaveDeleted})...)
	db := &testEnclaveProjectionQuerier{
		t: t, journal: &testEnclaveWindowDb{t: t, lifecycle: lifecycle},
		retained: []EnclaveIncarnation{stopped, joining, foreign, deleted},
	}
	page, next, err := ReadEnclaveProjectionPage(t.Context(), db, networkId, 1, nil)
	if err != nil || len(page) != 1 || next == nil || next.ref != stopped ||
		!slices.Equal(db.journalRefs, []EnclaveIncarnation{stopped}) {
		t.Fatalf("first page: %+v, %+v, %v, journal reads %v", page, next, err, db.journalRefs)
	}
	if window := page[0]; window.Ref != stopped || window.State != enclaveStopped ||
		!window.RunningFrom.Equal(created.Add(5*time.Second)) || !window.RunningUntil.Equal(created.Add(7*time.Second)) {
		t.Fatalf("stopped predecessor: %+v", window)
	}
	if page, cursor, err := ReadEnclaveProjectionPage(t.Context(), db, foreign.NetworkId, 1, next); page != nil ||
		cursor != nil || !errors.Is(err, ErrEnclaveInvalid) || db.keyQueries != 1 {
		t.Fatalf("foreign cursor reached the transaction: %+v, %+v, %v", page, cursor, err)
	}
	page, next, err = ReadEnclaveProjectionPage(t.Context(), db, networkId, 2, next)
	if err != nil || len(page) != 2 || next != nil ||
		!slices.Equal(db.journalRefs, []EnclaveIncarnation{stopped, joining, deleted}) {
		t.Fatalf("second page: %+v, %+v, %v, journal reads %v", page, next, err, db.journalRefs)
	}
	if window := page[0]; window.Ref != joining || window.State != enclaveJoining ||
		!window.CreatedTime.Equal(created.Add(time.Hour)) || !window.RunningFrom.IsZero() || !window.RunningUntil.IsZero() {
		t.Fatalf("valid provisioning evidence: %+v", window)
	}
	if window := page[1]; window.Ref != deleted || window.State != enclaveDeleted ||
		window.SponsorSidecarId != (sidecar.Id{9}) || window.ShapeId != "cpu-2" ||
		window.Provider != ComputeProviderIdCathedral || window.PricePerHourNanoUsd != 24_000_000 ||
		!window.CreatedTime.Equal(created) || !window.RunningUntil.Equal(created.Add(7*time.Second)) {
		t.Fatalf("retained deletion evidence: %+v", window)
	}
	if page, next, err := ReadEnclaveProjectionPage(t.Context(), db, sidecar.Id{3}, 2, nil); err != nil ||
		len(page) != 0 || next != nil || len(db.journalRefs) != 3 {
		t.Fatalf("empty network coverage: %+v, %+v, %v", page, next, err)
	}
}

func TestEnclaveProjectionPageReadsRequestedBeforeFirstHold(t *testing.T) {
	orchestrator, lifecycle, _, holds, _, request := newTestEnclaveLifecycle(t)
	lifecycle.afterAccept = func(record *EnclaveRecord) {
		db := &testEnclaveProjectionQuerier{
			t: t, journal: &testEnclaveWindowDb{t: t, lifecycle: lifecycle},
			retained: []EnclaveIncarnation{record.Ref},
		}
		page, next, err := ReadEnclaveProjectionPage(t.Context(), db, record.Ref.NetworkId, 1, nil)
		if err != nil || len(page) != 1 || next != nil || holds.holds != 0 {
			t.Fatalf("requested page before the hold: %+v, %+v, %v, holds %d", page, next, err, holds.holds)
		}
		if window := page[0]; window.Ref != record.Ref || window.State != enclaveRequested ||
			!window.CreatedTime.Equal(record.CreatedTime) || window.PricePerHourNanoUsd != request.PricePerHourNanoUsd ||
			!window.RunningFrom.IsZero() || !window.RunningUntil.IsZero() {
			t.Fatalf("requested journal evidence: %+v", window)
		}
	}
	if _, err := orchestrator.Create(t.Context(), request); err != nil || holds.holds != 1 {
		t.Fatalf("fixture did not continue through first hold: %v, holds %d", err, holds.holds)
	}
}

func TestEnclaveProjectionPageRejectsMissingOrInvalidEvidence(t *testing.T) {
	networkId := sidecar.Id{1}
	valid := EnclaveIncarnation{NetworkId: networkId, EnclaveId: sidecar.Id{1}, Incarnation: 1}
	unreadable := EnclaveIncarnation{NetworkId: networkId, EnclaveId: sidecar.Id{2}, Incarnation: 1}
	lookahead := EnclaveIncarnation{NetworkId: networkId, EnclaveId: sidecar.Id{3}, Incarnation: 1}
	lifecycle := &testEnclaveLifecycleStore{}
	created := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	testEnclaveProjectionCommit(lifecycle, valid, created, enclaveRequested)
	testEnclaveProjectionCommit(lifecycle, unreadable, created, enclaveRequested)
	db := &testEnclaveProjectionQuerier{
		t: t, retained: []EnclaveIncarnation{valid, unreadable, lookahead},
		journal: &testEnclaveWindowDb{t: t, lifecycle: lifecycle},
	}
	delete(lifecycle.events, unreadable)
	if page, next, err := ReadEnclaveProjectionPage(t.Context(), db, networkId, 2, nil); page != nil || next != nil ||
		!errors.Is(err, ErrEnclaveInvalid) || !slices.Equal(db.journalRefs, []EnclaveIncarnation{valid, unreadable}) {
		t.Fatalf("missing journal gave a partial page: %+v, %+v, %v", page, next, err)
	}
	delete(lifecycle.records, unreadable)
	if page, next, err := ReadEnclaveProjectionPage(t.Context(), db, networkId, 2, nil); page != nil || next != nil ||
		!errors.Is(err, ErrEnclaveNotFound) {
		t.Fatalf("disappeared row gave a partial page: %+v, %+v, %v", page, next, err)
	}
	foreign := lookahead
	foreign.NetworkId = sidecar.Id{2}
	db.foreign = &foreign
	if page, next, err := ReadEnclaveProjectionPage(t.Context(), db, networkId, 2, nil); page != nil || next != nil ||
		!errors.Is(err, ErrEnclaveInvalid) {
		t.Fatalf("foreign lookahead gave a continuation: %+v, %+v, %v", page, next, err)
	}
}
