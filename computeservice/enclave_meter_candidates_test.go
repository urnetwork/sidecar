// Exercises meter candidate pagination through the store's read-only entry point.
package computeservice

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
)

// The retained row and the journal data used for its readiness lookup.
type testEnclaveMeterIncarnation struct {
	record EnclaveRecord
	event  enclaveRunWindowState
}

// Provides the bounded primary key page and can inject an invalid response.
type testEnclaveMeterDb struct {
	operator.DbConn
	t            *testing.T
	incarnations []testEnclaveMeterIncarnation
	queries      int
	examined     int
	rowsErr      error
	reverse      bool
}

func (self *testEnclaveMeterDb) Db(_ context.Context, read func(operator.DbConn) error, options ...operator.DbOption) error {
	if len(options) != 2 || options[0] != operator.DbReadOnly || options[1] != operator.DbRetryNone {
		self.t.Fatalf("meter candidates must use a read-only snapshot: %v", options)
	}
	before := self.queries
	err := read(self)
	if self.queries != before+1 {
		self.t.Fatal("a page must issue one candidate query")
	}
	return err
}

func (self *testEnclaveMeterDb) Tx(context.Context, func(operator.DbTx) error, ...operator.DbOption) error {
	self.t.Fatal("candidate enumeration requested a transaction")
	return nil
}

func (self *testEnclaveMeterDb) Query(_ context.Context, sql string, args ...any) (operator.DbRows, error) {
	self.queries++
	for _, required := range []string{
		"WHERE (enclave_id, incarnation) > ($1, $2)",
		"ORDER BY enclave_id, incarnation",
		"LIMIT $3",
		"SELECT candidate.network_id, candidate.enclave_id, candidate.incarnation",
		"LEFT JOIN LATERAL",
		"event.enclave_id = candidate.enclave_id AND event.incarnation = candidate.incarnation",
		"event.state_sequence = $5 AND event.state = $6 AND event.cause = $7",
		"event.state_time < $4",
		"LIMIT 1",
		"ORDER BY candidate.enclave_id, candidate.incarnation",
	} {
		if !strings.Contains(sql, required) {
			self.t.Fatalf("candidate selection lost %q", required)
		}
	}
	for _, excluded := range []string{"removed_time", "last_seen_time", "compute_op", "candidate.state"} {
		if strings.Contains(sql, excluded) {
			self.t.Fatalf("candidate selection depends on %q", excluded)
		}
	}
	if len(args) != 7 || args[4] != enclaveReadinessSequence || args[5] != int16(enclaveRunning) || args[6] != int16(EnclaveCauseNone) {
		self.t.Fatalf("candidate selection missed the readiness key: %v", args)
	}
	afterId, afterIncarnation := args[0].(sidecar.Id), uint64(args[1].(int64))
	limit, cutoff := args[2].(int), args[3].(time.Time)
	rows := &testEnclaveMeterRows{err: self.rowsErr}
	for _, incarnation := range self.incarnations {
		ref, event := incarnation.record.Ref, incarnation.event
		order := ref.EnclaveId.Cmp(afterId)
		if order < 0 || order == 0 && ref.Incarnation <= afterIncarnation {
			continue
		}
		eligible := event.sequence == args[4].(int64) && event.state == args[5].(int16) && event.cause == args[6].(int16) &&
			event.at.Before(cutoff)
		rows.results = append(rows.results, testEnclaveMeterResult{ref: ref, eligible: eligible})
		if len(rows.results) == limit {
			break
		}
	}
	if self.reverse {
		slices.Reverse(rows.results)
	}
	self.examined = len(rows.results)
	return rows, nil
}

type testEnclaveMeterResult struct {
	ref      EnclaveIncarnation
	eligible bool
}

type testEnclaveMeterRows struct {
	results []testEnclaveMeterResult
	index   int
	err     error
}

func (self *testEnclaveMeterRows) Next() bool {
	self.index++
	return self.index <= len(self.results)
}

func (self *testEnclaveMeterRows) Scan(dest ...any) error {
	result := self.results[self.index-1]
	*dest[0].(*sidecar.Id) = result.ref.NetworkId
	*dest[1].(*sidecar.Id) = result.ref.EnclaveId
	*dest[2].(*int64) = int64(result.ref.Incarnation)
	*dest[3].(*bool) = result.eligible
	return nil
}

func (self *testEnclaveMeterRows) Err() error { return self.err }
func (self *testEnclaveMeterRows) Close()     {}

func TestEnclaveMeterCandidatesPagesRetainedIncarnations(t *testing.T) {
	cutoff := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	oldReadiness := enclaveRunWindowState{sequence: enclaveReadinessSequence, state: int16(enclaveRunning), at: cutoff.AddDate(0, 0, -100)}
	lateReadiness := oldReadiness
	lateReadiness.at = cutoff
	preRunFailure := enclaveRunWindowState{sequence: enclaveReadinessSequence, state: int16(enclaveFailed), cause: int16(EnclaveCauseTimeout), at: oldReadiness.at}
	incarnations := []testEnclaveMeterIncarnation{
		{record: EnclaveRecord{State: enclaveDeleted, RemovedTime: cutoff.Add(-time.Hour)}, event: oldReadiness},
		{record: EnclaveRecord{State: enclaveStopped}, event: oldReadiness},
		{record: EnclaveRecord{State: enclaveFailed}, event: preRunFailure},
		{record: EnclaveRecord{State: enclaveRunning}, event: lateReadiness},
		{record: EnclaveRecord{State: enclaveRunning}, event: oldReadiness},
		{record: EnclaveRecord{State: enclaveStopping}, event: oldReadiness},
		{record: EnclaveRecord{State: enclaveDeleting}, event: oldReadiness},
		{record: EnclaveRecord{State: enclaveFailed}, event: oldReadiness},
	}
	ref := func(network, enclave byte, incarnation uint64) EnclaveIncarnation {
		return EnclaveIncarnation{NetworkId: sidecar.Id{network}, EnclaveId: sidecar.Id{enclave}, Incarnation: incarnation}
	}
	refs := []EnclaveIncarnation{ref(10, 1, 1), ref(10, 1, 2), ref(11, 2, 1), ref(11, 3, 1), ref(10, 4, 1), ref(10, 5, 1), ref(11, 6, 1), ref(11, 7, 1)}
	for i, ref := range refs {
		incarnations[i].record.Ref = ref
	}
	db := &testEnclaveMeterDb{t: t, incarnations: incarnations}
	store := NewEnclaveStore(&testEnclaveWindowEnv{db: db})
	var after *EnclaveMeterCandidateCursor
	for i, page := range []struct {
		limit int
		refs  []EnclaveIncarnation
		last  EnclaveIncarnation
	}{
		{limit: 1, refs: refs[:1], last: refs[0]},
		{limit: 1, refs: refs[1:2], last: refs[1]},
		{limit: 2, last: refs[3]},
		{limit: 2, refs: refs[4:6], last: refs[5]},
		{limit: 2, refs: refs[6:]},
	} {
		got, next, err := store.ListMeterCandidates(t.Context(), cutoff, page.limit, after)
		if err != nil || !slices.Equal(got, page.refs) || db.examined > page.limit+1 {
			t.Fatalf("page %d: %v, %v, %d examined", i, got, err, db.examined)
		}
		if page.last.valid() {
			if next == nil || next.ref != page.last || !next.runningBefore.Equal(cutoff) {
				t.Fatalf("page %d: continuation %+v, want last examined %v", i, next, page.last)
			}
		} else if next != nil {
			t.Fatalf("page %d: unverified continuation %+v", i, next)
		}
		after = next
	}
	// A strict cutoff excludes an event on its boundary and includes it once the cutoff advances.
	got, next, err := store.ListMeterCandidates(t.Context(), cutoff.Add(time.Nanosecond), len(refs), nil)
	want := append(append([]EnclaveIncarnation(nil), refs[:2]...), refs[3:]...)
	if err != nil || next != nil || !slices.Equal(got, want) {
		t.Fatalf("sub-microsecond cutoff: %v, %+v, %v", got, next, err)
	}
}

func TestEnclaveMeterCandidatesFreshPassIncludesLateReadiness(t *testing.T) {
	orchestrator, lifecycle, _, _, clock, request := newTestEnclaveLifecycle(t)
	ref := EnclaveIncarnation{NetworkId: request.NetworkId, EnclaveId: sidecar.Id{1}, Incarnation: 1}
	request.Spec = testEnclaveLaunchSpec(t, ref, request.SidecarId, request.Role, orchestrator.settings.Enclave.Formats)
	testPrepareEnclaveApproval(t, request)
	created, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	joining := testEnclaveAdvanceMilestones(t, orchestrator, created, enclaveJoining)
	other := EnclaveIncarnation{NetworkId: sidecar.Id{9}, EnclaveId: sidecar.Id{2}, Incarnation: 1}
	readiness := enclaveRunWindowState{sequence: enclaveReadinessSequence, state: int16(enclaveRunning), at: clock.Now()}
	db := &testEnclaveMeterDb{t: t, incarnations: []testEnclaveMeterIncarnation{
		{record: *joining},
		{record: EnclaveRecord{Ref: other, State: enclaveRunning}, event: readiness},
	}}
	store := NewEnclaveStore(&testEnclaveWindowEnv{db: db})
	cutoff := clock.Now().Add(time.Second)
	got, next, err := store.ListMeterCandidates(t.Context(), cutoff, 1, nil)
	if err != nil || len(got) != 0 || next == nil || next.ref != joining.Ref {
		t.Fatalf("joining page: %v, %+v, %v", got, next, err)
	}

	running := testEnclaveAdvanceMilestones(t, orchestrator, joining, enclaveRunning)
	events := lifecycle.events[running.Ref]
	db.incarnations[0] = testEnclaveMeterIncarnation{record: *running, event: events[len(events)-1]}
	got, next, err = store.ListMeterCandidates(t.Context(), cutoff, 1, next)
	if err != nil || next != nil || !slices.Equal(got, []EnclaveIncarnation{other}) {
		t.Fatalf("pass continued after a late commit: %v, %+v, %v", got, next, err)
	}
	got, next, err = store.ListMeterCandidates(t.Context(), cutoff, 2, nil)
	if err != nil || next != nil || !slices.Equal(got, []EnclaveIncarnation{running.Ref, other}) {
		t.Fatalf("fresh pass missed committed readiness: %v, %+v, %v", got, next, err)
	}
}

func TestEnclaveMeterCandidatesRejectsUnverifiedPages(t *testing.T) {
	cutoff := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	db := &testEnclaveMeterDb{t: t}
	store := NewEnclaveStore(&testEnclaveWindowEnv{db: db})
	ref := EnclaveIncarnation{NetworkId: sidecar.Id{1}, EnclaveId: sidecar.Id{2}, Incarnation: 1}
	for _, invalid := range []struct {
		before time.Time
		limit  int
		after  *EnclaveMeterCandidateCursor
	}{
		{before: time.Time{}, limit: 1},
		{before: cutoff, limit: 0},
		{before: cutoff, limit: math.MaxInt},
		{before: cutoff, limit: 1, after: &EnclaveMeterCandidateCursor{runningBefore: cutoff}},
		{before: cutoff, limit: 1, after: &EnclaveMeterCandidateCursor{ref: ref, runningBefore: cutoff.Add(-time.Second)}},
	} {
		got, next, err := store.ListMeterCandidates(t.Context(), invalid.before, invalid.limit, invalid.after)
		if got != nil || next != nil || !errors.Is(err, ErrEnclaveInvalid) || db.queries != 0 {
			t.Fatalf("invalid args reached a snapshot: %v, %+v, %v, %d queries", got, next, err, db.queries)
		}
	}
	newer := ref
	newer.Incarnation++
	readiness := enclaveRunWindowState{sequence: enclaveReadinessSequence, state: int16(enclaveRunning), at: cutoff.Add(-time.Second)}
	db.incarnations = []testEnclaveMeterIncarnation{
		{record: EnclaveRecord{Ref: ref}, event: readiness},
		{record: EnclaveRecord{Ref: newer}, event: readiness},
	}
	db.reverse = true
	if got, next, err := store.ListMeterCandidates(t.Context(), cutoff, 1, nil); got != nil || next != nil || !errors.Is(err, ErrEnclaveInvalid) {
		t.Fatalf("unordered lookahead produced a continuation: %v, %+v, %v", got, next, err)
	}
	db.reverse = false
	db.rowsErr = errors.New("synthetic interrupted candidate snapshot")
	if got, next, err := store.ListMeterCandidates(t.Context(), cutoff, 1, nil); got != nil || next != nil || !errors.Is(err, db.rowsErr) {
		t.Fatalf("interrupted read produced a partial page: %v, %+v, %v", got, next, err)
	}
}
