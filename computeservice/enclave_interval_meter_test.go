// Protect the meter's journal, offer, deadline and replay boundaries
// independently of the production scheduler and provider.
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
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// Clip the billing grid at the earliest stop and respect the recovery horizon.
func TestEnclaveIntervalMeterGridAndDeadline(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	step := settings.EnclaveInterval
	boundary := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	first := boundary.Add(-step)
	window := &EnclaveRunWindow{
		Ref:         EnclaveIncarnation{Incarnation: 1},
		RunningFrom: first.Add(time.Minute),
	}
	window.Ref.EnclaveId[0] = 1
	window.Ref.NetworkId[0] = 2
	slots := func(want int, now, cut time.Time) []enclaveMeterSlot {
		t.Helper()
		got, err := enclaveMeterSlots(settings, window, now, cut)
		if err != nil || len(got) != want {
			t.Fatalf("got %d slots, want %d: %v", len(got), want, err)
		}
		for i, slot := range got {
			if slot.first != slot.start.Equal(first) || i > 0 && (!slot.start.Equal(got[i-1].start.Add(step)) || slot.key == got[i-1].key) {
				t.Fatal("a recovered slot repeated or moved the UTC grid")
			}
		}
		return got
	}
	// A closed slot is settled exactly at the boundary. A running room
	// needs its next hold then, even after a late first tick.
	before := slots(1, boundary.Add(-time.Nanosecond), time.Time{})
	after := slots(2, boundary, time.Time{})
	if before[0] != after[0] || !after[0].first || after[1].first {
		t.Fatal("the first hold did not stay on readiness's slot")
	}
	run := &enclaveMeterRun{meter: &EnclaveIntervalMeter{first: &EnclaveFirstIntervalAccounting{settings: settings}}, window: window}
	cut := boundary.Add(17 * time.Second)
	window.RunningUntil = boundary.Add(step + time.Minute)
	slots(2, window.RunningUntil, cut)
	if !run.end(after[1], cut).Equal(cut) {
		t.Fatal("provider cleanup extended the debit")
	}
	window.RunningUntil = boundary.Add(time.Second)
	if !run.end(after[1], cut).Equal(window.RunningUntil) {
		t.Fatal("an earlier manual stop was ignored")
	}
	window.RunningUntil = boundary
	slots(1, boundary.Add(step), time.Time{})
	slots(1, boundary.Add(step), boundary)
	window.RunningUntil = window.RunningFrom
	slots(1, boundary, time.Time{})
	if _, err := enclaveMeterSlots(settings, window, boundary, first); !errors.Is(err, ErrEnclaveConflict) {
		t.Fatal("an old incarnation's deadline preceded readiness")
	}
	window.RunningUntil = time.Time{}
	now := first.Add(settings.OpReleaseAfter)
	recovered := slots(int(settings.OpReleaseAfter/step), now, time.Time{})
	if recovered[0].first || !recovered[0].start.After(now.Add(-settings.OpReleaseAfter)) {
		t.Fatal("the recovery pass reopened an expired reservation")
	}
}

// A run that ends on the grid gives back the interval it reserved at that
// instant, whether a stop or a funding cut ended it.
func TestEnclaveIntervalMeterReleasesTheIntervalAtItsEnd(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	step := settings.EnclaveInterval
	end := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	from := end.Add(-3 * step)
	for _, test := range []struct {
		until time.Time
		cut   time.Time
		now   time.Time
		want  []time.Time
	}{
		{now: end},
		{until: end, now: end, want: []time.Time{end}},
		{until: end, now: end.Add(step), want: []time.Time{end}},
		{cut: end, now: end, want: []time.Time{end}},
		{until: end, cut: end, now: end, want: []time.Time{end}},
		{until: end, cut: end.Add(-step), now: end, want: []time.Time{end.Add(-step), end}},
		{until: end.Add(-time.Second), now: end},
		{cut: end.Add(step), now: end},
		{until: end, now: end.Add(settings.OpReleaseAfter)},
	} {
		window := &EnclaveRunWindow{RunningFrom: from, RunningUntil: test.until}
		got := enclaveMeterExcluded(settings, window, test.now, test.cut)
		if !slices.EqualFunc(got, test.want, time.Time.Equal) {
			t.Fatalf("a run to %s cut at %s releases %v at %s, want %v", test.until, test.cut, got, test.now, test.want)
		}
	}
}

// A ledger that holds no operation: it notes the one each transaction voids, and answers no read.
type testEnclaveReleaseDb struct {
	operator.DbTx
	voided []operator.Id
}

func (self *testEnclaveReleaseDb) Db(context.Context, func(operator.DbConn) error, ...operator.DbOption) error {
	return errors.New("a release reads in its transaction")
}

// Runs the one transaction a release makes.
func (self *testEnclaveReleaseDb) Tx(ctx context.Context, callback func(operator.DbTx) error, options ...operator.DbOption) error {
	return callback(self)
}

// Notes the operation an update names, and finds none.
func (self *testEnclaveReleaseDb) Query(ctx context.Context, sql string, args ...any) (operator.DbRows, error) {
	if strings.Contains(sql, "UPDATE compute_op SET state") {
		self.voided = append(self.voided, args[0].(operator.Id))
	}
	return &testEnclaveNoRows{}, nil
}

// The rows of a query that finds none.
type testEnclaveNoRows struct {
	operator.DbRows
}

func (self *testEnclaveNoRows) Next() bool { return false }

func (self *testEnclaveNoRows) Err() error { return nil }

func (self *testEnclaveNoRows) Close() {}

// A pass gives back what the run reserved at its end before it bills the run, whether the end was a stop's or a cut's,
// and gives nothing back of a run that goes on. The run here names no time it was asked for, so its bill ends there.
func TestEnclaveIntervalMeterGivesBackTheIntervalAtItsEndAsItBills(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	step := settings.EnclaveInterval
	end := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	source := controller.ComputeEnclaveChargeSource{NetworkId: sidecar.NewId(), EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1}
	key, _, err := controller.ComputeOpKeyForInterval(settings, source.EnclaveId, source.Incarnation, end)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		until time.Time
		cut   time.Time
		want  []operator.Id
	}{{until: end, want: []operator.Id{key}}, {cut: end, want: []operator.Id{key}}, {until: end.Add(-time.Second)}, {}} {
		db := &testEnclaveReleaseDb{}
		run := &enclaveMeterRun{
			meter:  &EnclaveIntervalMeter{first: &EnclaveFirstIntervalAccounting{store: NewEnclaveStore(&testEnclaveWindowEnv{db: db}), settings: settings}},
			window: &EnclaveRunWindow{Ref: EnclaveIncarnation{NetworkId: source.NetworkId, EnclaveId: source.EnclaveId, Incarnation: 1}, RunningFrom: end.Add(-step), RunningUntil: test.until},
			source: source, check: func() error { return nil },
		}
		if err := run.bill(t.Context(), end, test.cut); !errors.Is(err, controller.ErrComputeLedgerArgs) || !slices.Equal(db.voided, test.want) {
			t.Errorf("a run to %s cut at %s gives back %v, want %v: %v", test.until, test.cut, db.voided, test.want, err)
		}
	}
}

// Accept a funding deadline only from a matching reservation.
func TestEnclaveIntervalMeterOnlyConfirmedCuts(t *testing.T) {
	step := model.DefaultComputeLedgerSettings().EnclaveInterval
	slot := enclaveMeterSlot{start: time.Unix(1_800_000_000, 0).UTC()}
	refused := func(reason controller.ComputeRefusalReason) *controller.ComputeHoldAnswer {
		return &controller.ComputeHoldAnswer{Refusal: &controller.ComputeRefusal{Reason: reason}}
	}
	for _, answer := range []*controller.ComputeIntervalHoldAnswer{
		nil,
		{},
		{ComputeHoldAnswer: refused(controller.ComputeRefusalHeld)},
		{ComputeHoldAnswer: refused(controller.ComputeRefusalCapacity)},
		{ComputeHoldAnswer: &controller.ComputeHoldAnswer{Admitted: true, IntervalRowPending: true}, AffordableSeconds: 1},
	} {
		if done, cut, err := enclaveMeterReservation(slot, answer, step); done || !cut.IsZero() || !errors.Is(err, ErrEnclaveMeterPending) {
			t.Fatalf("a storage wait authorized a stop: %v", err)
		}
	}
	for _, claim := range []*controller.ComputeHoldAnswer{
		{Admitted: true, StartTime: slot.start.Add(step)},
		{Admitted: true, StartTime: slot.start, Finished: true},
		{Admitted: true, StartTime: slot.start, Refusal: refused(controller.ComputeRefusalBalance).Refusal},
	} {
		answer := &controller.ComputeIntervalHoldAnswer{ComputeHoldAnswer: claim, BalanceLimited: true, AffordableSeconds: 1}
		if _, cut, err := enclaveMeterReservation(slot, answer, step); !cut.IsZero() || !errors.Is(err, ErrEnclaveConflict) {
			t.Fatalf("inconsistent hold authorized a cut: %v, %v", cut, err)
		}
	}
	for _, test := range []struct {
		answer   *controller.ComputeIntervalHoldAnswer
		deadline time.Time
		done     bool
	}{
		{answer: &controller.ComputeIntervalHoldAnswer{ComputeHoldAnswer: refused(controller.ComputeRefusalBalance), BalanceLimited: true}, deadline: slot.start},
		{answer: &controller.ComputeIntervalHoldAnswer{ComputeHoldAnswer: &controller.ComputeHoldAnswer{Admitted: true, StartTime: slot.start}, BalanceLimited: true, AffordableSeconds: 23}, deadline: slot.start.Add(23 * time.Second)},
		{answer: &controller.ComputeIntervalHoldAnswer{ComputeHoldAnswer: &controller.ComputeHoldAnswer{Admitted: true, StartTime: slot.start}, AffordableSeconds: int64(step / time.Second)}},
		{answer: &controller.ComputeIntervalHoldAnswer{ComputeHoldAnswer: &controller.ComputeHoldAnswer{Finished: true}}, done: true},
	} {
		done, cut, err := enclaveMeterReservation(slot, test.answer, step)
		if err != nil || done != test.done || !cut.Equal(test.deadline) {
			t.Fatalf("unexpected confirmed reservation result, finished %t, %v", done, err)
		}
	}
}

// Require the offer recorded for this incarnation before settling its usage.
func TestEnclaveIntervalMeterNeedsPinnedOffer(t *testing.T) {
	fixture := newTestEnclaveFirstInterval(t)
	joining := fixture.joining(t)
	running := testEnclaveAdvanceMilestones(t, fixture.orchestrator, joining, enclaveRunning)
	window, err := fixture.accounting.store.ReadRunWindow(t.Context(), running.Ref)
	if err != nil {
		t.Fatal(err)
	}
	// No missing or repriced witness may reach the debit or stop paths.
	args := &EnclaveIntervalMeterArgs{
		Rooms: fixture.orchestrator,
		PinnedRates: func(context.Context, controller.ComputeEnclaveChargeSource, time.Time) (int64, int64, error) {
			return window.PricePerHourNanoUsd + 1, 1, nil
		},
		Budgets: func(context.Context, *controller.ComputeBudgetSubjects) ([]*model.ComputeBudgetLine, error) {
			return nil, nil
		},
		ScheduleBalanceStop: func(context.Context, EnclaveIncarnation, time.Time) error {
			t.Fatal("unknown rate authorized a stop")
			return nil
		},
		ReconcileBalanceStops: func(context.Context) error { return nil },
	}
	if _, err := NewEnclaveIntervalMeter(args); !errors.Is(err, ErrEnclaveInvalid) {
		t.Fatal("missing stop history was trusted")
	}
	args.BalanceStopTime = func(context.Context, EnclaveIncarnation) (time.Time, error) {
		t.Fatal("a mismatched offer reached accounting")
		return time.Time{}, nil
	}
	meter, err := NewEnclaveIntervalMeter(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := meter.meterWindow(t.Context(), running, window, running.StateTime.Add(time.Second), func() error { return nil }); !errors.Is(err, ErrEnclaveConflict) {
		t.Fatalf("repriced the original hold: %v", err)
	}
}
