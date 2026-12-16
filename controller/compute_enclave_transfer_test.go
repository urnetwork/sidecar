//go:build !sidecar_http && !ios_extension

package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

func TestComputeFirstIntervalTransferPreservesExactReservation(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	ctx := context.Background()
	before := slices.Clone(env.sql.rows[env.sourceKey])
	answer, err := ComputeTransferFirstInterval(env, ctx, settings, request)
	if err != nil || answer == nil || answer.State != model.ComputeFirstIntervalTransferred ||
		answer.OpKey != env.destinationKey || answer.HoldNanoUsd != 6000 || env.projection.mark != "" {
		t.Fatalf("transfer: %+v, %v", answer, err)
	}
	want := slices.Clone(before)
	want[0], want[19] = env.destinationKey, answer.StartTime
	if !slices.Equal(env.sql.rows[env.destinationKey], want) ||
		env.sql.rows[env.sourceKey][3] != int16(model.ComputeOpStateVoid) ||
		!env.projection.exact(env.destinationKey, 6000) || env.projection.amount(env.sourceKey) != 0 ||
		env.projection.available() != 0 {
		t.Fatalf("changed amount, attribution or available credit: SQL %v, Redis %+v", env.sql.rows, env.projection)
	}
	if !slices.Equal(env.sql.transferOrder, []string{"lock open source", "fence", "insert destination", "void source", "swap", "commit"}) {
		t.Fatalf("lock and commit order: %v", env.sql.transferOrder)
	}
	// A projection rebuilt from the committed rows needs no second hold.
	repeat, err := ComputeTransferFirstInterval(env, ctx, settings, request)
	if err != nil || repeat == nil || repeat.State != model.ComputeFirstIntervalTransferred || env.sql.inserts != 2 ||
		env.projection.available() != 0 || !env.projection.exact(env.destinationKey, 6000) {
		t.Fatalf("repeat: %+v, %v, inserts %d", repeat, err, env.sql.inserts)
	}
}

func TestComputeFirstIntervalTransferKeepsSameSlot(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	request.RunningFrom = request.RequestedAt.Add(time.Second)
	answer, err := ComputeTransferFirstInterval(env, context.Background(), settings, request)
	if err != nil || answer == nil || answer.State != model.ComputeFirstIntervalTransferred ||
		answer.OpKey != env.sourceKey || env.sql.inserts != 1 || len(env.sql.rows) != 1 ||
		env.sql.rows[env.sourceKey][3] != int16(model.ComputeOpStateOpen) ||
		!env.projection.exact(env.sourceKey, 6000) || env.projection.available() != 0 {
		t.Fatalf("same-slot result: %+v, %v", answer, err)
	}
}

func TestComputeFirstIntervalTransferLeavesConflictingClaimsHeld(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	ctx := context.Background()
	env.projection.mark = "1"
	answer, err := ComputeTransferFirstInterval(env, ctx, settings, request)
	if err != nil || answer == nil || answer.State != model.ComputeFirstIntervalHeld ||
		env.projection.mark != "1" || !env.projection.exact(env.sourceKey, 6000) || env.sql.inserts != 1 {
		t.Fatalf("independent rebuild mark allowed a transfer: %+v, %v", answer, err)
	}
	env.projection.mark = ""
	oldSponsor := request.Source.MemberId
	newSponsor := testOpKeyId(0x52)
	request.Source.MemberId = &newSponsor
	answer, err = ComputeTransferFirstInterval(env, ctx, settings, request)
	if answer != nil || !errors.Is(err, model.ErrComputeOpArgs) || env.sql.inserts != 1 || env.projection.mark != "" {
		t.Fatalf("different attribution reused the hold: %+v, %v", answer, err)
	}
	request.Source.MemberId = oldSponsor
	env.projection.holds[testFirstIntervalKey(env.destinationKey)] = testTransferHold("c", 1000, env.clock.now.UnixMilli())
	answer, err = ComputeTransferFirstInterval(env, ctx, settings, request)
	if err != nil || answer == nil || answer.State != model.ComputeFirstIntervalHeld || env.sql.inserts != 1 ||
		!env.projection.exact(env.sourceKey, 6000) || !env.projection.exact(env.destinationKey, 1000) {
		t.Fatalf("different destination hold was reused: %+v, %v", answer, err)
	}
}

func TestComputeFirstIntervalTransferRecoversAmbiguousWrites(t *testing.T) {
	ctx := context.Background()
	for _, fault := range []string{"redis-reply", "sql-rollback", "sql-commit-reply"} {
		env, settings, request := newTestFirstInterval(t)
		if fault == "redis-reply" {
			env.projection.loseSwapReply = true
		} else {
			env.sql.commitFault = fault
		}
		first, err := ComputeTransferFirstInterval(env, ctx, settings, request)
		if !errors.Is(err, context.DeadlineExceeded) || first != nil || env.projection.mark == "" ||
			!env.projection.exact(env.destinationKey, 6000) || env.projection.available() != 0 {
			t.Fatalf("%s lost acknowledgement: %+v, %v, Redis %+v", fault, first, err, env.projection)
		}
		committed := fault == "sql-commit-reply"
		if got := env.sql.rows[env.destinationKey] != nil; got != committed {
			t.Fatalf("%s committed = %v, expected %v", fault, got, committed)
		}
		retry, err := ComputeTransferFirstInterval(env, ctx, settings, request)
		if err != nil || retry == nil || retry.State != model.ComputeFirstIntervalTransferred || env.projection.mark != "" ||
			env.sql.inserts != 2 || env.projection.available() != 0 || !env.projection.exact(env.destinationKey, 6000) {
			t.Fatalf("%s retry: %+v, %v, SQL %v, Redis %+v", fault, retry, err, env.sql.rows, env.projection)
		}
	}
}

func TestComputeFirstIntervalTransferRejectsDelayedRollbackAfterTakeover(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	ctx := context.Background()
	env.projection.loseSwapReply = true
	if _, err := ComputeTransferFirstInterval(env, ctx, settings, request); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("initial swap: %v", err)
	}
	firstOwner := env.projection.mark
	projection, err := model.ComputeProjectionRead(env, ctx, request.Source.NetworkId)
	if err != nil || projection.IntervalTransfer == nil {
		t.Fatalf("initial transfer ownership: %+v, %v", projection, err)
	}
	env.projection.delayRepair = true
	repaired, err := model.ComputeReconcileIntervalTransfer(env, ctx, settings, request.Source.NetworkId, projection.IntervalTransfer)
	if repaired || !errors.Is(err, context.DeadlineExceeded) || env.projection.delayedRepair == nil {
		t.Fatalf("delayed rollback: repaired %v, %v", repaired, err)
	}

	env.projection.beforeSwap = func() {
		if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
			t.Fatal(err)
		}
	}
	held, err := ComputeTransferFirstInterval(env, ctx, settings, request)
	if err != nil || held == nil || held.State != model.ComputeFirstIntervalHeld ||
		env.projection.mark != "1:"+firstOwner || env.sql.rows[env.destinationKey] != nil {
		t.Fatalf("takeover ignored a changed mark: %+v, %v, Redis %+v", held, err, env.projection)
	}
	env.sql.afterTransferCommit = func() {
		if env.sql.rows[env.sourceKey][3] != int16(model.ComputeOpStateVoid) || env.sql.rows[env.destinationKey] == nil {
			t.Fatalf("SQL move did not commit before delayed rollback: %v", env.sql.rows)
		}
		owner := env.projection.mark
		if !strings.HasPrefix(owner, "1:interval:") || owner == "1:"+firstOwner {
			t.Fatalf("adoption did not rotate the queued owner: %q", owner)
		}
		if env.projection.delayedRepair() || env.projection.mark != owner || env.projection.amount(env.sourceKey) != 0 ||
			!env.projection.exact(env.destinationKey, 6000) {
			t.Fatalf("a stale rollback changed the committed move: Redis %+v", env.projection)
		}
	}
	retry, err := ComputeTransferFirstInterval(env, ctx, settings, request)
	if err != nil || retry == nil || retry.State != model.ComputeFirstIntervalTransferred || env.projection.mark != "1" ||
		!env.projection.exact(env.destinationKey, 6000) || !env.projection.exact(env.pendingKey, 2000) || env.projection.available() != 0 {
		t.Fatalf("verified retry: %+v, %v, Redis %+v", retry, err, env.projection)
	}
}

func TestComputeFirstIntervalTransferMarkerFreeReplayDoesNotRestoreMissingHold(t *testing.T) {
	for _, sameSlot := range []bool{false, true} {
		env, settings, request := newTestFirstInterval(t)
		ctx := context.Background()
		key := env.destinationKey
		if sameSlot {
			request.RunningFrom = request.RequestedAt.Add(time.Second)
			key = env.sourceKey
		}
		answer, err := ComputeTransferFirstInterval(env, ctx, settings, request)
		if err != nil || answer == nil || answer.State != model.ComputeFirstIntervalTransferred || env.projection.mark != "" {
			t.Fatalf("initial transfer, same slot %v: %+v, %v", sameSlot, answer, err)
		}

		// Let the script reach Redis after the observed open claim was booked and its Redis memo expired.
		env.projection.beforeVerify = func() {
			delete(env.sql.rows, key)
			delete(env.projection.holds, testFirstIntervalKey(key))
			env.projection.settled = 7400
		}
		answer, err = ComputeTransferFirstInterval(env, ctx, settings, request)
		if err != nil || answer == nil || answer.State != model.ComputeFirstIntervalHeld ||
			env.projection.amount(key) != 0 || env.projection.mark != "" ||
			!env.projection.exact(env.pendingKey, 2000) || env.projection.available() != 5400 {
			t.Fatalf("marker-free replay, same slot %v: %+v, %v, Redis %+v", sameSlot, answer, err, env.projection)
		}
	}
}

func TestComputeFirstIntervalTransferRepairsBeforeGenericRebuild(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	ctx := context.Background()
	env.projection.loseSwapReply = true
	env.projection.afterSwap = func() {
		if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
			t.Fatal(err)
		}
	}
	if answer, err := ComputeTransferFirstInterval(env, ctx, settings, request); answer != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("transfer with lost reply: %+v, %v", answer, err)
	}
	if !strings.HasPrefix(env.projection.mark, "1:interval:") {
		t.Fatalf("generic mark erased the transfer: %q", env.projection.mark)
	}
	snapshot := &model.ComputeProjectionSnapshot{NetworkId: request.Source.NetworkId,
		Account: &model.ComputeProjectionAccount{Version: 2, State: model.ComputeAccountStateActive}}
	if err := model.ComputeProjectionRebuild(env, ctx, settings, snapshot); err == nil || env.projection.publishes != 0 {
		t.Fatalf("whole rebuild cleared an owned mark: %v, Redis %+v", err, env.projection)
	}
	budgets := func(context.Context, *ComputeBudgetSubjects) ([]*model.ComputeBudgetLine, error) {
		t.Fatal("pair repair attempted a full rebuild")
		return nil, nil
	}
	repaired, err := ComputeRebuild(env, ctx, settings, request.Source.NetworkId, budgets)
	if err != nil || !repaired || env.projection.mark != "1" || !env.projection.exact(env.sourceKey, 6000) ||
		!env.projection.exact(env.pendingKey, 2000) || env.projection.amount(env.destinationKey) != 0 || env.projection.available() != 0 {
		t.Fatalf("targeted rollback: repaired %v, %v, Redis %+v", repaired, err, env.projection)
	}

	pending := env.projection.holds[testFirstIntervalKey(env.pendingKey)]
	if !strings.HasPrefix(pending, "p|") {
		t.Fatalf("the unrelated running reservation lacks pending evidence: %q", pending)
	}
	call := testPendingRebuildCall(settings, request.Source.NetworkId)
	answer, err := ComputeHold(env, ctx, settings, call)
	if err != nil || answer == nil || answer.Admitted || answer.Refusal == nil || answer.Refusal.Reason != ComputeRefusalHeld ||
		env.projection.publishes != 1 || env.projection.holds[testFirstIntervalKey(env.pendingKey)] != pending ||
		env.projection.mark != "" || env.projection.available() != 0 {
		t.Fatalf("ordinary admission after transfer rollback: %+v, %v, Redis %+v", answer, err, env.projection)
	}
}

func TestComputeFirstIntervalTransferTerminalReplayKeepsDebit(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	ctx := context.Background()
	env.sql.commitFault = "sql-commit-reply"
	if _, err := ComputeTransferFirstInterval(env, ctx, settings, request); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("transfer with lost commit reply: %v", err)
	}
	env.clock.now = request.RunningFrom.Add(time.Minute)
	settled, err := ComputeSettleInterval(env, ctx, settings, &ComputeIntervalSettleRequest{
		Source: request.Source, At: request.RunningFrom, RunningFrom: request.RunningFrom, RunningUntil: env.clock.now,
		PinnedRates: func(context.Context, *model.ComputeOp) (int64, int64, error) { return 36_000, 0, nil },
	})
	if err != nil || settled == nil || settled.State != ComputeSettleSettled || settled.Projected ||
		env.projection.mark == "" || !env.projection.exact(env.destinationKey, 6000) {
		t.Fatalf("terminal debit before repair: %+v, %v, Redis %+v", settled, err, env.projection)
	}
	terminal, err := ComputeTransferFirstInterval(env, ctx, settings, request)
	if err != nil || terminal == nil || terminal.State != model.ComputeFirstIntervalFinished ||
		env.projection.mark != "" || env.projection.debits[testFirstIntervalKey(env.destinationKey)] != 600 ||
		!env.projection.exact(env.pendingKey, 2000) || env.sql.inserts != 2 {
		t.Fatalf("terminal retry: %+v, %v, Redis %+v", terminal, err, env.projection)
	}
}

func TestComputeFirstIntervalTransferRepairsBookedDestination(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	ctx := context.Background()
	env.sql.commitFault = "sql-commit-reply"
	if _, err := ComputeTransferFirstInterval(env, ctx, settings, request); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("transfer with lost commit reply: %v", err)
	}
	oldRow := env.sql.rows[env.sourceKey]
	oldRow[16], oldRow[17] = int64(0), int64(0)
	row := env.sql.rows[env.destinationKey]
	start := row[19].(time.Time)
	end := start.Add(time.Minute)
	env.sql.bookedCharge = []any{
		row[0], row[1], row[4], row[5], row[7], row[8], row[9], row[10], row[11], row[13],
		`{"seconds":60}`, int64(600), int64(0), int64(0), int64(0), start, end, end,
	}
	env.sql.account = []any{int64(2), int64(7400), int64(0), int16(model.ComputeAccountStateActive), int64(0)}
	delete(env.sql.rows, env.destinationKey)
	terminal, err := ComputeTransferFirstInterval(env, ctx, settings, request)
	if err != nil || terminal == nil || terminal.State != model.ComputeFirstIntervalFinished ||
		env.projection.mark != "" || env.projection.amount(env.destinationKey) != 0 ||
		env.projection.available() != 5400 || !env.projection.exact(env.pendingKey, 2000) {
		t.Fatalf("booked retry: %+v, %v, Redis %+v", terminal, err, env.projection)
	}
}

func TestComputeFirstIntervalTransferRepairsCanceledSourceAfterRollback(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	ctx := context.Background()
	env.projection.loseSwapReply = true
	if _, err := ComputeTransferFirstInterval(env, ctx, settings, request); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("transfer with lost Redis reply: %v", err)
	}
	env.projection.delayRepair = true
	released, err := ComputeReleaseInterval(env, ctx, settings, request.Source, request.RequestedAt)
	if err != nil || released != ComputeReleaseReleased || env.projection.mark == "" ||
		!env.projection.exact(env.destinationKey, 6000) || env.projection.available() != 0 {
		t.Fatalf("source cancellation bypassed repair: %s, %v, Redis %+v", released, err, env.projection)
	}
	answer, err := ComputeTransferFirstInterval(env, ctx, settings, request)
	if answer != nil || !errors.Is(err, model.ErrComputeOpArgs) || env.sql.rows[env.destinationKey] != nil ||
		env.projection.mark != "" || env.projection.amount(env.destinationKey) != 0 ||
		!env.projection.exact(env.pendingKey, 2000) || env.projection.available() != 6000 {
		t.Fatalf("canceled source left the staged reservation: %+v, %v, Redis %+v", answer, err, env.projection)
	}
}

func TestComputeTransferVoidRecoveryRetriesAfterDelayedRestore(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	ctx := context.Background()
	env.projection.loseSwapReply = true
	if _, err := ComputeTransferFirstInterval(env, ctx, settings, request); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("aborted SQL transfer: %v", err)
	}
	current, err := model.ComputeProjectionRead(env, ctx, request.Source.NetworkId)
	if err != nil || current.IntervalTransfer == nil {
		t.Fatalf("pending transfer owner: %+v, %v", current, err)
	}
	env.projection.delayRepair = true
	if repaired, err := model.ComputeReconcileIntervalTransfer(env, ctx, settings, request.Source.NetworkId, current.IntervalTransfer); repaired ||
		!errors.Is(err, context.DeadlineExceeded) || env.projection.delayedRepair == nil {
		t.Fatalf("could not schedule the earlier restore: %v, %v", repaired, err)
	}
	if _, err := model.ComputeOpVoid(env, ctx, request.Source.NetworkId, env.sourceKey); err != nil {
		t.Fatal(err)
	}
	env.clock.now = env.clock.now.Add(settings.ProjectionMemoTtl + time.Second)
	env.projection.beforeReconcileRead = func() {
		if !env.projection.delayedRepair() || !env.projection.exact(env.sourceKey, 6000) {
			t.Fatalf("earlier restore did not reach Redis before terminal retry: %+v", env.projection)
		}
	}
	result, err := ComputeRecover(env, ctx, settings)
	if err != nil || result == nil || env.sql.rows[env.sourceKey][16] != int64(0) || env.projection.mark != "" ||
		env.projection.amount(env.sourceKey) != 0 || env.projection.amount(env.destinationKey) != 0 ||
		!env.projection.exact(env.pendingKey, 2000) || env.projection.available() != 6000 {
		t.Fatalf("void recovery acknowledged a released source too early: %+v, %v, Redis %+v", result, err, env.projection)
	}
}

func TestComputeTransferRetainsExactDestinationAfterRequestedSlotExpires(t *testing.T) {
	for _, state := range []model.ComputeOpState{model.ComputeOpStateOpen, model.ComputeOpStateSettled, model.ComputeOpStateApplied, model.ComputeOpStateVoid} {
		env, settings, request := newTestFirstInterval(t)
		ctx := context.Background()
		env.sql.commitFault = "sql-commit-reply"
		if _, err := ComputeTransferFirstInterval(env, ctx, settings, request); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("transfer with lost commit reply: %v", err)
		}
		source := env.sql.rows[env.sourceKey]
		env.clock.now = source[19].(time.Time).Add(settings.ChargeRetention)
		delete(env.sql.rows, env.sourceKey)
		if rebuilt, err := ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets); rebuilt || err != nil ||
			env.projection.mark == "" || !env.projection.exact(env.destinationKey, 6000) {
			t.Fatalf("source cutoff for destination state %d produced rebuild %t, error %v, mark %q, available %d, destination hold %d",
				state, rebuilt, err, env.projection.mark, env.projection.available(), env.projection.amount(env.destinationKey))
		}
		env.clock.now = env.clock.now.Add(time.Millisecond)
		// The held transaction rolls back to cloned rows. Stage the outcome on the live destination.
		destination := env.sql.rows[env.destinationKey]
		if destination == nil {
			t.Fatalf("missing live destination after source cutoff for state %d", state)
		}
		switch state {
		case model.ComputeOpStateSettled:
			testTransferOutcome(t, destination, state, 0)
		case model.ComputeOpStateApplied:
			env.sql.bookedCharge = testTransferChargeRow(destination, 600)
			env.sql.account = []any{int64(2), int64(7400), int64(0), int16(model.ComputeAccountStateActive), int64(0)}
			delete(env.sql.rows, env.destinationKey)
			provider := env.sql.bookedCharge[9]
			env.sql.bookedCharge[9] = int16(99)
			rebuilt, err := ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets)
			if rebuilt || !errors.Is(err, model.ErrComputeOpArgs) || env.projection.mark == "" || env.projection.version != "1" {
				t.Fatalf("a misattributed retained charge advanced the account: %v, %v, Redis %+v", rebuilt, err, env.projection)
			}
			env.sql.bookedCharge[9] = provider
		case model.ComputeOpStateVoid:
			destination[3] = int16(state)
		}
		live := env.sql.rows[env.destinationKey]
		if state == model.ComputeOpStateApplied {
			if live != nil || env.sql.bookedCharge == nil {
				t.Fatalf("booked destination setup left live row %v and retained charge %v", live, env.sql.bookedCharge)
			}
		} else if live == nil || live[3] != int16(state) {
			t.Fatalf("destination setup for state %d left live row %v", state, live)
		}
		answer, err := ComputeTransferFirstInterval(env, ctx, settings, request)
		expectedState, expectedAvailable, expectedHold := model.ComputeFirstIntervalFinished, int64(6000), int64(0)
		switch state {
		case model.ComputeOpStateOpen:
			expectedState, expectedAvailable, expectedHold = model.ComputeFirstIntervalTransferred, 0, 6000
		case model.ComputeOpStateApplied:
			expectedAvailable = 5400
		}
		if err != nil || answer == nil || answer.State != expectedState || env.projection.mark != "" ||
			env.projection.available() != expectedAvailable || !env.projection.exact(env.pendingKey, 2000) ||
			!env.projection.exact(env.destinationKey, expectedHold) || env.projection.amount(env.sourceKey) != 0 {
			t.Fatalf("durable destination %d gave answer %+v (want %s), error %v, mark %q, available %d (want %d), source hold %d, destination hold %d (want %d), pending hold %d",
				state, answer, expectedState, err, env.projection.mark, env.projection.available(), expectedAvailable,
				env.projection.amount(env.sourceKey), env.projection.amount(env.destinationKey), expectedHold, env.projection.amount(env.pendingKey))
		}
		if state == model.ComputeOpStateSettled {
			if debit, exists := env.projection.debits[testFirstIntervalKey(env.destinationKey)]; !exists || debit != 0 {
				t.Fatalf("settled zero interval lost its projection: %v", env.projection.debits)
			}
		}
	}
}

func TestComputeTransferExpiredPairAppliesAccountOnlyWithExactProjection(t *testing.T) {
	for _, lost := range []bool{false, true} {
		env, settings, request := newTestFirstInterval(t)
		ctx := context.Background()
		env.sql.commitFault = "sql-commit-reply"
		if _, err := ComputeTransferFirstInterval(env, ctx, settings, request); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("transfer with lost commit reply: %v", err)
		}
		env.clock.now = env.sql.rows[env.destinationKey][19].(time.Time).Add(settings.ChargeRetention + time.Millisecond)
		delete(env.sql.rows, env.sourceKey)
		delete(env.sql.rows, env.destinationKey)
		env.sql.account = []any{int64(2), int64(7400), int64(0), int16(model.ComputeAccountStateActive), int64(0)}
		if lost {
			delete(env.projection.holds, testFirstIntervalKey(env.destinationKey))
			env.projection.unattributedHolds = 6000
		}
		rebuilt, err := ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets)
		if err != nil || rebuilt == lost || !env.projection.exact(env.pendingKey, 2000) {
			t.Fatalf("expired pair, missing hold %v: repaired %v, %v, Redis %+v", lost, rebuilt, err, env.projection)
		}
		if lost {
			if env.projection.mark == "" || env.projection.version != "1" || env.projection.available() != 0 {
				t.Fatalf("bookkeeping inferred the source of an unexplained aggregate: %+v", env.projection)
			}
		} else if env.projection.mark != "" || env.projection.version != "2" || env.projection.available() != 5400 ||
			env.projection.amount(env.destinationKey) != 0 {
			t.Fatalf("expiry did not use the committed account with the release: %+v", env.projection)
		}
	}
}

func TestComputeTransferTerminalAdmissionRequiresDurableAccount(t *testing.T) {
	cases := []struct {
		name        string
		version     string
		settled     int64
		accountGone bool
		admitted    bool
	}{
		{name: "missing account", version: "1", settled: 10_000, accountGone: true},
		{name: "same version conflicting balance", version: "2", settled: 10_000},
		{name: "projection ahead of durable account", version: "3", settled: 10_000},
		{name: "same version matching balance", version: "2", settled: 7400, admitted: true},
		{name: "older projection version", version: "1", settled: 10_000, admitted: true},
	}
	for _, terminal := range []string{"booked", "expired"} {
		for _, test := range cases {
			env, settings, request := newTestFirstInterval(t)
			ctx := context.Background()
			env.sql.commitFault = "sql-commit-reply"
			if _, err := ComputeTransferFirstInterval(env, ctx, settings, request); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("%s/%s: transfer with lost commit reply: %v", terminal, test.name, err)
			}
			destination := env.sql.rows[env.destinationKey]
			if terminal == "booked" {
				env.sql.bookedCharge = testTransferChargeRow(destination, 600)
			} else {
				env.clock.now = destination[19].(time.Time).Add(settings.ChargeRetention + time.Millisecond)
				delete(env.sql.rows, env.sourceKey)
			}
			delete(env.sql.rows, env.destinationKey)
			env.sql.account = []any{int64(2), int64(7400), int64(0), int16(model.ComputeAccountStateActive), int64(0)}
			if test.accountGone {
				env.sql.account = nil
			}
			env.projection.version, env.projection.settled = test.version, test.settled
			mark, before := env.projection.mark, env.projection.available()
			answer, err := ComputeHold(env, ctx, settings, testPendingRebuildCall(settings, request.Source.NetworkId))
			if err != nil || answer == nil || answer.Admitted != test.admitted || !env.projection.exact(env.pendingKey, 2000) {
				t.Fatalf("%s/%s: ordinary admission: %+v, %v, Redis %+v", terminal, test.name, answer, err, env.projection)
			}
			if test.admitted {
				if env.projection.mark != "" || env.projection.version != "2" ||
					env.projection.available() != 4400 || env.projection.amount(env.destinationKey) != 0 {
					t.Fatalf("%s/%s: retirement did not apply the exact committed account: %+v", terminal, test.name, env.projection)
				}
			} else if answer.Refusal == nil || answer.Refusal.Reason != ComputeRefusalHeld ||
				env.projection.mark != mark || env.projection.version != test.version ||
				env.projection.available() != before || !env.projection.exact(env.destinationKey, 6000) {
				t.Fatalf("%s/%s: unreconciled account released the transfer ownership: %+v, Redis %+v", terminal, test.name, answer, env.projection)
			}
		}
	}
}

func TestComputeTransferRejectsConflictingOpenAndBookedEvidence(t *testing.T) {
	env, settings, request := newTestFirstInterval(t)
	env.sql.bookedCharge = testTransferChargeRow(env.sql.rows[env.sourceKey], 600)
	answer, err := ComputeTransferFirstInterval(env, context.Background(), settings, request)
	if answer != nil || !errors.Is(err, model.ErrComputeOpArgs) || env.sql.rows[env.destinationKey] != nil ||
		env.projection.mark != "" || !env.projection.exact(env.sourceKey, 6000) {
		t.Fatalf("an open row hid its conflicting booked charge: %+v, %v, Redis %+v", answer, err, env.projection)
	}
}

func testTransferOutcome(t *testing.T, row []any, state model.ComputeOpState, amount int64) {
	t.Helper()
	start := row[19].(time.Time)
	outcome := model.ComputeOpOutcome{Units: model.ComputeUnits{Seconds: 60}, AmountNanoUsd: amount,
		EndTime: start.Add(time.Minute), SettleTime: start.Add(time.Minute)}
	raw, err := outcome.Json()
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	row[3], row[20] = int16(state), &text
}

func testTransferChargeRow(row []any, amount int64) []any {
	start := row[19].(time.Time)
	end := start.Add(time.Minute)
	return []any{
		row[0], row[1], row[4], row[5], row[7], row[8], row[9], row[10], row[11], row[13],
		`{"seconds":60}`, amount, int64(0), int64(0), int64(0), start, end, end,
	}
}

type testFirstIntervalEnv struct {
	*testEnclaveStoreEnv
	sql                       *testFirstIntervalStore
	projection                *testFirstIntervalProjection
	sourceKey, destinationKey operator.Id
	pendingKey                operator.Id
}

func (self *testFirstIntervalEnv) Db() (operator.Db, error)       { return self.sql, nil }
func (self *testFirstIntervalEnv) Redis() (operator.Redis, error) { return self.projection, nil }

func newTestFirstInterval(t *testing.T) (*testFirstIntervalEnv, *model.ComputeLedgerSettings, *ComputeFirstIntervalTransferRequest) {
	t.Helper()
	base, settings, _ := newTestPendingRebuild()
	base.projection.settled = 8000
	base.sql.account[1] = int64(8000)
	initial := testEnclaveIntervalHold(base.clock.now, model.ComputeIntervalHoldRequested)
	version, priceRead := int64(9), int64(17)
	sponsor := testOpKeyId(0x45)
	initial.Source.CatalogVersion, initial.Source.PriceRead, initial.Source.MemberId = &version, &priceRead, &sponsor
	request := &ComputeFirstIntervalTransferRequest{
		Source: initial.Source, RequestedAt: initial.At,
		RunningFrom: initial.At.Add(settings.EnclaveInterval + time.Second),
	}
	to, _, err := computeEnclaveIntervalKey(settings, request.Source, request.RunningFrom)
	if err != nil {
		t.Fatal(err)
	}
	sql := &testFirstIntervalStore{testPendingRebuildDb: base.sql, destination: to}
	projection := &testFirstIntervalProjection{testPendingRebuildRedis: base.projection, sql: sql}
	env := &testFirstIntervalEnv{
		testEnclaveStoreEnv: base.testEnclaveStoreEnv, sql: sql, projection: projection, destinationKey: to,
	}
	first, err := ComputeHoldInterval(env, context.Background(), settings, initial)
	if err != nil || first == nil || !first.Admitted {
		t.Fatalf("requested admission: %+v, %v", first, err)
	}
	env.sourceKey = first.OpKey
	pending := testEnclaveIntervalHold(base.clock.now, model.ComputeIntervalHoldRunning)
	pending.Source.EnclaveId = testOpKeyId(0x46)
	pending.PricePerHourNanoUsd = initial.PricePerHourNanoUsd / 3
	env.sql.claimError = context.DeadlineExceeded
	confirmed, err := ComputeHoldInterval(env, context.Background(), settings, pending)
	env.sql.claimError = nil
	if err != nil || confirmed == nil || !confirmed.Admitted || !confirmed.IntervalRowPending ||
		confirmed.ReserveNanoUsd != 2000 || env.sql.rows[confirmed.OpKey] != nil {
		t.Fatalf("unrelated pending interval: %+v, %v", confirmed, err)
	}
	env.pendingKey = confirmed.OpKey
	env.clock.now = request.RunningFrom
	return env, settings, request
}

// Commits or discards SQL stages independently of Redis. Transfer statements are traced in their lock order.
type testFirstIntervalStore struct {
	*testPendingRebuildDb
	destination         operator.Id
	commitFault         string
	trace               []string
	transferOrder       []string
	afterTransferCommit func()
	booking             *testTransferBookingStore
}

func (self *testFirstIntervalStore) Db(_ context.Context, callback func(operator.DbConn) error, _ ...operator.DbOption) error {
	return callback(self)
}

func (self *testFirstIntervalStore) Tx(ctx context.Context, callback func(operator.DbTx) error, options ...operator.DbOption) error {
	before := make(map[operator.Id][]any, len(self.rows))
	for key, columns := range self.rows {
		before[key] = slices.Clone(columns)
	}
	inserts := self.inserts
	self.trace = nil
	err := callback(self)
	if err != nil {
		self.rows, self.inserts = before, inserts
		return err
	}
	if slices.Contains(self.trace, "swap") {
		switch self.commitFault {
		case "sql-rollback":
			self.rows, self.inserts = before, inserts
			self.commitFault = ""
			return context.DeadlineExceeded
		case "sql-commit-reply":
			self.commitFault = ""
			return context.DeadlineExceeded
		}
		self.transferOrder = append(slices.Clone(self.trace), "commit")
		if self.afterTransferCommit != nil {
			self.afterTransferCommit()
		}
	}
	return nil
}

func (self *testFirstIntervalStore) Query(ctx context.Context, query string, args ...any) (operator.DbRows, error) {
	if strings.Contains(query, "SELECT op_key FROM compute_op") && strings.Contains(query, "FOR UPDATE") {
		if args[2] != int16(model.ComputeOpStateOpen) || slices.Contains(self.trace, "fence") {
			return nil, fmt.Errorf("transfer took a row lock out of order")
		}
		self.trace = append(self.trace, "lock open source")
		if row := self.rows[args[1].(operator.Id)]; row != nil && row[1] == args[0] && row[3] == args[2] {
			return &testEnclaveStoreRows{values: [][]any{{row[0]}}}, nil
		}
		return &testEnclaveStoreRows{}, nil
	}
	if strings.Contains(query, "FROM compute_op WHERE op_key = $1") && len(args) == 1 {
		if self.claimError != nil {
			return nil, self.claimError
		}
		if row := self.rows[args[0].(operator.Id)]; row != nil {
			return &testEnclaveStoreRows{values: [][]any{row}}, nil
		}
		return &testEnclaveStoreRows{}, nil
	}
	if self.booking != nil {
		if rows, err := self.booking.query(self.rows, query, args); rows != nil || err != nil {
			return rows, err
		}
	}
	if strings.Contains(query, "FROM compute_charge WHERE charge_id = $1 AND start_time = $2") {
		if row := self.bookedCharge; row != nil && row[0] == args[0] && row[15].(time.Time).Equal(args[1].(time.Time)) {
			return &testEnclaveStoreRows{values: [][]any{row}}, nil
		}
		return &testEnclaveStoreRows{}, nil
	}
	return self.testPendingRebuildDb.Query(ctx, query, args...)
}

func (self *testFirstIntervalStore) Exec(ctx context.Context, query string, args ...any) (operator.DbResult, error) {
	if self.booking != nil {
		if result, handled := self.booking.exec(self.rows, query, args); handled {
			return result, nil
		}
	}
	switch {
	case strings.Contains(query, "pg_advisory_xact_lock"):
		self.trace = append(self.trace, "fence")
	case strings.Contains(query, "INSERT INTO compute_op") && args[0] == self.destination:
		self.trace = append(self.trace, "insert destination")
	case strings.Contains(query, "UPDATE compute_op SET state = $3") && strings.Contains(query, "WHERE network_id = $1"):
		self.trace = append(self.trace, "void source")
		if row := self.rows[args[1].(operator.Id)]; row != nil && row[1] == args[0] && row[3] == args[3] {
			row[3] = args[2]
			return operator.DbResult{RowsAffected: 1}, nil
		}
		return operator.DbResult{}, nil
	}
	return self.testEnclaveStore.Exec(ctx, query, args...)
}

type testFirstIntervalProjection struct {
	*testPendingRebuildRedis
	sql                 *testFirstIntervalStore
	loseSwapReply       bool
	beforeSwap          func()
	afterSwap           func()
	beforeVerify        func()
	beforeReconcileRead func()
	delayRepair         bool
	delayedRepair       func() bool
	repairError         error
	heldDropReadError   error
	readError           error
	other               map[string]*testPendingRebuildRedis
}

func testFirstIntervalKey(id operator.Id) string { return pendingRebuildHex(id) }

func testTransferHold(state string, amount, at int64) string {
	return fmt.Sprintf("%s|%d|%d|%d|%d|0", state, model.ComputeChargeKindEnclaveRun, amount, amount, at)
}

func (self *testFirstIntervalProjection) amount(key operator.Id) int64 {
	return pendingRebuildAmount(self.holds[testFirstIntervalKey(key)])
}

func (self *testFirstIntervalProjection) exact(key operator.Id, amount int64) bool {
	return self.amount(key) == amount
}

func transferFixtureOwns(mark, key string) bool {
	tag, _, _ := strings.Cut(mark, "|")
	parts := strings.Split(strings.TrimPrefix(tag, "1:"), ":")
	return len(parts) == 9 && parts[0] == "interval" && (parts[1] == key || parts[2] == key)
}

func (self *testFirstIntervalProjection) RunScript(ctx context.Context, script *operator.RedisScript, keys, args []string) (*operator.RedisReply, error) {
	if other := self.other[keys[0]]; other != nil {
		return other.RunScript(ctx, script, keys, args)
	}
	reply := []string{"held"}
	guardsPair := strings.Count(script.Source, "cmp_interval_transfer_contains(") > 1
	switch script.Name {
	case "compute-projection-mark":
		if strings.HasPrefix(self.mark, "interval:") {
			self.mark = "1:" + self.mark
		} else if !strings.HasPrefix(self.mark, "1:interval:") {
			return self.testPendingRebuildRedis.RunScript(ctx, script, keys, args)
		}
		reply = []string{"marked"}
	case "compute-projection-read":
		if err := self.readError; err != nil {
			self.readError = nil
			return nil, err
		}
		if before := self.beforeReconcileRead; before != nil && slices.Contains(self.sql.trace, "lock open source") {
			self.beforeReconcileRead = nil
			before()
		}
		return self.testPendingRebuildRedis.RunScript(ctx, script, keys, args)
	case "compute-projection-void":
		if guardsPair && transferFixtureOwns(self.mark, args[0]) {
			break
		}
		return self.testPendingRebuildRedis.RunScript(ctx, script, keys, args)
	case "compute-projection-drop":
		for at := 9; at < len(args)-1; at += 3 {
			if guardsPair && transferFixtureOwns(self.mark, args[at]) {
				self.readError, self.heldDropReadError = self.heldDropReadError, nil
				self.replies[script.Name] = []string{"held", "0", "0"}
				return self.testLedgerRedis.RunScript(ctx, script, keys, args)
			}
		}
		return self.testPendingRebuildRedis.RunScript(ctx, script, keys, args)
	case "compute-projection-settle":
		if !guardsPair || !transferFixtureOwns(self.mark, args[0]) {
			amount, err := strconv.ParseInt(args[2], 10, 64)
			if err != nil {
				return nil, err
			}
			delete(self.holds, args[0])
			self.debits[args[0]] = amount
			reply = []string{"settled"}
		}
	case "compute-interval-transfer-swap":
		self.sql.trace = append(self.sql.trace, "swap")
		if before := self.beforeSwap; before != nil {
			self.beforeSwap = nil
			before()
		}
		amount, err := strconv.ParseInt(args[4], 10, 64)
		if err != nil {
			return nil, err
		}
		at, err := strconv.ParseInt(args[6], 10, 64)
		if err != nil {
			return nil, err
		}
		token, source, destination, previous := args[0], args[1], args[2], args[8]
		staged := self.holds[source] == "" && pendingRebuildAmount(self.holds[destination]) == amount
		if self.mark == previous && (self.mark == "" || staged) {
			switch {
			case staged && self.mark != "":
				if strings.HasPrefix(self.mark, "1:") {
					token = "1:" + token
				}
				self.changeMark(token)
			case self.mark == "" && pendingRebuildAmount(self.holds[source]) == amount && self.holds[destination] == "":
				self.holds[destination] = testTransferHold("c", amount, at)
				delete(self.holds, source)
				self.memos[source] = "v"
				self.mark = token
				if self.afterSwap != nil {
					self.afterSwap()
				}
			}
		}
		tag, _, _ := strings.Cut(self.mark, "|")
		if strings.TrimPrefix(tag, "1:") == args[0] && self.holds[source] == "" && pendingRebuildAmount(self.holds[destination]) == amount {
			if self.loseSwapReply {
				self.loseSwapReply = false
				return nil, context.DeadlineExceeded
			}
			reply = []string{"confirmed"}
		}
	case "compute-interval-transfer-verify":
		if before := self.beforeVerify; before != nil {
			self.beforeVerify = nil
			before()
		}
		destination, source := args[0], args[3]
		_, destinationDebit := self.debits[destination]
		_, sourceDebit := self.debits[source]
		if self.mark == "" && self.unattributedHolds == 0 && strconv.FormatInt(pendingRebuildAmount(self.holds[destination]), 10) == args[2] &&
			strings.HasPrefix(self.holds[destination], "c|") && self.memos[destination] == "" &&
			!destinationDebit && self.holds[source] == "" && !sourceDebit {
			reply = []string{"confirmed"}
		}
	case "compute-interval-transfer-repair":
		if err := self.repairError; err != nil {
			self.repairError = nil
			return nil, err
		}
		if self.delayRepair {
			self.delayRepair = false
			delayed := slices.Clone(args)
			self.delayedRepair = func() bool { return self.repair(delayed) }
			return nil, context.DeadlineExceeded
		}
		if self.repair(args) {
			reply = []string{"confirmed"}
		}
	default:
		return self.testPendingRebuildRedis.RunScript(ctx, script, keys, args)
	}
	self.replies[script.Name] = reply
	return self.testLedgerRedis.RunScript(ctx, script, keys, args)
}

func (self *testFirstIntervalProjection) repair(args []string) bool {
	token, source, destination, action := args[0], args[1], args[2], args[8]
	tag, _, manifest := strings.Cut(self.mark, "|")
	if strings.TrimPrefix(tag, "1:") != token || self.holds[source] != "" {
		return false
	}
	target, other := destination, source
	if args[9] == "source" {
		target, other = source, destination
	}
	amount, _ := strconv.ParseInt(args[4], 10, 64)
	debit, _ := strconv.ParseInt(args[10], 10, 64)
	if _, hasOtherDebit := self.debits[other]; hasOtherDebit {
		return false
	}
	charge, charged := self.debits[target]
	if charged && (action != "settled" && action != "booked" || charge != debit) {
		return false
	}
	to := self.holds[destination]
	if (to != "" && (pendingRebuildAmount(to) != amount || charged)) || self.unattributedHolds != 0 {
		return false
	}
	applyAccount := false
	if action == "booked" || action == "expired" {
		version := args[11]
		if len(version) < len(self.version) || (len(version) == len(self.version) && version < self.version) {
			return false
		}
		if version == self.version {
			if args[12] != strconv.FormatInt(self.settled, 10) || args[14] != "0" || args[15] != "1" {
				return false
			}
		} else {
			applyAccount = true
		}
	}
	switch action {
	case "open":
		if to == "" {
			return false
		}
		if target == source {
			at, _ := strconv.ParseInt(args[5], 10, 64)
			self.holds[source] = testTransferHold("c", amount, at)
			delete(self.holds, destination)
			delete(self.memos, source)
		}
	case "settled":
		if to == "" && !charged {
			return false
		}
		delete(self.holds, destination)
		self.debits[target] = debit
		delete(self.memos, target)
	case "void", "booked", "expired":
		delete(self.holds, destination)
		delete(self.debits, target)
		if applyAccount {
			self.version = args[11]
			self.settled, _ = strconv.ParseInt(args[12], 10, 64)
		}
		if action == "void" {
			self.memos[target] = "v"
		} else if action == "booked" {
			self.memos[target] = "d"
		}
	default:
		return false
	}
	if tag != token || manifest {
		self.changeMark("1")
	} else {
		self.mark = ""
	}
	return true
}
