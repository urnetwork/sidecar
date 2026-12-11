//go:build sidecar_testhooks && !sidecar_http && !ios_extension

package controller

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

func TestComputeIntervalReplayKeepsHoldWhileSettlementProjects(t *testing.T) {
	env := newTestEnclaveStoreEnv()
	ctx := context.Background()
	settings := model.DefaultComputeLedgerSettings()
	request := testEnclaveIntervalHold(env.clock.now, model.ComputeIntervalHoldRequested)
	first, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || first == nil || !first.Admitted {
		t.Fatalf("first hold: %+v, %v", first, err)
	}
	env.clock.now = first.StartTime.Add(settings.EnclaveInterval)
	env.redis.calls = nil
	var replay *ComputeIntervalHoldAnswer
	var replayErr error
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name == "compute_ledger.outcome.after" && key == first.OpKey.String() {
			replay, replayErr = ComputeHoldInterval(env, ctx, settings, request)
		}
	}})
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })

	settlement, err := ComputeSettleInterval(env, ctx, settings, &ComputeIntervalSettleRequest{
		Source: request.Source, At: request.At, RunningFrom: first.StartTime.Add(time.Second), RunningUntil: env.clock.now,
		PinnedRates: func(context.Context, *model.ComputeOp) (int64, int64, error) {
			return request.PricePerHourNanoUsd, 0, nil
		},
	})
	if replayErr != nil || replay == nil || !replay.Finished || replay.Admitted {
		t.Fatalf("replay during settlement: %+v, %v", replay, replayErr)
	}
	if err != nil || settlement == nil || settlement.State != ComputeSettleSettled || !settlement.Projected ||
		!slices.Equal(env.redis.calls, []string{"compute-hold-interval", "compute-projection-settle"}) {
		t.Fatalf("replay interfered with debit: %+v, %v, Redis %v", settlement, err, env.redis.calls)
	}
}

func TestComputeRequestedIntervalFirstConfirmCannotReuseUnfundedRestore(t *testing.T) {
	env := newTestEnclaveStoreEnv()
	projection := env.useReplayProjection(6000)
	ctx := context.Background()
	settings := model.DefaultComputeLedgerSettings()
	request := testEnclaveIntervalHold(env.clock.now, model.ComputeIntervalHoldRequested)
	opKey, _, err := computeEnclaveIntervalKey(settings, request.Source, request.At)
	if err != nil {
		t.Fatal(err)
	}
	var replay *ComputeIntervalHoldAnswer
	var replayErr error
	interleaved := false
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name, key string) {
		if interleaved || name != "compute_ledger.confirm.before" || key != opKey.String() {
			return
		}
		interleaved = true
		// The first claim committed. Its unconfirmed reservation swept and another operation used the room.
		projection.held = 0
		projection.balance = 0
		replay, replayErr = ComputeHoldInterval(env, ctx, settings, request)
	}})
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })
	first, err := ComputeHoldInterval(env, ctx, settings, request)
	if replayErr != nil || replay == nil || replay.Admitted || replay.Refusal == nil || replay.Refusal.Reason != ComputeRefusalHeld ||
		projection.held != 6000 || !projection.confirmed {
		t.Fatalf("unfunded replay: %+v, %v, Redis %+v", replay, replayErr, projection)
	}
	if err != nil || first == nil || first.Admitted || first.Refusal == nil || first.Refusal.Reason != ComputeRefusalHeld ||
		env.store.inserts != 1 {
		t.Fatalf("first confirmation exceeded restored room: %+v, %v, inserts %d", first, err, env.store.inserts)
	}
}
