//go:build !sidecar_http && !ios_extension

package model

import (
	"context"
	"errors"
	"slices"
	"testing"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
)

// The interval caller reads the reservation the script actually took and declares only its network slot.
func TestComputeIntervalProjectionHoldReturnsTheCut(t *testing.T) {
	env := newTestProjectionEnv()
	settings := DefaultComputeLedgerSettings()
	networkId := operator.Id(sidecar.NewId())
	request := &ComputeHoldRequest{
		NetworkId: networkId, OpKey: operator.Id(sidecar.NewId()), Kind: ComputeChargeKindEnclaveRun,
		Path: ComputeHoldPathInterval, IntervalMode: ComputeIntervalHoldRunning, HoldNanoUsd: 5, ReserveNanoUsd: 5,
	}
	answer, err := ComputeProjectionHold(env, context.Background(), settings, request)
	if err != nil || answer.Outcome != ComputeHoldTaken || answer.ReserveNanoUsd != 3 {
		t.Fatalf("partial projection hold: %+v, %v", answer, err)
	}
	if len(env.redis.calls) != 1 {
		t.Fatalf("script calls: %v", env.redis.calls)
	}
	call := env.redis.calls[0]
	wantKeys := []string{ComputeProjectionKey(networkId), computeUnconfirmedKey(networkId)}
	if call.name != computeHoldIntervalScript.Name || !slices.Equal(call.keys, wantKeys) ||
		len(call.args) != 11 || call.args[3] != string(ComputeIntervalHoldRunning) || call.args[10] != "0" {
		t.Fatalf("interval hold called %s with keys %v and args %v", call.name, call.keys, call.args)
	}
	request.Lines = []*ComputeBudgetLine{{SubjectId: networkId, Budget: "ceiling", Period: ComputeBudgetPeriodDay}}
	if _, err := ComputeProjectionHold(env, context.Background(), settings, request); !errors.Is(err, ErrComputeProjectionArgs) {
		t.Fatalf("a budget reached an enclave hold: %v", err)
	}
	if len(env.redis.calls) != 1 {
		t.Fatalf("an invalid hold reached Redis: %v", env.redis.calls)
	}
}
