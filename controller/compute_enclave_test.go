//go:build !sidecar_http && !ios_extension

package controller

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// An incarnation's source and pinned rate, independent of any production provider or account.
func testEnclaveIntervalHold(at time.Time, mode model.ComputeIntervalHoldMode) *ComputeIntervalHoldRequest {
	return &ComputeIntervalHoldRequest{
		Source: ComputeEnclaveChargeSource{
			NetworkId: testOpKeyId(0x29), EnclaveId: testOpKeyId(0x33), Incarnation: 1,
			SidecarId: testOpKeyId(0x72), CatalogId: "cathedral-cpu-2-example", Provider: 6,
		},
		At: at, PricePerHourNanoUsd: 36_000, Mode: mode,
	}
}

// Failure to persist the first hold refuses admission. Failure to persist a running interval keeps the confirmed
// reservation for retry and schedules no balance stop.
func TestComputeEnclaveIntervalRowOutageDistinguishesHoldModes(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	for _, mode := range []model.ComputeIntervalHoldMode{model.ComputeIntervalHoldRequested, model.ComputeIntervalHoldRunning} {
		env := newTestLedgerEnv()
		amount := "6000"
		if mode == model.ComputeIntervalHoldRunning {
			amount = "3901"
		}
		env.redis.replies = map[string][]string{
			"compute-hold-interval":      {"taken", "0", "1764000000000", amount},
			"compute-projection-confirm": {"confirmed"},
			"compute-projection-void":    {"void"},
		}
		answer, err := ComputeHoldInterval(env, context.Background(), settings, testEnclaveIntervalHold(env.clock.now, mode))
		if err != nil || answer == nil || env.db.callCount != 1 || answer.BalanceLimited {
			t.Fatalf("%s, outage result: %+v, %v, db calls %d", mode, answer, err, env.db.callCount)
		}
		if mode == model.ComputeIntervalHoldRequested {
			if answer.Admitted || answer.Refusal == nil || answer.Refusal.Reason != ComputeRefusalCapacity ||
				!slices.Equal(env.redis.calls, []string{"compute-hold-interval", "compute-projection-void"}) {
				t.Fatalf("first hold admitted during a row outage: %+v, %v", answer.ComputeHoldAnswer, env.redis.calls)
			}
		} else if !answer.Admitted || !answer.IntervalRowPending || answer.AffordableSeconds != 390 ||
			!slices.Equal(env.redis.calls, []string{"compute-hold-interval", "compute-projection-confirm"}) {
			t.Fatalf("running hold lost or affordable time rounded up: %+v, seconds %d, %v",
				answer.ComputeHoldAnswer, answer.AffordableSeconds, env.redis.calls)
		}
	}
}

// An old booked interval can outlive its Redis memo. A projection-only refusal while the authoritative claim is
// unreadable cannot stop a running incarnation.
func TestComputeEnclaveBalanceStopRequiresDurableClaimRead(t *testing.T) {
	env := newTestLedgerEnv()
	env.redis.replies = map[string][]string{"compute-hold-interval": {"balance", "0", "1764000000000", "0"}}
	settings := model.DefaultComputeLedgerSettings()
	answer, err := ComputeHoldInterval(env, context.Background(), settings,
		testEnclaveIntervalHold(env.clock.now, model.ComputeIntervalHoldRunning))
	if err != nil || answer == nil || answer.BalanceLimited || answer.Refusal == nil ||
		answer.Refusal.Reason != ComputeRefusalCapacity || env.db.callCount != 1 {
		t.Fatalf("unverified balance refusal: %+v, %v, db calls %d", answer, err, env.db.callCount)
	}
}

// Cathedral's as-offered agreement has no egress charge. Overlay, exits and disabled egress are outside the
// provider ledger even if direct traffic would be billed.
func TestComputeEnclaveEgressRequiresBilledDirectTraffic(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	for _, mode := range []sidecar.EnclaveEgressMode{sidecar.EnclaveEgressAuto, sidecar.EnclaveEgressExits, sidecar.EnclaveEgressNone} {
		answer, err := ComputeWriteEgressHour(nil, context.Background(), settings,
			&ComputeEgressHourRequest{Mode: mode, ProviderBilled: true})
		if err != nil || answer.Written {
			t.Fatalf("%s egress charged: %+v, %v", mode, answer, err)
		}
	}
	answer, err := ComputeWriteEgressHour(nil, context.Background(), settings,
		&ComputeEgressHourRequest{Mode: sidecar.EnclaveEgressDirect})
	if err != nil || answer.Written {
		t.Fatalf("unbilled direct egress charged: %+v, %v", answer, err)
	}
}

// A fraction of a nano-USD rounds up when pricing a hold, without floating-point multiplication.
func TestComputeEnclaveUnitPriceRoundsUp(t *testing.T) {
	got, err := computeEnclaveUnitPrice(36_001, 600, 3_600)
	if err != nil || got != 6_001 {
		t.Fatalf("partial nano-USD: got %d, %v", got, err)
	}
}

// Resolution uses the operation's price read even after the catalog's current quote has moved.
func TestComputeEnclaveIntervalOutcomeUsesPinnedQuote(t *testing.T) {
	env := newTestLedgerEnv()
	firstPriceRead, currentPriceRead := int64(10), int64(11)
	quotes := map[int64]int64{firstPriceRead: 36_000, currentPriceRead: 18_000}
	operation := &model.ComputeOp{PriceRead: &firstPriceRead}
	request := &ComputeIntervalSettleRequest{
		PinnedRates: func(ctx context.Context, op *model.ComputeOp) (int64, int64, error) {
			return quotes[*op.PriceRead], 0, nil
		},
	}
	outcome, err := computeEnclaveIntervalOutcome(env, context.Background(), request, operation, 600, env.clock.now)
	if err != nil || outcome.AmountNanoUsd != 6_000 || outcome.Units.Seconds != 600 {
		t.Fatalf("settlement repriced the interval: %+v, %v", outcome, err)
	}
}
