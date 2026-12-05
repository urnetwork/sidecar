// A fake-clock control for a single ordinary P1 write with quiet capacity reserved for a second network.
package evsservice

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
)

// Confirms that an idle, eligible second network keeps its weighted share and that shedding spends nothing.
func TestWriteBudgetShedsOneOrdinaryWritePastWeightedShare(t *testing.T) {
	// One small metadata append has a head overwrite, a record create and deferred folding work.
	cost, err := PricePush(DefaultPriceTable4KiB(), &PushOperations{
		Immediate: []WriteOperation{
			{Kind: WriteOperationOverwrite, ObjectByteCount: 1024, Count: 1},
			{Kind: WriteOperationCreate, ObjectByteCount: 1536, Count: 1},
		},
		Deferred: []WriteOperation{
			{Kind: WriteOperationOverwrite, Count: 0.3},
			{Kind: WriteOperationDelete, Count: 1},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	price := cost.ByteCount()
	cleo, dana := connect.Id{1}, connect.Id{2}

	t.Run("one_waiter_two_networks", func(t *testing.T) {
		fixture := newBudgetFixture(t)
		fixture.setWeights(map[connect.Id]int64{cleo: 1, dana: 2})
		fixture.setPools(&WriteBudgetShare{P1ByteCount: 3 * price})
		admit := func(networkId connect.Id) {
			t.Helper()
			pending, waiting := fixture.admitSettled(t.Context(), networkId, cost)
			if waiting {
				t.Fatal("ordinary P1 write unexpectedly waited")
			}
			if pending.err != nil || pending.grant == nil {
				t.Fatalf("ordinary P1 write did not receive its expected grant, err=%v", pending.err)
			}
			pending.grant.Close()
		}
		accounting := func(admittedCount, queuedByteCount, remainingByteCount int64) {
			t.Helper()
			report := fixture.report()
			if report.P1ByteCount != admittedCount*cost.ImmediateByteCount ||
				report.CreditByteCount != admittedCount*cost.DeferredByteCount ||
				report.P1QueuedByteCount != queuedByteCount || report.InFlightByteCount != 0 ||
				fixture.left().P1ByteCount != remainingByteCount {
				t.Fatalf("unexpected P1 accounting with %d admitted, p1=%d credit=%d queued=%d flight=%d left=%d",
					admittedCount, report.P1ByteCount, report.CreditByteCount, report.P1QueuedByteCount,
					report.InFlightByteCount, fixture.left().P1ByteCount)
			}
		}
		// Both allocations fit. Dana is now idle, while Cleo has spent her exact weighted share.
		admit(dana)
		admit(cleo)
		accounting(2, 0, price)

		// Only Cleo waits, although the account still holds enough bytes to pay for the whole write.
		pending, waiting := fixture.admitSettled(t.Context(), cleo, cost)
		if !waiting {
			t.Fatalf("above-share write did not wait, err=%v", pending.err)
		}
		accounting(2, price, price)
		fixture.clock.Advance(fixture.settings.ShedDelay - time.Millisecond)
		if pending.decided() {
			t.Fatal("the sole waiter decided before the shed delay")
		}
		accounting(2, price, price)
		fixture.clock.Advance(time.Millisecond)
		pending.wait(t)
		var refusal *sidecar.WriteRefusal
		if !errors.As(pending.err, &refusal) || pending.grant != nil ||
			refusal.ClusterId != "meta-1" || refusal.RetryAfter != fixture.settings.Interval {
			t.Fatalf("expected one typed interval refusal without a grant, err=%v", pending.err)
		}
		accounting(2, 0, price)

		fixture.account.export(fixture.report())
		fixture.account.export(fixture.report())
		if got := fixture.host.Metrics.Value(writeBudgetShedMetricName, "meta-1"); got != 1 {
			t.Fatalf("shed metric got %v, want exactly one", got)
		}
		// A different ordinary operation from Dana can still use her previously reserved capacity.
		admit(dana)
		accounting(3, 0, 0)
		t.Logf("price=%d, remaining P1 at shed=%d, no bytes or credit charged, one shed at %s with retry-after %s",
			price, price, fixture.settings.ShedDelay, refusal.RetryAfter)
	})

	t.Run("same_allowance_one_network", func(t *testing.T) {
		fixture := newBudgetFixture(t)
		fixture.setPools(&WriteBudgetShare{P1ByteCount: 3 * price})
		for range 3 {
			pending, waiting := fixture.admitSettled(t.Context(), cleo, cost)
			if waiting {
				t.Fatal("one network unexpectedly waited with capacity")
			}
			if pending.err != nil || pending.grant == nil {
				t.Fatalf("one network did not receive its expected grant, err=%v", pending.err)
			}
			pending.grant.Close()
		}
		fixture.clock.Advance(fixture.settings.ShedDelay)
		fixture.account.export(fixture.report())
		if got := fixture.host.Metrics.Value(writeBudgetShedMetricName, "meta-1"); got != 0 {
			t.Fatalf("one network had %v shed writes", got)
		}
	})
}
