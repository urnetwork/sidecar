package evsservice

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// One process has not yet read the next allowance. Its earlier unspent share and the other
// process's freshly published share may both be used during normal, staggered worker ticks.
func TestWriteBudgetWalletConservationAcrossStaggeredWorkers(t *testing.T) {
	const wallet int64 = 100
	const rank = sidecar.WriteP2RankDrop
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	a := newBudgetFixture(t)
	b := secondWalletWorker(t, a)
	a.governor = NewGovernor("meta-1", a.settings, &GovernorState{WalletActivation: &GovernorWalletActivation{Epoch: "steady"},
		Seq: 1, TimeMs: a.clock.Now().UnixMilli(), BucketByteCount: 300000, WalletByteCount: wallet, Calibration: 1,
	})
	a.client.DeclareP2Backlog("meta-1", "known", rank, true, wallet)
	a.account.tick(ctx)
	b.account.tick(ctx)
	a.clock.Advance(a.settings.Interval)
	first := a.publish(0)
	a.account.tick(ctx)
	if first.Shares[a.client.processId].FundedByteCount != wallet || a.left().FundedByteCount != wallet {
		t.Fatal("first process did not receive its share for known work")
	}
	work := &sidecar.WriteP2Work{Rank: rank, Funded: true, ByteCount: wallet}
	peer := &pendingAdmission{done: make(chan struct{})}
	go func() {
		defer close(peer.done)
		peer.grant, peer.err = b.client.AcquireP2(ctx, "meta-1", work)
	}()
	select {
	case <-b.waits:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	b.account.tick(ctx)
	a.clock.Advance(a.settings.Interval)
	second := a.publish(0)
	b.account.tick(ctx)
	// A last checked its share before B's turn. No recheck, network outage or queue race is involved.
	issued, ok, err := a.client.TryAcquireP2(ctx, "meta-1", work)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		issued.Close()
	}
	for range 6 {
		if peer.decided() || b.report().FundedDemandByteCounts[rank] == 0 {
			break
		}
		a.account.tick(ctx)
		b.account.tick(ctx)
		a.clock.Advance(a.settings.Interval)
		a.publish(0)
	}
	select {
	case <-peer.done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if peer.err != nil || peer.grant == nil {
		t.Fatalf("second worker: %+v", peer)
	}
	peer.grant.Close()
	reportA, reportB := a.report(), b.report()
	funded := reportA.FundedByteCount + reportB.FundedByteCount
	unfunded := reportA.UnfundedByteCount + reportB.UnfundedByteCount
	t.Logf("sequences=%d,%d firstWorkerIssued=%t A2spend=%d AUspend=%d W=%d", first.Seq, second.Seq, ok, funded, unfunded, wallet)
	if funded > wallet || reportA.CreditByteCount+reportB.CreditByteCount != 0 {
		t.Fatalf("funded %d bytes against W=%d", funded, wallet)
	}
}
