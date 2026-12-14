package evsservice

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// An existing legacy allowance is still live when the first cumulative-grant governor takes over.
// The new governor must handle both a completed old grant and a preexisting, unfinished recheck.
func TestWalletCutoverDrainedVersusOutstanding(t *testing.T) {
	for _, drained := range []bool{true, false} {
		name := "old-reservation-outstanding"
		if drained {
			name = "old-reservation-drained"
		}
		t.Run(name, func(t *testing.T) {
			const size int64 = 100
			const cluster = "meta-1"
			const rank = sidecar.WriteP2RankDrop
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			a := newBudgetFixture(t)
			b := secondWalletWorker(t, a)
			seed := &GovernorState{Seq: 4, TimeMs: a.clock.Now().UnixMilli(), BucketByteCount: 300000, WalletByteCount: size, Calibration: 1, Processes: map[string]*GovernorProcess{
				a.client.processId: {LastSeenMs: a.clock.Now().UnixMilli()}, b.client.processId: {LastSeenMs: a.clock.Now().UnixMilli()},
			}}
			a.governor = NewGovernor(cluster, a.settings, seed)
			old := &WriteBudgetAllowance{ClusterId: cluster, Seq: seed.Seq, TimeMs: seed.TimeMs, Shares: map[string]*WriteBudgetShare{a.client.processId: {FundedByteCount: size}, b.client.processId: {}}}
			if err := PublishWriteBudgetAllowance(ctx, a.host.Redis, a.settings, old); err != nil {
				t.Fatal(err)
			}
			a.client.DeclareP2Backlog(cluster, "old-work", rank, true, size)
			a.account.tick(ctx)
			b.account.tick(ctx)
			entered, finish := make(chan struct{}), make(chan struct{})
			first := &pendingAdmission{done: make(chan struct{})}
			go func() {
				defer close(first.done)
				first.grant, first.err = a.client.AcquireP2(ctx, cluster, &sidecar.WriteP2Work{Rank: rank, Funded: true, ByteCount: size, Recheck: func(ctx context.Context) error {
					close(entered)
					select {
					case <-finish:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				}})
			}()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			release := func() {
				close(finish)
				select {
				case <-first.done:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				if first.err != nil || first.grant == nil {
					t.Fatalf("old grant: %+v", first)
				}
				first.grant.Close()
			}
			if drained {
				release()
			}
			// Write the snapshot a real old-interval tick produces, without inventing any newly
			// distributed legacy credits. A separate worker is really waiting for the next governor.
			if err := writeWriteBudgetReport(ctx, a.host.Redis, a.settings, cluster, a.report()); err != nil {
				t.Fatal(err)
			}
			next := &pendingAdmission{done: make(chan struct{})}
			go func() {
				defer close(next.done)
				next.grant, next.err = b.client.AcquireP2(ctx, cluster, &sidecar.WriteP2Work{Rank: rank, Funded: true, ByteCount: size})
			}()
			select {
			case <-b.waits:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			b.account.tick(ctx)
			a.clock.Advance(a.settings.Interval)
			cutover := a.publish(0)
			b.account.tick(ctx)
			select {
			case <-next.done:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if next.err != nil || next.grant == nil {
				t.Fatalf("new grant: %+v", next)
			}
			next.grant.Close()
			if !drained {
				release()
			}
			ar, br := a.report(), b.report()
			funded, unfunded := ar.FundedByteCount+br.FundedByteCount, ar.UnfundedByteCount+br.UnfundedByteCount
			t.Logf("originalWallet=%d oldReportedBeforeCutover=%t sequence=%d secondA2=%d secondAU=%d fundedIssued=%d unfundedIssued=%d", size, drained, cutover.Seq, cutover.Shares[b.client.processId].FundedByteCount, cutover.Shares[b.client.processId].UncoveredByteCount, funded, unfunded)
			if funded > size || funded+unfunded != 2*size {
				t.Errorf("issued %d prepaid bytes against authorized %d, total issued %d", funded, size, funded+unfunded)
			}
		})
	}
}
