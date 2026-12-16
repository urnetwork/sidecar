package evsservice

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The earlier interval-only governor already forgot an absent process before its state was
// handed off. The process can still complete an admitted callback on its old allowance.
func TestGovernorWalletPreviouslyForgottenLegacyHolder(t *testing.T) {
	const size int64 = 100
	const rank = sidecar.WriteP2RankDrop
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	a := newBudgetFixture(t)
	b := secondWalletWorker(t, a)
	old := &WriteBudgetAllowance{ClusterId: "meta-1", Seq: 1, TimeMs: a.clock.Now().UnixMilli(), Shares: map[string]*WriteBudgetShare{a.client.processId: {FundedByteCount: size}, b.client.processId: {}}}
	if err := PublishWriteBudgetAllowance(ctx, a.host.Redis, a.settings, old); err != nil {
		t.Fatal(err)
	}
	a.account.tick(ctx)
	b.account.tick(ctx)
	entered, finish := make(chan struct{}), make(chan struct{})
	done := &pendingAdmission{done: make(chan struct{})}
	go func() {
		defer close(done.done)
		done.grant, done.err = a.client.AcquireP2(ctx, "meta-1", &sidecar.WriteP2Work{Rank: rank, Funded: true, ByteCount: size, Recheck: func(ctx context.Context) error {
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
	// No report from A for longer than ProcessForgetAfter. The previous governor has no way
	// to list its ID in the old state. B keeps a known funded backlog through the handoff.
	a.clock.Advance(a.settings.ProcessForgetAfter + a.settings.Interval)
	b.client.DeclareP2Backlog("meta-1", "steady", rank, true, size)
	b.account.tick(ctx)
	a.governor = NewGovernor("meta-1", a.settings, &GovernorState{Seq: 20, TimeMs: a.clock.Now().UnixMilli(), BucketByteCount: 300000, WalletByteCount: size, Calibration: 1, Processes: map[string]*GovernorProcess{b.client.processId: {LastSeenMs: a.clock.Now().UnixMilli()}}})
	a.clock.Advance(a.settings.Interval)
	first := a.publish(0)
	b.account.tick(ctx)
	a.clock.Advance(a.settings.Interval)
	next := a.publish(0)
	b.account.tick(ctx)
	g, ok, err := b.client.TryAcquireP2(ctx, "meta-1", &sidecar.WriteP2Work{Rank: rank, Funded: true, ByteCount: size})
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		g.Close()
	} else {
		// With that inherited credit unavailable, an ordinary waiting peer still gets A_U.
		peer := &pendingAdmission{done: make(chan struct{})}
		go func() {
			defer close(peer.done)
			peer.grant, peer.err = b.client.AcquireP2(ctx, "meta-1", &sidecar.WriteP2Work{Rank: rank, Funded: true, ByteCount: size})
		}()
		select {
		case <-b.waits:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		b.account.tick(ctx)
		a.clock.Advance(a.settings.Interval)
		a.publish(0)
		b.account.tick(ctx)
		select {
		case <-peer.done:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if peer.grant == nil || peer.err != nil {
			t.Fatal(peer.err)
		}
		peer.grant.Close()
	}
	close(finish)
	select {
	case <-done.done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if done.grant == nil || done.err != nil {
		t.Fatal(done.err)
	}
	done.grant.Close()
	spent := a.report().FundedByteCount + b.report().FundedByteCount
	t.Logf("saved legacy W=%d registered=%d old callback cost=%d firstA2=%d nextA2=%d cumulative funded spend=%d", size, 1, size, first.FundedByteCount, next.Shares[b.client.processId].FundedByteCount, spent)
	if spent > size || spent+a.report().UnfundedByteCount+b.report().UnfundedByteCount != 2*size {
		t.Fatalf("%d funded bytes against inherited W=%d", spent, size)
	}
}

// A binary that predates wallet fields cannot send a per-epoch acknowledgement, but its
// original funded counter still records a late old issue. A process started after import
// cannot withdraw from that retired historic balance.
func TestGovernorWalletMarkerlessLateDebit(t *testing.T) {
	for _, historical := range []bool{true, false} {
		s := governorTestSettings()
		now := governorTestStart()
		g := newTestGovernor(s, 300000, 100)
		b := testReport("upgraded")
		b.Wallet = &WriteBudgetWalletReport{Legacy: true}
		b.FundedBacklogByteCounts = ranks(sidecar.WriteP2RankDrop, 200)
		f := walletTick(t, s, g, &now, b)
		epoch := f.Shares["upgraded"].WalletEpoch
		b.Wallet.Legacy = false
		b.Wallet.Epoch = epoch
		b.CreditByteCount = 80
		resumed := walletTick(t, s, g, &now, b)
		if resumed.WalletByteCount != 80 || g.State().RetiredUnattributed != 100 {
			t.Fatalf("imported residual and new credit: %+v %+v", resumed, g.State())
		}
		plain := testReport("unmarked")
		if !historical {
			plain.StartMs = now.Add(s.Interval).UnixMilli()
		}
		walletTick(t, s, g, &now, b, plain)
		plain.FundedByteCount = 60
		actual := walletTick(t, s, g, &now, b, plain)
		wantWallet, wantRetired := int64(20), int64(100)
		if historical {
			wantWallet, wantRetired = 80, 40
		}
		if actual.FundedIssuedByteCount != 60 || actual.WalletByteCount != wantWallet || g.State().RetiredUnattributed != wantRetired {
			t.Fatalf("historical=%t funded=%d wallet=%d retired=%d", historical, actual.FundedIssuedByteCount, actual.WalletByteCount, g.State().RetiredUnattributed)
		}
		t.Logf("historical=%t reported=60 newCredit=80 wallet=%d retiredRemaining=%d", historical, actual.WalletByteCount, g.State().RetiredUnattributed)
	}
}

func TestGovernorWalletFreshLegacyIssueAfterRollback(t *testing.T) {
	for _, capable := range []bool{false, true} {
		s := governorTestSettings()
		now := governorTestStart()
		target := testReport("same-old-identity")
		target.FundedDemandByteCounts = ranks(sidecar.WriteP2RankDrop, 100)
		// Only old processes remain, though this governor holds an active marker and
		// recorded 100 historical retired bytes from a previous handoff.
		g := NewGovernor("meta-1", s, &GovernorState{WalletOwnershipKnown: true, WalletActivation: &GovernorWalletActivation{Epoch: "previous"},
			Seq: 20, TimeMs: now.UnixMilli(), BucketByteCount: 300000, WalletByteCount: 100, Calibration: 1,
			RetiredLegacyWallet: 100, RetiredUnattributed: 100, RetiredBeforeMs: now.UnixMilli(), RetiredWalletOwners: map[string]bool{target.ProcessId: true},
		})
		a := walletTick(t, s, g, &now, target)
		if a.Shares[target.ProcessId].FundedByteCount != 100 || a.Shares[target.ProcessId].WalletGranted != nil || g.State().WalletActivation != nil {
			t.Fatal("fleet did not resume its ordinary legacy distribution", a)
		}
		other := testReport("other-old-process")
		if capable {
			target.Wallet = &WriteBudgetWalletReport{Legacy: true, LegacyIssued: 100}
		}
		target.FundedByteCount = 100
		next := walletTick(t, s, g, &now, target, other)
		if next.FundedIssuedByteCount != 100 || next.WalletByteCount != 0 {
			t.Fatalf("capable=%t a new old-protocol issue was charged to an earlier retired balance: %+v", capable, next)
		}
	}
}
