package evsservice

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

func TestWriteBudgetWalletFallbackAndRefusal(t *testing.T) {
	const size int64 = 100
	f := newBudgetFixture(t)
	f.governor = NewGovernor("meta-1", f.settings, &GovernorState{WalletActivation: &GovernorWalletActivation{Epoch: "steady"},
		Seq: 1, TimeMs: f.clock.Now().UnixMilli(), BucketByteCount: 300000, WalletByteCount: size, Calibration: 1,
	})
	const rank = sidecar.WriteP2RankDrop
	f.client.DeclareP2Backlog("meta-1", "known", rank, true, size)
	f.account.tick(t.Context())
	f.interval(0)
	failed := errors.New("changed")
	work := &sidecar.WriteP2Work{Rank: rank, Funded: true, ByteCount: size, Recheck: func(context.Context) error { return failed }}
	if grant, _, err := f.client.TryAcquireP2(t.Context(), "meta-1", work); !errors.Is(err, failed) || grant != nil {
		t.Fatalf("refusal returned %v %v", grant, err)
	}
	report := f.report()
	if report.FundedByteCount != 0 || report.Wallet.Settled != 0 || report.Wallet.Available != size {
		t.Fatalf("same-interval refund %+v %+v", report, report.Wallet)
	}
	work.Recheck = nil
	grant, ok, err := f.client.TryAcquireP2(t.Context(), "meta-1", work)
	if !ok || err != nil {
		t.Fatalf("refunded credit unusable: %v %v", ok, err)
	}
	grant.Close()
	for i := 0; i < 2+f.settings.intervalCount(f.settings.FallbackAfter); i++ {
		f.clock.Advance(f.settings.Interval)
		f.account.tick(t.Context())
		if grant, ok, err := f.client.TryAcquireP2(t.Context(), "meta-1", work); grant != nil || ok || err != nil {
			t.Fatalf("fallback interval %d reminted credit: %v %v %v", i, grant, ok, err)
		}
	}
	report = f.report()
	if report.FundedByteCount != size || report.Wallet.Settled != size || report.Wallet.Available != 0 {
		t.Fatalf("fallback report %+v %+v", report, report.Wallet)
	}
}

func TestGovernorWalletReportReplayAndHandoff(t *testing.T) {
	const rank = sidecar.WriteP2RankDrop
	s := governorTestSettings()
	g := newTestGovernor(s, 300000, 0)
	g.state.WalletActivation = &GovernorWalletActivation{Epoch: "steady"}
	now := governorTestStart()
	a, b := testReport("a"), testReport("b")
	a.Wallet, b.Wallet = &WriteBudgetWalletReport{}, &WriteBudgetWalletReport{}
	a.FundedBacklogByteCounts = ranks(rank, 200)
	step := func(reports ...*WriteBudgetReport) *WriteBudgetAllowance {
		now = now.Add(s.Interval)
		return stepAt(g, now, 0, reports...)
	}
	step(a, b)
	a.CreditByteCount = 100
	first := step(a, b)
	if *first.Shares["a"].WalletGranted != 100 {
		t.Fatal("initial wallet not delegated", first.Shares["a"])
	}
	g = NewGovernor("meta-1", s, g.State())
	// A process that did not see the first allowance must be able to take its grant on a later one.
	retry := step(a, b)
	if retry.Shares["a"].FundedByteCount != 100 || *retry.Shares["a"].WalletGranted != 100 {
		t.Fatalf("missing offer was not repeated for its owner: %+v", retry.Shares["a"])
	}
	a.CreditByteCount = 0
	b.FundedDemandByteCounts = ranks(rank, 100)
	step(a, b)
	a.CreditByteCount = 100
	replayed := step(a, b)
	if replayed.WalletByteCount != 100 || *replayed.Shares["b"].WalletGranted != 0 {
		t.Fatalf("old snapshot re-created funds: %+v %+v", replayed, replayed.Shares["b"])
	}
	// The reporter disappears but could still spend its existing grant. No new worker can inherit it.
	now = now.Add(s.ProcessForgetAfter + s.Interval)
	gone := step(b)
	if gone.WalletByteCount != 0 || *gone.Shares["b"].WalletGranted != 0 || gone.Shares["b"].UncoveredByteCount != 100 {
		t.Fatalf("forgotten grant reused: %+v %+v", gone, gone.Shares["b"])
	}
}

func TestGovernorWalletCountersAtLimit(t *testing.T) {
	s := governorTestSettings()
	g := newTestGovernor(s, 300000, 100)
	g.state.WalletActivation = &GovernorWalletActivation{Epoch: "steady"}
	r := testReport("busy")
	r.Wallet = &WriteBudgetWalletReport{Granted: math.MaxInt64 - 2, Settled: math.MaxInt64 - 2}
	r.FundedDemandByteCounts = ranks(sidecar.WriteP2RankDrop, 100)
	a := stepAt(g, governorTestStart().Add(s.Interval), 0, r)
	share := a.Shares[r.ProcessId]
	if share.FundedByteCount != 2 || *share.WalletGranted != math.MaxInt64 || share.UncoveredByteCount != 98 {
		t.Fatalf("headroom: %+v", share)
	}
	w := writeBudgetClientWallet{enabled: true, granted: 100}
	if funded := w.take(&WriteBudgetShare{FundedByteCount: math.MinInt64, WalletGranted: new(int64)}, true); funded != 0 || w.settled != 100 {
		t.Fatalf("negative share corrupted wallet: %d %+v", funded, w)
	}
}

func TestWriteBudgetWalletActivationAndDowngrade(t *testing.T) {
	const size int64 = 100
	legacy := &WriteBudgetShare{FundedByteCount: size}
	f := newBudgetFixture(t)
	grantSeq := uint64(1)
	publish := func(share *WriteBudgetShare) {
		f.clock.Advance(f.settings.Interval)
		err := PublishWriteBudgetAllowance(t.Context(), f.host.Redis, f.settings, &WriteBudgetAllowance{
			ClusterId: "meta-1", Seq: grantSeq, TimeMs: f.clock.Now().UnixMilli(), Shares: map[string]*WriteBudgetShare{f.client.processId: share},
		})
		if err != nil {
			t.Fatal(err)
		}
		grantSeq++
		f.account.tick(t.Context())
	}
	work := &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankDrop, Funded: true, ByteCount: size}
	spend := func() {
		grant, ok, err := f.client.TryAcquireP2(t.Context(), "meta-1", work)
		if grant == nil || !ok || err != nil {
			t.Fatalf("grant refused: %v %v", ok, err)
		}
		grant.Close()
	}
	publish(legacy)
	spend()
	// All prior legacy reservations have completed and the last old offer is exhausted.
	limit := size
	publish(&WriteBudgetShare{FundedByteCount: size, WalletGranted: &limit})
	spend()
	publish(legacy)
	spend()
	if report := f.report(); report.FundedByteCount != 3*size || report.Wallet.Granted != size || report.Wallet.Settled != size {
		t.Fatalf("mixed settlement: %+v %+v", report, report.Wallet)
	}
}

type walletPublicationGate struct {
	sidecar.Redis
	blocked chan struct{}
	release chan struct{}
	err     error
}

func (w *walletPublicationGate) RunScript(ctx context.Context, script *sidecar.RedisScript, keys []string, args []string) (*sidecar.RedisReply, error) {
	if script.Name == writeBudgetPublishEpochScript.Name {
		if w.err != nil {
			return nil, w.err
		}
		close(w.blocked)
		select {
		case <-w.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return w.Redis.RunScript(ctx, script, keys, args)
}

func TestBudgetLoopWalletFencesDelayedPublication(t *testing.T) {
	f := newBudgetLoopFixture(t)
	a, b := f.newLoop(), f.newLoop()
	const size int64 = 100
	seed := &GovernorState{WalletActivation: &GovernorWalletActivation{Epoch: "steady"}, Seq: 1, TimeMs: f.clock.Now().UnixMilli(), BucketByteCount: 300000, WalletByteCount: size, Calibration: 1}
	if err := SaveGovernorState(f.ctx, f.host.Redis, f.settings.Budget, "meta-1", seed); err != nil {
		t.Fatal(err)
	}
	report := func(id string, need int64) {
		r := testReport(id)
		r.TimeMs = f.clock.Now().UnixMilli()
		r.StartMs = seed.TimeMs
		r.Wallet = &WriteBudgetWalletReport{}
		r.FundedDemandByteCounts = ranks(sidecar.WriteP2RankDrop, need)
		if err := writeWriteBudgetReport(f.ctx, f.host.Redis, f.settings.Budget, "meta-1", r); err != nil {
			t.Fatal(err)
		}
	}
	report("a", size)
	report("b", 0)
	gate := &walletPublicationGate{Redis: f.host.Redis, blocked: make(chan struct{}), release: make(chan struct{})}
	a.redis = gate
	published := make(chan *WriteBudgetAllowance, 1)
	go func() { published <- a.Step(f.ctx) }()
	select {
	case <-gate.blocked:
	case <-time.After(3 * time.Second):
		t.Fatal("old governor did not reach publication")
	}
	f.clock.Advance(f.settings.LeaseTtl + time.Millisecond)
	report("a", 0)
	report("b", size)
	winning := b.Step(f.ctx)
	close(gate.release)
	if winning == nil || winning.Shares["b"].FundedByteCount != size {
		t.Fatal("successor could not publish its grant", winning)
	}
	select {
	case stale := <-published:
		if stale != nil {
			t.Fatal("old governor overwrote successor", stale)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("old governor failed to finish")
	}
	if saved, visible := f.savedState(), f.published(); saved.Processes["b"].WalletGranted != size || saved.Processes["a"].WalletGranted != 0 || visible.Shares["b"].FundedByteCount != size {
		t.Fatalf("successor's state and allowance diverged: %+v %+v", saved, visible)
	}
	b.redis = &walletPublicationGate{Redis: f.host.Redis, err: errors.New("transient")}
	f.clock.Advance(f.settings.Budget.Interval)
	if p := b.Step(f.ctx); p != nil || b.Holding() {
		t.Fatal("failed publication did not discard tentative state")
	}
	b.redis = f.host.Redis
	if recovered := b.Step(f.ctx); recovered == nil || *recovered.Shares["b"].WalletGranted != size {
		t.Fatal("failed publish duplicated grant", recovered)
	}
}

// The original loop misses an entire successor term while its scheduler is paused between steps.
func TestBudgetLoopWalletReloadsAfterReacquiringLease(t *testing.T) {
	f := newBudgetLoopFixture(t)
	a, b := f.newLoop(), f.newLoop()
	const size int64 = 100
	// Keep A_U above the 100-byte work throughout this schedule.
	if err := SaveGovernorState(f.ctx, f.host.Redis, f.settings.Budget, "meta-1", &GovernorState{WalletActivation: &GovernorWalletActivation{Epoch: "steady"},
		Seq: 1, TimeMs: f.clock.Now().UnixMilli(), BucketByteCount: 300000, Calibration: 1,
	}); err != nil {
		t.Fatal(err)
	}
	report := func(id string, credit, need int64) {
		r := testReport(id)
		r.TimeMs = f.clock.Now().UnixMilli()
		r.Wallet = &WriteBudgetWalletReport{}
		r.CreditByteCount = credit
		r.FundedDemandByteCounts = ranks(sidecar.WriteP2RankDrop, need)
		if err := writeWriteBudgetReport(f.ctx, f.host.Redis, f.settings.Budget, "meta-1", r); err != nil {
			t.Fatal(err)
		}
	}
	report("payer", 0, 0)
	if a.Step(f.ctx) == nil {
		t.Fatal("first holder failed")
	}
	f.clock.Advance(f.settings.LeaseTtl + time.Millisecond)
	report("payer", size, 0)
	report("first-worker", 0, size)
	issued := b.Step(f.ctx)
	if issued == nil || issued.Shares["first-worker"].FundedByteCount != size {
		t.Fatal("successor could not assign wallet", issued)
	}
	before := f.savedState()
	if err := releaseBudgetLease(f.ctx, f.host.Redis, "meta-1", b.holderId); err != nil {
		t.Fatal(err)
	}
	// The first worker has not yet acknowledged its allowance. The payer's repeated report
	// and a different worker's current demand must not become a second use of the credit.
	if err := f.host.Redis.HashDelete(f.ctx, writeBudgetKey("meta-1"), []string{writeBudgetReportFieldPrefix + "first-worker"}); err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(f.settings.Budget.Interval)
	report("payer", size, 0)
	report("second-worker", 0, size)
	a.redis = &walletStateReadError{Redis: f.host.Redis}
	if failed := a.Step(f.ctx); failed != nil || a.Holding() {
		t.Fatal("failed reload retained a previous term's state")
	}
	a.redis = f.host.Redis
	after := a.Step(f.ctx)
	if after == nil || after.Seq != before.Seq+1 || after.Shares["second-worker"].FundedByteCount != 0 || after.Shares["second-worker"].UncoveredByteCount != size {
		t.Fatalf("reacquired loop lost successor's grant: next=%+v previous=%d", after, before.Seq)
	}
	if saved := f.savedState(); saved.Processes["first-worker"].WalletGranted != size || saved.Processes["second-worker"].WalletGranted != 0 {
		t.Fatalf("reacquired grant ledger: %+v", saved.Processes)
	}
}

type walletStateReadError struct{ sidecar.Redis }

func (w *walletStateReadError) HashGet(ctx context.Context, key, field string) ([]byte, bool, error) {
	if field == writeBudgetStateField {
		return nil, false, errors.New("transient state read")
	}
	return w.Redis.HashGet(ctx, key, field)
}

func TestWriteBudgetWalletSettlesReservedRank(t *testing.T) {
	for _, allow := range []bool{false, true} {
		f := newBudgetFixture(t)
		f.governor = NewGovernor("meta-1", f.settings, &GovernorState{WalletActivation: &GovernorWalletActivation{Epoch: "active"}, Seq: 1, TimeMs: f.clock.Now().UnixMilli(), BucketByteCount: 300000, WalletByteCount: 100, Calibration: 1})
		f.client.DeclareP2Backlog("meta-1", "queued", sidecar.WriteP2RankDrop, true, 100)
		f.account.tick(t.Context())
		f.interval(0)
		work := &sidecar.WriteP2Work{Rank: sidecar.WriteP2RankDrop, Funded: true, ByteCount: 100}
		work.Recheck = func(context.Context) error {
			work.Rank = sidecar.WriteP2RankEvacuation
			if !allow {
				return errors.New("changed")
			}
			return nil
		}
		g, _, err := f.client.TryAcquireP2(t.Context(), "meta-1", work)
		if allow {
			if err != nil || g == nil {
				t.Fatal(err)
			}
			g.Close()
		} else if err == nil || g != nil {
			t.Fatal("refused work got grant")
		}
		for _, v := range f.account.wallet.pending {
			if v != 0 {
				t.Fatal("wrong rank settled", f.account.wallet.pending)
			}
		}
	}
}
