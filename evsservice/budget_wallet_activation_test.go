package evsservice

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

func walletTick(t *testing.T, s *WriteBudgetSettings, g *Governor, at *time.Time, reports ...*WriteBudgetReport) *WriteBudgetAllowance {
	t.Helper()
	*at = at.Add(s.Interval)
	return stepAt(g, *at, 0, reports...)
}

// Two workers enter a real legacy-to-cumulative transition. The old callback either issues, returns
// unspent, or outlives its process report while a new P1 credit arrives. A new governor takes over mid-fence.
func TestGovernorWalletNegotiatesLegacyReservations(t *testing.T) {
	for _, mode := range []string{"success", "refusal", "report-expires"} {
		t.Run(mode, func(t *testing.T) {
			s := governorTestSettings()
			now := governorTestStart()
			a, b := testReport("old-holder"), testReport("new-holder")
			a.Wallet = &WriteBudgetWalletReport{Legacy: true, LegacyPending: 100}
			b.Wallet = &WriteBudgetWalletReport{Legacy: true}
			a.FundedBacklogByteCounts = ranks(sidecar.WriteP2RankDrop, 100)
			b.FundedDemandByteCounts = ranks(sidecar.WriteP2RankDrop, 200)
			g := NewGovernor("meta-1", s, &GovernorState{WalletOwnershipKnown: true, Seq: 7, TimeMs: now.UnixMilli(), BucketByteCount: 300000, WalletByteCount: 100, Calibration: 1,
				Processes: map[string]*GovernorProcess{"old-holder": {LastSeenMs: now.UnixMilli()}, "new-holder": {LastSeenMs: now.UnixMilli()}},
			})
			first := walletTick(t, s, g, &now, a, b)
			epoch := first.Shares["old-holder"].WalletEpoch
			if epoch == "" || first.FundedByteCount != 0 || first.Shares["new-holder"].UncoveredByteCount != 200 {
				t.Fatalf("fence publication: %+v", first)
			}
			a.Wallet.Epoch, b.Wallet.Epoch = epoch, epoch
			a.Wallet.Legacy, b.Wallet.Legacy = false, false
			b.CreditByteCount = 50
			before := walletTick(t, s, g, &now, a, b)
			if before.WalletByteCount != 150 || before.FundedByteCount != 0 {
				t.Fatalf("unsettled callback: %+v", before)
			}
			encoded, err := json.Marshal(g.State())
			if err != nil {
				t.Fatal(err)
			}
			var state GovernorState
			if err := json.Unmarshal(encoded, &state); err != nil {
				t.Fatal(err)
			}
			g = NewGovernor("meta-1", s, &state)
			want := int64(150)
			var done *WriteBudgetAllowance
			switch mode {
			case "refusal":
				a.Wallet.LegacyPending = 0
				done = walletTick(t, s, g, &now, a, b)
			case "success":
				a.Wallet.LegacyPending = 0
				a.Wallet.LegacyIssued = 100
				a.FundedByteCount = 100
				done = walletTick(t, s, g, &now, a, b)
				want = 50
			case "report-expires":
				now = now.Add(s.ProcessForgetAfter + s.Interval)
				done = walletTick(t, s, g, &now, b)
				want = 50
			}
			v := done.Shares["new-holder"]
			if done.WalletByteCount != want || v.FundedByteCount != want || *v.WalletGranted != want || v.WalletEpoch != epoch || len(g.State().WalletActivation.Waiting) != 0 {
				t.Fatalf("migration failed to conserve or resume: want=%d got=%+v share=%+v state=%+v", want, done, v, g.State().WalletActivation)
			}
			t.Logf("outcome=%s inherited=100 new=50 wallet=%d secondA2=%d secondAU=%d", mode, done.WalletByteCount, v.FundedByteCount, v.UncoveredByteCount)
		})
	}
}

func TestGovernorWalletKeepsLegacyFleetAvailable(t *testing.T) {
	s := governorTestSettings()
	now := governorTestStart()
	old, updated := testReport("old"), testReport("updated")
	old.FundedDemandByteCounts = ranks(sidecar.WriteP2RankDrop, 100)
	updated.Wallet = &WriteBudgetWalletReport{Legacy: true}
	g := newTestGovernor(s, 300000, 100)
	for _, rs := range [][]*WriteBudgetReport{{old}, {old, updated}} {
		a := walletTick(t, s, g, &now, rs...)
		o := a.Shares["old"]
		if o.FundedByteCount != 100 || o.WalletGranted != nil || g.State().WalletActivation != nil {
			t.Fatalf("legacy fleet lost its allowance: %+v", o)
		}
	}
}

func TestGovernorWalletWithLegacyPeerAfterActivation(t *testing.T) {
	s := governorTestSettings()
	now := governorTestStart()
	old, updated := testReport("old"), testReport("updated")
	old.FundedDemandByteCounts = ranks(sidecar.WriteP2RankDrop, 100)
	updated.Wallet = &WriteBudgetWalletReport{Epoch: "active"}
	updated.FundedDemandByteCounts = ranks(sidecar.WriteP2RankDrop, 100)
	g := NewGovernor("meta-1", s, &GovernorState{Seq: 1, TimeMs: now.UnixMilli(), BucketByteCount: 300000, WalletByteCount: 200, Calibration: 1, WalletActivation: &GovernorWalletActivation{Epoch: "active"}})
	a := walletTick(t, s, g, &now, old, updated)
	legacy, tracked := a.Shares["old"], a.Shares["updated"]
	if legacy.FundedByteCount != 0 || legacy.UncoveredByteCount != 100 || tracked.FundedByteCount != 100 || *tracked.WalletGranted != 100 {
		t.Fatalf("mixed rolling paths: legacy=%+v tracked=%+v", legacy, tracked)
	}
}

// One of two old reservations cannot report. A later success from the known holder and then the
// missing holder must each settle from the original 100; the new P1 credit remains once.
func TestGovernorWalletSettlesEachOldHolderOnce(t *testing.T) {
	s := governorTestSettings()
	now := governorTestStart()
	known, missing, payer := testReport("known"), testReport("missing"), testReport("payer")
	known.Wallet = &WriteBudgetWalletReport{Legacy: true, LegacyPending: 40}
	missing.Wallet = &WriteBudgetWalletReport{Legacy: true, LegacyPending: 60}
	payer.Wallet = &WriteBudgetWalletReport{Legacy: true}
	known.FundedBacklogByteCounts = ranks(sidecar.WriteP2RankDrop, 40)
	missing.FundedBacklogByteCounts = ranks(sidecar.WriteP2RankDrop, 60)
	payer.FundedBacklogByteCounts = ranks(sidecar.WriteP2RankDrop, 200)
	g := newTestGovernor(s, 300000, 100)
	start := walletTick(t, s, g, &now, known, missing, payer)
	epoch := start.Shares["known"].WalletEpoch
	known.Wallet.Epoch, payer.Wallet.Epoch = epoch, epoch
	known.Wallet.Legacy, payer.Wallet.Legacy = false, false
	payer.CreditByteCount = 50
	now = now.Add(s.ProcessForgetAfter + s.Interval)
	during := walletTick(t, s, g, &now, known, payer)
	if during.FundedByteCount != 0 || during.WalletByteCount != 150 {
		t.Fatal("discarded money before the known holder's decision", during)
	}
	known.Wallet.LegacyPending = 0
	known.Wallet.LegacyIssued = 40
	known.FundedByteCount = 40
	after := walletTick(t, s, g, &now, known, payer)
	if after.WalletByteCount != 50 || g.State().RetiredLegacyWallet != 60 {
		t.Fatalf("known spend and retired balance: wallet=%d retired=%d", after.WalletByteCount, g.State().RetiredLegacyWallet)
	}
	// The missing worker returns with the same acquired generation but its old callback still pending.
	missing.Wallet.Legacy = false
	missing.Wallet.Epoch = epoch
	walletTick(t, s, g, &now, known, missing, payer)
	missing.Wallet.LegacyPending = 0
	missing.Wallet.LegacyIssued = 60
	missing.FundedByteCount = 60
	late := walletTick(t, s, g, &now, known, missing, payer)
	if late.WalletByteCount != 50 || late.FundedIssuedByteCount != 60 || g.State().RetiredLegacyWallet != 0 {
		t.Fatalf("late report charged fresh credit: %+v remaining retired=%d", late, g.State().RetiredLegacyWallet)
	}
	t.Logf("known old issue=40, retired then reported=60, new credit=50, final wallet=%d", late.WalletByteCount)
}
