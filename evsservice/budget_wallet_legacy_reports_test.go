package evsservice

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestGovernorWalletBriefOldOnlyReportKeepsPendingFence(t *testing.T) {
	s := governorTestSettings()
	now := governorTestStart()
	a, b, old := testReport("old-offer"), testReport("new-credit"), testReport("legacy-only")
	a.Wallet = &WriteBudgetWalletReport{Legacy: true, LegacyPending: 100}
	b.Wallet = &WriteBudgetWalletReport{Legacy: true}
	for _, r := range []*WriteBudgetReport{a, b, old} {
		r.FundedBacklogByteCounts = ranks(sidecar.WriteP2RankDrop, 200)
	}
	g := newTestGovernor(s, 300000, 100)
	first := walletTick(t, s, g, &now, a, b)
	epoch := first.Shares["old-offer"].WalletEpoch
	a.Wallet.Legacy, b.Wallet.Legacy = false, false
	a.Wallet.Epoch, b.Wallet.Epoch = epoch, epoch
	b.CreditByteCount = 50
	walletTick(t, s, g, &now, a, b)
	now = now.Add(s.ReportTtl + s.Interval)
	brief := walletTick(t, s, g, &now, old)
	// The old-only worker has not spent anything. A still holds its entire pre-upgrade reservation.
	a.Wallet.LegacyPending = 0
	a.Wallet.LegacyIssued = 100
	a.FundedByteCount = 100
	after := walletTick(t, s, g, &now, a, b, old)
	t.Logf("originalWallet=100 addedCredit=50 temporarilyOnlyLegacy=%d lateOldIssue=%d finalWallet=%d", brief.WalletByteCount, after.FundedIssuedByteCount, after.WalletByteCount)
	if after.WalletByteCount != 50 {
		t.Errorf("temporary absence retired healthy credit: %d", after.WalletByteCount)
	}
}
