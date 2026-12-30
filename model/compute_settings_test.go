package model

// The ledger's settings (BAL-M12-01): each default equals the figure §9, §14 and §16.5 give it.

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Each default is the design's figure, field by field.
func TestComputeLedgerSettingsDefaults(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	usd := func(dollars int64) int64 {
		return dollars * 1_000_000_000
	}
	day := 24 * time.Hour
	type figure struct {
		name string
		got  any
		want any
	}
	for _, f := range []figure{
		// §9.6: 1.20 on every model and shape, and the steps
		{name: "MarkupNumerator", got: settings.MarkupNumerator, want: int64(6)},
		{name: "MarkupDenominator", got: settings.MarkupDenominator, want: int64(5)},
		{name: "TokenPriceStepNanoUsd", got: settings.TokenPriceStepNanoUsd, want: int64(1_000_000)},
		{name: "HourPriceStepNanoUsd", got: settings.HourPriceStepNanoUsd, want: int64(1_000_000)},
		{name: "SearchPriceStepNanoUsd", got: settings.SearchPriceStepNanoUsd, want: int64(100_000)},
		// §9.11
		{name: "BalanceCapNanoUsd", got: settings.BalanceCapNanoUsd, want: usd(10_000)},
		{name: "NewAccountDayNanoUsd", got: settings.NewAccountDayNanoUsd, want: usd(100)},
		{name: "NewAccountWindowNanoUsd", got: settings.NewAccountWindowNanoUsd, want: usd(200)},
		{name: "NewAccountWindow", got: settings.NewAccountWindow, want: 7 * day},
		{name: "DailyLoadNanoUsd", got: settings.DailyLoadNanoUsd, want: usd(1_500)},
		{name: "ThreeDSecureAboveNanoUsd", got: settings.ThreeDSecureAboveNanoUsd, want: usd(50)},
		// §9.8
		{name: "ThresholdBelowNanoUsd", got: settings.ThresholdBelowNanoUsd, want: usd(5)},
		{name: "ThresholdPackCredits", got: settings.ThresholdPackCredits, want: int64(20)},
		{name: "ThresholdMonthLimitNanoUsd", got: settings.ThresholdMonthLimitNanoUsd, want: usd(200)},
		{name: "ThresholdDayMaxCount", got: settings.ThresholdDayMaxCount, want: 3},
		{name: "ThresholdFailureMaxCount", got: settings.ThresholdFailureMaxCount, want: 3},
		// a reading: past both stores' subscription ids
		{name: "StoreSubscriptionRefMaxByteCount", got: settings.StoreSubscriptionRefMaxByteCount, want: 1024},
		// §9.11's promotions
		{name: "PromoMaxNanoUsd", got: settings.PromoMaxNanoUsd, want: usd(10)},
		{name: "PromoLapse", got: settings.PromoLapse, want: 30 * day},
		{name: "PromoNetworkInterval", got: settings.PromoNetworkInterval, want: 30 * day},
		{name: "PromoFailureDayMaxCount", got: settings.PromoFailureDayMaxCount, want: 5},
		{name: "PromoCodeMinCharacterCount", got: settings.PromoCodeMinCharacterCount, want: 8},
		{name: "PromoCodeMaxCharacterCount", got: settings.PromoCodeMaxCharacterCount, want: 32},
		{name: "PromoNetworkCodeCharacterCount", got: settings.PromoNetworkCodeCharacterCount, want: 16},
		// §9.12
		{name: "RefundWindow", got: settings.RefundWindow, want: 30 * day},
		{name: "RefundSendDelay", got: settings.RefundSendDelay, want: 5 * time.Minute},
		{name: "ClosureRefundWindow", got: settings.ClosureRefundWindow, want: 90 * day},
		// readings: a month's period and the App Store's 60 days of billing retry; three months of eight subscriptions
		{name: "ClosureStoreWindow", got: settings.ClosureStoreWindow, want: 92 * day},
		{name: "ClosureStoreGrantMaxCount", got: settings.ClosureStoreGrantMaxCount, want: 24},
		// a reading: a tier's change on Stripe, past its two calls
		{name: "TierChangeTimeout", got: settings.TierChangeTimeout, want: 2 * time.Minute},
		{name: "TierChangeLockTime", got: settings.TierChangeLockTime, want: 3 * time.Minute},
		{name: "TierChangeLockPollTime", got: settings.TierChangeLockPollTime, want: 100 * time.Millisecond},
		// §9.4 and §14.6's retention
		{name: "ChargeRetention", got: settings.ChargeRetention, want: 90 * day},
		{name: "SearchChargeRetention", got: settings.SearchChargeRetention, want: 72 * time.Hour},
		{name: "SearchChargePurgeAge", got: settings.SearchChargePurgeAge, want: 71*time.Hour + 55*time.Minute},
		{name: "DayRowRetention", got: settings.DayRowRetention, want: 400 * day},
		{name: "FinancialRecordRetention", got: settings.FinancialRecordRetention, want: 7 * 365 * day},
		{name: "PayerRetention", got: settings.PayerRetention, want: 2 * 365 * day},
		{name: "PayerDayRetention", got: settings.PayerDayRetention, want: 30 * day},
		{name: "DisputeRetention", got: settings.DisputeRetention, want: 400 * day},
		// §9.7 and §14.5
		{name: "SettleInterval", got: settings.SettleInterval, want: 2 * time.Second},
		{name: "SettleBatchRowCount", got: settings.SettleBatchRowCount, want: 500},
		{name: "UnconfirmedHoldMaxAge", got: settings.UnconfirmedHoldMaxAge, want: 60 * time.Second},
		// §9.7's and §14.6's minute, §9.6's hour of host egress, and the device's 96-byte label bound
		{name: "OpMinuteGrain", got: settings.OpMinuteGrain, want: time.Minute},
		{name: "EnclaveHostEgressInterval", got: settings.EnclaveHostEgressInterval, want: time.Hour},
		{name: "CatalogIdMaxByteCount", got: settings.CatalogIdMaxByteCount, want: 96},
		{name: "SettledUnbookedPageAge", got: settings.SettledUnbookedPageAge, want: 60 * time.Second},
		{name: "TeeRecoverAfter", got: settings.TeeRecoverAfter, want: 10 * time.Minute},
		{name: "OpReleaseAfter", got: settings.OpReleaseAfter, want: 24 * time.Hour},
		{name: "RecoverInterval", got: settings.RecoverInterval, want: time.Minute},
		{name: "AutoRenewInterval", got: settings.AutoRenewInterval, want: time.Minute},
		{name: "SuspendInterval", got: settings.SuspendInterval, want: time.Minute},
		{name: "PromoLapseInterval", got: settings.PromoLapseInterval, want: time.Hour},
		{name: "RollupDayOffset", got: settings.RollupDayOffset, want: 2 * time.Hour},
		{name: "DirectExposureNanoUsd", got: settings.DirectExposureNanoUsd, want: usd(5)},
		{name: "DirectMismatchWindow", got: settings.DirectMismatchWindow, want: 30 * day},
		// compute-1's ttl for a mismatch, as disputes (QD-1476)
		{name: "DirectMismatchRetention", got: settings.DirectMismatchRetention, want: 400 * day},
		// a reading: a review's ticket reference, as a provider reference's bound
		{name: "DirectMismatchReviewRefMaxByteCount", got: settings.DirectMismatchReviewRefMaxByteCount, want: 256},
		// §9.9
		{name: "FloorMaxNanoUsd", got: settings.FloorMaxNanoUsd, want: usd(5)},
		{name: "FloorEnclaveTime", got: settings.FloorEnclaveTime, want: time.Hour},
		{name: "GraceMaxAge", got: settings.GraceMaxAge, want: time.Hour},
		{name: "BurnWindow", got: settings.BurnWindow, want: 24 * time.Hour},
		{name: "LowBurnTime", got: settings.LowBurnTime, want: 24 * time.Hour},
		{name: "LowNanoUsd", got: settings.LowNanoUsd, want: usd(1)},
		{name: "IndexerGraceTime", got: settings.IndexerGraceTime, want: 72 * time.Hour},
		// §9.11's searches and enclaves
		{name: "SearchCapNew", got: settings.SearchCapNew, want: int64(200)},
		{name: "SearchCapEstablished", got: settings.SearchCapEstablished, want: int64(2_000)},
		{name: "SearchCapAge", got: settings.SearchCapAge, want: 7 * day},
		{name: "EnclaveNewAccountCpuCount", got: settings.EnclaveNewAccountCpuCount, want: 1},
		{name: "EnclaveNewAccountWait", got: settings.EnclaveNewAccountWait, want: 24 * time.Hour},
		{name: "EnclaveGpuPurchasesNanoUsd", got: settings.EnclaveGpuPurchasesNanoUsd, want: usd(50)},
		{name: "EnclaveInterval", got: settings.EnclaveInterval, want: 10 * time.Minute},
		// D-BAL-11
		{name: "DisputeNetworkDayMaxCount", got: settings.DisputeNetworkDayMaxCount, want: 10},
		{name: "DisputePageNetworkCount", got: settings.DisputePageNetworkCount, want: 3},
		{name: "DisputePageBasisPoints", got: settings.DisputePageBasisPoints, want: int64(50)},
		// §16.5's broker defaults
		{name: "DefaultAgentDayNanoUsd", got: settings.DefaultAgentDayNanoUsd, want: usd(5)},
		{name: "DefaultAgentMonthNanoUsd", got: settings.DefaultAgentMonthNanoUsd, want: usd(50)},
		{name: "DefaultDeviceDayNanoUsd", got: settings.DefaultDeviceDayNanoUsd, want: usd(20)},
		{name: "DefaultDeviceMonthNanoUsd", got: settings.DefaultDeviceMonthNanoUsd, want: usd(200)},
		{name: "DefaultDeviceCeilingDayNanoUsd", got: settings.DefaultDeviceCeilingDayNanoUsd, want: usd(50)},
		// §9.7's lost cache answers held with a one-second retry
		{name: "ProjectionRebuildRetry", got: settings.ProjectionRebuildRetry, want: time.Second},
		// §9.13 and §14.3
		{name: "SpendDayCount", got: settings.SpendDayCount, want: 7},
		{name: "SpendRequestMaxDayCount", got: settings.SpendRequestMaxDayCount(), want: 30},
		{name: "ChargesPageRowCount", got: settings.ChargesPageRowCount, want: 100},
		{name: "LotsPageRowCount", got: settings.LotsPageRowCount, want: 20},
	} {
		if f.got != f.want {
			t.Errorf("%s defaults to %v, want %v", f.name, f.got, f.want)
		}
	}
	for name, credits := range map[string][]int64{
		"StripePackCredits": {10, 25, 50, 100, 250, 500},
	} {
		got := map[string][]int64{
			"StripePackCredits": settings.StripePackCredits,
		}[name]
		if !slices.Equal(got, credits) {
			t.Errorf("%s defaults to %v, want %v", name, got, credits)
		}
	}
	if !slices.Equal(settings.ThresholdRetryIntervals, []time.Duration{time.Hour, 6 * time.Hour}) {
		t.Errorf("the threshold's retries default to %v", settings.ThresholdRetryIntervals)
	}
	// an account isn't low after the first cent of the smallest purchase, and pay as you go adds its block while the
	// account is still active (§9.8, §9.9, owner decision 1715)
	if settings.CreditMinNanoUsd <= settings.LowNanoUsd || settings.PaygoThresholdNanoUsd <= settings.LowNanoUsd {
		t.Errorf("low under %d, with %d the smallest purchase and pay as you go under %d", settings.LowNanoUsd,
			settings.CreditMinNanoUsd, settings.PaygoThresholdNanoUsd)
	}
	// no pack of 5, on which Stripe's fees take 9% (§9.5)
	if slices.Contains(settings.StripePackCredits, 5) {
		t.Error("a pack of 5 credits")
	}
	// each defaults constructor returns its own instance, so a caller's change reaches no other
	settings.StripePackCredits[0] = 1
	if DefaultComputeLedgerSettings().StripePackCredits[0] != 10 {
		t.Error("the defaults share a slice between instances")
	}
}

func TestComputeSpendRequestLimitPreservesLegacySettings(t *testing.T) {
	for _, scenario := range []struct {
		settings ComputeLedgerSettings
		want     int
	}{
		{settings: ComputeLedgerSettings{SpendDayCount: 7}, want: 30},
		{settings: ComputeLedgerSettings{SpendDayCount: 45}, want: 45},
		{settings: ComputeLedgerSettings{SpendDayCount: 45, SpendMaxDayCount: 21}, want: 21},
	} {
		if got := scenario.settings.SpendRequestMaxDayCount(); got != scenario.want {
			t.Errorf("legacy %d, explicit limit %d: accepted up to %d days, want %d",
				scenario.settings.SpendDayCount, scenario.settings.SpendMaxDayCount, got, scenario.want)
		}
	}
}

func TestComputeSpendMemberByteBudgetSettingUsesExistingReaderLimit(t *testing.T) {
	const readerLimit int64 = 16 * 1024 * 1024
	if got := protocol.DefaultComputeSpendSettings().MemberAnswerMaxByteCount; got != readerLimit {
		t.Fatalf("the shared member response limit is %d bytes, want %d", got, readerLimit)
	}
	if got := DefaultComputeLedgerSettings().SpendMemberAnswerByteLimit(); got != readerLimit {
		t.Fatalf("the default member response limit is %d bytes, want %d", got, readerLimit)
	}
	for _, fixture := range []struct {
		configured int64
		want       int64
	}{
		{0, readerLimit},
		{-1, readerLimit},
		{readerLimit - 1, readerLimit - 1},
		{readerLimit, readerLimit},
		{readerLimit + 1, readerLimit},
	} {
		settings := &ComputeLedgerSettings{SpendMemberAnswerMaxByteCount: fixture.configured}
		if got := settings.SpendMemberAnswerByteLimit(); got != fixture.want {
			t.Errorf("configured %d bytes gives %d, want %d", fixture.configured, got, fixture.want)
		}
	}
}

// The windows the ledger's calls lean on nest: an admission's row is written well inside the age past which its
// unconfirmed hold is dropped, and a settlement's late script stops before the memo that guards a booked
// operation expires.
func TestComputeLedgerSettingsWindowsNest(t *testing.T) {
	settings := DefaultComputeLedgerSettings()
	if settings.UnconfirmedHoldMaxAge <= settings.OpRowWriteMaxTime {
		t.Errorf("a row may take %v, past the unconfirmed hold's %v", settings.OpRowWriteMaxTime, settings.UnconfirmedHoldMaxAge)
	}
	if settings.ProjectionMemoTtl <= settings.SettleScriptWindow {
		t.Errorf("a settle script may run %v late, past the memo's %v", settings.SettleScriptWindow, settings.ProjectionMemoTtl)
	}
	if settings.EnclaveHostEgressInterval%settings.EnclaveInterval != 0 || settings.EnclaveInterval%settings.OpMinuteGrain != 0 {
		t.Error("the egress hour, the enclave interval and the minute do not nest")
	}
}
