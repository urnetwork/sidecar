// §9.11's limits (DESIGN-COMPUTE §9.5, §9.11, R-BAL-8, D-BAL-10; BAL-M12-07): what a purchase may load and what a new
// network may use, each counted in UTC days.
//
//	balance cap     a network's balance at most $10,000: a purchase that would pass it is refused before payment
//	new account     $100 a UTC day and $200 in the first 7 days, for each network and each payer, a network's 7 days
//	                from its first purchase and a payer's from its first purchase anywhere
//	daily load      at most $1,500 a UTC day for each network and each payer, across markets (Q-BAL-15)
//	the search cap  200 searches a day until 7 days after the oldest unreversed paid lot, then 2,000, or the override
//	                URnetwork's review sets (`sidecarctl compute search-cap`, BAL-M13-02)
//	enclaves        one CPU enclave until 24 hours after the first successful payment; GPU shapes after $50 of
//	                lifetime purchases
//
// A purchase is checked before payment for its network and, once its card is known, its payer (ComputePurchaseCheck);
// a store purchase, whose payer is known only after the store took the money, is credited and, past a limit, flagged
// for review (ComputeCreditLot). A promotion counts as a load toward the daily load and the cap, and toward no payer
// and no new-account limit, which bound cards. A purchase in a market with no chargeback, a crypto invoice or an
// agent's x402 top-up (§48.8, D-TIER-14), names no payer and is held to the daily load and the cap alone: the
// new-account limits, which bound stolen cards, don't bind it, while it counts to its network's sums as a Play purchase
// does. Each limit's figure is the ledger's settings'.
//
// A refused purchase is told what the limits let through now, the largest amount of §48.7's steps, or when a day's or a
// new account's limit lets one through again ("Paying is always easy", 2026-12-22): the device names the limit and fills
// that amount in.

package controller

import (
	"context"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// Which limit a load would pass.
type ComputeLimitReason string

const (
	// The network's balance past its cap.
	ComputeLimitBalanceCap ComputeLimitReason = "balance_cap"
	// The UTC day's loads past the daily load.
	ComputeLimitDailyLoad ComputeLimitReason = "daily_load"
	// The UTC day's purchases past a new network's or payer's day limit.
	ComputeLimitNewAccountDay ComputeLimitReason = "new_account_day"
	// The first 7 days' purchases past a new network's or payer's window limit.
	ComputeLimitNewAccountWindow ComputeLimitReason = "new_account_window"
)

// The refusal code the routes answer for the reason (§14.3, the device's compute_client_api.go): balance_cap for the
// cap, daily_limit for every load limit, a new account's among them.
func (self ComputeLimitReason) Code() string {
	if self == ComputeLimitBalanceCap {
		return "balance_cap"
	}
	return "daily_limit"
}

// One limit a load would pass, the network's or its payer's.
type ComputeLimitBreach struct {
	Reason ComputeLimitReason
	// The payer's limit, not the network's.
	Payer bool
	// What it still lets through, zero for nothing.
	RoomNanoUsd int64
	// When it lets more through again: the next UTC day, or a new account's end; nil for the cap, which charges make
	// room under.
	OpenTime *time.Time
}

// What a load is checked as.
type computeLoad struct {
	networkId operator.Id
	// nil for no payer: a card not yet known, a Play purchase, a promotion
	payerHash []byte
	amount    int64
	// a purchase, which the new-account limits bound; a promotion is not one
	purchase bool
}

// The limits load would pass at now, read in tx: the network's cap, daily load and, for a purchase, its new-account
// limits; then, for a payer, the payer's daily load and new-account limits.
func computeLoadBreachesInTx(env operator.Env, ctx context.Context, tx operator.DbTx, settings *model.ComputeLedgerSettings, load *computeLoad, now time.Time) ([]*ComputeLimitBreach, error) {
	breaches := []*ComputeLimitBreach{}
	check := func(reason ComputeLimitReason, payer bool, limit int64, loaded int64, open *time.Time) {
		if room := limit - loaded; room < load.amount {
			breaches = append(breaches, &ComputeLimitBreach{Reason: reason, Payer: payer, RoomNanoUsd: max(room, 0), OpenTime: open})
		}
	}
	nextDay := model.ComputeUtcDay(now).Add(24 * time.Hour)
	account, err := model.ComputeAccountInTx(env, ctx, tx, load.networkId)
	if err != nil {
		return nil, err
	}
	settled := int64(0)
	if account != nil {
		settled = account.SettledNanoUsd
	}
	check(ComputeLimitBalanceCap, false, settings.BalanceCapNanoUsd, settled, nil)
	loads, err := model.ComputeNetworkLoadsInTx(env, ctx, tx, load.networkId, now, settings.NewAccountWindow)
	if err != nil {
		return nil, err
	}
	check(ComputeLimitDailyLoad, false, settings.DailyLoadNanoUsd, loads.LoadedNanoUsd, &nextDay)
	// a network or payer is new until its first purchase's window ends; one with none is new, this purchase its first
	windowEnd := func(first *time.Time) time.Time {
		if first == nil {
			return model.ComputeUtcDay(now).Add(settings.NewAccountWindow)
		}
		return model.ComputeUtcDay(*first).Add(settings.NewAccountWindow)
	}
	if end := windowEnd(loads.FirstPurchaseTime); load.purchase && now.Before(end) {
		check(ComputeLimitNewAccountDay, false, settings.NewAccountDayNanoUsd, loads.PurchasedNanoUsd, &nextDay)
		check(ComputeLimitNewAccountWindow, false, settings.NewAccountWindowNanoUsd, loads.WindowPurchasedNanoUsd, &end)
	}
	if load.payerHash == nil {
		return breaches, nil
	}
	payer, err := model.ComputePayerInTx(env, ctx, tx, load.payerHash, now, settings.NewAccountWindow)
	if err != nil {
		return nil, err
	}
	check(ComputeLimitDailyLoad, true, settings.DailyLoadNanoUsd, payer.DayNanoUsd, &nextDay)
	if end := windowEnd(payer.FirstPurchaseDay); load.purchase && now.Before(end) {
		check(ComputeLimitNewAccountDay, true, settings.NewAccountDayNanoUsd, payer.DayNanoUsd, &nextDay)
		check(ComputeLimitNewAccountWindow, true, settings.NewAccountWindowNanoUsd, payer.WindowNanoUsd, &end)
	}
	return breaches, nil
}

// One purchase to check before payment.
type ComputePurchaseRequest struct {
	NetworkId operator.Id
	// The payer's keyed hash (ComputePayerHash) once its card is known; nil before it is, and for a Play purchase.
	PayerHash     []byte
	AmountNanoUsd int64
	// The market that takes the payment; zero for Stripe's card. crypto and x402 have no chargeback: no new-account
	// limit binds them, and they name no payer (ComputeMarketWithoutChargeback).
	Market model.ComputeMarket
}

// Whether market's payments come with no chargeback, so the new-account limits, which bound stolen cards, don't bind
// them, and they name no payer (§48.8, §9.11 as entry 23 item 24 amends it): a crypto invoice and an agent's x402
// top-up.
func ComputeMarketWithoutChargeback(market model.ComputeMarket) bool {
	return market == model.ComputeMarketCrypto || market == model.ComputeMarketX402
}

// What a purchase check answered.
type ComputePurchaseAnswer struct {
	// No limit stands in the way: checkout may take the payment.
	Allowed bool
	// Every limit the purchase would pass, the network's first.
	Breaches []*ComputeLimitBreach
	// Why sales are closed to it, where they are (ComputeX402Check): no limit was read then.
	Refusal ComputeCheckoutRefusal
}

// The refusal code the routes answer for a refused purchase: Refusal's where sales are closed, balance_cap where the cap stands in the way, else
// daily_limit; "" for an allowed one.
func (self *ComputePurchaseAnswer) Code() string {
	if self.Allowed {
		return ""
	}
	if self.Refusal != "" {
		return string(self.Refusal)
	}
	for _, breach := range self.Breaches {
		if breach.Reason == ComputeLimitBalanceCap {
			return breach.Reason.Code()
		}
	}
	return ComputeLimitDailyLoad.Code()
}

// The most a purchase refused for its limits could be instead, on §48.7's steps and within what they sell at once; zero
// where the limits let through no step, and for an allowed purchase.
func (self *ComputePurchaseAnswer) MaxSoldNanoUsd(settings *model.ComputeLedgerSettings) int64 {
	if len(self.Breaches) == 0 || settings.CreditStepNanoUsd <= 0 {
		return 0
	}
	room := settings.CreditMaxNanoUsd
	for _, breach := range self.Breaches {
		room = min(room, breach.RoomNanoUsd)
	}
	room -= room % settings.CreditStepNanoUsd
	if room < settings.CreditMinNanoUsd {
		return 0
	}
	return room
}

// When a purchase refused for its limits is let through again, where they let no step through now: the latest opening of
// the limits that are full. nil where a step is sold now, and where the balance cap, which has no time, is full.
func (self *ComputePurchaseAnswer) RetryTime(settings *model.ComputeLedgerSettings) *time.Time {
	var open *time.Time
	for _, breach := range self.Breaches {
		if settings.CreditMinNanoUsd <= breach.RoomNanoUsd {
			continue
		}
		if breach.OpenTime == nil {
			return nil
		}
		if open == nil || open.Before(*breach.OpenTime) {
			open = breach.OpenTime
		}
	}
	return open
}

// Checks request against §9.11's limits before payment (see the file header): the network's always, the payer's
// once its card is known; a purchase with no chargeback, the daily load and the cap alone. Unset secrets refuse every
// purchase: ErrComputeLedgerSecretsUnset, before anything is read.
func ComputePurchaseCheck(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, secrets ComputeLedgerSecrets, request *ComputePurchaseRequest) (*ComputePurchaseAnswer, error) {
	if _, err := computePayerKey(secrets); err != nil {
		return nil, err
	}
	if request.AmountNanoUsd <= 0 {
		return nil, fmt.Errorf("%w: a purchase's amount is positive", ErrComputeLedgerArgs)
	}
	withoutChargeback := ComputeMarketWithoutChargeback(request.Market)
	if withoutChargeback && request.PayerHash != nil {
		return nil, fmt.Errorf("%w: a purchase with no chargeback names no payer", ErrComputeLedgerArgs)
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var breaches []*ComputeLimitBreach
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		breaches, err = computeLoadBreachesInTx(env, ctx, tx, settings, &computeLoad{
			networkId: request.NetworkId, payerHash: request.PayerHash, amount: request.AmountNanoUsd, purchase: !withoutChargeback,
		}, clock.Now())
		return err
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	return &ComputePurchaseAnswer{Allowed: len(breaches) == 0, Breaches: breaches}, nil
}

// The most searches networkId may make a UTC day by URnetwork's limit (§9.11), whatever its policy's day_max says
// beneath it: the override URnetwork's review set, else 200 until 7 days after its oldest unreversed paid lot, then
// 2,000. A network with no paid lot takes the new account's.
func ComputeSearchCap(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id) (int64, error) {
	clock, err := env.Clock()
	if err != nil {
		return 0, err
	}
	db, err := env.Db()
	if err != nil {
		return 0, err
	}
	searchCap := int64(0)
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		account, err := model.ComputeAccountInTx(env, ctx, tx, networkId)
		if err != nil {
			return err
		}
		if account != nil && account.SearchCapOverride != nil {
			searchCap = *account.SearchCapOverride
			return nil
		}
		paid, err := model.ComputePaidLotsInTx(env, ctx, tx, networkId)
		if err != nil {
			return err
		}
		searchCap = settings.SearchCapNew
		if paid.OldestTime != nil && !clock.Now().Before(paid.OldestTime.Add(settings.SearchCapAge)) {
			searchCap = settings.SearchCapEstablished
		}
		return nil
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	return searchCap, err
}

// What enclaves a network may run by §9.11's new-account gates.
type ComputeEnclaveAllowance struct {
	// Its CPU enclaves are bounded by CpuEnclaveMaxCount: until 24 hours after its first successful payment.
	CpuBounded         bool
	CpuEnclaveMaxCount int
	// It may run GPU shapes: after $50 of lifetime purchases.
	GpuShapes bool
}

// networkId's enclave allowance now (§9.11): one CPU enclave until 24 hours after its first unreversed paid lot, none
// of a GPU shape before $50 of unreversed paid lots. A network that never paid stays at one CPU enclave.
func ComputeEnclaveAllowanceOf(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id) (*ComputeEnclaveAllowance, error) {
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var paid *model.ComputePaidLots
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		paid, err = model.ComputePaidLotsInTx(env, ctx, tx, networkId)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	if err != nil {
		return nil, err
	}
	allowance := &ComputeEnclaveAllowance{
		CpuBounded:         paid.OldestTime == nil || clock.Now().Before(paid.OldestTime.Add(settings.EnclaveNewAccountWait)),
		CpuEnclaveMaxCount: settings.EnclaveNewAccountCpuCount,
		GpuShapes:          settings.EnclaveGpuPurchasesNanoUsd <= paid.LifetimeNanoUsd,
	}
	if !allowance.CpuBounded {
		allowance.CpuEnclaveMaxCount = 0
	}
	return allowance, nil
}
