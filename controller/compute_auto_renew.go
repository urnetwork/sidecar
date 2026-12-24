// Subscription grants and billing history. The threshold mode is retired
// (§48.9). No checkout enables it and no worker charges a saved card. Its
// rows and final payment notifications remain readable while clients migrate
// and for detachment during account closure. The existing scheduled job now
// meters pay-as-you-go blocks. Setup is exclusively on /compute/paygo.
package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// Why a change of auto-renew was refused (§9.8, §14.3), as the device's client reads its code.
type ComputeAutoRenewRefusal string

const (
	// A mode turned on, or threshold's figures changed, names no card the person changing it saved for it: they buy a
	// pack with threshold turned on, or open the monthly plan, which saves their own (§9.5).
	ComputeAutoRenewRefusalCardRequired ComputeAutoRenewRefusal = "card_required"
	// The monthly plan runs on a store, which keeps its own subscription: its person changes it there (§9.5).
	ComputeAutoRenewRefusalStoreSubscription ComputeAutoRenewRefusal = "store_subscription"
	// A change of a running Stripe plan's credits: a plan change on Stripe's subscription, not built in this draft.
	ComputeAutoRenewRefusalNotBuilt ComputeAutoRenewRefusal = "not_built"
	// The tier asked for is on already: a second subscription would grant twice.
	ComputeAutoRenewRefusalMonthlyOn ComputeAutoRenewRefusal = "monthly_on"
)

var (
	// An auto-renew change or record the ledger cannot take: a mode §9.8 does not name, a figure out of its bounds.
	ErrComputeAutoRenewArgs = errors.New("compute auto-renew: arguments refused")
	// The host registered no Stripe for auto-renew: no top-up, plan or cancellation reaches Stripe (fails closed).
	ErrComputeStripeRenewUnavailable = errors.New("compute auto-renew: this host holds no Stripe for auto-renew")
)

// One off-session charge of a saved card (§9.8): a PaymentIntent with confirm=true and off_session=true.
type ComputeOffSessionCharge struct {
	NetworkId     operator.Id
	PayerMemberId operator.Id
	// The payer's Stripe customer for this network and member, and the card they saved on it.
	StripeCustomerId      string
	StripePaymentMethodId string
	// The pack P, in credits, and its price, a credit a dollar.
	PackCredits   int64
	AmountNanoUsd int64
	// The charge's idempotency key at Stripe: of network, UTC day, attempt and pack (computeTopUpKey).
	IdempotencyKey string
}

// What an off-session charge came to.
type ComputeOffSessionOutcome string

const (
	// The money is final: the lot is credited.
	ComputeOffSessionSucceeded ComputeOffSessionOutcome = "succeeded"
	// Not final yet: payment_intent.succeeded credits it, and the job waits a retry's interval.
	ComputeOffSessionProcessing ComputeOffSessionOutcome = "processing"
	// The card's bank asks for its holder: threshold turns off and a link is mailed.
	ComputeOffSessionAuthenticationRequired ComputeOffSessionOutcome = "authentication_required"
	// Declined, or the card is gone: a failure, retried.
	ComputeOffSessionFailed ComputeOffSessionOutcome = "failed"
)

// An off-session charge's answer.
type ComputeOffSessionAnswer struct {
	Outcome         ComputeOffSessionOutcome
	PaymentIntentId string
}

// A compute tier's subscription on Stripe (§48.6): its one price a month, tax added by Stripe Tax.
type ComputeStripeTierRequest struct {
	NetworkId operator.Id
	MemberId  operator.Id
	Tier      sidecar.ComputeTier
	// The tier's product id, compute.<tier>.monthly, and its price a month before tax.
	ProductId    string
	PriceNanoUsd int64
	// The network's tier subscription on Stripe to move to Tier in place, which Stripe prorates; "" for a new one by
	// Checkout in subscription mode, which replaces the network's Pro subscription on Stripe with proration once paid.
	ReplacesSubscriptionId string
}

// What a tier's Stripe change came to, one of four: a Checkout session to open, the subscription holding the tier in
// place, its card declined, which left it as it was, or a tier that another member of the network pays for already, not
// recorded yet, which only they change.
type ComputeStripeTierAnswer struct {
	Session  *ComputeStripeCheckoutSession
	Changed  bool
	Declined bool
	Held     bool
}

// The host's Stripe for auto-renew (server's ComputeServerStripe). Implementations are safe for concurrent use.
type ComputeStripeRenew interface {
	// The fingerprint of a saved card, which the payer's keyed hash is made from; "" for a payment method that is no
	// card.
	CardFingerprint(ctx context.Context, paymentMethodId string) (string, error)
	// Charges a saved card off-session under the charge's idempotency key.
	ChargeOffSession(ctx context.Context, charge *ComputeOffSessionCharge) (*ComputeOffSessionAnswer, error)
	// Makes a tier's Checkout session in subscription mode on the customer of its network and member, or moves the
	// subscription the request replaces to its tier, prorated by what the running period was paid at; one Stripe moved
	// already, whose answer was lost, is changed without a second move. A request that replaces none first takes up the
	// tier Stripe holds for the network though nothing here records it yet, and answers the session still open for it
	// again. The caller makes one change of a network at a time (ComputeTierLock).
	TierCheckout(ctx context.Context, request *ComputeStripeTierRequest) (*ComputeStripeTierAnswer, error)
	// Cancels a subscription, so no invoice follows; one already cancelled is no error.
	CancelSubscription(ctx context.Context, subscriptionId string) error
	// Detaches a saved card from its customer; one already detached is no error.
	DetachCard(ctx context.Context, paymentMethodId string) error
}

// Whether a payer may still buy (§9.10): the host's reading of the network's roles and grants.
type ComputeAutoRenewPayers interface {
	// Whether memberId is still a member of networkId whose role or grant lets them buy.
	MayBuy(env operator.Env, ctx context.Context, networkId operator.Id, memberId operator.Id) (bool, error)
}

var (
	computeAutoRenewLock   sync.Mutex
	computeStripeRenew     ComputeStripeRenew
	computeAutoRenewPayers ComputeAutoRenewPayers
)

// Registers the host's Stripe for auto-renew, once a process. A second registration, or a nil one, panics.
func RegisterComputeStripeRenew(renew ComputeStripeRenew) {
	if renew == nil {
		panic("compute auto-renew: nil Stripe")
	}
	computeAutoRenewLock.Lock()
	defer computeAutoRenewLock.Unlock()
	if computeStripeRenew != nil {
		panic("compute auto-renew: the Stripe is registered once")
	}
	computeStripeRenew = renew
}

// Registers the host's payer check, once a process. A second registration, or a nil one, panics.
func RegisterComputeAutoRenewPayers(payers ComputeAutoRenewPayers) {
	if payers == nil {
		panic("compute auto-renew: nil payers")
	}
	computeAutoRenewLock.Lock()
	defer computeAutoRenewLock.Unlock()
	if computeAutoRenewPayers != nil {
		panic("compute auto-renew: the payers are registered once")
	}
	computeAutoRenewPayers = payers
}

// The registered Stripe for auto-renew, nil until registered.
func ComputeRegisteredStripeRenew() ComputeStripeRenew {
	computeAutoRenewLock.Lock()
	defer computeAutoRenewLock.Unlock()
	return computeStripeRenew
}

// The registered payer check, nil until registered.
func ComputeRegisteredAutoRenewPayers() ComputeAutoRenewPayers {
	computeAutoRenewLock.Lock()
	defer computeAutoRenewLock.Unlock()
	return computeAutoRenewPayers
}

func init() {
	RegisterComputeAutoRenewCards(computeAutoRenewCardTaker{})
	RegisterComputeTierCheckout(computeTierCheckoutTaker{})
}

// The tier whose compute credits a monthly row records (see the file header), as settings sell it, false for credits
// no tier sold has.
func computeTierProductOfCredits(settings *model.ComputeLedgerSettings, credits int64) (*sidecar.ComputeStoreProduct, bool) {
	for _, product := range sidecar.ComputeStoreProducts(ComputeTierProductSettings(settings)) {
		if product.ComputeCredits == credits {
			return product, true
		}
	}
	return nil, false
}

// Threshold's T, P and L in force for a row, each the row's or the settings' default.
type computeThresholdFigures struct {
	belowNanoUsd      int64
	packCredits       int64
	monthLimitNanoUsd int64
}

// The most a top-up's pack may be, in credits: the largest Stripe pack. A reading: §9.8 bounds P by L alone.
func computeThresholdPackMax(settings *model.ComputeLedgerSettings) int64 {
	if len(settings.StripePackCredits) == 0 {
		return 0
	}
	return slices.Max(settings.StripePackCredits)
}

// Threshold's figures from the given ones, zero taking fallback's: within their bounds (T and L at most the balance
// cap, P a positive count of credits up to the largest pack, L at least one P), or ErrComputeAutoRenewArgs.
func computeThresholdFiguresOf(settings *model.ComputeLedgerSettings, fallback *computeThresholdFigures, below int64, pack int64, limit int64) (*computeThresholdFigures, error) {
	figures := *fallback
	if below != 0 {
		figures.belowNanoUsd = below
	}
	if pack != 0 {
		figures.packCredits = pack
	}
	if limit != 0 {
		figures.monthLimitNanoUsd = limit
	}
	if figures.belowNanoUsd < 0 || settings.BalanceCapNanoUsd < figures.belowNanoUsd ||
		figures.packCredits <= 0 || computeThresholdPackMax(settings) < figures.packCredits ||
		figures.monthLimitNanoUsd < figures.packCredits*model.ComputeCreditNanoUsd || settings.BalanceCapNanoUsd < figures.monthLimitNanoUsd {
		return nil, fmt.Errorf("%w: threshold's T, P and L are out of their bounds", ErrComputeAutoRenewArgs)
	}
	return &figures, nil
}

// The settings' default figures.
func computeThresholdDefaults(settings *model.ComputeLedgerSettings) *computeThresholdFigures {
	return &computeThresholdFigures{
		belowNanoUsd:      settings.ThresholdBelowNanoUsd,
		packCredits:       settings.ThresholdPackCredits,
		monthLimitNanoUsd: settings.ThresholdMonthLimitNanoUsd,
	}
}

// The figures a threshold row holds, the defaults where it holds none.
func computeThresholdFiguresOfRow(settings *model.ComputeLedgerSettings, row *model.ComputeAutoRenew) *computeThresholdFigures {
	figures := computeThresholdDefaults(settings)
	if row == nil {
		return figures
	}
	if row.BelowNanoUsd != nil {
		figures.belowNanoUsd = *row.BelowNanoUsd
	}
	if row.PackCredits != nil {
		figures.packCredits = *row.PackCredits
	}
	if row.MonthLimitNanoUsd != nil {
		figures.monthLimitNanoUsd = *row.MonthLimitNanoUsd
	}
	return figures
}

// Writes figures into row.
func (self *computeThresholdFigures) into(row *model.ComputeAutoRenew) {
	below, pack, limit := self.belowNanoUsd, self.packCredits, self.monthLimitNanoUsd
	row.BelowNanoUsd, row.PackCredits, row.MonthLimitNanoUsd = &below, &pack, &limit
}

// A threshold row's counts as they stand at now: the day's top-ups and failures and the month's sum, each zero once its
// UTC day or month has passed.
type computeThresholdCounts struct {
	topUpsToday   int32
	failuresToday int32
	monthNanoUsd  int64
}

func computeThresholdCountsOf(row *model.ComputeAutoRenew, now time.Time) *computeThresholdCounts {
	counts := &computeThresholdCounts{}
	if row == nil {
		return counts
	}
	if row.TopUpDay != nil && row.TopUpDay.Equal(model.ComputeUtcDay(now)) {
		counts.topUpsToday = row.TopUpDayCount
		counts.failuresToday = row.FailureDayCount
	}
	if row.TopUpMonth != nil && row.TopUpMonth.Equal(model.ComputeUtcMonth(now)) {
		counts.monthNanoUsd = row.TopUpMonthNanoUsd
	}
	return counts
}

// Writes counts into row as of now's UTC day and month.
func (self *computeThresholdCounts) into(row *model.ComputeAutoRenew, now time.Time) {
	day := model.ComputeUtcDay(now)
	month := model.ComputeUtcMonth(now)
	row.TopUpDay, row.TopUpMonth = &day, &month
	row.TopUpDayCount, row.FailureDayCount, row.TopUpMonthNanoUsd = self.topUpsToday, self.failuresToday, self.monthNanoUsd
}

// One top-up's idempotency key at Stripe: of its network, UTC day, attempt that day and pack, so a run retried after a
// crash sends the same request and Stripe charges it once.
func computeTopUpKey(networkId operator.Id, now time.Time, attempt int32, packCredits int64) string {
	return fmt.Sprintf("compute_top_up_%s_%s_%d_%d", networkId, model.ComputeUtcDay(now).Format("20060102"), attempt, packCredits)
}

// §9.8's threshold as it stands.
type ComputeThresholdState struct {
	On bool
	// T, P and L in force: the row's, or the defaults.
	BelowNanoUsd      int64
	PackCredits       int64
	MonthLimitNanoUsd int64
	// Why it turned off, where it did; nil for none, and for a person's turning it off.
	OffReason *model.ComputeAutoRenewOffReason
	// The member whose card it charges, nil while none is saved.
	PayerMemberId *operator.Id
	// Today's top-ups and failures, and the month's top-ups' sum.
	TopUpsToday   int64
	FailuresToday int64
	MonthNanoUsd  int64
	// When a failed top-up retries; nil for none.
	NextRetryTime *time.Time
}

// The network's compute tier as auto-renew's monthly row holds it (§48.5).
type ComputeMonthlyState struct {
	// Whether its market bills it again: off from the moment it is set to end at its period's end, a store's or Stripe's.
	On bool
	// The tier's compute credits, and the tier they name; zero for none.
	Credits int64
	Tier    sidecar.ComputeTier
	// stripe, or a store's; zero while there is none.
	Market model.ComputeMarket
	// The member who pays for it; nil for a store's.
	PayerMemberId *operator.Id
}

// Both modes as they stand.
type ComputeAutoRenewState struct {
	Threshold *ComputeThresholdState
	Monthly   *ComputeMonthlyState
}

// Whether tier says monthly's Stripe subscription ends at its period's end. Its row stays enabled until Stripe deletes
// the subscription, so that a closure or another plan still finds it to cancel; a store's row is turned off by the
// store's own report.
func computeMonthlyEnds(monthly *model.ComputeAutoRenew, tier *model.ComputeTier) bool {
	return monthly != nil && tier != nil && monthly.Market == model.ComputeMarketStripe && tier.Market == model.ComputeMarketStripe &&
		monthly.StripeSubscriptionId != nil && *monthly.StripeSubscriptionId == tier.MarketRef && tier.State == model.ComputeTierStateEnding
}

// The state threshold's and monthly's rows give at now, tier the network's compute tier, nil for none.
func computeAutoRenewStateOf(settings *model.ComputeLedgerSettings, threshold *model.ComputeAutoRenew, monthly *model.ComputeAutoRenew, tier *model.ComputeTier, now time.Time) *ComputeAutoRenewState {
	figures := computeThresholdFiguresOfRow(settings, threshold)
	counts := computeThresholdCountsOf(threshold, now)
	state := &ComputeAutoRenewState{
		Threshold: &ComputeThresholdState{
			BelowNanoUsd:      figures.belowNanoUsd,
			PackCredits:       figures.packCredits,
			MonthLimitNanoUsd: figures.monthLimitNanoUsd,
			TopUpsToday:       int64(counts.topUpsToday),
			FailuresToday:     int64(counts.failuresToday),
			MonthNanoUsd:      counts.monthNanoUsd,
		},
		Monthly: &ComputeMonthlyState{},
	}
	if threshold != nil {
		state.Threshold.On = false
		state.Threshold.OffReason = threshold.OffReason
		if threshold.StripePaymentMethodId != nil {
			state.Threshold.PayerMemberId = threshold.PayerMemberId
		}
		state.Threshold.NextRetryTime = threshold.NextRetryTime
	}
	if monthly != nil {
		state.Monthly.On = monthly.Enabled && !computeMonthlyEnds(monthly, tier)
		state.Monthly.Market = monthly.Market
		state.Monthly.PayerMemberId = monthly.PayerMemberId
		if monthly.MonthlyCredits != nil {
			state.Monthly.Credits = *monthly.MonthlyCredits
			if product, ok := computeTierProductOfCredits(settings, *monthly.MonthlyCredits); ok {
				state.Monthly.Tier = product.Tier
			}
		}
	}
	return state
}

// networkId's two modes as they stand (§9.8): what GET api/compute/auto-renew and the balance route answer.
func ComputeAutoRenew(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id) (*ComputeAutoRenewState, error) {
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var state *ComputeAutoRenewState
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		threshold, monthly, err := model.ComputeAutoRenewsInTx(env, ctx, tx, networkId)
		if err != nil {
			return err
		}
		tier, err := model.ComputeTierGetInTx(env, ctx, tx, networkId, false)
		if err != nil {
			return err
		}
		state = computeAutoRenewStateOf(settings, threshold, monthly, tier, clock.Now())
		return nil
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	return state, err
}

// One change of one mode (POST api/compute/auto-renew), as the route reads it from the device's ComputeAutoRenewChange
// and its verified caller.
type ComputeAutoRenewChange struct {
	NetworkId operator.Id
	// The person making the change: a mode turned on, or threshold's figures changed, must name a card they saved.
	// nil for a caller the mount names no member for, who turns modes off and nothing else.
	MemberId *operator.Id
	Mode     model.ComputeAutoRenewMode
	On       bool
	// Threshold's T, P and L; zero keeps the value in force.
	BelowNanoUsd      int64
	PackCredits       int64
	MonthLimitNanoUsd int64
	// Monthly's tier, by its compute credits; zero keeps the tier's.
	Credits int64
}

// A change's answer: both modes as they now stand, or the refusal.
type ComputeAutoRenewChangeAnswer struct {
	Refusal ComputeAutoRenewRefusal
	State   *ComputeAutoRenewState
}

// Makes change (see the file header). A refusal is an answer, never an error.
func ComputeSetAutoRenew(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, change *ComputeAutoRenewChange) (*ComputeAutoRenewChangeAnswer, error) {
	var zero operator.Id
	if change == nil || change.NetworkId == zero || change.Mode != model.ComputeAutoRenewModeMonthly || change.BelowNanoUsd < 0 || change.PackCredits < 0 ||
		change.MonthLimitNanoUsd < 0 || change.Credits < 0 {
		return nil, fmt.Errorf("%w: a change names its network and a mode §9.8 names, with no negative figure", ErrComputeAutoRenewArgs)
	}
	thresholdSet := change.BelowNanoUsd != 0 || change.PackCredits != 0 || change.MonthLimitNanoUsd != 0
	if thresholdSet {
		return nil, fmt.Errorf("%w: one mode's figures on the other", ErrComputeAutoRenewArgs)
	}
	if _, ok := computeTierProductOfCredits(settings, change.Credits); change.Mode == model.ComputeAutoRenewModeMonthly && change.Credits != 0 && !ok {
		return nil, fmt.Errorf("%w: a monthly plan is a compute tier", ErrComputeAutoRenewArgs)
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	now := clock.Now()
	return computeSetMonthly(env, ctx, settings, db, change, now)
}

// The monthly mode's change: turning a Stripe plan off cancels its subscription first, so no invoice follows; turning
// it on, or another M, opens through Checkout (card_required) or is a plan change not built; a store's plan is the
// store's.
func computeSetMonthly(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, db operator.Db, change *ComputeAutoRenewChange, now time.Time) (*ComputeAutoRenewChangeAnswer, error) {
	var row *model.ComputeAutoRenew
	err := db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		row, err = model.ComputeAutoRenewGetInTx(env, ctx, tx, change.NetworkId, model.ComputeAutoRenewModeMonthly, false)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	if err != nil {
		return nil, err
	}
	running := row != nil && row.Enabled
	if running && row.Market != model.ComputeMarketStripe {
		return &ComputeAutoRenewChangeAnswer{Refusal: ComputeAutoRenewRefusalStoreSubscription}, nil
	}
	switch {
	case change.On && !running:
		return &ComputeAutoRenewChangeAnswer{Refusal: ComputeAutoRenewRefusalCardRequired}, nil
	case change.On && change.Credits != 0 && (row.MonthlyCredits == nil || *row.MonthlyCredits != change.Credits):
		return &ComputeAutoRenewChangeAnswer{Refusal: ComputeAutoRenewRefusalNotBuilt}, nil
	case !change.On && running:
		if row.StripeSubscriptionId != nil {
			stripe := ComputeRegisteredStripeRenew()
			if stripe == nil {
				return nil, ErrComputeStripeRenewUnavailable
			}
			if err := stripe.CancelSubscription(ctx, *row.StripeSubscriptionId); err != nil {
				return nil, err
			}
		}
		err := db.Tx(ctx, func(tx operator.DbTx) error {
			locked, err := model.ComputeAutoRenewGetInTx(env, ctx, tx, change.NetworkId, model.ComputeAutoRenewModeMonthly, true)
			if err != nil || locked == nil || !locked.Enabled {
				return err
			}
			locked.Enabled = false
			if err := model.ComputeAutoRenewPutInTx(env, ctx, tx, locked, now); err != nil {
				return err
			}
			if locked.StripeSubscriptionId == nil {
				return nil
			}
			// cancelled at once: its tier ends with it, the period's grant and Pro kept (§9.12)
			return computeTierChangeInTx(env, ctx, tx, settings, &ComputeTierChange{
				NetworkId: change.NetworkId, Market: model.ComputeMarketStripe, MarketRef: *locked.StripeSubscriptionId,
				State: model.ComputeTierStateEnded,
			}, now)
		}, operator.DbIsolationReadCommitted)
		if err != nil {
			return nil, err
		}
	}
	state, err := ComputeAutoRenew(env, ctx, settings, change.NetworkId)
	if err != nil {
		return nil, err
	}
	return &ComputeAutoRenewChangeAnswer{State: state}, nil
}

// Auto-renew's taker of the card a pack's checkout saved with threshold turned on (BAL-M12-08's seam).
type computeAutoRenewCardTaker struct{}

// Retain a card from an old checkout only for subsequent detachment. A
// late webhook cannot turn the retired mode back on.
func (self computeAutoRenewCardTaker) CardSaved(env operator.Env, ctx context.Context, saved *ComputeCardSaved) error {
	var zero operator.Id
	if saved.Mode != model.ComputeAutoRenewModeThreshold || saved.NetworkId == zero || saved.PayerMemberId == zero ||
		saved.StripeCustomerId == "" || saved.StripePaymentMethodId == "" {
		return fmt.Errorf("%w: a saved card names its network, payer, customer and card, for threshold", ErrComputeAutoRenewArgs)
	}
	settings := model.DefaultComputeLedgerSettings()
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	db, err := env.Db()
	if err != nil {
		return err
	}
	now := clock.Now()
	replaced := ""
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		replaced = ""
		row, err := model.ComputeAutoRenewGetInTx(env, ctx, tx, saved.NetworkId, model.ComputeAutoRenewModeThreshold, true)
		if err != nil {
			return err
		}
		if row != nil && row.PayerMemberId != nil && *row.PayerMemberId == saved.PayerMemberId &&
			row.StripePaymentMethodId != nil && *row.StripePaymentMethodId == saved.StripePaymentMethodId {
			return nil
		}
		if row == nil {
			row = &model.ComputeAutoRenew{NetworkId: saved.NetworkId, Mode: model.ComputeAutoRenewModeThreshold}
		} else if row.StripePaymentMethodId != nil && *row.StripePaymentMethodId != saved.StripePaymentMethodId {
			replaced = *row.StripePaymentMethodId
		}
		figures, err := computeThresholdFiguresOf(settings, computeThresholdDefaults(settings), saved.BelowNanoUsd, saved.PackCredits, saved.MonthLimitNanoUsd)
		if err != nil {
			// figures the checkout let through and the bounds do not: the defaults, rather than no top-up at all
			figures = computeThresholdDefaults(settings)
		}
		figures.into(row)
		payer, customer, card := saved.PayerMemberId, saved.StripeCustomerId, saved.StripePaymentMethodId
		row.Enabled = false
		row.Market = model.ComputeMarketStripe
		row.PayerMemberId, row.StripeCustomerId, row.StripePaymentMethodId = &payer, &customer, &card
		row.OffReason = nil
		row.FailureRunCount = 0
		row.NextRetryTime = nil
		return model.ComputeAutoRenewPutInTx(env, ctx, tx, row, now)
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return err
	}
	if replaced != "" {
		// the card no longer charged; a detach that fails leaves it on its holder's own customer, charged by nothing
		if stripe := ComputeRegisteredStripeRenew(); stripe != nil {
			stripe.DetachCard(ctx, replaced)
		}
	}
	return nil
}

// Auto-renew's compute tiers through Checkout in subscription mode (BAL-M12-08's seam, §48.6).
type computeTierCheckoutTaker struct{}

// The most request's tier can charge today, which §9.11's limits take for the purchase: the tier's price for a new
// subscription; for one Stripe moves in place, what the price adds to the tier it renews as, since a move up pays the
// rest of its month's difference and a move down pays nothing before the renewal (§48.6). period is the network's tier
// as its last paid invoice left it, nil for none: a move back up to what this month was paid at charges nothing, and one
// past it the difference from there. Zero is no purchase.
func computeTierPurchaseNanoUsd(settings *model.ComputeLedgerSettings, product *sidecar.ComputeStoreProduct, replaces string, row *model.ComputeAutoRenew, period *model.ComputeTier, now time.Time) int64 {
	if replaces == "" || row == nil || row.MonthlyCredits == nil {
		return product.PriceNanoUsd
	}
	current, ok := computeTierProductOfCredits(settings, *row.MonthlyCredits)
	if !ok {
		return product.PriceNanoUsd
	}
	paid := current.PriceNanoUsd
	if period != nil && period.Market == model.ComputeMarketStripe && period.MarketRef == replaces && period.State != model.ComputeTierStateEnded && now.Before(period.PeriodEnd) {
		if tier, ok := sidecar.ParseComputeTier(period.Tier.String()); ok {
			if held, ok := computeTierProduct(settings, tier); ok {
				paid = max(paid, held.PriceNanoUsd)
			}
		}
	}
	return max(0, product.PriceNanoUsd-paid)
}

// Opens request's tier (see ComputeTierCheckout), in this order: no Stripe on the host, or no payer key, refused
// before anything is read; sales closed; the network's other changes of tier waited out, so each reads what the one
// before it left; the network's tier as it stands: one renewing in a store is changed there (store_tier), the same tier
// on Stripe is on already (monthly_on); the network's limits and the cap for what the tier can charge today; then
// another tier on Stripe moves to this one in place, prorated, or stays where its card is declined (card_declined), or
// where another member pays for it (monthly_on); else a session.
func (self computeTierCheckoutTaker) TierCheckout(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeCheckoutRequest) (*ComputeCheckoutAnswer, error) {
	product, ok := computeTierProduct(settings, request.Tier)
	if !ok {
		return nil, fmt.Errorf("%w: a compute tier is mini, pro or ultra", ErrComputeCheckoutArgs)
	}
	stripe := ComputeRegisteredStripeRenew()
	if stripe == nil {
		return nil, ErrComputeStripeUnavailable
	}
	if _, err := computePayerKey(ComputeRegisteredLedgerSecrets()); err != nil {
		return nil, err
	}
	if !ComputeSalesOpen(env, ctx, request.NetworkId) {
		return &ComputeCheckoutAnswer{Refusal: ComputeCheckoutRefusalSalesClosed}, nil
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	redis, err := env.Redis()
	if err != nil {
		return nil, err
	}
	unlock, err := model.ComputeTierLock(ctx, clock, redis, request.NetworkId, settings.TierChangeLockTime, settings.TierChangeLockPollTime)
	if err != nil {
		return nil, err
	}
	defer unlock()
	var row *model.ComputeAutoRenew
	var period *model.ComputeTier
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		row, err = model.ComputeAutoRenewGetInTx(env, ctx, tx, request.NetworkId, model.ComputeAutoRenewModeMonthly, false)
		if err != nil {
			return err
		}
		period, err = model.ComputeTierGetInTx(env, ctx, tx, request.NetworkId, false)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	if err != nil {
		return nil, err
	}
	replaces := ""
	if row != nil && row.Enabled {
		if row.Market.Store() {
			return &ComputeCheckoutAnswer{Refusal: ComputeCheckoutRefusalStoreTier}, nil
		}
		if row.MonthlyCredits != nil && *row.MonthlyCredits == product.ComputeCredits {
			return &ComputeCheckoutAnswer{Refusal: ComputeCheckoutRefusal(ComputeAutoRenewRefusalMonthlyOn)}, nil
		}
		if row.StripeSubscriptionId != nil {
			replaces = *row.StripeSubscriptionId
		}
	}
	if amount := computeTierPurchaseNanoUsd(settings, product, replaces, row, period, clock.Now()); 0 < amount {
		limits, err := ComputePurchaseCheck(env, ctx, settings, ComputeRegisteredLedgerSecrets(), &ComputePurchaseRequest{NetworkId: request.NetworkId, AmountNanoUsd: amount})
		if err != nil {
			return nil, err
		}
		if !limits.Allowed {
			return &ComputeCheckoutAnswer{Refusal: ComputeCheckoutRefusal(limits.Code())}, nil
		}
	}
	// what Stripe changes is recorded whatever becomes of the request: a phone that hangs up ends neither the change nor
	// its record. One the process loses is recorded by the subscription's own event (ComputeMonthlyStateChanged)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), settings.TierChangeTimeout)
	defer cancel()
	answer, err := stripe.TierCheckout(ctx, &ComputeStripeTierRequest{
		NetworkId: request.NetworkId, MemberId: request.MemberId, Tier: product.Tier, ProductId: product.ProductId,
		PriceNanoUsd: product.PriceNanoUsd, ReplacesSubscriptionId: replaces,
	})
	if err != nil {
		return nil, err
	}
	if answer != nil && answer.Declined && answer.Session == nil && !answer.Changed {
		return &ComputeCheckoutAnswer{Refusal: ComputeCheckoutRefusalCardDeclined}, nil
	}
	if answer != nil && answer.Held && answer.Session == nil && !answer.Changed && !answer.Declined {
		return &ComputeCheckoutAnswer{Refusal: ComputeCheckoutRefusal(ComputeAutoRenewRefusalMonthlyOn)}, nil
	}
	if answer == nil || answer.Declined || answer.Held || (answer.Session == nil) == !answer.Changed {
		return nil, errors.New("compute auto-renew: a tier's Stripe change answered neither a session nor a change")
	}
	if answer.Changed {
		// moved in place: the plan that renews next is the new tier, which a second change to it finds on already;
		// compute_tier moves with the upgrade's paid invoice, or at the downgrade's renewal
		err = db.Tx(ctx, func(tx operator.DbTx) error {
			locked, err := model.ComputeAutoRenewGetInTx(env, ctx, tx, request.NetworkId, model.ComputeAutoRenewModeMonthly, true)
			if err != nil || locked == nil || locked.StripeSubscriptionId == nil || *locked.StripeSubscriptionId != replaces {
				return err
			}
			credits := product.ComputeCredits
			locked.MonthlyCredits = &credits
			return model.ComputeAutoRenewPutInTx(env, ctx, tx, locked, clock.Now())
		}, operator.DbIsolationReadCommitted)
		if err != nil {
			return nil, err
		}
	}
	return &ComputeCheckoutAnswer{Session: answer.Session, Changed: answer.Changed}, nil
}

// One top-up whose money is final.
type ComputeTopUpCreditRequest struct {
	NetworkId       operator.Id
	PaymentIntentId string
	AmountNanoUsd   int64
	// The card's payer hash, nil where it could not be made.
	PayerHash []byte
}

// Credits a top-up's lot once by its PaymentIntent and, in the same transaction, counts it among threshold's day and
// month (see the file header); then the projection, and the account's state at once (§9.9). A replay credits and
// counts nothing. A deleted network's closed account credits nothing: ErrComputeAccountClosed, for the caller to
// refund.
func ComputeTopUpCredit(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeTopUpCreditRequest) (*ComputeCreditAnswer, error) {
	credit := &ComputeCreditRequest{
		NetworkId: request.NetworkId, Kind: model.ComputeLotKindPurchase, Market: model.ComputeMarketStripe,
		MarketRef: request.PaymentIntentId, AmountNanoUsd: request.AmountNanoUsd, PayerHash: request.PayerHash,
	}
	if err := computeCreditCheck(credit); err != nil {
		return nil, err
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	now := clock.Now()
	var answer *ComputeCreditAnswer
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		if err := model.ComputeFenceInTx(env, ctx, tx, request.NetworkId); err != nil {
			return err
		}
		var err error
		answer, err = computeCreditLotInTx(env, ctx, tx, settings, credit, now)
		if err != nil || !answer.Credited {
			return err
		}
		row, err := model.ComputeAutoRenewGetInTx(env, ctx, tx, request.NetworkId, model.ComputeAutoRenewModeThreshold, true)
		if err != nil || row == nil {
			return err
		}
		counts := computeThresholdCountsOf(row, now)
		counts.topUpsToday += 1
		counts.monthNanoUsd += request.AmountNanoUsd
		counts.into(row, now)
		row.FailureRunCount = 0
		row.NextRetryTime = nil
		return model.ComputeAutoRenewPutInTx(env, ctx, tx, row, now)
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	if answer.Credited {
		answer.Projected = computeProjectionRefresh(env, ctx, settings, request.NetworkId, now, false)
		computeStateReview(env, ctx, settings, request.NetworkId)
	}
	return answer, nil
}

// A tier's subscription, as its checkout's completion names it.
type ComputeMonthlySubscription struct {
	NetworkId     operator.Id
	PayerMemberId operator.Id
	Tier          sidecar.ComputeTier
	// The payer's Stripe customer for this network and member, and the plan's subscription on it.
	StripeCustomerId     string
	StripeSubscriptionId string
}

// Records the plan's subscription (the webhook's checkout.session.completed): monthly turned on, its payer the member
// who opened it. A delivery naming the subscription the row holds changes nothing; another Stripe subscription replaces
// the one it held, which is cancelled after the commit, so no network holds two. A store's plan that renews, or a
// closed account, keeps the row as it stands and the new subscription is cancelled after the commit instead: the
// store's cannot be cancelled here, and a closed account takes no plan. Under the network's fence, so a closure
// (compute_close.go) reads the row this writes, or this reads the account it closed.
func ComputeMonthlySubscribed(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, subscription *ComputeMonthlySubscription) error {
	var zero operator.Id
	product, ok := computeTierProduct(settings, subscription.Tier)
	if subscription.NetworkId == zero || subscription.PayerMemberId == zero || subscription.StripeCustomerId == "" ||
		subscription.StripeSubscriptionId == "" || !ok {
		return fmt.Errorf("%w: a tier names its network, payer, customer, subscription and a tier sold", ErrComputeAutoRenewArgs)
	}
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	db, err := env.Db()
	if err != nil {
		return err
	}
	now := clock.Now()
	cancelled := ""
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		cancelled = ""
		if err := model.ComputeFenceInTx(env, ctx, tx, subscription.NetworkId); err != nil {
			return err
		}
		account, err := model.ComputeAccountInTx(env, ctx, tx, subscription.NetworkId)
		if err != nil {
			return err
		}
		row, err := model.ComputeAutoRenewGetInTx(env, ctx, tx, subscription.NetworkId, model.ComputeAutoRenewModeMonthly, true)
		if err != nil {
			return err
		}
		if row != nil && row.StripeSubscriptionId != nil && *row.StripeSubscriptionId == subscription.StripeSubscriptionId {
			return nil
		}
		if (account != nil && account.State == model.ComputeAccountStateClosed) || (row != nil && row.Enabled && row.Market.Store()) {
			cancelled = subscription.StripeSubscriptionId
			return nil
		}
		if row == nil {
			row = &model.ComputeAutoRenew{NetworkId: subscription.NetworkId, Mode: model.ComputeAutoRenewModeMonthly}
		} else if row.Enabled && row.StripeSubscriptionId != nil {
			cancelled = *row.StripeSubscriptionId
		}
		credits, payer := product.ComputeCredits, subscription.PayerMemberId
		customer, subscriptionId := subscription.StripeCustomerId, subscription.StripeSubscriptionId
		row.Enabled = true
		row.Market = model.ComputeMarketStripe
		row.MonthlyCredits = &credits
		row.PayerMemberId, row.StripeCustomerId, row.StripeSubscriptionId = &payer, &customer, &subscriptionId
		row.OffReason = nil
		row.StoreRef = nil
		return model.ComputeAutoRenewPutInTx(env, ctx, tx, row, now)
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return err
	}
	if cancelled != "" {
		stripe := ComputeRegisteredStripeRenew()
		if stripe == nil {
			return ErrComputeStripeRenewUnavailable
		}
		return stripe.CancelSubscription(ctx, cancelled)
	}
	return nil
}

// One month's grant of a tier, as its paid invoice names it.
type ComputeMonthlyGrantRequest struct {
	NetworkId operator.Id
	// The invoice's PaymentIntent: the lot's market_ref, new at every renewal.
	PaymentIntentId string
	Tier            sidecar.ComputeTier
	// The invoice's subscription and the period it pays for, which compute_tier records where the subscription is the
	// network's plan; an upgrade's prorated invoice names the rest of the period it changed. "" and zero record none.
	SubscriptionId string
	PeriodStart    time.Time
	PeriodEnd      time.Time
	// What the invoice pays for: the whole month's grant, or, for an upgrade's prorated invoice, the new tier's grant
	// less the old tier's for the part of its period Stripe gave back (ComputeTierPlanChange); zero for the whole.
	AmountNanoUsd int64
	// The card's payer hash, nil where it could not be made.
	PayerHash []byte
	// The grant's settings and the catalog's price of its enclave: nil takes the defaults and the registered price.
	GrantSettings *ComputeTierGrantSettings
	EnclavePrice  ComputeTierEnclavePrice
}

// Credits one month of a tier (the webhook's invoice.paid), its month's grant (ComputeTierGrant) unless the request
// names less, as a kind-2 lot under its invoice's PaymentIntent, once, the account's state reviewed at once (§9.9);
// then the period in compute_tier, active, where the request names one and its subscription is the network's plan: the
// monthly row's, or any while no plan renews (a paid invoice can come before its checkout's completion). A replay that
// credits nothing still records the period, so a delivery after a failed write mends it. A closed account credits
// nothing: ErrComputeAccountClosed. The grant it priced is answered beside the credit.
func ComputeMonthlyGrant(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeMonthlyGrantRequest) (*ComputeCreditAnswer, *ComputeTierGrantAnswer, error) {
	product, ok := computeTierProduct(settings, request.Tier)
	if !ok || request.AmountNanoUsd < 0 {
		return nil, nil, fmt.Errorf("%w: a grant names a tier sold, and no negative amount", ErrComputeAutoRenewArgs)
	}
	period := &ComputeTierChange{
		NetworkId: request.NetworkId, Market: model.ComputeMarketStripe, MarketRef: request.SubscriptionId, Tier: request.Tier,
		PeriodStart: request.PeriodStart, PeriodEnd: request.PeriodEnd, State: model.ComputeTierStateActive,
	}
	recordPeriod := request.SubscriptionId != "" || !request.PeriodEnd.IsZero()
	if recordPeriod {
		if err := period.check(settings); err != nil || request.PeriodEnd.IsZero() {
			return nil, nil, fmt.Errorf("%w: a grant's period names its subscription and a period", ErrComputeAutoRenewArgs)
		}
	}
	grant, err := ComputeTierGrant(env, ctx, settings, request.GrantSettings, request.EnclavePrice, product)
	if err != nil {
		return nil, nil, err
	}
	amount := grant.GrantNanoUsd
	if request.AmountNanoUsd != 0 {
		amount = min(amount, request.AmountNanoUsd)
	}
	if !recordPeriod {
		period = nil
	}
	answer, err := computeCreditLotWithPeriod(env, ctx, settings, &ComputeCreditRequest{
		NetworkId: request.NetworkId, Kind: model.ComputeLotKindSubscription, Market: model.ComputeMarketStripe,
		MarketRef: request.PaymentIntentId, AmountNanoUsd: amount, PayerHash: request.PayerHash,
	}, period)
	return answer, grant, err
}

// Turns the plan of a Stripe subscription off (the webhook's customer.subscription.deleted): whoever cancelled it, it
// grants nothing more, and its tier, where compute_tier holds it, is ended. A subscription no row names changes
// nothing.
func ComputeMonthlyEnded(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, subscriptionId string) error {
	if subscriptionId == "" {
		return fmt.Errorf("%w: no subscription", ErrComputeAutoRenewArgs)
	}
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	db, err := env.Db()
	if err != nil {
		return err
	}
	now := clock.Now()
	return db.Tx(ctx, func(tx operator.DbTx) error {
		row, err := model.ComputeAutoRenewBySubscriptionInTx(env, ctx, tx, subscriptionId)
		if err != nil || row == nil {
			return err
		}
		if row.Enabled {
			row.Enabled = false
			if err := model.ComputeAutoRenewPutInTx(env, ctx, tx, row, now); err != nil {
				return err
			}
		}
		return computeTierChangeInTx(env, ctx, tx, settings, &ComputeTierChange{
			NetworkId: row.NetworkId, Market: model.ComputeMarketStripe, MarketRef: subscriptionId, State: model.ComputeTierStateEnded,
		}, now)
	}, operator.DbIsolationReadCommitted)
}

// Records a Stripe subscription as Stripe holds it (the webhook's customer.subscription.updated): whether it renews, on
// its tier, where compute_tier holds it: active, in its billing retry, or ending at its period's end, its grants kept
// (§9.12); and nextTier, the tier it renews as, on the monthly row, which takes up a change of tier whose own record was
// lost (§48.6), 0 or a tier not sold leaving the row's. The plan stays the network's until ComputeMonthlyEnded, which
// alone ends the tier. A subscription no row names changes nothing.
func ComputeMonthlyStateChanged(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, subscriptionId string, state model.ComputeTierState, nextTier sidecar.ComputeTier) error {
	if subscriptionId == "" || !state.Valid() || state == model.ComputeTierStateEnded {
		return fmt.Errorf("%w: no subscription, or no state of one that runs", ErrComputeAutoRenewArgs)
	}
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	db, err := env.Db()
	if err != nil {
		return err
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		row, err := model.ComputeAutoRenewBySubscriptionInTx(env, ctx, tx, subscriptionId)
		if err != nil || row == nil {
			return err
		}
		now := clock.Now()
		if product, ok := computeTierProduct(settings, nextTier); ok && (row.MonthlyCredits == nil || *row.MonthlyCredits != product.ComputeCredits) {
			credits := product.ComputeCredits
			row.MonthlyCredits = &credits
			if err := model.ComputeAutoRenewPutInTx(env, ctx, tx, row, now); err != nil {
				return err
			}
		}
		return computeTierChangeInTx(env, ctx, tx, settings, &ComputeTierChange{
			NetworkId: row.NetworkId, Market: model.ComputeMarketStripe, MarketRef: subscriptionId, State: state,
		}, now)
	}, operator.DbIsolationReadCommitted)
}

// Tells the billing contacts a plan's invoice was not paid (the webhook's invoice.payment_failed), once an invoice, and
// puts its tier, where compute_tier holds it, in its retry; Stripe's billing retry follows, and the credits of a period
// are granted only once it is paid.
func ComputeMonthlyPaymentFailed(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, subscriptionId string, invoiceId string) error {
	if subscriptionId == "" || invoiceId == "" {
		return fmt.Errorf("%w: no subscription or invoice", ErrComputeAutoRenewArgs)
	}
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	db, err := env.Db()
	if err != nil {
		return err
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		row, err := model.ComputeAutoRenewBySubscriptionInTx(env, ctx, tx, subscriptionId)
		if err != nil || row == nil {
			return err
		}
		// what the failed invoice asks: the one price a month of the tier that renews
		amount := int64(0)
		if row.MonthlyCredits != nil {
			if product, ok := computeTierProductOfCredits(settings, *row.MonthlyCredits); ok {
				amount = product.PriceNanoUsd
			}
		}
		err = computeNoticeInTx(env, ctx, tx, &ComputeNotice{
			NetworkId: row.NetworkId, Kind: ComputeNoticeMonthlyFailed, Key: "monthly/" + row.NetworkId.String() + "/" + invoiceId, AmountNanoUsd: amount,
		})
		if err != nil {
			return err
		}
		return computeTierChangeInTx(env, ctx, tx, settings, &ComputeTierChange{
			NetworkId: row.NetworkId, Market: model.ComputeMarketStripe, MarketRef: subscriptionId, State: model.ComputeTierStateRetry,
		}, clock.Now())
	}, operator.DbIsolationReadCommitted)
}

// One report of a store's compute subscription (§9.5, §9.8): what the App Store's or Play's compute path learned of it
// from a grant, a plan change or a change of its renewal, as the store answered it.
type ComputeStoreSubscriptionReport struct {
	NetworkId operator.Id
	// app_store or google_play.
	Market model.ComputeMarket
	// The subscription's own id, kept across its renewals and plan changes: the App Store's original transaction id,
	// Play's purchase token.
	StoreRef string
	// The subscription this one replaced, where the store names one: a Play replacement's linked purchase token. A row
	// standing for it moves to this one.
	ReplacesStoreRef string
	// The plan that renews next, which the monthly row records.
	NextTier sidecar.ComputeTier
	// Whether the store bills it again.
	Renews bool
	// The tier the subscription's current period paid for and that period, which compute_tier records where the
	// subscription is the network's plan; zero where the store's answer names none, which changes only the state of a
	// period recorded before.
	Tier        sidecar.ComputeTier
	PeriodStart time.Time
	PeriodEnd   time.Time
	// The subscription's state as the store holds it: active, in its billing retry, ending at its period's end, or
	// ended. Zero reads as active where it renews and ending where it does not.
	State model.ComputeTierState
}

// What a store subscription's report did.
type ComputeStoreSubscriptionAnswer struct {
	// The network's monthly row now stands for the subscription, on or off as it renews.
	Recorded bool
	// Another plan renews beside it, a Stripe one or another store's: two grant each month. The row keeps its own,
	// but for a Play subscription over an App Store one (see the file header).
	Concurrent bool
	// The network's account is closed: nothing recorded.
	Closed bool
}

// Reports a store's compute subscription (see the file header), under the network's fence, so a closure reads the row
// this writes, or this reads the account it closed. A closed account records nothing.
func ComputeMonthlyStoreReport(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, report *ComputeStoreSubscriptionReport) (*ComputeStoreSubscriptionAnswer, error) {
	var zero operator.Id
	next, ok := computeTierProduct(settings, report.NextTier)
	if report.NetworkId == zero || !report.Market.Store() || report.StoreRef == "" || !ok ||
		settings.StoreSubscriptionRefMaxByteCount < len(report.StoreRef) || settings.StoreSubscriptionRefMaxByteCount < len(report.ReplacesStoreRef) {
		return nil, fmt.Errorf("%w: a store subscription names its network, its store, its own id of at most %d bytes and its plan", ErrComputeAutoRenewArgs, settings.StoreSubscriptionRefMaxByteCount)
	}
	state := report.State
	if state == 0 {
		state = model.ComputeTierStateEnding
		if report.Renews {
			state = model.ComputeTierStateActive
		}
	}
	period := &ComputeTierChange{
		NetworkId: report.NetworkId, Market: report.Market, MarketRef: report.StoreRef, Tier: report.Tier,
		PeriodStart: report.PeriodStart, PeriodEnd: report.PeriodEnd, State: state,
	}
	if err := period.check(settings); err != nil {
		return nil, err
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	now := clock.Now()
	answer := &ComputeStoreSubscriptionAnswer{}
	reserved := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		*answer = ComputeStoreSubscriptionAnswer{}
		reserved = false
		if err := model.ComputeFenceInTx(env, ctx, tx, report.NetworkId); err != nil {
			return err
		}
		account, err := model.ComputeAccountInTx(env, ctx, tx, report.NetworkId)
		if err != nil {
			return err
		}
		if account != nil && account.State == model.ComputeAccountStateClosed {
			answer.Closed = true
			return nil
		}
		monthly, err := model.ComputeAutoRenewGetInTx(env, ctx, tx, report.NetworkId, model.ComputeAutoRenewModeMonthly, true)
		if err != nil {
			return err
		}
		row, decided := computeStoreReportRow(monthly, report, next.ComputeCredits)
		*answer = *decided
		if row == nil {
			return nil
		}
		if err := model.ComputeAutoRenewPutInTx(env, ctx, tx, row, now); err != nil {
			return err
		}
		// the network's plan: its period and state are the network's tier, and the store's grant, credited before this
		// report, reserves the mail enclave's month (§48.13)
		reserved, err = computeTierPeriodInTx(env, ctx, tx, settings, period, now)
		return err
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	if reserved {
		computeProjectionRefresh(env, ctx, settings, report.NetworkId, now, true)
		computeStateReview(env, ctx, settings, report.NetworkId)
	}
	return answer, nil
}

// What report does to the network's monthly row, monthly, nil where it has none (see the file header): the row to
// write, its plan nextCredits, the compute credits of the tier that renews next; nil for none; and the answer.
func computeStoreReportRow(monthly *model.ComputeAutoRenew, report *ComputeStoreSubscriptionReport, nextCredits int64) (*model.ComputeAutoRenew, *ComputeStoreSubscriptionAnswer) {
	answer := &ComputeStoreSubscriptionAnswer{}
	standsFor := monthly != nil && monthly.Market.Store() && monthly.StoreRef != nil &&
		(*monthly.StoreRef == report.StoreRef || (report.ReplacesStoreRef != "" && *monthly.StoreRef == report.ReplacesStoreRef))
	switch {
	case standsFor:
		// the row's own subscription, or the one it replaced: on or off as it renews
	case !report.Renews:
		// a subscription the row does not stand for stops: nothing to record
		return nil, answer
	case monthly == nil || !monthly.Enabled:
		// no plan renews: this one is the network's
	case monthly.Market == model.ComputeMarketAppStore && report.Market == model.ComputeMarketGooglePlay:
		// Play's takes the row; the App Store's is found from its grants at a closure
		answer.Concurrent = true
	default:
		answer.Concurrent = true
		return nil, answer
	}
	row := monthly
	if row == nil {
		row = &model.ComputeAutoRenew{NetworkId: report.NetworkId, Mode: model.ComputeAutoRenewModeMonthly}
	}
	credits, storeRef := nextCredits, report.StoreRef
	row.Enabled = report.Renews
	row.Market = report.Market
	row.MonthlyCredits = &credits
	row.StoreRef = &storeRef
	// a store's plan charges no card: an ended Stripe plan's customer and subscription leave the row, so a late
	// webhook of it finds none
	row.PayerMemberId, row.StripeCustomerId, row.StripePaymentMethodId, row.StripeSubscriptionId = nil, nil, nil, nil
	row.OffReason = nil
	answer.Recorded = true
	return row, answer
}

// What one run of compute_auto_renew did.
type ComputeAutoRenewRunResult struct {
	// Where the next run continues, a full batch having been examined; nil once the pass reached its end.
	Cursor *operator.Id
	// Networks with threshold on examined.
	NetworkCount int
	// What each examined network came to, by result (computeAutoRenewResult).
	Results map[string]int
}

// What one network's turn of a run came to, as the auto-renew metric counts it: identifiers.
const (
	computeAutoRenewResultAbove       = "above"
	computeAutoRenewResultLimited     = "limited"
	computeAutoRenewResultWaiting     = "waiting"
	computeAutoRenewResultUnavailable = "unavailable"
	computeAutoRenewResultCharged     = "charged"
	computeAutoRenewResultFailed      = "failed"
	computeAutoRenewResultSkipped     = "skipped"
)

// The auto-renew metric, by result, which §14.7's ledger family reads.
const computeAutoRenewMetric = "urnetwork_compute_auto_renew_total"

// One run's continuation args: its cursor's id, empty for a pass's start.
func ComputeAutoRenewCursorArgs(cursor *operator.Id) []byte {
	if cursor == nil {
		return nil
	}
	return []byte(cursor.String())
}

// The cursor of a run's args, nil for a pass's start.
func ParseComputeAutoRenewCursor(args []byte) (*operator.Id, error) {
	if len(args) == 0 {
		return nil, nil
	}
	id, err := sidecar.ParseId(string(args))
	if err != nil {
		return nil, fmt.Errorf("%w: a cursor %q", ErrComputeAutoRenewArgs, string(args))
	}
	return &id, nil
}

// Read one page of subscriptions and unsent meter records. Each network
// adds at most one block. A failure leaves the event for the next pass.
func ComputeAutoRenewRun(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, cursor *operator.Id) (*ComputeAutoRenewRunResult, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var networkIds []operator.Id
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		networkIds, err = model.ComputePaygoNetworks(ctx, tx, cursor, settings.AutoRenewBatchCount)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	if err != nil {
		return nil, err
	}
	result := &ComputeAutoRenewRunResult{Results: map[string]int{}}
	counter := func(string) {}
	if metrics, err := env.Metrics(); err == nil {
		declared := metrics.Counter(computeAutoRenewMetric, "compute auto-renew's top-ups, by result", "result")
		counter = func(outcome string) { declared.Add(1, outcome) }
	}
	var firstErr error
	for _, networkId := range networkIds {
		outcome, err := ComputePaygoStep(env, ctx, settings, networkId, ComputeRegisteredPaygoStripe())
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		result.NetworkCount += 1
		result.Results[outcome] += 1
		counter(outcome)
	}
	if len(networkIds) == settings.AutoRenewBatchCount && 0 < len(networkIds) {
		last := networkIds[len(networkIds)-1]
		result.Cursor = &last
	}
	return result, firstErr
}

// The off reason's code for an answer, "" for none.
func ComputeAutoRenewOffCode(reason *model.ComputeAutoRenewOffReason) string {
	if reason == nil {
		return ""
	}
	return reason.Code()
}
