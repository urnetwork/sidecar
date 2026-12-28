// Stripe Checkout for a single purchase or recurring tier. Pay-as-you-go
// billing has its own web-only setup mode. The old card callback remains
// available solely to settle pre-migration purchases.
package controller

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// Why a checkout was refused (§14.3), the code the route answers, as the device's client reads it.
type ComputeCheckoutRefusal string

const (
	// Credits are not sold yet: nothing the network may use can spend them (Q-BAL-13).
	ComputeCheckoutRefusalSalesClosed ComputeCheckoutRefusal = "sales_closed"
	// No Compute plan is sold yet: the enclave it promises can't run for the network (owner decision 1533).
	ComputeCheckoutRefusalPlansClosed ComputeCheckoutRefusal = "plans_closed"
	// Credit is sold to people and not by x402: only web search can spend it, and its terms take a person.
	ComputeCheckoutRefusalAgentSalesClosed ComputeCheckoutRefusal = "agent_sales_closed"
	// The purchase would pass the $10,000 cap (§9.11).
	ComputeCheckoutRefusalBalanceCap ComputeCheckoutRefusal = "balance_cap"
	// The purchase would pass a day's load, a new account's limits among them (§9.11).
	ComputeCheckoutRefusalDailyLimit ComputeCheckoutRefusal = "daily_limit"
	// A part of the request auto-renew (BAL-M12-11) builds: a compute tier, or the card threshold top-up saves.
	ComputeCheckoutRefusalNotBuilt ComputeCheckoutRefusal = "not_built"
	// The tier asked for is on already, or another member pays for the network's tier, which only they change (§48.6): a
	// second subscription would be a second payment.
	ComputeCheckoutRefusalMonthlyOn ComputeCheckoutRefusal = "monthly_on"
	// The card the network's plan on Stripe renews with did not pay a move to another tier (§48.6): nothing changed and
	// nothing was charged, and the same move may be asked again.
	ComputeCheckoutRefusalCardDeclined ComputeCheckoutRefusal = "card_declined"
	// A plan of the network's was just paid for on another page, a second device's or another member's (owner decision
	// 1601): nothing was sold, and the plan shows once its payment is recorded.
	ComputeCheckoutRefusalPlanPaid ComputeCheckoutRefusal = "plan_paid"
)

var (
	// A checkout the ledger cannot take: credits off §48.7's steps, settings of a mode not turned on, a negative value.
	ErrComputeCheckoutArgs = errors.New("compute checkout: arguments refused")
	// The host registered no Stripe checkout: every checkout refuses (fails closed).
	ErrComputeStripeUnavailable = errors.New("compute checkout: this host holds no Stripe checkout")
	// Auto-renew registered nothing to take a saved card: a payment that saved one detaches it.
	ErrComputeAutoRenewUnbuilt = errors.New("compute checkout: auto-renew takes no saved card yet")
)

// One checkout (§14.3), as the route reads it from the device's ComputeCheckoutArgs and its verified caller.
type ComputeCheckoutRequest struct {
	NetworkId operator.Id
	// The paying person: the member whose Stripe customer, card and mandate the session names. On Community, the
	// network's one member, its owner, whom the network credential names there (D-CACL-9), and every charge counts to.
	MemberId operator.Id
	// The credits bought, a credit a dollar: §48.7's steps of $5, from $5 to $500 (D-TIER-3); zero for a tier.
	Credits int64
	// The mode the payer turns on in this act, which saves their card for it; zero for none.
	AutoRenew model.ComputeAutoRenewMode
	// Threshold's T, P (in credits) and L where AutoRenew is threshold, zero for auto-renew's defaults.
	BelowNanoUsd      int64
	TopUpPackCredits  int64
	MonthLimitNanoUsd int64
	// A compute tier (§48.5), alone: Checkout in subscription mode, replacing the network's Pro subscription on Stripe
	// with proration; zero for a pack.
	Tier sidecar.ComputeTier
	// The tier holds from the next renewal and nothing is charged now (compute_tier_renewal.go), where the plan still
	// renews as RenewsTier, zero for one that doesn't renew.
	AtRenewal  bool
	RenewsTier sidecar.ComputeTier
}

// A checkout's answer: the session, the refusal, or a tier changed in place.
type ComputeCheckoutAnswer struct {
	Refusal ComputeCheckoutRefusal
	Session *ComputeStripeCheckoutSession
	// The network's tier on Stripe moved to the one asked for on its own subscription, which Stripe prorates (§48.6,
	// D-BAL-8): no session to open, the change made.
	Changed bool
	// For a change from the next renewal: that renewal.
	StartTime time.Time
	// Beside balance_cap and daily_limit: the most §48.7 sells that the limits let through now, on its steps, which the
	// device fills in; zero for none, and then when a day's or week's limit lets one through again, nil for the cap's.
	MaxNanoUsd int64
	RetryTime  *time.Time
}

// The refusal of a purchase past limits, with what they let through.
func computeCheckoutLimited(settings *model.ComputeLedgerSettings, limits *ComputePurchaseAnswer) *ComputeCheckoutAnswer {
	return &ComputeCheckoutAnswer{
		Refusal: ComputeCheckoutRefusal(limits.Code()), MaxNanoUsd: limits.MaxSoldNanoUsd(settings), RetryTime: limits.RetryTime(settings),
	}
}

// One Checkout session the host makes (§9.5, §9.11).
type ComputeStripeCheckoutRequest struct {
	NetworkId operator.Id
	MemberId  operator.Id
	// The credits bought and their price, a credit a dollar, before Stripe Tax adds the tax (§48.7).
	Credits       int64
	AmountNanoUsd int64
	// Save the card for off-session use (setup_future_usage=off_session): only where its payer turns a mode on in this
	// act, which AutoRenew names with its settings.
	SaveCard          bool
	AutoRenew         model.ComputeAutoRenewMode
	BelowNanoUsd      int64
	TopUpPackCredits  int64
	MonthLimitNanoUsd int64
	// Ask for 3-D Secure: the network's first purchase above the settings' $50.
	ThreeDSecure bool
}

// A Checkout session made: the url the person opens, and when it lapses unpaid.
type ComputeStripeCheckoutSession struct {
	SessionId  string
	Url        string
	ExpireTime time.Time
}

// The host's Stripe Checkout (server's ComputeServerStripe). Implementations are safe for concurrent use.
type ComputeStripeCheckout interface {
	// Makes request's session on the Stripe customer of its network and member, which it finds or makes.
	CreateCheckout(ctx context.Context, request *ComputeStripeCheckoutRequest) (*ComputeStripeCheckoutSession, error)
}

// The card a payment saved for a mode its payer turned on in that act (§9.5, §9.8): what auto-renew takes.
type ComputeCardSaved struct {
	NetworkId     operator.Id
	PayerMemberId operator.Id
	Mode          model.ComputeAutoRenewMode
	// The payer's Stripe customer for this network and member, and the card saved on it.
	StripeCustomerId      string
	StripePaymentMethodId string
	// The payment that saved it.
	PaymentIntentId string
	// Threshold's T, P and L as the checkout named them, zero for auto-renew's defaults.
	BelowNanoUsd      int64
	PackCredits       int64
	MonthLimitNanoUsd int64
}

// Auto-renew's taker of saved cards (BAL-M12-11), which turns the mode on with the card.
type ComputeAutoRenewCards interface {
	CardSaved(env operator.Env, ctx context.Context, saved *ComputeCardSaved) error
}

// Auto-renew's compute tiers through Checkout in subscription mode (§48.6).
type ComputeTierCheckout interface {
	TierCheckout(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeCheckoutRequest) (*ComputeCheckoutAnswer, error)
}

var (
	computeCheckoutLock   sync.Mutex
	computeStripeCheckout ComputeStripeCheckout
	computeAutoRenewCards ComputeAutoRenewCards
	computeTierCheckout   ComputeTierCheckout
)

// Registers the host's Stripe Checkout, once, from the host's own file at its start. A second registration, or a nil
// one, is a build error, which panics.
func RegisterComputeStripeCheckout(checkout ComputeStripeCheckout) {
	if checkout == nil {
		panic("compute checkout: nil Stripe checkout")
	}
	computeCheckoutLock.Lock()
	defer computeCheckoutLock.Unlock()
	if computeStripeCheckout != nil {
		panic("compute checkout: the Stripe checkout is registered once")
	}
	computeStripeCheckout = checkout
}

// The host's registered Stripe Checkout, nil until registered: what the route hands ComputeCheckout.
func ComputeRegisteredStripeCheckout() ComputeStripeCheckout {
	computeCheckoutLock.Lock()
	defer computeCheckoutLock.Unlock()
	return computeStripeCheckout
}

// Registers auto-renew's taker of saved cards from its own file at init (BAL-M12-11). A second registration, or a nil
// one, panics.
func RegisterComputeAutoRenewCards(cards ComputeAutoRenewCards) {
	if cards == nil {
		panic("compute checkout: nil auto-renew cards")
	}
	computeCheckoutLock.Lock()
	defer computeCheckoutLock.Unlock()
	if computeAutoRenewCards != nil {
		panic("compute checkout: auto-renew's cards are registered once")
	}
	computeAutoRenewCards = cards
}

// Registers auto-renew's tier Checkout from its own file at init (§48.6). A second registration, or a nil one, panics.
func RegisterComputeTierCheckout(checkout ComputeTierCheckout) {
	if checkout == nil {
		panic("compute checkout: nil tier checkout")
	}
	computeCheckoutLock.Lock()
	defer computeCheckoutLock.Unlock()
	if computeTierCheckout != nil {
		panic("compute checkout: the tier checkout is registered once")
	}
	computeTierCheckout = checkout
}

func computeRegisteredAutoRenewCards() ComputeAutoRenewCards {
	computeCheckoutLock.Lock()
	defer computeCheckoutLock.Unlock()
	return computeAutoRenewCards
}

// Read the current tier checkout provider under the registration lock.
func computeRegisteredTierCheckout() ComputeTierCheckout {
	computeCheckoutLock.Lock()
	defer computeCheckoutLock.Unlock()
	return computeTierCheckout
}

// Whether credits is a purchase §48.7 sells: a whole number of the settings' $5 steps, from $5 to $500, at a dollar a
// credit (D-TIER-3). The device's client checks the same before it sends one.
func ComputeCreditsSold(settings *model.ComputeLedgerSettings, credits int64) bool {
	if credits <= 0 || settings.CreditStepNanoUsd <= 0 || settings.CreditMaxNanoUsd/model.ComputeCreditNanoUsd < credits {
		return false
	}
	amount := credits * model.ComputeCreditNanoUsd
	return settings.CreditMinNanoUsd <= amount && amount <= settings.CreditMaxNanoUsd && amount%settings.CreditStepNanoUsd == 0
}

// Checks request's shape against §48.7's steps and the tiers sold, as the device's client does before it sends one:
// credits with threshold turned on in the same act or not, or a tier alone.
func computeCheckoutCheck(settings *model.ComputeLedgerSettings, request *ComputeCheckoutRequest) error {
	var zero operator.Id
	if request.NetworkId == zero || request.MemberId == zero {
		return fmt.Errorf("%w: a checkout names its network and its paying member", ErrComputeCheckoutArgs)
	}
	if request.BelowNanoUsd < 0 || request.TopUpPackCredits < 0 || request.MonthLimitNanoUsd < 0 {
		return fmt.Errorf("%w: a negative setting", ErrComputeCheckoutArgs)
	}
	thresholdSet := request.BelowNanoUsd != 0 || request.TopUpPackCredits != 0 || request.MonthLimitNanoUsd != 0
	if (request.AtRenewal || request.RenewsTier != 0) && (!request.AtRenewal || request.Tier == 0 || request.RenewsTier == request.Tier) {
		return fmt.Errorf("%w: a change from the next renewal names a tier and the one that renews now", ErrComputeCheckoutArgs)
	}
	if request.Tier != 0 {
		if request.Credits != 0 || request.AutoRenew != 0 || thresholdSet {
			return fmt.Errorf("%w: a compute tier opens alone", ErrComputeCheckoutArgs)
		}
		if _, ok := computeTierProduct(settings, request.Tier); !ok {
			return fmt.Errorf("%w: a compute tier is mini, pro or ultra", ErrComputeCheckoutArgs)
		}
		// any of the three, since a plan may still renew as one that the settings sell no more
		if _, ok := sidecar.ParseComputeTier(request.RenewsTier.String()); !ok && request.RenewsTier != 0 {
			return fmt.Errorf("%w: a compute tier that renews is mini, pro or ultra", ErrComputeCheckoutArgs)
		}
		return nil
	}
	switch request.AutoRenew {
	case 0:
		if !ComputeCreditsSold(settings, request.Credits) {
			return fmt.Errorf("%w: credits are bought in steps of $%d, from $%d to $%d", ErrComputeCheckoutArgs,
				settings.CreditStepNanoUsd/model.ComputeCreditNanoUsd, settings.CreditMinNanoUsd/model.ComputeCreditNanoUsd,
				settings.CreditMaxNanoUsd/model.ComputeCreditNanoUsd)
		}
		if thresholdSet {
			return fmt.Errorf("%w: threshold settings without the threshold mode", ErrComputeCheckoutArgs)
		}
	case model.ComputeAutoRenewModeMonthly:
		return fmt.Errorf("%w: the monthly plan is a compute tier (§48.5)", ErrComputeCheckoutArgs)
	default:
		return fmt.Errorf("%w: pay as you go requires web setup", ErrComputeCheckoutArgs)
	}
	return nil
}

// Opens request's checkout (see the file header), in this order: its shape; a tier handed to auto-renew, or
// not_built; threshold refused not_built while auto-renew takes no card; no Stripe on the host, or no payer key,
// refused before anything is read (ErrComputeStripeUnavailable, ErrComputeLedgerSecretsUnset); sales closed; the
// network's limits and the cap; then the session, asking 3-D Secure of the network's first purchase above the settings'
// $50.
func ComputeCheckout(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, secrets ComputeLedgerSecrets, stripe ComputeStripeCheckout, request *ComputeCheckoutRequest) (*ComputeCheckoutAnswer, error) {
	if err := computeCheckoutCheck(settings, request); err != nil {
		return nil, err
	}
	if request.Tier != 0 {
		tier := computeRegisteredTierCheckout()
		if tier == nil {
			return &ComputeCheckoutAnswer{Refusal: ComputeCheckoutRefusalNotBuilt}, nil
		}
		return tier.TierCheckout(env, ctx, settings, request)
	}
	if stripe == nil {
		return nil, ErrComputeStripeUnavailable
	}
	if _, err := computePayerKey(secrets); err != nil {
		return nil, err
	}
	if !ComputeSalesOpen(env, ctx, request.NetworkId) {
		return &ComputeCheckoutAnswer{Refusal: ComputeCheckoutRefusalSalesClosed}, nil
	}
	amount := request.Credits * model.ComputeCreditNanoUsd
	limits, err := ComputePurchaseCheck(env, ctx, settings, secrets, &ComputePurchaseRequest{NetworkId: request.NetworkId, AmountNanoUsd: amount})
	if err != nil {
		return nil, err
	}
	if !limits.Allowed {
		return computeCheckoutLimited(settings, limits), nil
	}
	first, err := computeFirstPurchase(env, ctx, request.NetworkId)
	if err != nil {
		return nil, err
	}
	session, err := stripe.CreateCheckout(ctx, &ComputeStripeCheckoutRequest{
		NetworkId:     request.NetworkId,
		MemberId:      request.MemberId,
		Credits:       request.Credits,
		AmountNanoUsd: amount,
		ThreeDSecure:  first && settings.ThreeDSecureAboveNanoUsd < amount,
	})
	if err != nil {
		return nil, err
	}
	return &ComputeCheckoutAnswer{Session: session}, nil
}

// Whether networkId holds no unreversed paid lot: its next purchase is its first (§9.11's 3-D Secure rule). A network
// whose only lots were refunded or charged back buys as a first purchase again.
func computeFirstPurchase(env operator.Env, ctx context.Context, networkId operator.Id) (bool, error) {
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	first := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		paid, err := model.ComputePaidLotsInTx(env, ctx, tx, networkId)
		if err != nil {
			return err
		}
		first = paid.OldestTime == nil
		return nil
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	return first, err
}

// Records that networkId accepted the compute terms' current version with a purchase by userId (§21.9): the first
// purchase writes it, a later one only a newer version. Whether this call wrote it.
func ComputeRecordPurchaseTerms(env operator.Env, ctx context.Context, networkId operator.Id, userId operator.Id) (bool, error) {
	clock, err := env.Clock()
	if err != nil {
		return false, err
	}
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	written := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		written, err = model.ComputeTermsAcceptInTx(env, ctx, tx, &model.ComputeTerms{
			NetworkId: networkId, Clause: model.ComputeTermsClauseCompute, TermsVersion: model.ComputeTermsVersion,
			UserId: userId, AcceptTime: clock.Now(),
		})
		return err
	}, operator.DbIsolationReadCommitted)
	return written, err
}

// Raises one of the ledger's alarms by kind, where env holds metrics: what a host's purchase paths raise beside the
// ledger's own (a purchase refused at capture, one no checkout of ours made, a refund made outside the ledger).
func ComputeRaiseAlarm(env operator.Env, kind string) {
	computeAlarm(env)(kind)
}

// Hands auto-renew the card saved (BAL-M12-11); ErrComputeAutoRenewUnbuilt while it registers none, which the
// webhook answers by detaching the card. It is called for every delivery of a payment's success, so the taker acts
// once by the PaymentIntent's id.
func ComputeCardSavedForAutoRenew(env operator.Env, ctx context.Context, saved *ComputeCardSaved) error {
	cards := computeRegisteredAutoRenewCards()
	if cards == nil {
		return ErrComputeAutoRenewUnbuilt
	}
	return cards.CardSaved(env, ctx, saved)
}
