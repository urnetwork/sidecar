// MG-C1's rows as Go values (DESIGN-COMPUTE §9.4, §14.4; BAL-M12-01): one type a table, each field a column of
// compute_schema.go's statements, named as the column is. A nullable column is a pointer, nil for SQL NULL. Ids are
// operator.Id, which scans from and writes to uuid; money is int64 nano-USD; times are UTC, and a day is a UTC
// date at midnight.
//
// What a row may hold is what §14.6's rows say the servers see (compute-1, compute-2, compute-3, compute-4, compute-6,
// compute-8; compute-4 and compute-6 as entry 23 of DESIGN-SECOND-PASS.md amends them for compute_reserve, compute_tier
// and compute_paygo):
// ids, amounts, units, codes and times, never a prompt, an output, a file or a query (R-BAL-6), and no row of these
// shares a table or a column with the transfer balance's (IC-4, R-BAL-2).

package model

import (
	"encoding/json"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// compute_account: a network's settled balance and state (§9.4, §9.9).
type ComputeAccount struct {
	NetworkId operator.Id
	// The sum of lots' remaining, less settled charges' overrun.
	SettledNanoUsd int64
	State          ComputeAccountState
	// How far below zero settlement may go: the smaller of $5 and an hour of the running enclaves' rates.
	NegativeFloorNanoUsd int64
	// The UTC day of the network's first charge, the spend view's "since"; nil before any.
	FirstChargeDay *time.Time
	// §9.11's per-network search cap set by URnetwork's review (`sidecarctl compute search-cap`), nil for the
	// default cap (compute-plan-money-schema-gaps, QD-1252).
	SearchCapOverride *int64
	// Rises at every change of the account: what orders the projection's writes (§9.7). The projection carries it
	// as a decimal string.
	Version    int64
	UpdateTime time.Time
	// A year after the last credit added (DESIGN-SECOND-PASS.md §48.7, D-TIER-39, CO-140): a purchase, a plan's grant
	// or a pay-as-you-go block moves it, never back; nil before any. The date in force is the later of it and the
	// terms' floor (ComputeLedgerSettings.CreditExpireTimeOf).
	CreditExpireTime *time.Time
}

// compute_lot: one credit and what is left of it (§9.4).
type ComputeLot struct {
	LotId     operator.Id
	NetworkId operator.Id
	Kind      ComputeLotKind
	Market    ComputeMarket
	// The PaymentIntent's id, the App Store's transaction id, Play's order id (never its purchase token, which a
	// subscription keeps across renewals), or a redemption's id: unique with the market, so a replayed webhook
	// credits once.
	MarketRef        string
	AmountNanoUsd    int64
	RemainingNanoUsd int64
	CreateTime       time.Time
	// A promotion's lapse; nil for the rest.
	ExpireTime *time.Time
	// A refund's or a chargeback's.
	ReversedTime *time.Time
	// What of a promotion was left at its expire time.
	LapsedNanoUsd *int64
	// A self-serve refund's amount back to the card (§9.12; compute-plan-money-schema-gaps, QD-1252).
	RefundedNanoUsd *int64
	// When a chargeback took its money back, beside reversed_time; nil for a refund's reversal. It suspends the
	// network's compute until a person's review (ComputeChargebackReviewInTx).
	ChargebackTime *time.Time
}

// compute_charge: one charge of one kind (§9.4, §9.6), partitioned by its UTC day.
type ComputeCharge struct {
	// Its operation key (§9.7).
	ChargeId  operator.Id
	NetworkId operator.Id
	Kind      ComputeChargeKind
	// The request (inference, search), the enclave, the charge a refund returns, or a support case's id.
	SubjectRef operator.Id
	// Who caused it, an opaque id (I-13); the nil id for a support adjustment.
	SidecarId operator.Id
	AgentId   *operator.Id
	// Whom it counts to (§9.13), from the projection at the hold; nil for the network's own line.
	MemberId  *operator.Id
	EnclaveId *operator.Id
	// The model or shape id (§6.3, §11.5).
	CatalogId *string
	// Present on a substitution, where CatalogId names the model served.
	DeclaredId *string
	// A direct overrun's limiting category and period, when known (§44.4).
	BindingBudget *string
	// §4.6's provider code; 0 for an adjustment.
	Provider int16
	Units    ComputeUnits
	// What the network pays; negative for a refund.
	AmountNanoUsd int64
	// What URnetwork pays the provider.
	CostNanoUsd int64
	// Always zero, kept for the record's shape (§9.4): a direct call's charge past its budget reservation is its
	// network's, URnetwork absorbing nothing (Q-BAL-16 by the owner, QD-1678).
	AbsorbedNanoUsd int64
	// What of a direct call's amount ran past its budget reservation, charged to the network with the rest: the
	// "charged past the budget's room" its line shows (QD-1713). Zero for every other charge, a refund's included.
	OverrunNanoUsd int64
	StartTime      time.Time
	EndTime        time.Time
	SettleTime     time.Time
}

// compute_charge_lot: one lot a charge drew (§9.4), in draw order; a refund's draws are negative.
type ComputeChargeDraw struct {
	ChargeId      operator.Id
	LotId         operator.Id
	AmountNanoUsd int64
	// The draw's place in the charge's order, from 0: promotions by nearest expiry, then subscription grants, then
	// purchases, oldest first, then adjustments, then pay-as-you-go blocks (§48.11); a refund returns them in reverse.
	DrawIndex int16
}

// compute_charge_day: one day's charges of one key, the statement and spend rollup, kept 400 days (§9.13).
type ComputeChargeDay struct {
	NetworkId operator.Id
	// A UTC day.
	Day       time.Time
	Kind      ComputeChargeKind
	SidecarId operator.Id
	AgentId   *operator.Id
	CatalogId *string
	MemberId  *operator.Id
	Provider  int16
	EnclaveId *operator.Id
	Units     ComputeUnits
	// Net of refunds; the refunds, positive.
	AmountNanoUsd   int64
	RefundedNanoUsd int64
	// Charges; a refund adds none.
	Count int64
}

// compute_charge_total: the spend view's totals, kept for the account's life, with no day, sidecar or agent
// (Q-BAL-10).
type ComputeChargeTotal struct {
	NetworkId       operator.Id
	Kind            ComputeChargeKind
	MemberId        *operator.Id
	CatalogId       *string
	Provider        int16
	EnclaveId       *operator.Id
	Units           ComputeUnits
	AmountNanoUsd   int64
	RefundedNanoUsd int64
	Count           int64
}

// compute_charge_pruned: per kind, the sums of the day rows dropped past 400 days, for the totals' check (§9.13).
type ComputeChargePruned struct {
	NetworkId     operator.Id
	Kind          ComputeChargeKind
	AmountNanoUsd int64
	Count         int64
}

// compute_op: one billable operation, from before its liability arises until it is booked and dropped (§9.7).
type ComputeOp struct {
	// Its charge's charge_id.
	OpKey     operator.Id
	NetworkId operator.Id
	// compute_settle's shard, from the network (ComputeOpShard).
	Shard int16
	State ComputeOpState
	// A retained applied or void row's Redis drop was acknowledged.
	ProjectionDropped bool
	Kind              ComputeChargeKind
	// As the charge's.
	SubjectRef operator.Id
	// A search's attempt; nil for the rest.
	Attempt *int16
	// Its subjects, whose budgets it counts to.
	SidecarId operator.Id
	AgentId   *operator.Id
	MemberId  *operator.Id
	EnclaveId *operator.Id
	// What admitted it: the model or shape, the catalog version named, the provider, the provider price read.
	CatalogId      *string
	CatalogVersion *int64
	Provider       int16
	PriceRead      *int64
	// A TEE call's instance and provider nonce, until it settles; never a direct call's nonce or hash (compute-1).
	ProviderRef *string
	// The balance hold.
	HoldNanoUsd int64
	// The budget reservation: the hold, or a direct call's (§9.7).
	ReserveNanoUsd int64
	// A direct call's alone: its provider's costliest worst case as the broker read it at the call's admission, which
	// the exposure rule counts the open call at and a lost projection's rebuild takes back (§9.7; BAL-M12-21); nil for
	// every other row, which is how a row reads as a direct call's.
	CostliestNanoUsd *int64
	// Which budget limited this reservation. Never a policy's text or cap.
	BindingBudget *string
	// Its charge's start time, fixed here: a direct call's and a search's to the minute.
	StartTime time.Time
	// Once settled; nil before.
	Outcome *ComputeOpOutcome
}

// compute_op.outcome: what a settled operation came to (§9.7), JSON. Its absorbed amount is always zero, the charge
// row's shape kept: URnetwork absorbs nothing (QD-1678), and a settlement or settled write naming it is refused.
type ComputeOpOutcome struct {
	// A verified substitution. Never the provider’s unchecked model string.
	ServedId        string       `json:"served_id,omitempty"`
	Units           ComputeUnits `json:"units"`
	AmountNanoUsd   int64        `json:"amount_nano_usd"`
	CostNanoUsd     int64        `json:"cost_nano_usd"`
	AbsorbedNanoUsd int64        `json:"absorbed_nano_usd"`
	EndTime         time.Time    `json:"end_time"`
	SettleTime      time.Time    `json:"settle_time"`
}

// The outcome as compute_op.outcome holds it, its times in UTC.
func (self *ComputeOpOutcome) Json() ([]byte, error) {
	utc := *self
	utc.EndTime = utc.EndTime.UTC()
	utc.SettleTime = utc.SettleTime.UTC()
	return json.Marshal(&utc)
}

// An outcome from compute_op.outcome, its units held to ParseComputeUnits' rules and every amount but a refund's
// non-negative: an outcome that is not §9.7's never reads as one.
func ParseComputeOpOutcome(data []byte) (*ComputeOpOutcome, error) {
	raw := struct {
		ServedId        string          `json:"served_id,omitempty"`
		Units           json.RawMessage `json:"units"`
		AmountNanoUsd   *int64          `json:"amount_nano_usd"`
		CostNanoUsd     *int64          `json:"cost_nano_usd"`
		AbsorbedNanoUsd *int64          `json:"absorbed_nano_usd"`
		EndTime         *time.Time      `json:"end_time"`
		SettleTime      *time.Time      `json:"settle_time"`
	}{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("compute op outcome: %w", err)
	}
	if raw.Units == nil || raw.AmountNanoUsd == nil || raw.CostNanoUsd == nil || raw.AbsorbedNanoUsd == nil ||
		raw.EndTime == nil || raw.SettleTime == nil {
		return nil, fmt.Errorf("compute op outcome: a field is missing")
	}
	units, err := ParseComputeUnits(raw.Units)
	if err != nil {
		return nil, err
	}
	// a refund's cost moves only as far as the provider's bill moved, so only a refund's may be negative (§9.6)
	if (*raw.CostNanoUsd < 0 && 0 <= *raw.AmountNanoUsd) || *raw.AbsorbedNanoUsd < 0 {
		return nil, fmt.Errorf("compute op outcome: a negative cost or absorbed amount")
	}
	return &ComputeOpOutcome{
		Units: units, ServedId: raw.ServedId,
		AmountNanoUsd:   *raw.AmountNanoUsd,
		CostNanoUsd:     *raw.CostNanoUsd,
		AbsorbedNanoUsd: *raw.AbsorbedNanoUsd,
		EndTime:         raw.EndTime.UTC(),
		SettleTime:      raw.SettleTime.UTC(),
	}, nil
}

// compute_settle's shard for a network: the network id's first two bytes over the settings' shard count, so a
// network's operations always fall to one shard. Zero where the count is not positive.
func ComputeOpShard(settings *ComputeLedgerSettings, networkId operator.Id) int16 {
	if settings.SettleShardCount <= 0 {
		return 0
	}
	return int16((int(networkId[0])<<8 | int(networkId[1])) % settings.SettleShardCount)
}

// §9.8's two auto-renew modes, as compute_auto_renew.mode holds them.
type ComputeAutoRenewMode int16

const (
	// A top-up of pack P when the balance falls below T, on the card its payer saved for it: Stripe only.
	ComputeAutoRenewModeThreshold ComputeAutoRenewMode = 1
	// M credits on the same day each month: a Stripe subscription or a store subscription.
	ComputeAutoRenewModeMonthly ComputeAutoRenewMode = 2
)

// Why threshold top-up turned off (§9.8), as compute_auto_renew.off_reason holds it.
type ComputeAutoRenewOffReason int16

const (
	// A charge asked for authentication: a link was emailed, and threshold waits for the owner.
	ComputeAutoRenewOffAuthenticationRequired ComputeAutoRenewOffReason = 1
	// The third failure in a row.
	ComputeAutoRenewOffFailed ComputeAutoRenewOffReason = 2
	// The payer left the network, or lost the role that let them buy, and their card was detached.
	ComputeAutoRenewOffPayerLeft ComputeAutoRenewOffReason = 3
)

// compute_auto_renew: one network's mode (§9.8, compute-6).
type ComputeAutoRenew struct {
	NetworkId operator.Id
	Mode      ComputeAutoRenewMode
	Enabled   bool
	// The market the monthly plan runs on; Stripe for threshold.
	Market ComputeMarket
	// Threshold's T, P (in credits) and L; nil for monthly.
	BelowNanoUsd      *int64
	PackCredits       *int64
	MonthLimitNanoUsd *int64
	// Monthly's M; nil for threshold.
	MonthlyCredits *int64
	// The member whose card it charges, who saved it for this (§9.5); nil while none is saved, and for a store's.
	PayerMemberId *operator.Id
	// The payer's Stripe customer for this network and its saved payment method, or the plan's subscription.
	StripeCustomerId      *string
	StripePaymentMethodId *string
	StripeSubscriptionId  *string
	OffReason             *ComputeAutoRenewOffReason
	TopUpDay              *time.Time
	TopUpDayCount         int32
	FailureDayCount       int32
	FailureRunCount       int32
	TopUpMonth            *time.Time
	TopUpMonthNanoUsd     int64
	NextRetryTime         *time.Time
	UpdateTime            time.Time
	// A store's monthly plan: its own subscription, kept across its renewals, the App Store's original transaction id
	// or Play's purchase token; nil for a Stripe plan and for threshold.
	StoreRef *string
	// When the plan that MonthlyCredits names begins, where it was chosen for a renewal that is to come
	// (compute_tier_renewal.go); nil for one that holds already or was paid for at once.
	MonthlyStartTime *time.Time
}

// What a dispute came to (D-BAL-11), as compute_dispute.state holds it.
type ComputeDisputeState int16

const (
	ComputeDisputeStateOpen     ComputeDisputeState = 1
	ComputeDisputeStateUpheld   ComputeDisputeState = 2
	ComputeDisputeStateRejected ComputeDisputeState = 3
)

// compute_dispute: a device's charge_mismatch (§6.7, compute-8).
type ComputeDispute struct {
	RequestId     operator.Id
	NetworkId     operator.Id
	Provider      int16
	DeviceUnits   ComputeUnits
	ProviderUnits ComputeUnits
	// The charge it holds.
	ChargeId   *operator.Id
	State      ComputeDisputeState
	CreateTime time.Time
	UpdateTime time.Time
}

// A budget's period (§16.4), as compute_budget_raise.period holds it.
type ComputeBudgetPeriod int16

const (
	// The UTC day.
	ComputeBudgetPeriodDay ComputeBudgetPeriod = 1
	// The UTC month.
	ComputeBudgetPeriodMonth ComputeBudgetPeriod = 2
	// One run, which the device's Harness bounds: kept for kind 21's record, never a broker counter.
	ComputeBudgetPeriodRun ComputeBudgetPeriod = 3
)

// The period's word, or period<n> for a number §16.3 does not name.
func (self ComputeBudgetPeriod) String() string {
	switch self {
	case ComputeBudgetPeriodDay:
		return "day"
	case ComputeBudgetPeriodMonth:
		return "month"
	case ComputeBudgetPeriodRun:
		return "run"
	}
	return fmt.Sprintf("period%d", int(self))
}

// compute_budget_raise: one raise kind 21 approved (§16.3, compute-6), unique by approval and use, and by effect key.
type ComputeBudgetRaise struct {
	ApprovalId  operator.Id
	ApprovalUse int32
	EffectKey   operator.Id
	NetworkId   operator.Id
	SubjectId   operator.Id
	Period      ComputeBudgetPeriod
	// The raised cap.
	AmountNanoUsd int64
	ExpireTime    time.Time
	CreateTime    time.Time
}

// compute_promo_code: one of URnetwork's promotion codes (§9.11, compute-2), held as a keyed hash of the code, its
// case folded.
type ComputePromoCode struct {
	CodeId   operator.Id
	CodeHash []byte
	Campaign string
	// At most $10.
	AmountNanoUsd  int64
	RedeemMaxCount int64
	RedeemCount    int64
	// The last UTC day it redeems.
	LastDay         time.Time
	PaidLotRequired bool
	// Who made it and why: an operator's name and words about a campaign, never a person's content.
	CreatedBy  string
	Reason     string
	CreateTime time.Time
}

// compute_promo_redemption: one network's redemption of one code (§9.11, compute-2), unique per code and network.
type ComputePromoRedemption struct {
	RedemptionId operator.Id
	CodeId       operator.Id
	NetworkId    operator.Id
	LotId        operator.Id
	// The redeeming sidecar's opaque id.
	SidecarId  operator.Id
	RedeemTime time.Time
}

// compute_payer: a payer's keyed hash and first purchase day, kept apart from any network (§9.11, compute-2).
type ComputePayer struct {
	PayerHash        []byte
	FirstPurchaseDay time.Time
}

// compute_payer_day: a payer's purchases on one UTC day, apart from any network (§9.11, compute-2).
type ComputePayerDay struct {
	PayerHash     []byte
	Day           time.Time
	AmountNanoUsd int64
}

// compute_terms: one clause of the compute terms a network accepted, by whom and when (§21.9, compute-2).
type ComputeTerms struct {
	NetworkId operator.Id
	// The clause, such as web_search.
	Clause       string
	TermsVersion int64
	// The accepting user's opaque id.
	UserId     operator.Id
	AcceptTime time.Time
}

// compute_tier: a network's compute tier (DESIGN-SECOND-PASS.md §48.5, §48.17; compute-6), one a network.
type ComputeTier struct {
	NetworkId operator.Id
	Tier      ComputeTierLevel
	// Where it was bought: Stripe, the App Store or Play, as a lot's market.
	Market ComputeMarket
	// Stripe's subscription id, or the store's original transaction or purchase.
	MarketRef   string
	PeriodStart time.Time
	// Its next renewal.
	PeriodEnd  time.Time
	State      ComputeTierState
	UpdateTime time.Time
	// The sidecar whose app first reported the store's purchase (§48.6); nil for Stripe's and for one no app reported.
	StoreSidecarId *operator.Id
}

// Whether the row is one §48.17 allows: a tier, a store or Stripe, a reference, a period that ends after it starts,
// and a state.
func (self *ComputeTier) Check() error {
	switch {
	case !self.Tier.Valid():
		return fmt.Errorf("compute tier: %s is no tier", self.Tier)
	case self.Market != ComputeMarketStripe && self.Market != ComputeMarketAppStore && self.Market != ComputeMarketGooglePlay:
		return fmt.Errorf("compute tier: %s sells no tier", self.Market)
	case self.MarketRef == "":
		return fmt.Errorf("compute tier: no market reference")
	case !self.PeriodStart.Before(self.PeriodEnd):
		return fmt.Errorf("compute tier: a period that does not end after it starts")
	case !self.State.Valid():
		return fmt.Errorf("compute tier: %s is no state", self.State)
	case self.StoreSidecarId != nil && !self.Market.Store():
		return fmt.Errorf("compute tier: %s's tier names a store's device", self.Market)
	}
	return nil
}

// compute_reserve: credit set aside (DESIGN-SECOND-PASS.md §48.11, §48.13, §48.17; compute-4): an enclave's month,
// which only its enclave's enclave_run and enclave_disk charges draw, or a network's storage retention, which only its
// storage charges draw. Neither available nor the balance §9.9's states read counts what an open reserve has yet to pay
// for (§9.7). A return goes to the balance as credits, never to a card.
type ComputeReserve struct {
	ReserveId operator.Id
	Kind      ComputeReserveKind
	// Kind 1's enclave; nil for kind 2.
	EnclaveId *operator.Id
	// Kind 1: its period's start; kind 2: when the network's hosted store first held bytes.
	PeriodStart time.Time
	NetworkId   operator.Id
	// Kind 1: 30 days on, or the tier's next renewal; nil for kind 2.
	PeriodEnd *time.Time
	// Kind 1: the period's price at the reserve's catalog version; kind 2: what the reserve holds now.
	AmountNanoUsd int64
	// Kind 2: held bytes × 0.05 a GB-month × 720/730 at the last recompute; nil for kind 1.
	TargetNanoUsd *int64
	// Kind 2: the logical bytes that recompute covered, live and retained; nil for kind 1.
	HeldBytes *int64
	// What its enclave_run and enclave_disk, or storage, charges took.
	DrawnNanoUsd int64
	// What an early end, or a shrinking target, returned to the balance; nil before any return.
	ReturnedNanoUsd *int64
	// When it ended: a stop, a failure, a removal, its period's end, or a cut; nil while open.
	EndTime *time.Time
	Source  ComputeReserveSource
	// Whether it renews at its period's end.
	Renew bool
}

// Whether the row is one §48.17 allows for its kind: kind 1 names its enclave and its period's end, after its start,
// and no target or held bytes; kind 2 names no enclave and no period's end, and its target and held bytes; every
// amount zero or more.
func (self *ComputeReserve) Check() error {
	if !self.Source.Valid() {
		return fmt.Errorf("compute reserve: %s is no source", self.Source)
	}
	if self.AmountNanoUsd < 0 || self.DrawnNanoUsd < 0 || (self.ReturnedNanoUsd != nil && *self.ReturnedNanoUsd < 0) {
		return fmt.Errorf("compute reserve: a negative amount")
	}
	switch self.Kind {
	case ComputeReserveKindEnclaveMonth:
		switch {
		case self.EnclaveId == nil:
			return fmt.Errorf("compute reserve: an enclave's month names no enclave")
		case self.PeriodEnd == nil || !self.PeriodStart.Before(*self.PeriodEnd):
			return fmt.Errorf("compute reserve: an enclave's month needs a period that ends after it starts")
		case self.TargetNanoUsd != nil || self.HeldBytes != nil:
			return fmt.Errorf("compute reserve: an enclave's month holds no storage target")
		case self.Source == ComputeReserveSourceHourlyRecompute:
			return fmt.Errorf("compute reserve: the hourly recompute makes no enclave's month")
		}
	case ComputeReserveKindStorageRetention:
		switch {
		case self.EnclaveId != nil:
			return fmt.Errorf("compute reserve: storage retention names no enclave")
		case self.PeriodEnd != nil:
			return fmt.Errorf("compute reserve: storage retention has no period's end")
		case self.TargetNanoUsd == nil || self.HeldBytes == nil || *self.TargetNanoUsd < 0 || *self.HeldBytes < 0:
			return fmt.Errorf("compute reserve: storage retention needs its target and held bytes")
		}
	default:
		return fmt.Errorf("compute reserve: %s is no kind", self.Kind)
	}
	return nil
}

// compute_paygo: a network's pay as you go (DESIGN-SECOND-PASS.md §48.9, §48.17; compute-6), one a network, set up on
// ur.io's signed-in page alone.
type ComputePaygo struct {
	NetworkId operator.Id
	// The metered Stripe subscription, a Team's own (§48.10).
	StripeSub string
	// T, the balance (holds left out) a block is added below.
	ThresholdNanoUsd int64
	// The billing threshold Stripe invoices at, at most PaygoFirstBillAtMaxNanoUsd until FirstPaid.
	BillAtNanoUsd int64
	// The month's cap, past which no block is added.
	CapNanoUsd  int64
	PeriodStart time.Time
	// This period's blocks.
	PeriodBlocksNanoUsd int64
	// Whether the network's first pay-as-you-go invoice was paid.
	FirstPaid  bool
	State      ComputePaygoState
	UpdateTime time.Time
	// Why the last setup that a person finished isn't used, empty for none. No column of the table
	// (compute_paygo_setup_ended.go).
	SetupRefused ComputePaygoRefusal
}

// Whether the row is one §48.9 allows under settings: a subscription, positive amounts, a billing threshold within
// the first invoice's bound until it is paid, and a state. The period's blocks may pass a cap lowered after them.
func (self *ComputePaygo) Check(settings *ComputeLedgerSettings) error {
	switch {
	case self.StripeSub == "":
		return fmt.Errorf("compute paygo: no subscription")
	case self.ThresholdNanoUsd <= 0 || self.BillAtNanoUsd <= 0 || self.CapNanoUsd <= 0 || self.PeriodBlocksNanoUsd < 0:
		return fmt.Errorf("compute paygo: an amount out of range")
	case !self.FirstPaid && settings.PaygoFirstBillAtMaxNanoUsd < self.BillAtNanoUsd:
		return fmt.Errorf("compute paygo: a billing threshold above %d nano-USD before the first invoice is paid", settings.PaygoFirstBillAtMaxNanoUsd)
	case !self.State.Valid():
		return fmt.Errorf("compute paygo: %s is no state", self.State)
	}
	return nil
}
