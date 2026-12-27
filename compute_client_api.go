//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §14.3's api compute routes on SidecarApi (BAL-M12-17), on api's host as api/compute/x reads (host api,
// path /compute/x), each with the client's jwt as bearer, as /mail/status is, and each answered as JSON:
//
//	GET  /compute/balance        available, held, the balance the states read, the state, auto-renew, whether the
//	                             caller may buy and whether sales are open (Q-BAL-13), and §9.9's notice's enclaves
//	                             and indexer days
//	POST /compute/checkout       one Stripe Checkout for credits in $5 steps (§48.7) or a compute tier (§48.6)
//	GET  /compute/charges        per-request charges, a page at a time (§9.10's roles, filtered server-side)
//	GET  /compute/statement      a month's day rows and the lots bought or redeemed (§9.13)
//	GET  /compute/spend          §9.13's spend view: each charge kind's total since the first charge day and its recent
//	                             UTC days, net of refunds with the refunds apart, broken down by one dimension
//	POST /compute/refund         a Stripe lot's unspent part, within 30 days of its purchase (§9.12)
//	POST /compute/promo/redeem   one promotion code (§9.11)
//
// These are the formats the routes' handlers (BAL-M12-06 on) answer: the server answers ids and typed numbers alone
// (I-13, R-BAL-6), so every answer is read into these types, which hold nothing else, and any other field a body
// carries is dropped unread (§9.13's last sentence). An answer that lacks a required field, names a value outside its
// type, or holds more rows than ComputeClientSettings.AnswerMaxRowCount is refused whole (ErrSidecarApiReply), never
// taken in part. A refusal is a *SidecarApiError, its code §9.11's, §9.8's or §14.3's own (code_unknown, card_required,
// sales_closed, not_built ...). Arguments a route cannot take are refused before anything is sent
// (ErrSidecarApiArgs). A code, a Checkout url and a lot are never logged: a SidecarApiError names its route alone.
//
// Money is int64 nano-USD, USD × 10^9 (D-BAL-2), never a float; a credit is one dollar, and packs and plans are counted
// in credits. Times travel as Unix milliseconds and read as UTC; days as YYYY-MM-DD and months as YYYY-MM, both UTC
// (Q-BAL-8). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The routes, as errors name them.
const (
	computeBalanceRoute        = "GET /compute/balance"
	computeCheckoutRoute       = "POST /compute/checkout"
	computeChargesRoute        = "GET /compute/charges"
	computeStatementRoute      = "GET /compute/statement"
	computeSpendRoute          = "GET /compute/spend"
	computeRefundRoute         = "POST /compute/refund"
	computePromoRedeemRoute    = "POST /compute/promo/redeem"
	computeDayLayout           = "2006-01-02"
	computeMonthLayout         = "2006-01"
	computeCursorAlphabet      = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.~"
	computeCheckoutSchemeHttps = "https"
)

// A credit, one US dollar of compute, in nano-USD (D-BAL-2): the unit's identifier, as the ledger's ComputeCreditNanoUsd.
const computeCreditNanoUsd int64 = 1_000_000_000

// §14.3's and §9's refusal codes the device acts on, as api answers them in a refusal's code.
const (
	// The network's balance cannot pay (§9.9): grace or suspended.
	ComputeRefusalBalance = "compute_balance"
	// Credits are not sold yet: nothing the network may use can spend them (Q-BAL-13).
	ComputeRefusalSalesClosed = "sales_closed"
	// No Compute plan is sold yet: the enclave it promises can't run for the network.
	ComputeRefusalPlansClosed = "plans_closed"
	// The network's own devices hold its settings and files, and a plan needs them with URnetwork. ComputeTiers says it
	// ahead (NotForSale).
	ComputeRefusalOwnStorage = "own_storage"
	// The caller may not buy (§9.10): not an Owner, a Billing admin or a member granted compute:buy, or not an untagged
	// member device.
	ComputeRefusalMayNotBuy = "may_not_buy"
	// A mode turned on names no card its person saved for it in that act: buy a pack with the mode turned on (§9.5).
	ComputeRefusalCardRequired = "card_required"
	// The card a compute plan renews with did not pay a move to another tier: the plan stays as it was (§48.6).
	ComputeRefusalCardDeclined = "card_declined"
	// A purchase that would pass the $10,000 cap (§9.11).
	ComputeRefusalBalanceCap = "balance_cap"
	// A purchase or code past a day's load (§9.11).
	ComputeRefusalDailyLimit = "daily_limit"
	// §9.11's promotion code refusals.
	ComputeRefusalCodeUnknown      = "code_unknown"
	ComputeRefusalCodeEnded        = "code_ended"
	ComputeRefusalCodeRedeemed     = "code_redeemed"
	ComputeRefusalRedeemedRecently = "redeemed_recently"
	ComputeRefusalPaidLotRequired  = "paid_lot_required"
	ComputeRefusalRateLimited      = "rate_limited"
	// A refund of a lot past its 30 days, spent, or not a Stripe purchase (§9.12).
	ComputeRefusalNotRefundable = "not_refundable"
	// The route's handler is not built yet (BAL-M12-06's frame).
	ComputeRefusalNotBuilt = "not_built"
)

// What a charge is for (§9.6), as compute_charge.kind holds it.
type ComputeChargeKind int16

const (
	// One remote inference request.
	ComputeChargeKindInference ComputeChargeKind = 1
	// One enclave's running time.
	ComputeChargeKindEnclaveRun ComputeChargeKind = 2
	// Reserved for persistent enclave volumes, which are Later: never written at launch.
	ComputeChargeKindEnclaveDisk ComputeChargeKind = 3
	// Bytes an enclave sends out through its provider's own network.
	ComputeChargeKindEnclaveHostEgress ComputeChargeKind = 4
	// A support credit or debit naming no charge.
	ComputeChargeKindAdjustment ComputeChargeKind = 5
	// One web search.
	ComputeChargeKindWebSearch ComputeChargeKind = 6
	ComputeChargeKindStorage   ComputeChargeKind = 7
	// An agent's own payment, counted on its budgets alone (QD-1904).
	ComputeChargeKindX402Topup ComputeChargeKind = 8
)

// The kinds a charge may carry at launch: every one but enclave_disk.
var computeChargeKindsWritten = []ComputeChargeKind{
	ComputeChargeKindInference,
	ComputeChargeKindEnclaveRun,
	ComputeChargeKindEnclaveHostEgress,
	ComputeChargeKindAdjustment,
	ComputeChargeKindWebSearch,
	ComputeChargeKindStorage,
}

// §9.6's name, or kind<n> for a number §9.6 does not name.
func (self ComputeChargeKind) String() string {
	switch self {
	case ComputeChargeKindInference:
		return "inference"
	case ComputeChargeKindEnclaveRun:
		return "enclave_run"
	case ComputeChargeKindEnclaveDisk:
		return "enclave_disk"
	case ComputeChargeKindEnclaveHostEgress:
		return "enclave_host_egress"
	case ComputeChargeKindAdjustment:
		return "adjustment"
	case ComputeChargeKindWebSearch:
		return "web_search"
	case ComputeChargeKindStorage:
		return "storage"
	case ComputeChargeKindX402Topup:
		return "x402_topup"
	}
	return "kind" + strconv.Itoa(int(self))
}

// The service of §9.13's spend view a kind counts to.
func (self ComputeChargeKind) Service() ComputeService {
	switch self {
	case ComputeChargeKindInference:
		return ComputeServiceInference
	case ComputeChargeKindEnclaveRun, ComputeChargeKindEnclaveHostEgress, ComputeChargeKindEnclaveDisk:
		return ComputeServiceEnclaves
	case ComputeChargeKindWebSearch:
		return ComputeServiceWebSearch
	case ComputeChargeKindStorage:
		return ComputeServiceStorage
	}
	return ComputeServiceAdjustments
}

// §9.13's services: where credits went.
type ComputeService string

const (
	// Remote inference: kind 1.
	ComputeServiceInference ComputeService = "inference"
	// Enclaves: kinds 2 and 4, each its own line.
	ComputeServiceEnclaves ComputeService = "enclaves"
	// Web search: kind 6.
	ComputeServiceWebSearch ComputeService = "web_search"
	ComputeServiceStorage   ComputeService = "storage"
	// Adjustments: kind 5, net.
	ComputeServiceAdjustments ComputeService = "adjustments"
)

// §9.13's services that cost nothing, whose bytes count toward the transfer balance, which the view shows at no
// charge: web fetch, calendar calls and connected services' calls.
func ComputeServicesWithoutCharge() []string {
	return []string{"web_fetch", "calendar", "connected_services"}
}

// What a lot is (§9.4), as compute_lot.kind holds it.
type ComputeLotKind int16

const (
	ComputeLotKindPurchase     ComputeLotKind = 1
	ComputeLotKindSubscription ComputeLotKind = 2
	ComputeLotKindPromotion    ComputeLotKind = 3
	ComputeLotKindAdjustment   ComputeLotKind = 4
	ComputeLotKindPaygoBlock   ComputeLotKind = 5
)

// Where a lot came from (§9.4), as compute_lot.market holds it.
type ComputeMarket int16

const (
	ComputeMarketStripe     ComputeMarket = 1
	ComputeMarketAppStore   ComputeMarket = 2
	ComputeMarketGooglePlay ComputeMarket = 3
	ComputeMarketManual     ComputeMarket = 4
	ComputeMarketPromotion  ComputeMarket = 5
	ComputeMarketCrypto     ComputeMarket = 6
	ComputeMarketX402       ComputeMarket = 7
)

// The market's word: stripe, app_store, google_play, manual or promotion, or market<n> for one §9.4 does not name.
func (self ComputeMarket) String() string {
	switch self {
	case ComputeMarketStripe:
		return "stripe"
	case ComputeMarketAppStore:
		return "app_store"
	case ComputeMarketGooglePlay:
		return "google_play"
	case ComputeMarketManual:
		return "manual"
	case ComputeMarketPromotion:
		return "promotion"
	case ComputeMarketCrypto:
		return "crypto"
	case ComputeMarketX402:
		return "x402"
	}
	return "market" + strconv.Itoa(int(self))
}

// The market a word names, for the surfaces that take one: stripe, app_store or google_play, the three that sell.
func ParseComputeMarket(word string) (ComputeMarket, error) {
	for _, market := range []ComputeMarket{ComputeMarketStripe, ComputeMarketAppStore, ComputeMarketGooglePlay} {
		if market.String() == word {
			return market, nil
		}
	}
	return 0, fmt.Errorf("%w: not a market that sells compute credit", ErrSidecarApiArgs)
}

// One of §9.8's two auto-renew modes.
type ComputeAutoRenewMode string

const (
	// A top-up of pack P when the balance falls below T, on the card its payer saved for it: Stripe only.
	ComputeAutoRenewThreshold ComputeAutoRenewMode = "threshold"
	// M credits on the same day each month: a Stripe subscription, or a store subscription.
	ComputeAutoRenewMonthly ComputeAutoRenewMode = "monthly"
)

// Why threshold top-up is off where it was on (§9.8), as the balance and auto-renew routes answer it.
const (
	// A charge asked for authentication: a link was emailed, and threshold waits for the owner.
	ComputeAutoRenewOffAuthenticationRequired = "authentication_required"
	// The third failure in a row.
	ComputeAutoRenewOffFailed = "failed"
	// The payer left the network, or lost the role that let them buy, and their card was detached.
	ComputeAutoRenewOffPayerLeft = "payer_left"
)

// A charge's units (§9.4's typed columns), each a count: tokens, seconds in running, egress bytes and searches.
type ComputeUnits struct {
	InputTokens          int64 `json:"input_tokens"`
	OutputTokens         int64 `json:"output_tokens"`
	CachedTokens         int64 `json:"cached_tokens"`
	CacheWriteTokens     int64 `json:"cache_write_tokens"`
	CacheWriteLongTokens int64 `json:"cache_write_long_tokens,omitempty"`
	Seconds              int64 `json:"seconds"`
	EgressBytes          int64 `json:"egress_bytes"`
	Searches             int64 `json:"searches"`
	// A storage hour's stored bytes, on its own charge alone: no rollup keeps them, and no other kind names them.
	StoredBytes int64 `json:"stored_bytes,omitempty"`
}

// The sum of two units.
func (self ComputeUnits) add(other ComputeUnits) ComputeUnits {
	return ComputeUnits{
		InputTokens:          self.InputTokens + other.InputTokens,
		OutputTokens:         self.OutputTokens + other.OutputTokens,
		CachedTokens:         self.CachedTokens + other.CachedTokens,
		CacheWriteTokens:     self.CacheWriteTokens + other.CacheWriteTokens,
		CacheWriteLongTokens: self.CacheWriteLongTokens + other.CacheWriteLongTokens,
		Seconds:              self.Seconds + other.Seconds,
		EgressBytes:          self.EgressBytes + other.EgressBytes,
		Searches:             self.Searches + other.Searches,
		StoredBytes:          self.StoredBytes + other.StoredBytes,
	}
}

// What GET /compute/balance answers (§9.7, §9.9, §14.3).
type ComputeBalance struct {
	StorageReserve *ComputeStorageReserve `json:"storage_reserve"`
	Reserves       []*ComputeReserve      `json:"reserves"`
	// settled less unsettled charges less open holds: what admission reads.
	AvailableNanoUsd int64 `json:"available_nano_usd"`
	// Open holds and a running enclave's current 10 minutes, shown apart as held (§9.13).
	HeldNanoUsd int64 `json:"held_nano_usd"`
	// settled less unsettled charges less the running enclaves' accrued time, holds left out: what auto-renew and the
	// states read (§9.7).
	BalanceNanoUsd int64 `json:"balance_nano_usd"`
	// The unexpired promotional credit left, which pays no search (§9.11).
	PromoNanoUsd int64               `json:"promo_nano_usd"`
	State        ComputeAccountState `json:"state"`
	// The account's version, which rises at each change: what orders two reads.
	Version uint64 `json:"version"`
	// Both modes; a mode absent is off.
	AutoRenew *ComputeAutoRenew `json:"auto_renew"`
	// Whether the caller may buy (§9.10), so the apps offer credit only to one who may.
	MayBuy bool `json:"may_buy"`
	// The network keeps its own storage, so api knows nobody by this device's token and MayBuy is false: a person at the
	// device buys with their own sign-in (ComputePersonClient). It says nothing of who that is, nor that they may.
	BuysSignedIn bool `json:"buys_signed_in,omitempty"`
	// Whether credits are on sale: something the network may use can spend them (Q-BAL-13).
	SalesOpen bool `json:"sales_open"`
	// The network's log is on its own devices, so MayBuy is false for its owner's device too, and api takes the owner's
	// own sign-in for a purchase (D-CACL-9; ComputeTiers.OwnerSignIn).
	OwnerSignIn bool `json:"owner_sign_in,omitempty"`
	// From low on, the enclaves a suspension would stop (§9.9).
	AtRiskEnclaveIds []Id `json:"at_risk_enclave_ids"`
	// From low on, whole days the network's indexer enclave's reserve and grace leave; nil where it has none.
	IndexerDaysLeft *int64 `json:"indexer_days_left"`
	// The enclaves whose reserved month ends within 3 days and whose next month available can't cover (§48.13).
	MonthsDue []*ComputeMonthDue `json:"months_due,omitempty"`
	// The settlement time the figures are exact to.
	UpdateTime time.Time `json:"update_time"`
	// When the free balance expires, a year after the last credit added (DESIGN-SECOND-PASS.md §48.7, D-TIER-39): T7's
	// and `ur compute status`'s "Credits expire Dec 16, 2027". nil while the rule is not in force.
	CreditExpireTime *time.Time `json:"credit_expire_time,omitempty"`
	// The hosted content deadline, only on a suspended billing contact's device (§48.11).
	StorageDeleteTime *time.Time `json:"storage_delete_time,omitempty"`
	// The period under way, only on a person's own read whose role sees the network's spend (§9.10).
	Period *ComputeSpendPeriod `json:"period,omitempty"`
	// The storage the plan includes, which is used before the balance, only on a person's own read; nil where the network
	// has none to use, and from a server of before it.
	Storage *ComputeIncludedStorage `json:"storage,omitempty"`
	// When the account entered State, by the broker's clock; zero where the answer names none. Only this client's own
	// reading of an enclave's stop takes it (§11.11), so no surface answers it.
	stateTime time.Time
}

// The storage with URnetwork that a network's plan includes. What is held above it is charged each hour (§48.11).
type ComputeIncludedStorage struct {
	// A Team's is the pool of all its seats. Above 0.
	IncludedByteCount int64 `json:"included_byte_count"`
	HeldByteCount     int64 `json:"held_byte_count"`
	// What the included bytes would cost a month from the balance.
	MonthNanoUsd int64 `json:"month_nano_usd"`
}

// What a network used and set aside in its period under way: with what is available, all there was to use in it.
type ComputeSpendPeriod struct {
	// Midnight UTC of its first day.
	StartTime time.Time `json:"start_time"`
	// Whether it counts from the compute plan's last renewal; else it is the last 30 days.
	Plan            bool  `json:"plan"`
	UsedNanoUsd     int64 `json:"used_nano_usd"`
	SetAsideNanoUsd int64 `json:"set_aside_nano_usd"`
}

// One enclave's next month that the balance can't reserve yet: "mail-indexer's next month needs $4.32".
type ComputeMonthDue struct {
	EnclaveId   Id    `json:"enclave_id"`
	NeedNanoUsd int64 `json:"need_nano_usd"`
	// When the month it has now ends.
	PeriodEndMs int64 `json:"period_end_ms"`
}

// §9.8's two modes, as the balance and auto-renew routes answer them.
type ComputeAutoRenew struct {
	Threshold *ComputeThreshold `json:"threshold"`
	Monthly   *ComputeMonthly   `json:"monthly"`
}

// §9.8's threshold top-up.
type ComputeThreshold struct {
	On bool `json:"on"`
	// T: a top-up fires once the balance, holds left out, falls below it.
	BelowNanoUsd int64 `json:"below_nano_usd"`
	// P: the pack each top-up buys, in credits.
	PackCredits int64 `json:"pack_credits"`
	// L: the most top-ups charge in a calendar month.
	MonthLimitNanoUsd int64 `json:"month_limit_nano_usd"`
	// Why it is off where it was on: authentication_required, failed or payer_left; empty for none.
	OffReason string `json:"off_reason"`
	// The member whose card it charges, who saved it for this; nil while no card is saved.
	PayerMemberId *Id `json:"payer_member_id"`
	// Today's top-ups and failures, and the month's top-ups' sum (§9.8's limits).
	TopUpsToday   int64 `json:"top_ups_today"`
	FailuresToday int64 `json:"failures_today"`
	MonthNanoUsd  int64 `json:"month_nano_usd"`
}

// §9.8's monthly plan.
type ComputeMonthly struct {
	On bool `json:"on"`
	// M: the credits each month grants.
	Credits int64 `json:"credits"`
	// stripe, app_store or google_play.
	Market ComputeMarket `json:"market"`
	// The member who pays for it; nil for a store's, whose payer the store keeps.
	PayerMemberId *Id `json:"payer_member_id"`
}

// The legacy change shape, retained for older callers. All changes are refused locally.
type ComputeAutoRenewChange struct {
	Mode ComputeAutoRenewMode `json:"mode"`
	On   bool                 `json:"on"`
	// threshold's T, P and L
	BelowNanoUsd      int64 `json:"below_nano_usd,omitempty"`
	PackCredits       int64 `json:"pack_credits,omitempty"`
	MonthLimitNanoUsd int64 `json:"month_limit_nano_usd,omitempty"`
	// monthly's M
	Credits int64 `json:"credits,omitempty"`
}

// Checkout takes credits in §48.7's steps or a compute tier alone.
// Legacy renewal fields are retained for callers and refused before dispatch.
type ComputeCheckoutArgs struct {
	// The credits bought, a credit a dollar, in the settings' $5 steps from $5 to $500; zero for a tier.
	Credits int64 `json:"credits,omitempty"`
	// Deprecated. Manage pay as you go on the signed-in web page.
	AutoRenew ComputeAutoRenewMode `json:"auto_renew,omitempty"`
	// Deprecated. Any nonzero threshold amount is refused.
	BelowNanoUsd      int64 `json:"below_nano_usd,omitempty"`
	TopUpPackCredits  int64 `json:"top_up_pack_credits,omitempty"`
	MonthLimitNanoUsd int64 `json:"month_limit_nano_usd,omitempty"`
	// A compute tier (§48.5), alone; zero for credits.
	Tier ComputeTier `json:"tier,omitempty"`
	// The tier holds from the next renewal and nothing is charged now (compute_tier_renewal.go), where RenewsTier is
	// still what the plan renews as, zero for nothing.
	AtRenewal  bool        `json:"at_renewal,omitempty"`
	RenewsTier ComputeTier `json:"renews_tier,omitempty"`
}

// What POST /compute/checkout answers: the url a surface opens, which no log carries; or, for a tier the network
// already holds on Stripe, the change made in place, prorated, with no url.
type ComputeCheckout struct {
	Url        string    `json:"url,omitempty"`
	ExpireTime time.Time `json:"expire_time,omitempty"`
	Changed    bool      `json:"changed,omitempty"`
	// From when a change from the next renewal holds.
	StartMs int64 `json:"start_ms,omitempty"`
}

// What POST /compute/promo/redeem answers: the redemption's lot, which lapses at its expire time (§9.11).
type ComputeRedemption struct {
	LotId         Id        `json:"lot_id"`
	CreditNanoUsd int64     `json:"credit_nano_usd"`
	ExpireTime    time.Time `json:"expire_time"`
}

// What POST /compute/refund answers: the lot and what of it went back to the card (§9.12).
type ComputeRefund struct {
	LotId           Id    `json:"lot_id"`
	RefundedNanoUsd int64 `json:"refunded_nano_usd"`
}

// One per-request charge (§9.4's compute_charge): ids, units, amounts and times, and nothing of what it served.
type ComputeChargeRow struct {
	ChargeId ComputeChargeId   `json:"charge_id"`
	Kind     ComputeChargeKind `json:"kind"`
	// The request (inference, search), the enclave, the charge a refund returns, or a support case.
	SubjectRef Id `json:"subject_ref"`
	// Who caused it: a sidecar, the nil id for a support adjustment.
	SidecarId Id  `json:"sidecar_id"`
	AgentId   *Id `json:"agent_id"`
	// Whom it counts to; nil for the network's own line.
	MemberId      *Id    `json:"member_id"`
	EnclaveId     *Id    `json:"enclave_id"`
	CatalogId     string `json:"catalog_id"`
	DeclaredId    string `json:"declared_id,omitempty"`
	BindingBudget string `json:"binding_budget,omitempty"`
	// §4.6's provider code; 0 for none.
	Provider int16        `json:"provider"`
	Units    ComputeUnits `json:"units"`
	// What the network pays; negative for a refund.
	AmountNanoUsd int64 `json:"amount_nano_usd"`
	// Zero, kept for the record's shape: a direct call's charge past its budget reservation is in AmountNanoUsd, the
	// network's, since URnetwork absorbs nothing (Q-BAL-16 by the owner, QD-1678).
	AbsorbedNanoUsd int64 `json:"absorbed_nano_usd"`
	// What of a direct call's amount ran past its budget reservation, part of AmountNanoUsd: the "charged past the
	// budget's room" its line shows (QD-1713). Zero for every other charge.
	OverrunNanoUsd int64     `json:"overrun_nano_usd"`
	StartTime      time.Time `json:"start_time"`
	EndTime        time.Time `json:"end_time"`
	SettleTime     time.Time `json:"settle_time"`
}

// A charge's key: the 16 bytes of its operation key, which a random draw or a UUIDv5 makes, so not always a time
// ordered id.
type ComputeChargeId = Id

// One page of GET /compute/charges.
type ComputeCharges struct {
	Charges []*ComputeChargeRow `json:"charges"`
	// The next page's cursor, opaque; empty after the last page.
	NextCursor string `json:"next_cursor"`
}

// One day row of a statement (§9.4's compute_charge_day): a day, its dimensions, its units and sums.
type ComputeStatementRow struct {
	Day       string            `json:"day"`
	Kind      ComputeChargeKind `json:"kind"`
	SidecarId Id                `json:"sidecar_id"`
	AgentId   *Id               `json:"agent_id"`
	CatalogId string            `json:"catalog_id"`
	MemberId  *Id               `json:"member_id"`
	Provider  int16             `json:"provider"`
	EnclaveId *Id               `json:"enclave_id"`
	Units     ComputeUnits      `json:"units"`
	// Net of refunds, and the refunds, positive.
	AmountNanoUsd   int64 `json:"amount_nano_usd"`
	RefundedNanoUsd int64 `json:"refunded_nano_usd"`
	Count           int64 `json:"count"`
}

// One lot bought, granted or redeemed in a statement's month (§9.4's compute_lot), without its market's reference.
type ComputeLotRow struct {
	LotId            Id             `json:"lot_id"`
	Kind             ComputeLotKind `json:"kind"`
	Market           ComputeMarket  `json:"market"`
	AmountNanoUsd    int64          `json:"amount_nano_usd"`
	RemainingNanoUsd int64          `json:"remaining_nano_usd"`
	CreateTime       time.Time      `json:"create_time"`
	// A promotion's; nil for the rest.
	ExpireTime *time.Time `json:"expire_time"`
	// A refund's or a chargeback's.
	ReversedTime *time.Time `json:"reversed_time"`
	// What of a promotion was left at its expiry.
	LapsedNanoUsd *int64 `json:"lapsed_nano_usd"`
	// What of it went back to its card, zero for nothing.
	RefundedNanoUsd int64 `json:"refunded_nano_usd,omitempty"`
	// What of it a refund would return now, and until when one can be asked for (§9.12): zero and nil where none can,
	// and for a caller who may not refund.
	RefundableNanoUsd int64      `json:"refundable_nano_usd,omitempty"`
	RefundUntil       *time.Time `json:"refund_until,omitempty"`
}

// A time in which nothing could spend the network's credit, which made it last longer (§48.7).
type ComputeCreditExtension struct {
	// The days by which the end of the credit moved.
	DayCount  int       `json:"day_count"`
	StartTime time.Time `json:"start_time"`
	EndTime   time.Time `json:"end_time"`
}

// What GET /compute/statement answers.
type ComputeStatement struct {
	Month string                 `json:"month"`
	Rows  []*ComputeStatementRow `json:"rows"`
	Lots  []*ComputeLotRow       `json:"lots"`
	// Those that ended in the month, newest first; none from a service of before them.
	Extensions []*ComputeCreditExtension `json:"extensions,omitempty"`
	// The enclave months reserved, or ended, in the month; empty from a broker that lists none.
	Reserves []*ComputeReserve `json:"reserves"`
}

// The dimension §9.13's breakdowns read.
type ComputeSpendBy string

const (
	// No breakdown: each line's figures alone.
	ComputeSpendByNone     ComputeSpendBy = ""
	ComputeSpendByProvider ComputeSpendBy = "provider"
	// A model by its canonical name, or an enclave's shape.
	ComputeSpendByModel   ComputeSpendBy = "model"
	ComputeSpendByEnclave ComputeSpendBy = "enclave"
	// Whom each charge counts to, the network's own line among them.
	ComputeSpendByMember ComputeSpendBy = "member"
	// The recent days only: no total is kept by agent (Q-BAL-10).
	ComputeSpendByAgent ComputeSpendBy = "agent"
)

// The dimension a word names, for the surfaces that take one: none, provider, model, enclave, member or agent.
func ParseComputeSpendBy(word string) (ComputeSpendBy, error) {
	for _, by := range []ComputeSpendBy{ComputeSpendByNone, ComputeSpendByProvider, ComputeSpendByModel,
		ComputeSpendByEnclave, ComputeSpendByMember, ComputeSpendByAgent} {
		if string(by) == word {
			return by, nil
		}
	}
	return "", fmt.Errorf("%w: a breakdown is provider, model, enclave, member or agent", ErrSidecarApiArgs)
}

// One figure of the spend view: settled charges, net of refunds, with the refunds apart, the charges' count and their
// units. A refund adds to Refunded and nets out of Amount, and changes neither Count nor the units (§9.13).
type ComputeSpendFigures struct {
	AmountNanoUsd   int64        `json:"amount_nano_usd"`
	RefundedNanoUsd int64        `json:"refunded_nano_usd"`
	Count           int64        `json:"count"`
	Units           ComputeUnits `json:"units"`
}

// The sum of two figures.
func (self *ComputeSpendFigures) add(other *ComputeSpendFigures) *ComputeSpendFigures {
	return &ComputeSpendFigures{
		AmountNanoUsd:   self.AmountNanoUsd + other.AmountNanoUsd,
		RefundedNanoUsd: self.RefundedNanoUsd + other.RefundedNanoUsd,
		Count:           self.Count + other.Count,
		Units:           self.Units.add(other.Units),
	}
}

// One line of the spend view: one charge kind's total since the network's first charge day, its recent UTC days,
// and its rows by the view's dimension.
type ComputeSpendLine struct {
	Kind  ComputeChargeKind      `json:"kind"`
	Total *ComputeSpendFigures   `json:"total"`
	Days  []*ComputeSpendFigures `json:"days"`
	Rows  []*ComputeSpendRow     `json:"rows"`
}

// One row of a line's breakdown: its key, by the view's dimension, and its figures. A row by agent carries no total.
type ComputeSpendRow struct {
	// by provider: §4.6's code
	Provider *int16 `json:"provider"`
	// by model: the model's canonical name or the shape; nil for charges that name none
	CatalogId *string `json:"catalog_id"`
	// by enclave: nil for charges that name none
	EnclaveId *Id `json:"enclave_id"`
	// by member, and by agent the agent's member: nil for the network's own line
	MemberId *Id `json:"member_id"`
	// by agent: nil for calls no agent named
	AgentId *Id                    `json:"agent_id"`
	Total   *ComputeSpendFigures   `json:"total"`
	Days    []*ComputeSpendFigures `json:"days"`
}

// The row's units over the window's days together.
func (self *ComputeSpendRow) WindowUnits() ComputeUnits {
	units := ComputeUnits{}
	for _, day := range self.Days {
		if day != nil {
			units = units.add(day.Units)
		}
	}
	return units
}

// What GET /compute/spend answers (§9.13).
type ComputeSpend struct {
	By ComputeSpendBy `json:"by"`
	// The window's UTC days, oldest first, the last today so far.
	Days []string `json:"days"`
	// The network's first charge day, the totals' since; empty before any.
	FirstChargeDay string `json:"first_charge_day"`
	// The holds that count to the viewer: the network's for a role that sees it, else the member's (§9.13).
	HeldNanoUsd int64 `json:"held_nano_usd"`
	// compute_account.update_time: the settlement time every figure is exact to.
	UpdateTime time.Time           `json:"update_time"`
	Lines      []*ComputeSpendLine `json:"lines"`
}

// A route's url: the api's origin and path, with query when not empty.
func (self *SidecarApi) computeUrl(path string, query url.Values) string {
	if len(query) == 0 {
		return self.settings.ApiUrl + path
	}
	return self.settings.ApiUrl + path + "?" + query.Encode()
}

// The compute client's settings this api reads, its defaults where the host gave none.
func (self *SidecarApi) computeSettings() *ComputeClientSettings {
	if self.settings.Compute == nil {
		return DefaultComputeClientSettings()
	}
	return self.settings.Compute
}

// An answer that is not the route's, saying which field, never its value.
func computeReplyError(route string, format string, a ...any) error {
	return fmt.Errorf("sidecar api %s: %w: %s", route, ErrSidecarApiReply, fmt.Sprintf(format, a...))
}

// Arguments the route cannot take. Nothing was sent.
func computeArgsError(route string, format string, a ...any) error {
	return fmt.Errorf("sidecar api %s: %w: %s", route, ErrSidecarApiArgs, fmt.Sprintf(format, a...))
}

// A time from Unix milliseconds, UTC; the zero time for 0.
func computeTimeOf(millis int64) time.Time {
	if millis == 0 {
		return time.Time{}
	}
	return time.UnixMilli(millis).UTC()
}

// Whether day is a UTC day, YYYY-MM-DD, in its one form.
func computeDayValid(day string) bool {
	parsed, err := time.ParseInLocation(computeDayLayout, day, time.UTC)
	return err == nil && parsed.Format(computeDayLayout) == day
}

// Whether month is a UTC month, YYYY-MM, in its one form.
func computeMonthValid(month string) bool {
	parsed, err := time.ParseInLocation(computeMonthLayout, month, time.UTC)
	return err == nil && parsed.Format(computeMonthLayout) == month
}

// Whether id is a catalog id as a charge may name one: ASCII without spaces or controls, within the label bound, so
// one that is no model's still travels as an id; the labeler holds it to §6.3's grammar before it shows it.
func computeCatalogIdValid(catalogId string, settings *ComputeClientSettings) bool {
	if catalogId == "" || settings.LabelMaxCharacterCount < len(catalogId) {
		return false
	}
	for i := 0; i < len(catalogId); i += 1 {
		if catalogId[i] <= ' ' || '~' < catalogId[i] {
			return false
		}
	}
	return true
}

// Whether a charge kind is one a charge may carry.
func computeChargeKindValid(kind ComputeChargeKind) bool {
	return slices.Contains(computeChargeKindsWritten, kind)
}

// GET /compute/balance's body, every required field a pointer, so an absent one is told from a zero.
type computeBalanceAnswer struct {
	StorageReserve   *ComputeStorageReserve `json:"storage_reserve"`
	AvailableNanoUsd *int64                 `json:"available_nano_usd"`
	HeldNanoUsd      *int64                 `json:"held_nano_usd"`
	BalanceNanoUsd   *int64                 `json:"balance_nano_usd"`
	PromoNanoUsd     int64                  `json:"promo_nano_usd"`
	State            *ComputeAccountState   `json:"state"`
	Version          *uint64                `json:"version"`
	// Absent where no change of a state set it.
	StateTimeMs      *int64                  `json:"state_time_ms"`
	AutoRenew        *computeAutoRenewAnswer `json:"auto_renew"`
	MayBuy           *bool                   `json:"may_buy"`
	BuysSignedIn     bool                    `json:"buys_signed_in"`
	SalesOpen        *bool                   `json:"sales_open"`
	OwnerSignIn      bool                    `json:"owner_sign_in"`
	AtRiskEnclaveIds []Id                    `json:"at_risk_enclave_ids"`
	IndexerDaysLeft  *int64                  `json:"indexer_days_left"`
	MonthsDue        []*ComputeMonthDue      `json:"months_due"`
	UpdateTimeMs     *int64                  `json:"update_time_ms"`
	// Absent while the rule is not in force (§48.7).
	CreditExpireTimeMs *int64 `json:"credit_expire_time_ms"`
	// Only the server may select a billing contact. Older answers omit the notice.
	StorageDeleteTimeMs *int64 `json:"storage_delete_time_ms"`
	StorageDeleteNotice bool   `json:"storage_delete_notice"`
	// Absent where it was not asked for, and for a role that does not see the network's spend.
	Period *computeSpendPeriodAnswer `json:"period"`
	// Absent where the network has none to use, and from a server of before it.
	Storage *computeIncludedStorageAnswer `json:"storage"`
}

// storage's body.
type computeIncludedStorageAnswer struct {
	IncludedByteCount *int64 `json:"included_byte_count"`
	HeldByteCount     *int64 `json:"held_byte_count"`
	MonthNanoUsd      *int64 `json:"month_nano_usd"`
}

// The included storage an answer names, held to its shape; nil where it names none.
func (self *computeIncludedStorageAnswer) read(route string) (*ComputeIncludedStorage, error) {
	if self == nil {
		return nil, nil
	}
	if self.IncludedByteCount == nil || self.HeldByteCount == nil || self.MonthNanoUsd == nil {
		return nil, computeReplyError(route, "included storage without its size, use or price")
	}
	if *self.IncludedByteCount <= 0 || *self.HeldByteCount < 0 || *self.MonthNanoUsd < 0 {
		return nil, computeReplyError(route, "included storage of no size or with a negative figure")
	}
	return &ComputeIncludedStorage{IncludedByteCount: *self.IncludedByteCount, HeldByteCount: *self.HeldByteCount, MonthNanoUsd: *self.MonthNanoUsd}, nil
}

// period's body.
type computeSpendPeriodAnswer struct {
	StartTimeMs     *int64 `json:"start_time_ms"`
	Plan            bool   `json:"plan"`
	UsedNanoUsd     *int64 `json:"used_nano_usd"`
	SetAsideNanoUsd *int64 `json:"set_aside_nano_usd"`
}

// The period an answer names, held to its shape; nil where it names none.
func (self *computeSpendPeriodAnswer) read(route string) (*ComputeSpendPeriod, error) {
	if self == nil {
		return nil, nil
	}
	if self.StartTimeMs == nil || self.UsedNanoUsd == nil || self.SetAsideNanoUsd == nil {
		return nil, computeReplyError(route, "a period without its start, use or what is set aside")
	}
	if *self.StartTimeMs <= 0 || *self.UsedNanoUsd < 0 || *self.SetAsideNanoUsd < 0 {
		return nil, computeReplyError(route, "a period with a negative figure")
	}
	return &ComputeSpendPeriod{
		StartTime: computeTimeOf(*self.StartTimeMs), Plan: self.Plan,
		UsedNanoUsd: *self.UsedNanoUsd, SetAsideNanoUsd: *self.SetAsideNanoUsd,
	}, nil
}

// The legacy renewal state nested in the balance reply.
type computeAutoRenewAnswer struct {
	Threshold *computeThresholdAnswer `json:"threshold"`
	Monthly   *computeMonthlyAnswer   `json:"monthly"`
}

// threshold's body.
type computeThresholdAnswer struct {
	On                *bool  `json:"on"`
	BelowNanoUsd      int64  `json:"below_nano_usd"`
	PackCredits       int64  `json:"pack_credits"`
	MonthLimitNanoUsd int64  `json:"month_limit_nano_usd"`
	OffReason         string `json:"off_reason"`
	PayerMemberId     *Id    `json:"payer_member_id"`
	TopUpsToday       int64  `json:"top_ups_today"`
	FailuresToday     int64  `json:"failures_today"`
	MonthNanoUsd      int64  `json:"month_nano_usd"`
}

// monthly's body.
type computeMonthlyAnswer struct {
	On            *bool         `json:"on"`
	Credits       int64         `json:"credits"`
	Market        ComputeMarket `json:"market"`
	PayerMemberId *Id           `json:"payer_member_id"`
}

// The modes an answer names, held to their shapes: a mode absent is off, an off reason is a code, never text, and no
// amount is negative.
func (self *computeAutoRenewAnswer) read(route string) (*ComputeAutoRenew, error) {
	autoRenew := &ComputeAutoRenew{
		Threshold: &ComputeThreshold{},
		Monthly:   &ComputeMonthly{},
	}
	if self == nil {
		return autoRenew, nil
	}
	if threshold := self.Threshold; threshold != nil {
		if threshold.On == nil {
			return nil, computeReplyError(route, "threshold without on")
		}
		if threshold.OffReason != "" && !isSidecarApiCode(threshold.OffReason) {
			return nil, computeReplyError(route, "threshold's off reason is not a code")
		}
		if threshold.BelowNanoUsd < 0 || threshold.PackCredits < 0 || threshold.MonthLimitNanoUsd < 0 ||
			threshold.TopUpsToday < 0 || threshold.FailuresToday < 0 || threshold.MonthNanoUsd < 0 {
			return nil, computeReplyError(route, "a negative threshold figure")
		}
		autoRenew.Threshold = &ComputeThreshold{
			On:                *threshold.On,
			BelowNanoUsd:      threshold.BelowNanoUsd,
			PackCredits:       threshold.PackCredits,
			MonthLimitNanoUsd: threshold.MonthLimitNanoUsd,
			OffReason:         threshold.OffReason,
			PayerMemberId:     computeIdCopy(threshold.PayerMemberId),
			TopUpsToday:       threshold.TopUpsToday,
			FailuresToday:     threshold.FailuresToday,
			MonthNanoUsd:      threshold.MonthNanoUsd,
		}
	}
	if monthly := self.Monthly; monthly != nil {
		if monthly.On == nil {
			return nil, computeReplyError(route, "monthly without on")
		}
		if monthly.Credits < 0 {
			return nil, computeReplyError(route, "a negative monthly plan")
		}
		if monthly.Market != 0 && monthly.Market != ComputeMarketStripe && monthly.Market != ComputeMarketAppStore &&
			monthly.Market != ComputeMarketGooglePlay {
			return nil, computeReplyError(route, "monthly's market")
		}
		autoRenew.Monthly = &ComputeMonthly{
			On:            *monthly.On,
			Credits:       monthly.Credits,
			Market:        monthly.Market,
			PayerMemberId: computeIdCopy(monthly.PayerMemberId),
		}
	}
	return autoRenew, nil
}

// A copy of an optional id.
func computeIdCopy(id *Id) *Id {
	if id == nil {
		return nil
	}
	copied := *id
	return &copied
}

// GET /compute/balance (§14.3): the token's network's balance as the caller may see it. Never the packet path.
func (self *SidecarApi) ComputeBalance(ctx context.Context) (*ComputeBalance, error) {
	return self.computeBalance(ctx, nil)
}

// The same with the period under way. A server from before the period refuses the question as a bad request, and then
// answers the balance alone.
func (self *SidecarApi) ComputeBalanceWithPeriod(ctx context.Context) (*ComputeBalance, error) {
	balance, err := self.computeBalance(ctx, url.Values{"with": []string{"period"}})
	var refusal *SidecarApiError
	if errors.As(err, &refusal) && refusal.Status == http.StatusBadRequest {
		return self.computeBalance(ctx, nil)
	}
	return balance, err
}

// ComputeBalance with a query of its own.
func (self *SidecarApi) computeBalance(ctx context.Context, query url.Values) (*ComputeBalance, error) {
	answer := &computeBalanceAnswer{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     computeBalanceRoute,
		operation: "compute_balance",
		method:    "GET",
		url:       self.computeUrl("/compute/balance", query),
		bearer:    true,
	}, nil, answer)
	if err != nil {
		return nil, err
	}
	if answer.AvailableNanoUsd == nil || answer.HeldNanoUsd == nil || answer.BalanceNanoUsd == nil || answer.State == nil ||
		answer.Version == nil || answer.MayBuy == nil || answer.SalesOpen == nil || answer.UpdateTimeMs == nil {
		return nil, computeReplyError(computeBalanceRoute, "a required field is absent")
	}
	if !answer.State.Valid() {
		return nil, computeReplyError(computeBalanceRoute, "an unknown state")
	}
	if *answer.HeldNanoUsd < 0 || answer.PromoNanoUsd < 0 || *answer.UpdateTimeMs < 0 {
		return nil, computeReplyError(computeBalanceRoute, "a negative hold, promotion or time")
	}
	if answer.IndexerDaysLeft != nil && *answer.IndexerDaysLeft < 0 {
		return nil, computeReplyError(computeBalanceRoute, "a negative count of the indexer's days")
	}
	if answer.StateTimeMs != nil && *answer.StateTimeMs <= 0 {
		return nil, computeReplyError(computeBalanceRoute, "a state's time that is no time")
	}
	if answer.CreditExpireTimeMs != nil && *answer.CreditExpireTimeMs <= 0 {
		return nil, computeReplyError(computeBalanceRoute, "a credit expiry that is no time")
	}
	if answer.StorageDeleteTimeMs != nil && (*answer.StorageDeleteTimeMs <= 0 || 9999 < computeTimeOf(*answer.StorageDeleteTimeMs).Year()) {
		return nil, computeReplyError(computeBalanceRoute, "invalid storage deletion time")
	}
	if self.computeSettings().AnswerMaxRowCount < len(answer.AtRiskEnclaveIds) {
		return nil, computeReplyError(computeBalanceRoute, "past %d enclaves", self.computeSettings().AnswerMaxRowCount)
	}
	if self.computeSettings().AnswerMaxRowCount < len(answer.MonthsDue) {
		return nil, computeReplyError(computeBalanceRoute, "past %d months due", self.computeSettings().AnswerMaxRowCount)
	}
	for _, month := range answer.MonthsDue {
		if month == nil || month.EnclaveId == (Id{}) || month.NeedNanoUsd <= 0 || month.PeriodEndMs <= 0 {
			return nil, computeReplyError(computeBalanceRoute, "a month due with no enclave, price or end")
		}
	}
	if row := answer.StorageReserve; row != nil && (row.AmountNanoUsd < 0 || row.HeldBytes < 0 || row.TargetNanoUsd < 0) {
		return nil, computeReplyError(computeBalanceRoute, "a negative storage reserve")
	}
	autoRenew, err := answer.AutoRenew.read(computeBalanceRoute)
	if err != nil {
		return nil, err
	}
	period, err := answer.Period.read(computeBalanceRoute)
	if err != nil {
		return nil, err
	}
	storage, err := answer.Storage.read(computeBalanceRoute)
	if err != nil {
		return nil, err
	}
	balance := &ComputeBalance{
		Period:           period,
		Storage:          storage,
		AvailableNanoUsd: *answer.AvailableNanoUsd,
		StorageReserve:   answer.StorageReserve,
		HeldNanoUsd:      *answer.HeldNanoUsd,
		BalanceNanoUsd:   *answer.BalanceNanoUsd,
		PromoNanoUsd:     answer.PromoNanoUsd,
		State:            *answer.State,
		Version:          *answer.Version,
		AutoRenew:        autoRenew,
		MayBuy:           *answer.MayBuy,
		BuysSignedIn:     answer.BuysSignedIn && !*answer.MayBuy,
		SalesOpen:        *answer.SalesOpen,
		OwnerSignIn:      answer.OwnerSignIn,
		AtRiskEnclaveIds: slices.Clone(answer.AtRiskEnclaveIds),
		IndexerDaysLeft:  answer.IndexerDaysLeft,
		MonthsDue:        answer.MonthsDue,
		UpdateTime:       computeTimeOf(*answer.UpdateTimeMs),
	}
	if balance.AtRiskEnclaveIds == nil {
		balance.AtRiskEnclaveIds = []Id{}
	}
	if answer.StateTimeMs != nil {
		balance.stateTime = computeTimeOf(*answer.StateTimeMs)
	}
	if answer.CreditExpireTimeMs != nil {
		expire := computeTimeOf(*answer.CreditExpireTimeMs)
		balance.CreditExpireTime = &expire
	}
	if answer.StorageDeleteNotice && answer.StorageDeleteTimeMs != nil && answer.StorageReserve != nil &&
		0 < answer.StorageReserve.HeldBytes && balance.MayBuy && balance.State == ComputeAccountStateSuspended {
		deadline := computeTimeOf(*answer.StorageDeleteTimeMs)
		balance.StorageDeleteTime = &deadline
	}
	return balance, nil
}

// Whether a Checkout url is one a surface may open: https, a host CheckoutHosts names, no user, within the bound.
func computeCheckoutUrlValid(checkoutUrl string, settings *ComputeClientSettings) bool {
	if checkoutUrl == "" || settings.CheckoutUrlMaxByteCount < len(checkoutUrl) {
		return false
	}
	parsed, err := url.Parse(checkoutUrl)
	if err != nil || parsed.Scheme != computeCheckoutSchemeHttps || parsed.User != nil || parsed.Opaque != "" {
		return false
	}
	return slices.Contains(settings.CheckoutHosts, parsed.Host)
}

// Whether credits is a purchase §48.7 sells: a whole number of the settings' steps within their range, a credit a
// dollar, as api's ledger checks it again; what a surface checks before it asks for a Checkout.
func ComputeCreditsSold(settings *ComputeClientSettings, credits int64) bool {
	if credits <= 0 || settings.CreditStepNanoUsd <= 0 || settings.CreditMaxNanoUsd/computeCreditNanoUsd < credits {
		return false
	}
	amount := credits * computeCreditNanoUsd
	return settings.CreditMinNanoUsd <= amount && amount <= settings.CreditMaxNanoUsd && amount%settings.CreditStepNanoUsd == 0
}

// A legacy renewal request must never reach a peer that still accepts it (QD-2190).
func computeRenewalUnavailable() error {
	return computeArgsError("compute", "manage pay as you go on the signed-in web page")
}

// POST /compute/checkout opens one purchase. Check a private copy and
// send the same values, including when an older broker accepts legacy fields.
func (self *SidecarApi) ComputeCheckout(ctx context.Context, args *ComputeCheckoutArgs) (*ComputeCheckout, error) {
	settings := self.computeSettings()
	purchase, err := computeCheckoutArgsOf(settings, args)
	if err != nil {
		return nil, err
	}
	return self.computeCheckoutSend(ctx, settings, purchase)
}

// A copy of args, checked: credits on sale, or a plan alone.
func computeCheckoutArgsOf(settings *ComputeClientSettings, args *ComputeCheckoutArgs) (*ComputeCheckoutArgs, error) {
	if args == nil {
		return nil, computeArgsError(computeCheckoutRoute, "no purchase")
	}
	purchase := *args
	if purchase.AutoRenew != "" || purchase.BelowNanoUsd != 0 || purchase.TopUpPackCredits != 0 || purchase.MonthLimitNanoUsd != 0 {
		return nil, computeRenewalUnavailable()
	}
	if err := purchase.checkRenewal(); err != nil {
		return nil, computeArgsError(computeCheckoutRoute, "%v", err)
	}
	if purchase.Tier != 0 {
		if purchase.Tier.String() == "" {
			return nil, computeArgsError(computeCheckoutRoute, "a compute tier is mini, pro or ultra")
		}
		if purchase.Credits != 0 {
			return nil, computeArgsError(computeCheckoutRoute, "a compute tier opens alone")
		}
	} else if !ComputeCreditsSold(settings, purchase.Credits) {
		return nil, computeArgsError(computeCheckoutRoute, "credits are bought in steps of $%d, from $%d to $%d",
			settings.CreditStepNanoUsd/computeCreditNanoUsd, settings.CreditMinNanoUsd/computeCreditNanoUsd,
			settings.CreditMaxNanoUsd/computeCreditNanoUsd)
	}
	return &purchase, nil
}

// Sends a checked checkout and reads its answer.
func (self *SidecarApi) computeCheckoutSend(ctx context.Context, settings *ComputeClientSettings, args *ComputeCheckoutArgs) (*ComputeCheckout, error) {
	answer := &computeCheckoutAnswer{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     computeCheckoutRoute,
		operation: "compute_checkout",
		method:    "POST",
		url:       self.computeUrl("/compute/checkout", nil),
		bearer:    true,
	}, args, answer)
	if err != nil {
		return nil, err
	}
	return answer.checkout(settings, args)
}

// What api answers a checkout, a field nil where the answer left it out.
type computeCheckoutAnswer struct {
	Url          *string `json:"url"`
	ExpireTimeMs *int64  `json:"expire_time_ms"`
	Changed      bool    `json:"changed"`
	StartMs      int64   `json:"start_ms"`
}

// What it answers args: a page to pay on, or a plan changed in place.
func (self *computeCheckoutAnswer) checkout(settings *ComputeClientSettings, args *ComputeCheckoutArgs) (*ComputeCheckout, error) {
	if args.AtRenewal {
		if !self.Changed || self.Url != nil || self.StartMs <= 0 {
			return nil, computeReplyError(computeCheckoutRoute, "no change from a renewal")
		}
		return &ComputeCheckout{Changed: true, StartMs: self.StartMs}, nil
	}
	if self.Changed && args.Tier != 0 && self.Url == nil {
		return &ComputeCheckout{Changed: true}, nil
	}
	if self.Url == nil || self.ExpireTimeMs == nil || *self.ExpireTimeMs <= 0 {
		return nil, computeReplyError(computeCheckoutRoute, "no url or expiry")
	}
	if !computeCheckoutUrlValid(*self.Url, settings) {
		return nil, computeReplyError(computeCheckoutRoute, "a url that is not Checkout's")
	}
	return &ComputeCheckout{Url: *self.Url, ExpireTime: computeTimeOf(*self.ExpireTimeMs)}, nil
}

// What api answered a checkout the person's own sign-in ran (compute_act_command.go), held to the checks of one the
// device sent; tier is 0 for credits.
func ReadComputeCheckout(body []byte, tier ComputeTier) (*ComputeCheckout, error) {
	answer := &computeCheckoutAnswer{}
	if json.Unmarshal(body, answer) != nil {
		return nil, computeReplyError(computeCheckoutRoute, "not an answer")
	}
	return answer.checkout(DefaultComputeClientSettings(), &ComputeCheckoutArgs{Tier: tier})
}

// Read the legacy renewal status through the balance route.
func (self *SidecarApi) ComputeAutoRenew(ctx context.Context) (*ComputeAutoRenew, error) {
	balance, err := self.ComputeBalance(ctx)
	if err != nil {
		return nil, err
	}
	return balance.AutoRenew, nil
}

// Older callers cannot change a renewal. Even an off request
// requires current plan data before it can be acknowledged.
func (self *SidecarApi) ComputeSetAutoRenew(ctx context.Context, change *ComputeAutoRenewChange) (*ComputeAutoRenew, error) {
	return nil, computeRenewalUnavailable()
}

// Whether cursor is one a page may carry: the url-safe alphabet, within the settings' bound.
func computeCursorValid(cursor string, settings *ComputeClientSettings) bool {
	if settings.CursorMaxByteCount < len(cursor) {
		return false
	}
	for i := 0; i < len(cursor); i += 1 {
		if strings.IndexByte(computeCursorAlphabet, cursor[i]) < 0 {
			return false
		}
	}
	return true
}

// One charge row's body.
type computeChargeAnswer struct {
	ChargeId        *Id                `json:"charge_id"`
	Kind            *ComputeChargeKind `json:"kind"`
	SubjectRef      *Id                `json:"subject_ref"`
	SidecarId       *Id                `json:"sidecar_id"`
	AgentId         *Id                `json:"agent_id"`
	MemberId        *Id                `json:"member_id"`
	EnclaveId       *Id                `json:"enclave_id"`
	CatalogId       string             `json:"catalog_id"`
	DeclaredId      string             `json:"declared_id,omitempty"`
	BindingBudget   string             `json:"binding_budget,omitempty"`
	Provider        *int16             `json:"provider"`
	Units           ComputeUnits       `json:"units"`
	AmountNanoUsd   *int64             `json:"amount_nano_usd"`
	AbsorbedNanoUsd int64              `json:"absorbed_nano_usd"`
	OverrunNanoUsd  int64              `json:"overrun_nano_usd"`
	StartTimeMs     *int64             `json:"start_time_ms"`
	EndTimeMs       *int64             `json:"end_time_ms"`
	SettleTimeMs    *int64             `json:"settle_time_ms"`
}

// GET /compute/charges (§9.10, §14.3): one page of the charges the caller may see, from cursor ("" for the first),
// at most ChargesPageRowCount rows.
func (self *SidecarApi) ComputeCharges(ctx context.Context, cursor string) (*ComputeCharges, error) {
	settings := self.computeSettings()
	if !computeCursorValid(cursor, settings) {
		return nil, computeArgsError(computeChargesRoute, "a cursor no page answered")
	}
	query := url.Values{"limit": []string{strconv.Itoa(settings.ChargesPageRowCount)}}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	answer := struct {
		Charges    []*computeChargeAnswer `json:"charges"`
		NextCursor string                 `json:"next_cursor"`
	}{}
	err := self.sendComputeView(ctx, &sidecarApiRequest{
		route:     computeChargesRoute,
		operation: "compute_charges",
		method:    "GET",
		url:       self.computeUrl("/compute/charges", query),
		bearer:    true,
	}, &answer)
	if err != nil {
		return nil, err
	}
	if answer.Charges == nil || settings.AnswerMaxRowCount < len(answer.Charges) || !computeCursorValid(answer.NextCursor, settings) {
		return nil, computeReplyError(computeChargesRoute, "no charges, too many, or a cursor out of form")
	}
	charges := &ComputeCharges{Charges: []*ComputeChargeRow{}, NextCursor: answer.NextCursor}
	for index, row := range answer.Charges {
		if row == nil || row.ChargeId == nil || row.Kind == nil || row.SubjectRef == nil || row.SidecarId == nil ||
			row.Provider == nil || row.AmountNanoUsd == nil || row.StartTimeMs == nil || row.EndTimeMs == nil || row.SettleTimeMs == nil {
			return nil, computeReplyError(computeChargesRoute, "charge %d lacks a required field", index)
		}
		if !computeChargeKindValid(*row.Kind) || *row.Provider < 0 || row.AbsorbedNanoUsd < 0 {
			return nil, computeReplyError(computeChargesRoute, "charge %d's kind, provider or absorbed amount", index)
		}
		// an overrun is a part of its charge's amount, so a refund, whose amount is negative, has none
		if row.OverrunNanoUsd < 0 || max(*row.AmountNanoUsd, 0) < row.OverrunNanoUsd {
			return nil, computeReplyError(computeChargesRoute, "charge %d's overrun past its amount", index)
		}
		if !computeBindingBudgetValid(row.BindingBudget) || row.BindingBudget != "" && row.OverrunNanoUsd <= 0 {
			return nil, computeReplyError(computeChargesRoute, "charge %d binding budget", index)
		}
		if row.DeclaredId != "" && !computeCatalogIdValid(row.DeclaredId, settings) {
			return nil, computeReplyError(computeChargesRoute, "charge %d declared model", index)
		}
		if row.CatalogId != "" && !computeCatalogIdValid(row.CatalogId, settings) {
			return nil, computeReplyError(computeChargesRoute, "charge %d's catalog id", index)
		}
		charges.Charges = append(charges.Charges, &ComputeChargeRow{
			ChargeId:   *row.ChargeId,
			Kind:       *row.Kind,
			SubjectRef: *row.SubjectRef,
			SidecarId:  *row.SidecarId,
			AgentId:    computeIdCopy(row.AgentId),
			MemberId:   computeIdCopy(row.MemberId),
			EnclaveId:  computeIdCopy(row.EnclaveId),
			CatalogId:  row.CatalogId, DeclaredId: row.DeclaredId, BindingBudget: row.BindingBudget,
			Provider:        *row.Provider,
			Units:           row.Units,
			AmountNanoUsd:   *row.AmountNanoUsd,
			AbsorbedNanoUsd: row.AbsorbedNanoUsd,
			OverrunNanoUsd:  row.OverrunNanoUsd,
			StartTime:       computeTimeOf(*row.StartTimeMs),
			EndTime:         computeTimeOf(*row.EndTimeMs),
			SettleTime:      computeTimeOf(*row.SettleTimeMs),
		})
	}
	return charges, nil
}

// One statement day row's body.
type computeStatementRowAnswer struct {
	Day             string             `json:"day"`
	Kind            *ComputeChargeKind `json:"kind"`
	SidecarId       *Id                `json:"sidecar_id"`
	AgentId         *Id                `json:"agent_id"`
	CatalogId       string             `json:"catalog_id"`
	MemberId        *Id                `json:"member_id"`
	Provider        *int16             `json:"provider"`
	EnclaveId       *Id                `json:"enclave_id"`
	Units           ComputeUnits       `json:"units"`
	AmountNanoUsd   *int64             `json:"amount_nano_usd"`
	RefundedNanoUsd int64              `json:"refunded_nano_usd"`
	Count           int64              `json:"count"`
}

// One statement lot's body.
type computeLotAnswer struct {
	LotId            *Id             `json:"lot_id"`
	Kind             *ComputeLotKind `json:"kind"`
	Market           *ComputeMarket  `json:"market"`
	AmountNanoUsd    *int64          `json:"amount_nano_usd"`
	RemainingNanoUsd int64           `json:"remaining_nano_usd"`
	CreateTimeMs     *int64          `json:"create_time_ms"`
	ExpireTimeMs     *int64          `json:"expire_time_ms"`
	ReversedTimeMs   *int64          `json:"reversed_time_ms"`
	LapsedNanoUsd    *int64          `json:"lapsed_nano_usd"`
	// absent from a service of before refunds were told ahead
	RefundedNanoUsd   int64  `json:"refunded_nano_usd"`
	RefundableNanoUsd int64  `json:"refundable_nano_usd"`
	RefundUntilMs     *int64 `json:"refund_until_ms"`
}

// One statement extension's body.
type computeExtensionAnswer struct {
	DayCount    int    `json:"day_count"`
	StartTimeMs *int64 `json:"start_time_ms"`
	EndTimeMs   *int64 `json:"end_time_ms"`
}

// An optional time from optional Unix milliseconds.
func computeOptionalTimeOf(millis *int64) *time.Time {
	if millis == nil {
		return nil
	}
	timeOf := computeTimeOf(*millis)
	return &timeOf
}

// GET /compute/statement?part=lots (§9.13, §14.3): the lots made up to month's end alone, whole months back, as the
// service answers them, for the app that pages through the credits. They name no agent, model or member. month is
// YYYY-MM, UTC.
func (self *SidecarApi) ComputeStatementLots(ctx context.Context, month string) (json.RawMessage, error) {
	if !computeMonthValid(month) {
		return nil, computeArgsError(computeStatementRoute, "a month is YYYY-MM")
	}
	answer := json.RawMessage{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     computeStatementRoute,
		operation: "compute_statement",
		method:    "GET",
		url:       self.computeUrl("/compute/statement", url.Values{"month": []string{month}, "part": []string{"lots"}}),
		bearer:    true,
	}, nil, &answer)
	if err != nil {
		return nil, err
	}
	return answer, nil
}

// GET /compute/statement (§9.13, §14.3): month's day rows, by kind, model, enclave, member, agent and sidecar, and the
// lots bought or redeemed in it. month is YYYY-MM, UTC.
func (self *SidecarApi) ComputeStatement(ctx context.Context, month string) (*ComputeStatement, error) {
	settings := self.computeSettings()
	if !computeMonthValid(month) {
		return nil, computeArgsError(computeStatementRoute, "a month is YYYY-MM")
	}
	answer := struct {
		Month      *string                      `json:"month"`
		Rows       []*computeStatementRowAnswer `json:"rows"`
		Lots       []*computeLotAnswer          `json:"lots"`
		Extensions []*computeExtensionAnswer    `json:"extensions"`
		Reserves   []*ComputeReserve            `json:"reserves"`
	}{}
	err := self.sendComputeView(ctx, &sidecarApiRequest{
		route:     computeStatementRoute,
		operation: "compute_statement",
		method:    "GET",
		url:       self.computeUrl("/compute/statement", url.Values{"month": []string{month}}),
		bearer:    true,
	}, &answer)
	if err != nil {
		return nil, err
	}
	if answer.Month == nil || *answer.Month != month || answer.Rows == nil || answer.Lots == nil ||
		settings.AnswerMaxRowCount < len(answer.Rows)+len(answer.Lots)+len(answer.Reserves) ||
		settings.AnswerMaxRowCount < len(answer.Extensions) {
		return nil, computeReplyError(computeStatementRoute, "another month, no rows or lots, or too many")
	}
	statement := &ComputeStatement{Month: month, Rows: []*ComputeStatementRow{}, Lots: []*ComputeLotRow{}, Reserves: []*ComputeReserve{}}
	for index, reserve := range answer.Reserves {
		if reserve == nil || reserve.ReserveId == (Id{}) || reserve.EnclaveId == (Id{}) || reserve.PeriodEndMs < reserve.PeriodStartMs ||
			reserve.AmountNanoUsd < 0 || reserve.DrawnNanoUsd < 0 || reserve.ReturnedNanoUsd < 0 || reserve.LeftNanoUsd < 0 {
			return nil, computeReplyError(computeStatementRoute, "reserved month %d's ids, period or amounts", index)
		}
		statement.Reserves = append(statement.Reserves, reserve)
	}
	for index, row := range answer.Rows {
		if row == nil || !computeDayValid(row.Day) || !strings.HasPrefix(row.Day, month+"-") || row.Kind == nil ||
			row.SidecarId == nil || row.Provider == nil || row.AmountNanoUsd == nil {
			return nil, computeReplyError(computeStatementRoute, "row %d lacks a required field or is of another month", index)
		}
		if !computeChargeKindValid(*row.Kind) || *row.Provider < 0 || row.RefundedNanoUsd < 0 || row.Count < 0 {
			return nil, computeReplyError(computeStatementRoute, "row %d's kind, provider, refunds or count", index)
		}
		if row.CatalogId != "" && !computeCatalogIdValid(row.CatalogId, settings) {
			return nil, computeReplyError(computeStatementRoute, "row %d's catalog id", index)
		}
		statement.Rows = append(statement.Rows, &ComputeStatementRow{
			Day:             row.Day,
			Kind:            *row.Kind,
			SidecarId:       *row.SidecarId,
			AgentId:         computeIdCopy(row.AgentId),
			CatalogId:       row.CatalogId,
			MemberId:        computeIdCopy(row.MemberId),
			Provider:        *row.Provider,
			EnclaveId:       computeIdCopy(row.EnclaveId),
			Units:           row.Units,
			AmountNanoUsd:   *row.AmountNanoUsd,
			RefundedNanoUsd: row.RefundedNanoUsd,
			Count:           row.Count,
		})
	}
	for index, lot := range answer.Lots {
		if lot == nil || lot.LotId == nil || lot.Kind == nil || lot.Market == nil || lot.AmountNanoUsd == nil || lot.CreateTimeMs == nil {
			return nil, computeReplyError(computeStatementRoute, "lot %d lacks a required field", index)
		}
		if *lot.Kind < ComputeLotKindPurchase || ComputeLotKindPaygoBlock < *lot.Kind ||
			*lot.Market < ComputeMarketStripe || ComputeMarketX402 < *lot.Market {
			return nil, computeReplyError(computeStatementRoute, "lot %d's kind or market", index)
		}
		if *lot.AmountNanoUsd < 0 || lot.RemainingNanoUsd < 0 || (lot.LapsedNanoUsd != nil && *lot.LapsedNanoUsd < 0) ||
			lot.RefundedNanoUsd < 0 || lot.RefundableNanoUsd < 0 || (0 < lot.RefundableNanoUsd && lot.RefundUntilMs == nil) {
			return nil, computeReplyError(computeStatementRoute, "lot %d's amounts", index)
		}
		var lapsed *int64
		if lot.LapsedNanoUsd != nil {
			value := *lot.LapsedNanoUsd
			lapsed = &value
		}
		statement.Lots = append(statement.Lots, &ComputeLotRow{
			LotId:            *lot.LotId,
			Kind:             *lot.Kind,
			Market:           *lot.Market,
			AmountNanoUsd:    *lot.AmountNanoUsd,
			RemainingNanoUsd: lot.RemainingNanoUsd,
			CreateTime:       computeTimeOf(*lot.CreateTimeMs),
			ExpireTime:       computeOptionalTimeOf(lot.ExpireTimeMs),
			ReversedTime:     computeOptionalTimeOf(lot.ReversedTimeMs),
			LapsedNanoUsd:    lapsed,
			RefundedNanoUsd:  lot.RefundedNanoUsd, RefundableNanoUsd: lot.RefundableNanoUsd, RefundUntil: computeOptionalTimeOf(lot.RefundUntilMs),
		})
	}
	for index, extension := range answer.Extensions {
		if extension == nil || extension.DayCount <= 0 || extension.StartTimeMs == nil || extension.EndTimeMs == nil ||
			*extension.EndTimeMs < *extension.StartTimeMs {
			return nil, computeReplyError(computeStatementRoute, "extension %d's days or times", index)
		}
		statement.Extensions = append(statement.Extensions, &ComputeCreditExtension{
			DayCount: extension.DayCount, StartTime: computeTimeOf(*extension.StartTimeMs), EndTime: computeTimeOf(*extension.EndTimeMs),
		})
	}
	return statement, nil
}

// A decoded Spend field whose value keeps the ordinary JSON behavior for legacy readers.
type computeSpendField[T any] struct {
	value       T
	seen        bool
	presentOnce bool
	repeated    bool
}

// Keeps the usual value on null for scalars and merges repeated objects. The explicit view
// separately requires its fields to have appeared exactly once with a non-null value.
func (self *computeSpendField[T]) UnmarshalJSON(encoded []byte) error {
	self.repeated = self.seen
	self.presentOnce = !self.seen && string(encoded) != "null"
	self.seen = true
	return json.Unmarshal(encoded, &self.value)
}

// The six unit counters emitted in every Spend figure.
type computeSpendUnitsAnswer struct {
	InputTokens          computeSpendField[int64] `json:"input_tokens"`
	OutputTokens         computeSpendField[int64] `json:"output_tokens"`
	CachedTokens         computeSpendField[int64] `json:"cached_tokens"`
	CacheWriteTokens     computeSpendField[int64] `json:"cache_write_tokens"`
	CacheWriteLongTokens computeSpendField[int64] `json:"cache_write_long_tokens,omitempty"`
	Seconds              computeSpendField[int64] `json:"seconds"`
	EgressBytes          computeSpendField[int64] `json:"egress_bytes"`
	Searches             computeSpendField[int64] `json:"searches"`
}

// One Spend figure's body, including which fields the explicit view can validate.
type computeSpendFiguresAnswer struct {
	AmountNanoUsd   computeSpendField[*int64]                  `json:"amount_nano_usd"`
	RefundedNanoUsd computeSpendField[int64]                   `json:"refunded_nano_usd"`
	Count           computeSpendField[int64]                   `json:"count"`
	Units           computeSpendField[computeSpendUnitsAnswer] `json:"units"`
}

// Explicit requests require every field the server emits. Legacy answers allow sparse figures.
func (self *computeSpendFiguresAnswer) read(requireComplete bool) (*ComputeSpendFigures, bool) {
	if self == nil || self.AmountNanoUsd.value == nil || self.RefundedNanoUsd.value < 0 || self.Count.value < 0 {
		return nil, false
	}
	units := &self.Units.value
	if units.CacheWriteLongTokens.value < 0 || units.CacheWriteLongTokens.value > units.CacheWriteTokens.value {
		return nil, false
	}
	if requireComplete && (!self.AmountNanoUsd.presentOnce || !self.RefundedNanoUsd.presentOnce || !self.Count.presentOnce || !self.Units.presentOnce ||
		!units.InputTokens.presentOnce || !units.OutputTokens.presentOnce || !units.CachedTokens.presentOnce ||
		!units.Seconds.presentOnce || !units.EgressBytes.presentOnce || !units.Searches.presentOnce ||
		units.InputTokens.value < 0 || units.OutputTokens.value < 0 || units.CachedTokens.value < 0 ||
		units.Seconds.value < 0 || units.EgressBytes.value < 0 || units.Searches.value < 0) {
		return nil, false
	}
	return &ComputeSpendFigures{
		AmountNanoUsd:   *self.AmountNanoUsd.value,
		RefundedNanoUsd: self.RefundedNanoUsd.value,
		Count:           self.Count.value,
		Units: ComputeUnits{
			InputTokens:          units.InputTokens.value,
			OutputTokens:         units.OutputTokens.value,
			CachedTokens:         units.CachedTokens.value,
			CacheWriteTokens:     units.CacheWriteTokens.value,
			CacheWriteLongTokens: units.CacheWriteLongTokens.value,
			Seconds:              units.Seconds.value,
			EgressBytes:          units.EgressBytes.value,
			Searches:             units.Searches.value,
		},
	}, true
}

// The figures for exactly dayCount days.
func computeSpendDaysOf(days []*computeSpendFiguresAnswer, dayCount int, requireComplete bool) ([]*ComputeSpendFigures, bool) {
	if len(days) != dayCount {
		return nil, false
	}
	figures := make([]*ComputeSpendFigures, 0, dayCount)
	for _, day := range days {
		figure, ok := day.read(requireComplete)
		if !ok {
			return nil, false
		}
		figures = append(figures, figure)
	}
	return figures, true
}

// One spend row's body.
type computeSpendRowAnswer struct {
	Provider  computeSpendField[*int16]                       `json:"provider"`
	CatalogId computeSpendField[*string]                      `json:"catalog_id"`
	EnclaveId computeSpendField[*Id]                          `json:"enclave_id"`
	MemberId  computeSpendField[*Id]                          `json:"member_id"`
	AgentId   computeSpendField[*Id]                          `json:"agent_id"`
	Total     computeSpendField[*computeSpendFiguresAnswer]   `json:"total"`
	Days      computeSpendField[[]*computeSpendFiguresAnswer] `json:"days"`
}

// One spend line's body.
type computeSpendLineAnswer struct {
	Kind  computeSpendField[*ComputeChargeKind]           `json:"kind"`
	Total computeSpendField[*computeSpendFiguresAnswer]   `json:"total"`
	Days  computeSpendField[[]*computeSpendFiguresAnswer] `json:"days"`
	Rows  computeSpendField[[]*computeSpendRowAnswer]     `json:"rows"`
}

// The row by by, held to its key: by provider a code alone, by model a catalog id or none, by enclave an enclave or
// none, by member a member or the network's own line, by agent an agent or none with its member, and no total.
func (self *computeSpendRowAnswer) read(by ComputeSpendBy, dayCount int, settings *ComputeClientSettings,
	requireComplete bool) (*ComputeSpendRow, bool) {
	if self == nil {
		return nil, false
	}
	if requireComplete && (!self.Days.presentOnce || self.Total.repeated || self.Provider.repeated ||
		self.CatalogId.repeated || self.EnclaveId.repeated || self.MemberId.repeated || self.AgentId.repeated) {
		return nil, false
	}
	provider, catalog, enclave := self.Provider.value, self.CatalogId.value, self.EnclaveId.value
	member, agent := self.MemberId.value, self.AgentId.value
	row := &ComputeSpendRow{}
	switch by {
	case ComputeSpendByProvider:
		if provider == nil || *provider < 0 || catalog != nil || enclave != nil || member != nil || agent != nil {
			return nil, false
		}
		code := *provider
		row.Provider = &code
	case ComputeSpendByModel:
		if provider != nil || enclave != nil || member != nil || agent != nil {
			return nil, false
		}
		if catalog != nil {
			if !computeCatalogIdValid(*catalog, settings) {
				return nil, false
			}
			catalogId := *catalog
			row.CatalogId = &catalogId
		}
	case ComputeSpendByEnclave:
		if provider != nil || catalog != nil || member != nil || agent != nil {
			return nil, false
		}
		row.EnclaveId = computeIdCopy(enclave)
	case ComputeSpendByMember:
		if provider != nil || catalog != nil || enclave != nil || agent != nil {
			return nil, false
		}
		row.MemberId = computeIdCopy(member)
	case ComputeSpendByAgent:
		if provider != nil || catalog != nil || enclave != nil || self.Total.value != nil {
			return nil, false
		}
		row.AgentId = computeIdCopy(agent)
		row.MemberId = computeIdCopy(member)
	default:
		return nil, false
	}
	if by != ComputeSpendByAgent {
		total, ok := self.Total.value.read(requireComplete)
		if !ok {
			return nil, false
		}
		row.Total = total
	}
	days, ok := computeSpendDaysOf(self.Days.value, dayCount, requireComplete)
	if !ok {
		return nil, false
	}
	row.Days = days
	return row, true
}

// GET /compute/spend (§9.13, §14.3): the spend view as the caller's role sees it, broken down by by. The window is the
// last 30 consecutive UTC days (ComputeSpendSettings.DayCount, Q-UI-13), oldest first; each line a charge kind at most
// once, with a total, a figure for each day, and rows by by.
func (self *SidecarApi) ComputeSpend(ctx context.Context, by ComputeSpendBy) (*ComputeSpend, error) {
	return self.computeSpend(ctx, by, "", nil)
}

// Asks for the window by its day count, and once more without it from a server that is older than the count. An app's
// request is also bound to the bearer and the scope it was admitted with.
func (self *SidecarApi) computeSpend(ctx context.Context, by ComputeSpendBy, bearer string, checkScope func() error) (*ComputeSpend, error) {
	settings := self.computeSettings()
	if _, err := ParseComputeSpendBy(string(by)); err != nil {
		return nil, computeArgsError(computeSpendRoute, "a breakdown is provider, model, enclave, member or agent")
	}
	query := url.Values{}
	if by != ComputeSpendByNone {
		query.Set("by", string(by))
	}
	request := &sidecarApiRequest{
		route:          computeSpendRoute,
		operation:      "compute_spend",
		method:         http.MethodGet,
		bearer:         true,
		bearerOverride: bearer,
		beforeSend:     checkScope,
	}
	explicit := true
	defaults := protocol.DefaultComputeSpendSettings()
	dayCount := defaults.DayCount
	legacyRefusal := false
	query.Set("days", strconv.Itoa(dayCount))
	if by == ComputeSpendByMember {
		request.responseMaxByteCount = defaults.MemberAnswerMaxByteCount
		if limit := settings.SpendRecentAnswerMaxByteCount; 0 < limit {
			request.responseMaxByteCount = min(limit, request.responseMaxByteCount)
		}
	}
	// The pre-window route writes this frame after authorizing the caller. Its mount writes the
	// original JSON bytes and no Retry-After for a zero hint.
	request.observeRefusal = func(status int, header http.Header, body []byte) {
		legacyRefusal = status == http.StatusBadRequest && len(header.Values("Retry-After")) == 0 &&
			bytes.Equal(bytes.TrimSpace(body), []byte(`{"code":"bad_request","retry_after_ms":0}`))
	}
	request.url = self.computeUrl("/compute/spend", query)
	answer := struct {
		By             computeSpendField[*ComputeSpendBy]           `json:"by"`
		Days           computeSpendField[[]string]                  `json:"days"`
		FirstChargeDay computeSpendField[string]                    `json:"first_charge_day"`
		HeldNanoUsd    computeSpendField[*int64]                    `json:"held_nano_usd"`
		UpdateTimeMs   computeSpendField[*int64]                    `json:"update_time_ms"`
		Lines          computeSpendField[[]*computeSpendLineAnswer] `json:"lines"`
	}{}
	if err := self.sendComputeView(ctx, request, &answer); err != nil {
		var refusal *SidecarApiError
		if !legacyRefusal || !errors.As(err, &refusal) || refusal.Route != computeSpendRoute ||
			refusal.Status != http.StatusBadRequest || refusal.Code != "bad_request" || refusal.QuotaRefusal != nil || refusal.RetryAfterMs != 0 {
			return nil, err
		}
		query.Del("days")
		request.url = self.computeUrl("/compute/spend", query)
		request.responseMaxByteCount = 0
		request.observeRefusal = nil
		if err := self.sendJson(ctx, request, nil, &answer); err != nil {
			return nil, err
		}
		explicit = false
		if len(answer.Days.value) == defaults.LegacyDayCount {
			dayCount = defaults.LegacyDayCount
		}
	}
	if explicit && (!answer.By.presentOnce || !answer.Days.presentOnce || !answer.FirstChargeDay.presentOnce ||
		!answer.HeldNanoUsd.presentOnce || !answer.UpdateTimeMs.presentOnce || !answer.Lines.presentOnce) {
		return nil, computeReplyError(computeSpendRoute, "a required field must appear once")
	}
	if answer.By.value == nil || *answer.By.value != by || answer.HeldNanoUsd.value == nil || *answer.HeldNanoUsd.value < 0 ||
		answer.UpdateTimeMs.value == nil || *answer.UpdateTimeMs.value < 0 || answer.Lines.value == nil {
		return nil, computeReplyError(computeSpendRoute, "another breakdown, or a required field absent or negative")
	}
	window := answer.Days.value
	if len(window) != dayCount {
		return nil, computeReplyError(computeSpendRoute, "%d days, not %d", len(window), dayCount)
	}
	for index, day := range window {
		if !computeDayValid(day) {
			return nil, computeReplyError(computeSpendRoute, "day %d is not a UTC day", index)
		}
		if 0 < index {
			previous, _ := time.ParseInLocation(computeDayLayout, window[index-1], time.UTC)
			if previous.AddDate(0, 0, 1).Format(computeDayLayout) != day {
				return nil, computeReplyError(computeSpendRoute, "day %d does not follow the day before it", index)
			}
		}
	}
	firstChargeDay := answer.FirstChargeDay.value
	if firstChargeDay != "" && !computeDayValid(firstChargeDay) {
		return nil, computeReplyError(computeSpendRoute, "the first charge day is not a UTC day")
	}
	rowCount := 0
	for _, line := range answer.Lines.value {
		if line != nil {
			rowCount += len(line.Rows.value)
		}
	}
	if settings.AnswerMaxRowCount < len(answer.Lines.value)+rowCount {
		return nil, computeReplyError(computeSpendRoute, "past %d rows", settings.AnswerMaxRowCount)
	}
	spend := &ComputeSpend{
		By:             by,
		Days:           slices.Clone(window),
		FirstChargeDay: firstChargeDay,
		HeldNanoUsd:    *answer.HeldNanoUsd.value,
		UpdateTime:     computeTimeOf(*answer.UpdateTimeMs.value),
		Lines:          []*ComputeSpendLine{},
	}
	kinds := []ComputeChargeKind{}
	for index, line := range answer.Lines.value {
		if line == nil || line.Kind.value == nil || !computeChargeKindValid(*line.Kind.value) || slices.Contains(kinds, *line.Kind.value) {
			return nil, computeReplyError(computeSpendRoute, "line %d's kind is absent, unknown or repeated", index)
		}
		if explicit && (!line.Kind.presentOnce || !line.Total.presentOnce || !line.Days.presentOnce || !line.Rows.presentOnce) {
			return nil, computeReplyError(computeSpendRoute, "line %d's required fields must appear once", index)
		}
		kind := *line.Kind.value
		kinds = append(kinds, kind)
		total, ok := line.Total.value.read(explicit)
		if !ok {
			return nil, computeReplyError(computeSpendRoute, "line %d's total", index)
		}
		days, ok := computeSpendDaysOf(line.Days.value, dayCount, explicit)
		if !ok {
			return nil, computeReplyError(computeSpendRoute, "line %d's days", index)
		}
		if by == ComputeSpendByNone && len(line.Rows.value) != 0 {
			return nil, computeReplyError(computeSpendRoute, "line %d has rows and no breakdown was asked", index)
		}
		rows := []*ComputeSpendRow{}
		for rowIndex, rowAnswer := range line.Rows.value {
			row, ok := rowAnswer.read(by, dayCount, settings, explicit)
			if !ok {
				return nil, computeReplyError(computeSpendRoute, "line %d's row %d is not a %s row", index, rowIndex, by)
			}
			rows = append(rows, row)
		}
		spend.Lines = append(spend.Lines, &ComputeSpendLine{Kind: kind, Total: total, Days: days, Rows: rows})
	}
	return spend, nil
}

// POST /compute/refund (§9.12, §14.3): the unspent part of a Stripe lot back to its card, within 30 days of its
// purchase; an Owner's or a Billing admin's.
func (self *SidecarApi) ComputeRefund(ctx context.Context, lotId Id) (*ComputeRefund, error) {
	if lotId == (Id{}) {
		return nil, computeArgsError(computeRefundRoute, "no lot")
	}
	answer := &computeRefundAnswer{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     computeRefundRoute,
		operation: "compute_refund",
		method:    "POST",
		url:       self.computeUrl("/compute/refund", nil),
		bearer:    true,
	}, map[string]Id{"lot_id": lotId}, answer)
	if err != nil {
		return nil, err
	}
	return answer.refund(lotId)
}

// What api answers a refund, a field nil where the answer left it out.
type computeRefundAnswer struct {
	LotId           *Id    `json:"lot_id"`
	RefundedNanoUsd *int64 `json:"refunded_nano_usd"`
}

// The refund of lotId, an error for another lot's or one with no amount.
func (self *computeRefundAnswer) refund(lotId Id) (*ComputeRefund, error) {
	if self.LotId == nil || *self.LotId != lotId || self.RefundedNanoUsd == nil || *self.RefundedNanoUsd < 0 {
		return nil, computeReplyError(computeRefundRoute, "another lot, or no refunded amount")
	}
	return &ComputeRefund{LotId: lotId, RefundedNanoUsd: *self.RefundedNanoUsd}, nil
}

// What api answered a refund of lotId the person's own sign-in ran (compute_act_command.go).
func ReadComputeRefund(body []byte, lotId Id) (*ComputeRefund, error) {
	answer := &computeRefundAnswer{}
	if json.Unmarshal(body, answer) != nil {
		return nil, computeReplyError(computeRefundRoute, "not an answer")
	}
	return answer.refund(lotId)
}

// Whether code is a promotion code's form (§9.11): letters and digits, within the settings' bounds.
func computePromoCodeValid(code string, settings *ComputeClientSettings) bool {
	if len(code) < settings.PromoCodeMinCharacterCount || settings.PromoCodeMaxCharacterCount < len(code) {
		return false
	}
	for i := 0; i < len(code); i += 1 {
		c := code[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9') {
			return false
		}
	}
	return true
}

// POST /compute/promo/redeem (§9.11, §14.3): one promotion code for the token's network. A refusal names its reason
// in its code (code_unknown, code_ended, code_redeemed, redeemed_recently, paid_lot_required, daily_limit,
// balance_cap, rate_limited); a retry of a redemption that went answers its lot again. The code is sent and never
// logged.
func (self *SidecarApi) ComputePromoRedeem(ctx context.Context, code string) (*ComputeRedemption, error) {
	if !computePromoCodeValid(code, self.computeSettings()) {
		return nil, computeArgsError(computePromoRedeemRoute, "a code is %d to %d letters and digits",
			self.computeSettings().PromoCodeMinCharacterCount, self.computeSettings().PromoCodeMaxCharacterCount)
	}
	answer := &computeRedemptionAnswer{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     computePromoRedeemRoute,
		operation: "compute_promo_redeem",
		method:    "POST",
		url:       self.computeUrl("/compute/promo/redeem", nil),
		bearer:    true,
	}, map[string]string{"code": code}, answer)
	if err != nil {
		return nil, err
	}
	return answer.redemption()
}

// What api answers a redeemed code, a field nil where the answer left it out.
type computeRedemptionAnswer struct {
	LotId         *Id    `json:"lot_id"`
	CreditNanoUsd *int64 `json:"credit_nano_usd"`
	ExpireTimeMs  *int64 `json:"expire_time_ms"`
}

// The credit the code gave, an error for an answer without its lot, amount or expiry.
func (self *computeRedemptionAnswer) redemption() (*ComputeRedemption, error) {
	if self.LotId == nil || *self.LotId == (Id{}) || self.CreditNanoUsd == nil || *self.CreditNanoUsd <= 0 ||
		self.ExpireTimeMs == nil || *self.ExpireTimeMs <= 0 {
		return nil, computeReplyError(computePromoRedeemRoute, "no lot, credit or expiry")
	}
	return &ComputeRedemption{
		LotId:         *self.LotId,
		CreditNanoUsd: *self.CreditNanoUsd,
		ExpireTime:    computeTimeOf(*self.ExpireTimeMs),
	}, nil
}

// What api answered a redemption the person's own sign-in ran (compute_act_command.go).
func ReadComputeRedemption(body []byte) (*ComputeRedemption, error) {
	answer := &computeRedemptionAnswer{}
	if json.Unmarshal(body, answer) != nil {
		return nil, computeReplyError(computePromoRedeemRoute, "not an answer")
	}
	return answer.redemption()
}

// The API or paid broker refusal a device can act on. An operator pause carries no balance.
func ComputeRefusalCodeOf(err error) string {
	var apiErr *SidecarApiError
	if errors.As(err, &apiErr) {
		return apiErr.Code
	}
	var serviceErr *ComputeServiceError
	if errors.As(err, &serviceErr) && serviceErr.Code == ComputeRefusalPaused {
		return ComputeRefusalPaused
	}
	return ""
}

// Whether credits are a compute tier's compute credits, by which auto-renew's monthly mode names its tier.
func computeTierCreditsSold(credits int64) bool {
	for _, product := range ComputeStoreProducts(nil) {
		if product.ComputeCredits == credits {
			return true
		}
	}
	return false
}
