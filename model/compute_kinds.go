// The ledger's identifiers (DESIGN-COMPUTE §9.4, §9.6, §9.9; BAL-M12-01): what compute_charge.kind, compute_lot.kind,
// compute_lot.market, compute_account.state and compute_op.state hold, as smallints, and ComputeUnits, a charge's typed
// units as compute_charge.units holds them in JSON and the rollups in typed columns. Entry 23 of DESIGN-SECOND-PASS.md
// (§48.17, built before the second pass folds it in; tier-ledger-schema-1216) adds charge kind 7, lot kind 5, markets
// 6 and 7, and what compute_tier, compute_reserve and compute_paygo hold; entry 25 (§50.11) adds the units' cache
// writes.
//
// The device's compute client keeps its own view of the same numbers (the root's compute_client_api.go, which the
// js and extension legs this package also builds on do not link), and the account state there is §9.9's word, not
// its number: compute_kinds_client_test.go holds the two to one table.
//
// These are identifiers, so they stay constants (QD-702).

package model

import (
	"encoding/json"
	"fmt"
	"strconv"
)

// What a charge is for (§9.6).
type ComputeChargeKind int16

const (
	// One remote inference request: input, output and cached-input tokens at the catalog model's prices.
	ComputeChargeKindInference ComputeChargeKind = 1
	// One enclave's running time, per second, written every 10 minutes and at stop.
	ComputeChargeKindEnclaveRun ComputeChargeKind = 2
	// Reserved for persistent enclave volumes, which are Later (§11.9): declared and never written.
	ComputeChargeKindEnclaveDisk ComputeChargeKind = 3
	// Bytes an enclave sends through its provider's own network under default egress off (§11.8), hourly.
	ComputeChargeKindEnclaveHostEgress ComputeChargeKind = 4
	// A support credit or debit naming no charge; a refund is a charge of the kind it returns.
	ComputeChargeKindAdjustment ComputeChargeKind = 5
	// One web search (§21).
	ComputeChargeKindWebSearch ComputeChargeKind = 6
	// An agent's own payment, counted on its budgets alone (QD-1904).
	ComputeChargeKindX402Topup ComputeChargeKind = 8
	// An hour of a compute plan's, a Team's or any network's hosted storage on URnetwork's file clusters, its logical
	// stored bytes at the GB-month price ÷ 730, the search index's included; drawn from the balance and no budget, and
	// first from the network's storage retention reserve (§48.11, §48.17).
	ComputeChargeKindStorage ComputeChargeKind = 7
)

// Every kind §9.6 names, in its order.
var computeChargeKinds = []ComputeChargeKind{
	ComputeChargeKindInference,
	ComputeChargeKindEnclaveRun,
	ComputeChargeKindEnclaveDisk,
	ComputeChargeKindEnclaveHostEgress,
	ComputeChargeKindAdjustment,
	ComputeChargeKindWebSearch,
	ComputeChargeKindStorage,
	ComputeChargeKindX402Topup,
}

// Every kind §9.6 names.
func ComputeChargeKinds() []ComputeChargeKind {
	return append([]ComputeChargeKind{}, computeChargeKinds...)
}

// §9.6's name, or kind<n> for a number it does not name.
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
	case ComputeChargeKindX402Topup:
		return "x402_topup"
	case ComputeChargeKindStorage:
		return "storage"
	}
	return "kind" + strconv.Itoa(int(self))
}

// Whether §9.6 names the kind.
func (self ComputeChargeKind) Valid() bool {
	for _, kind := range computeChargeKinds {
		if kind == self {
			return true
		}
	}
	return false
}

// Whether a charge may carry the kind at launch: excludes reserved and budget-only kinds.
func (self ComputeChargeKind) Written() bool {
	return self.Valid() && self != ComputeChargeKindEnclaveDisk && self != ComputeChargeKindX402Topup
}

// Whether the kind is an enclave's: its holds reach into the floor and budgets never bound it (§9.7, §16.4).
func (self ComputeChargeKind) Enclave() bool {
	return self == ComputeChargeKindEnclaveRun || self == ComputeChargeKindEnclaveDisk || self == ComputeChargeKindEnclaveHostEgress
}

// What a lot is (§9.4).
type ComputeLotKind int16

const (
	// Credits bought once: a Stripe pack or a store consumable.
	ComputeLotKindPurchase ComputeLotKind = 1
	// A subscription period's credits: the Stripe monthly plan or a store subscription.
	ComputeLotKindSubscription ComputeLotKind = 2
	// A promotion code's credit, which lapses (§9.11).
	ComputeLotKindPromotion ComputeLotKind = 3
	// An operator's support credit.
	ComputeLotKindAdjustment ComputeLotKind = 4
	// A pay-as-you-go block (§48.9): $5 credited at once when the balance falls below T, recorded as metered usage on
	// the network's Stripe subscription and invoiced after, so it is credit before payment and drawn last (§48.11).
	ComputeLotKindPaygoBlock ComputeLotKind = 5
)

// §9.4's name, or lot<n> for a number it does not name.
func (self ComputeLotKind) String() string {
	switch self {
	case ComputeLotKindPurchase:
		return "purchase"
	case ComputeLotKindSubscription:
		return "subscription"
	case ComputeLotKindPromotion:
		return "promotion"
	case ComputeLotKindAdjustment:
		return "adjustment"
	case ComputeLotKindPaygoBlock:
		return "paygo_block"
	}
	return "lot" + strconv.Itoa(int(self))
}

// Whether §9.4 names the kind.
func (self ComputeLotKind) Valid() bool {
	return ComputeLotKindPurchase <= self && self <= ComputeLotKindPaygoBlock
}

// Where a lot came from (§9.4, §9.11).
type ComputeMarket int16

const (
	ComputeMarketStripe     ComputeMarket = 1
	ComputeMarketAppStore   ComputeMarket = 2
	ComputeMarketGooglePlay ComputeMarket = 3
	// An operator's adjustment.
	ComputeMarketManual ComputeMarket = 4
	// A promotion code's redemption, whose market_ref is the redemption's id.
	ComputeMarketPromotion ComputeMarket = 5
	// A crypto invoice the rail credited, whose market_ref is the invoice's id (§48.8).
	ComputeMarketCrypto ComputeMarket = 6
	// An agent's own top-up by x402, from a wallet it holds, within its daily budget (§48.8).
	ComputeMarketX402 ComputeMarket = 7
)

// §9.4's word, or market<n> for a number it does not name.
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

// Whether §9.4 names the market.
func (self ComputeMarket) Valid() bool {
	return ComputeMarketStripe <= self && self <= ComputeMarketX402
}

// A network's compute account's state (§9.9), as compute_account.state holds it.
type ComputeAccountState int16

const (
	// The balance holds at least 24 hours of the network's burn.
	ComputeAccountStateActive ComputeAccountState = 1
	// Under 24 hours of burn, or under the threshold T.
	ComputeAccountStateLow ComputeAccountState = 2
	// At or under zero: new remote inference and searches refused, running enclaves running down to the floor.
	ComputeAccountStateGrace ComputeAccountState = 3
	// At or under minus the floor, or grace past its hour: enclaves stopped, remote inference refused.
	ComputeAccountStateSuspended ComputeAccountState = 4
	// The network was deleted.
	ComputeAccountStateClosed ComputeAccountState = 5
)

// §9.9's word, the one the balance route and compute_low carry, or state<n> for a number it does not name.
func (self ComputeAccountState) String() string {
	switch self {
	case ComputeAccountStateActive:
		return "active"
	case ComputeAccountStateLow:
		return "low"
	case ComputeAccountStateGrace:
		return "grace"
	case ComputeAccountStateSuspended:
		return "suspended"
	case ComputeAccountStateClosed:
		return "closed"
	}
	return "state" + strconv.Itoa(int(self))
}

// Whether §9.9 names the state.
func (self ComputeAccountState) Valid() bool {
	return ComputeAccountStateActive <= self && self <= ComputeAccountStateClosed
}

// Whether a new remote call or search may hold in this state: active or low (§9.9).
func (self ComputeAccountState) CanPay() bool {
	return self == ComputeAccountStateActive || self == ComputeAccountStateLow
}

// The state §9.9's word names.
func ParseComputeAccountState(word string) (ComputeAccountState, error) {
	for state := ComputeAccountStateActive; state <= ComputeAccountStateClosed; state += 1 {
		if state.String() == word {
			return state, nil
		}
	}
	return 0, fmt.Errorf("compute: %q is no account state", word)
}

// A billable operation's state (§9.7): each move is conditional on the one before, open to settled or void, settled
// to applied.
type ComputeOpState int16

const (
	// Admitted, its hold taken: liable until settled or released.
	ComputeOpStateOpen ComputeOpState = 1
	// Its outcome committed: units, amount, cost, absorbed and times.
	ComputeOpStateSettled ComputeOpState = 2
	// Booked by compute_settle: its charge, draws and rollups committed.
	ComputeOpStateApplied ComputeOpState = 3
	// Released at no charge.
	ComputeOpStateVoid ComputeOpState = 4
)

// The state's word, or op<n> for a number §9.7 does not name.
func (self ComputeOpState) String() string {
	switch self {
	case ComputeOpStateOpen:
		return "open"
	case ComputeOpStateSettled:
		return "settled"
	case ComputeOpStateApplied:
		return "applied"
	case ComputeOpStateVoid:
		return "void"
	}
	return "op" + strconv.Itoa(int(self))
}

// Whether §9.7 names the state.
func (self ComputeOpState) Valid() bool {
	return ComputeOpStateOpen <= self && self <= ComputeOpStateVoid
}

// Whether a row in this state may move to next: open to settled or void, settled to applied, and nothing else.
func (self ComputeOpState) MayMoveTo(next ComputeOpState) bool {
	switch self {
	case ComputeOpStateOpen:
		return next == ComputeOpStateSettled || next == ComputeOpStateVoid
	case ComputeOpStateSettled:
		return next == ComputeOpStateApplied
	}
	return false
}

// A compute tier (§48.5), as compute_tier.tier holds it: in 48.4's order, each above the last.
type ComputeTierLevel int16

const (
	// Compute Mini: Pro, the mail enclave's month and 5 compute credits a month.
	ComputeTierLevelMini ComputeTierLevel = 1
	// Compute Pro: Pro, the mail enclave's month and 15 compute credits a month.
	ComputeTierLevelPro ComputeTierLevel = 2
	// Compute Ultra: Pro, the mail enclave's month and 70 compute credits a month.
	ComputeTierLevelUltra ComputeTierLevel = 3
)

// The tier's word, or tier<n> for a number §48.17 does not name.
func (self ComputeTierLevel) String() string {
	switch self {
	case ComputeTierLevelMini:
		return "mini"
	case ComputeTierLevelPro:
		return "pro"
	case ComputeTierLevelUltra:
		return "ultra"
	}
	return "tier" + strconv.Itoa(int(self))
}

// Whether §48.17 names the tier.
func (self ComputeTierLevel) Valid() bool {
	return ComputeTierLevelMini <= self && self <= ComputeTierLevelUltra
}

// A tier's state (§48.17), as compute_tier.state holds it.
type ComputeTierState int16

const (
	// Paid through period_end.
	ComputeTierStateActive ComputeTierState = 1
	// In the store's or Stripe's billing retry.
	ComputeTierStateRetry ComputeTierState = 2
	// Canceled: it runs to period_end, its grants kept (§9.12).
	ComputeTierStateEnding ComputeTierState = 3
	ComputeTierStateEnded  ComputeTierState = 4
)

// The state's word, or state<n> for a number §48.17 does not name.
func (self ComputeTierState) String() string {
	switch self {
	case ComputeTierStateActive:
		return "active"
	case ComputeTierStateRetry:
		return "retry"
	case ComputeTierStateEnding:
		return "ending"
	case ComputeTierStateEnded:
		return "ended"
	}
	return "state" + strconv.Itoa(int(self))
}

// Whether §48.17 names the state.
func (self ComputeTierState) Valid() bool {
	return ComputeTierStateActive <= self && self <= ComputeTierStateEnded
}

// What a reserve sets aside (§48.11, §48.13), as compute_reserve.kind holds it.
type ComputeReserveKind int16

const (
	// An enclave's month: its shape's price for the next 30 days, or a tier's period, which only that enclave's
	// enclave_run charges draw, and its volume's enclave_disk where the indexer holds Community's store (§48.13).
	ComputeReserveKindEnclaveMonth ComputeReserveKind = 1
	// A network's storage retention: its held bytes, live and retained, for 30 days at the GB-month price, which only
	// storage charges draw (§48.11; amended 2026-12-16).
	ComputeReserveKindStorageRetention ComputeReserveKind = 2
)

// The kind's word, or kind<n> for a number §48.17 does not name.
func (self ComputeReserveKind) String() string {
	switch self {
	case ComputeReserveKindEnclaveMonth:
		return "enclave_month"
	case ComputeReserveKindStorageRetention:
		return "storage_retention"
	}
	return "kind" + strconv.Itoa(int(self))
}

// Whether §48.17 names the kind.
func (self ComputeReserveKind) Valid() bool {
	return ComputeReserveKindEnclaveMonth <= self && self <= ComputeReserveKindStorageRetention
}

// What made a reserve's period or last change (§48.17), as compute_reserve.source holds it.
type ComputeReserveSource int16

const (
	// The person, at an enclave's create or start, or by `ur enclave reserve`.
	ComputeReserveSourcePerson ComputeReserveSource = 1
	// A tier's renewal, reserving the mail enclave's month from the month's grant (§48.5, §48.13).
	ComputeReserveSourceTierRenewal ComputeReserveSource = 2
	// A renewal from the balance at the period's end (§48.13).
	ComputeReserveSourceBalanceRenewal ComputeReserveSource = 3
	// The hourly storage recompute (§48.11).
	ComputeReserveSourceHourlyRecompute ComputeReserveSource = 4
)

// The source's word, or source<n> for a number §48.17 does not name.
func (self ComputeReserveSource) String() string {
	switch self {
	case ComputeReserveSourcePerson:
		return "person"
	case ComputeReserveSourceTierRenewal:
		return "tier_renewal"
	case ComputeReserveSourceBalanceRenewal:
		return "balance_renewal"
	case ComputeReserveSourceHourlyRecompute:
		return "hourly_recompute"
	}
	return "source" + strconv.Itoa(int(self))
}

// Whether §48.17 names the source.
func (self ComputeReserveSource) Valid() bool {
	return ComputeReserveSourcePerson <= self && self <= ComputeReserveSourceHourlyRecompute
}

// Pay as you go's state (§48.9), as compute_paygo.state holds it.
type ComputePaygoState int16

const (
	// Blocks are added as the balance falls below T, up to the month's cap.
	ComputePaygoStateOn ComputePaygoState = 1
	// A failed invoice suspended it: no block is added while Stripe retries.
	ComputePaygoStateSuspended ComputePaygoState = 2
	ComputePaygoStateOff       ComputePaygoState = 3
)

// The state's word, or state<n> for a number §48.17 does not name.
func (self ComputePaygoState) String() string {
	switch self {
	case ComputePaygoStateOn:
		return "on"
	case ComputePaygoStateSuspended:
		return "suspended"
	case ComputePaygoStateOff:
		return "off"
	}
	return "state" + strconv.Itoa(int(self))
}

// Whether §48.17 names the state.
func (self ComputePaygoState) Valid() bool {
	return ComputePaygoStateOn <= self && self <= ComputePaygoStateOff
}

// A charge's units (§9.4): counts alone, each a typed column of the rollups, so an upsert adds them exactly. Inference
// fills the tokens, an enclave's running time its seconds, host egress its bytes, a search its searches and a storage
// hour its stored bytes; an adjustment has none.
//
// Cache writes come by lifetime (§50.11, D-CACHE-16): CacheWriteTokens counts every cache-write token of the call,
// whatever lifetime the provider kept it for, and CacheWriteLongTokens the part of them written at the model's longer
// lifetime, which a marker takes only where §50.9's rule says it pays; the rest were written at the model's shortest
// lifetime, the one every marker takes by default. A provider sells at most those two today (Anthropic's 5 minutes and
// 1 hour, OpenAI's in-memory and extended retention), and the catalog prices each (QD-1884, the recommended shape of
// the question tier-ledger-schema-1216-cache-write-lifetimes). The rollups keep one cache_write_tokens column, a count
// within compute-3's units, so a rollup's units hold the lifetimes summed and CacheWriteLongTokens zero (Rolled).
type ComputeUnits struct {
	// Input tokens, reasoning excluded.
	InputTokens int64 `json:"input_tokens"`
	// Output tokens, reasoning included.
	OutputTokens int64 `json:"output_tokens"`
	// Cached-input tokens.
	CachedTokens int64 `json:"cached_tokens"`
	// Cache-write tokens at every lifetime.
	CacheWriteTokens int64 `json:"cache_write_tokens"`
	// Of CacheWriteTokens, those written at the model's longer lifetime; never more than CacheWriteTokens. Left out
	// of the JSON at zero, so a rollup's units, which keep no part apart, never name it.
	CacheWriteLongTokens int64 `json:"cache_write_long_tokens,omitempty"`
	// Seconds in running.
	Seconds int64 `json:"seconds"`
	// Bytes out through the provider's own network.
	EgressBytes int64 `json:"egress_bytes"`
	// One per search authorization Base shows used.
	Searches int64 `json:"searches"`
	// A storage hour's logical stored bytes, the count DESIGN §20.7 keeps, so its byte-hours for the hour it charges
	// (DESIGN-SECOND-PASS.md §48.11, §9.6's kind 7 row). Only the charge keeps it: the rollups have no column for it, so
	// a rollup's units hold zero (Rolled), and it is left out of the JSON at zero, so no other kind's units name it.
	StoredBytes int64 `json:"stored_bytes,omitempty"`
}

// The sum of two units.
func (self ComputeUnits) Add(other ComputeUnits) ComputeUnits {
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

// Whether every count is zero or more, and the longer lifetime's writes are within all writes: a refund changes no
// units (§9.13), so no row ever holds a negative one.
func (self ComputeUnits) Valid() bool {
	return 0 <= self.InputTokens && 0 <= self.OutputTokens && 0 <= self.CachedTokens &&
		0 <= self.CacheWriteLongTokens && self.CacheWriteLongTokens <= self.CacheWriteTokens &&
		0 <= self.Seconds && 0 <= self.EgressBytes && 0 <= self.Searches && 0 <= self.StoredBytes
}

// The units as a rollup keeps them: the cache writes' lifetimes summed in CacheWriteTokens, which the one
// cache_write_tokens column holds (§50.11), and no part of them apart; and no stored bytes, which no rollup column
// holds (a storage hour's line counts its charges and amounts).
func (self ComputeUnits) Rolled() ComputeUnits {
	rolled := self
	rolled.CacheWriteLongTokens = 0
	rolled.StoredBytes = 0
	return rolled
}

// The units as compute_charge.units holds them.
func (self ComputeUnits) Json() ([]byte, error) {
	return json.Marshal(self)
}

// Units from compute_charge.units: every field a count, an unknown field or a negative count refused, so a row that
// is not §9.4's never reads as one. A field the row lacks reads zero, as a charge booked before the cache writes'
// fields were added holds none.
func ParseComputeUnits(data []byte) (ComputeUnits, error) {
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &fields); err != nil {
		return ComputeUnits{}, fmt.Errorf("compute units: %w", err)
	}
	units := ComputeUnits{}
	targets := map[string]*int64{
		"input_tokens":            &units.InputTokens,
		"output_tokens":           &units.OutputTokens,
		"cached_tokens":           &units.CachedTokens,
		"cache_write_tokens":      &units.CacheWriteTokens,
		"cache_write_long_tokens": &units.CacheWriteLongTokens,
		"seconds":                 &units.Seconds,
		"egress_bytes":            &units.EgressBytes,
		"searches":                &units.Searches,
		"stored_bytes":            &units.StoredBytes,
	}
	for name, raw := range fields {
		target, ok := targets[name]
		if !ok {
			return ComputeUnits{}, fmt.Errorf("compute units: no field %q", name)
		}
		if err := json.Unmarshal(raw, target); err != nil {
			return ComputeUnits{}, fmt.Errorf("compute units: %s: %w", name, err)
		}
	}
	if !units.Valid() {
		return ComputeUnits{}, fmt.Errorf("compute units: a negative count, or more long-lived cache writes than cache writes")
	}
	return units, nil
}
