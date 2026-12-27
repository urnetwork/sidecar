//go:build !ios_extension && !sidecar_http

// Compute plans and the decision shared by every client (§48.15).
package sidecar

import "encoding/json"

// A network or compute plan, in the order the plan sheet displays it.
type ComputePlan struct {
	Plan string `json:"plan"`
	Name string `json:"name"`
	// Zero is Community's price. For any other plan it is no price, and
	// the answer leaves it out (MarshalJSON).
	MonthNanoUsd int64 `json:"month_nano_usd"`
	YearNanoUsd  int64 `json:"year_nano_usd,omitempty"`
	// Team's alone: the seats its price covers, each further seat's month
	// and year, and a TiB past its data's pool, which only a Team paid by
	// the month can use. Zero is a number the server has none of.
	IncludedSeats      int64 `json:"included_seats,omitempty"`
	SeatMonthNanoUsd   int64 `json:"seat_month_nano_usd,omitempty"`
	SeatYearNanoUsd    int64 `json:"seat_year_nano_usd,omitempty"`
	TransferTibNanoUsd int64 `json:"transfer_tib_nano_usd,omitempty"`
	// The bytes that lie on the service's servers without credit, a Team's for
	// each paid seat, all seats together. Zero is none, or a number the server
	// did not say. What lies on a person's own devices counts nothing.
	StorageByteCount  int64  `json:"storage_byte_count,omitempty"`
	Tier              string `json:"tier,omitempty"`
	ComputeCredits    int64  `json:"compute_credits,omitempty"`
	GrantNanoUsd      int64  `json:"grant_nano_usd,omitempty"`
	AppStoreProductId string `json:"app_store_product_id,omitempty"`
	PlayProductId     string `json:"play_product_id,omitempty"`
}

// Whether the plan costs nothing. A paid plan whose price is missing isn't free.
func (self *ComputePlan) Free() bool {
	return self.Plan == "community"
}

// A plan without a price has no price field, so no reader takes it for free.
func (self *ComputePlan) MarshalJSON() ([]byte, error) {
	type fields ComputePlan
	if self.Free() || self.MonthNanoUsd != 0 {
		return json.Marshal((*fields)(self))
	}
	return json.Marshal(&struct {
		*fields
		MonthNanoUsd int64 `json:"month_nano_usd,omitempty"`
	}{fields: (*fields)(self)})
}

// The paying market and the next renewal, without a subscription reference.
type ComputePeriod struct {
	Tier    string `json:"tier"`
	State   string `json:"state"`
	Market  string `json:"market"`
	StartMs int64  `json:"start_ms"`
	EndMs   int64  `json:"end_ms"`
	// The plan that the next renewal is for where it is another one (compute_tier_renewal.go), and from when it holds.
	NextTier    string `json:"next_tier,omitempty"`
	NextStartMs int64  `json:"next_start_ms,omitempty"`
}

// What becomes of another plan's renewal: it bills again unless its holder turns it off, URnetwork is turning it off, or
// it bills no more.
const (
	ComputeOtherPlanOn       = "on"
	ComputeOtherPlanStopping = "stopping"
	ComputeOtherPlanOff      = "off"
)

// A plan the network holds in another store beside its own (§48.6), told once the network's own is paid for. The
// network's plan was moved past its paid days.
type ComputeOtherPlan struct {
	Tier    string `json:"tier"`
	Market  string `json:"market"`
	Renewal string `json:"renewal"`
	// Its next bill where it renews, else its last paid day's end.
	EndMs int64 `json:"end_ms"`
}

// Pay as you go's public figures without Stripe's references.
type ComputePaygo struct {
	State               string `json:"state"`
	ThresholdNanoUsd    int64  `json:"threshold_nano_usd"`
	BlockNanoUsd        int64  `json:"block_nano_usd"`
	BillAtNanoUsd       int64  `json:"bill_at_nano_usd"`
	CapNanoUsd          int64  `json:"cap_nano_usd"`
	PeriodBlocksNanoUsd int64  `json:"period_blocks_nano_usd"`
	FirstPaid           bool   `json:"first_paid"`
	// Why the last setup that a person finished isn't used: "changed", since the settings or the plan
	// changed after its page was opened, or "card", which can't be billed. Empty for none, and any
	// other word is a reason that this build doesn't know.
	SetupRefused string `json:"setup_refused,omitempty"`
}

// A member's outstanding request. Neither the work nor a recipient travels in it.
type ComputePlanRequest struct {
	MemberId    string `json:"member_id"`
	Action      string `json:"action"`
	Plan        string `json:"plan"`
	RequestedMs int64  `json:"requested_ms"`
}

// The device reads the catalog as JSON so new columns travel through the
// daemon and SDK unchanged, without linking the service's ledger.
type ComputeTiers struct {
	// Only the paired control session supplies its resolved network to
	// bind a later confirmation. The public price feed has no network.
	NetworkId *Id `json:"network_id,omitempty"`
	// Whether the Compute plans are on sale for the network, and whether credit is: the plans wait for enclaves.
	SalesOpen  bool `json:"sales_open"`
	CreditOpen bool `json:"credit_open"`
	// Why no plan is sold to this network where others can buy one: ComputeRefusalOwnStorage. Empty for none.
	NotForSale  string            `json:"not_for_sale,omitempty"`
	Plans       []*ComputePlan    `json:"plans"`
	PriceList   json.RawMessage   `json:"price_list"`
	NetworkPlan string            `json:"network_plan"`
	Period      *ComputePeriod    `json:"period,omitempty"`
	OtherPlan   *ComputeOtherPlan `json:"other_plan,omitempty"`
	Paygo       *ComputePaygo     `json:"paygo"`
	MayBuy      bool              `json:"may_buy"`
	// As ComputeBalance.BuysSignedIn.
	BuysSignedIn bool                  `json:"buys_signed_in,omitempty"`
	Requests     []*ComputePlanRequest `json:"requests,omitempty"`
}

// The device's request actions, alongside the storage action named by EVS.
const (
	ComputeActionModel   = "model"
	ComputeActionEnclave = "enclave"
	ComputeActionSearch  = "search"
)

// The facts about a particular refusal that affect the choice of sheet.
type ComputeAction struct {
	Action        string `json:"action"`
	Reason        string `json:"reason"`
	Onboarding    bool   `json:"onboarding,omitempty"`
	CanBuyCredits bool   `json:"can_buy_credits,omitempty"`
	CanLink       bool   `json:"can_link,omitempty"`
}

// The chosen sheet and what to show there. Empty sheet means no prompt.
type ComputeUpsell struct {
	Sheet          string `json:"sheet"`
	Plan           string `json:"plan,omitempty"`
	RenewMs        int64  `json:"renew_ms,omitempty"`
	ComputeCredits int64  `json:"compute_credits,omitempty"`
	RaiseCap       bool   `json:"raise_cap,omitempty"`
}

// The suggested tier also names the plan an administrator is asked to buy.
func ComputeSuggestedPlan(action string, current string) string {
	switch action {
	case ComputeActionModel, ComputeActionEnclave, ComputeActionSearch, ComputeActionStorage:
	default:
		return ""
	}
	switch current {
	case "":
		if action == ComputeActionModel {
			return ComputeTierPro.String()
		}
		return ComputeTierMini.String()
	case ComputeTierMini.String():
		return ComputeTierPro.String()
	case ComputeTierPro.String():
		return ComputeTierUltra.String()
	case ComputeTierUltra.String():
		return "credits"
	}
	return ""
}

// Chooses a sheet only for an actual balance refusal on an eligible action.
func (self *ComputeTiers) Upsell(action ComputeAction) *ComputeUpsell {
	answer := &ComputeUpsell{}
	if self == nil || action.Onboarding || action.Reason != "balance" {
		return answer
	}
	current := ""
	if self.Period != nil && self.Period.State != "ended" {
		current = self.Period.Tier
	}
	plan := ComputeSuggestedPlan(action.Action, current)
	if plan == "" {
		return answer
	}
	// whom the device asks to sign in to buy sees what is sold, not a request to somebody else
	mayBuy := self.MayBuy || self.BuysSignedIn
	if row := self.Paygo; row != nil && row.State == "on" {
		if 0 < row.BlockNanoUsd && row.BlockNanoUsd <= row.CapNanoUsd-row.PeriodBlocksNanoUsd {
			return answer
		}
		answer.RaiseCap = mayBuy && action.CanLink
	}
	answer.Plan = plan
	switch {
	case !mayBuy:
		answer.Sheet = "request"
	case !self.SalesOpen && self.NotForSale == "" && self.CreditOpen && action.CanBuyCredits:
		// no plan is sold yet, and credit pays for the work
		answer.Sheet, answer.Plan = "credits", "credits"
	case current == "":
		answer.Sheet = "tiers"
	case current != ComputeTierUltra.String():
		answer.Sheet = "upgrade"
	case action.CanBuyCredits:
		answer.Sheet = "credits"
	default:
		answer.Sheet = "renewal"
		answer.Plan = current
		answer.RenewMs = self.Period.EndMs
		for _, row := range self.Plans {
			if row != nil && row.Tier == current {
				answer.ComputeCredits = row.ComputeCredits
			}
		}
	}
	return answer
}

// A control session's reviewed subscription (QD-1983). A change in the
// current period, market or network also invalidates the confirmation.
type ComputeTierReview struct {
	NetworkId    Id            `json:"network_id"`
	NetworkPlan  string        `json:"network_plan"`
	Tier         ComputeTier   `json:"tier"`
	MonthNanoUsd int64         `json:"month_nano_usd"`
	Current      ComputePeriod `json:"current"`
	// It holds from the next renewal (ReviewAtRenewal), and not at once.
	AtRenewal bool `json:"at_renewal,omitempty"`
}

// The exact change the control app or CLI presents to the person.
// A public feed or an unverified or duplicate offer cannot authorize it.
func (self *ComputeTiers) Review(tier ComputeTier) *ComputeTierReview {
	if self == nil || self.NetworkId == nil || *self.NetworkId == (Id{}) || self.NetworkPlan == "" ||
		!self.MayBuy || !self.SalesOpen || tier.String() == "" {
		return nil
	}
	review := &ComputeTierReview{NetworkId: *self.NetworkId, NetworkPlan: self.NetworkPlan, Tier: tier}
	if self.Period != nil {
		review.Current = *self.Period
	}
	for _, plan := range self.Plans {
		if plan == nil || plan.Plan != tier.String() {
			continue
		}
		if review.MonthNanoUsd != 0 || plan.Tier != plan.Plan || plan.MonthNanoUsd <= 0 {
			return nil
		}
		review.MonthNanoUsd = plan.MonthNanoUsd
	}
	if review.MonthNanoUsd == 0 {
		return nil
	}
	return review
}
