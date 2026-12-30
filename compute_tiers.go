//go:build !ios_extension && !sidecar_http

// Compute plans and the decision shared by every client (§48.15).
package sidecar

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/connect"
)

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
	// The sidecar whose app reported a store's purchase (§48.6), answered to a member who may buy alone; nil for
	// Stripe's, and where no app has reported it.
	StoreSidecarId *Id `json:"store_sidecar_id,omitempty"`
	// That sidecar's name in the network's config as this device verified it, never the server's; empty where the
	// config names it nowhere.
	StoreDevice string `json:"store_device,omitempty"`
	// The plan that the next renewal is for where it is another one (compute_tier_renewal.go), and from when it holds.
	NextTier    string `json:"next_tier,omitempty"`
	NextStartMs int64  `json:"next_start_ms,omitempty"`
}

// Where a plan a store sold is changed, "Change Compute Pro in the App Store on Dana's iPhone" (§48.6), or without the
// device where this one can't name it; empty for a plan no store sold.
func (self *ComputePeriod) StoreChangeLine() string {
	if self == nil {
		return ""
	}
	store := ""
	switch self.Market {
	case "app_store":
		store = "the App Store"
	case "google_play":
		store = "Google Play"
	default:
		return ""
	}
	plan := "your subscription"
	if tier, ok := ParseComputeTier(self.Tier); ok {
		plan = tier.Name()
	}
	line := "Change " + plan + " in " + store
	if self.StoreDevice != "" {
		line += " on " + self.StoreDevice
	}
	return line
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
	// The network's log is on its own devices, so api cannot tell the calling device for its owner's and takes the
	// owner's own sign-in for the charges, the spend view, the terms, a purchase, a redemption, a refund and an acceptance
	// (D-CACL-9).
	OwnerSignIn bool `json:"owner_sign_in,omitempty"`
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
	// How the app's build reached the device (connect.ClientDistribution*), and for a store's build the storefront
	// the store reports, as "USA". Where the distribution is given it decides both answers above, which are then not
	// read, so that every app follows one list (§48.7).
	Distribution string `json:"distribution,omitempty"`
	Storefront   string `json:"storefront,omitempty"`
}

// Apple's names of the storefront where a link to web checkout is allowed, the United States since the 2025 ruling:
// StoreKit's three letters, and the two of the other clients.
var computeLinkStorefronts = []string{"USA", "US"}

// Whether a build may sell credits, which only URnetwork's own checkout does, so also whether it may link to that
// checkout (§48.7, D-TIER-13): the builds that take Stripe and crypto for Pro, and a store's build only where its
// store allows the link. A build that says nothing known sells none.
func ComputeBuildSellsCredits(distribution string, storefront string) bool {
	switch distribution {
	case connect.ClientDistributionWeb, connect.ClientDistributionMacDirect, connect.ClientDistributionWindows,
		connect.ClientDistributionLinux, connect.ClientDistributionLinuxAppimage, connect.ClientDistributionLinuxFlatpak,
		connect.ClientDistributionAndroidDirect, connect.ClientDistributionSolanaDapp, connect.ClientDistributionEthosDapp:
		return true
	case connect.ClientDistributionAppStore:
		return slices.Contains(computeLinkStorefronts, storefront)
	}
	return false
}

// Whether the device can buy credits, and whether it may link to web checkout.
func (self *ComputeAction) sells() (credits bool, link bool) {
	if self.Distribution == "" {
		return self.CanBuyCredits, self.CanLink
	}
	sold := ComputeBuildSellsCredits(self.Distribution, self.Storefront)
	return sold, sold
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
	canBuyCredits, canLink := action.sells()
	if action.Distribution != "" && !self.CreditOpen {
		// the build says where credits may be sold, never that they are on sale
		canBuyCredits = false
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
		answer.RaiseCap = mayBuy && canLink
	}
	answer.Plan = plan
	switch {
	case !mayBuy:
		answer.Sheet = "request"
	case !self.SalesOpen && self.NotForSale == "" && self.CreditOpen && canBuyCredits:
		// no plan is sold yet, and credit pays for the work
		answer.Sheet, answer.Plan = "credits", "credits"
	case current == "":
		answer.Sheet = "tiers"
	case current != ComputeTierUltra.String():
		answer.Sheet = "upgrade"
	case canBuyCredits:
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

// What the plan this refusal suggests adds, "Compute Pro adds 15 compute credits each month": the refusal's own line,
// there also while Not now keeps the sheet away (§48.15). Empty where no plan is offered to this person.
func (self *ComputeTiers) PlanLine(action ComputeAction) string {
	upsell := self.Upsell(action)
	if upsell.Sheet != "tiers" && upsell.Sheet != "upgrade" {
		return ""
	}
	for _, plan := range self.Plans {
		if plan != nil && plan.Tier == upsell.Plan && 0 < plan.ComputeCredits {
			return fmt.Sprintf("%s adds %d compute credits each month", plan.Name, plan.ComputeCredits)
		}
	}
	return ""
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

// Whether other is the same change, field by field and never with ==, since each read of the plans makes its own copy of the
// id of the device whose app reported a store's plan. The service answers that id to a member who may buy alone, and only
// once an app has reported it (§48.6), so a review without it says nothing of the device. The device's name is what the
// config of whoever read the plans calls it, and no part of the change.
func (self *ComputeTierReview) Same(other *ComputeTierReview) bool {
	if self == nil || other == nil {
		return false
	}
	a, b := *self, *other
	aDevice, bDevice := a.Current.StoreSidecarId, b.Current.StoreSidecarId
	if aDevice != nil && bDevice != nil && *aDevice != *bDevice {
		return false
	}
	a.Current.StoreSidecarId, b.Current.StoreSidecarId = nil, nil
	a.Current.StoreDevice, b.Current.StoreDevice = "", ""
	return a == b
}

// What the review of a smaller plan, or of the plan the running month was paid at, tells the person before they confirm:
// the plan they paid for runs to its end, and only the next renewal is the smaller one's, at its price, or theirs again
// where they had moved down before, so nothing is charged or given back today (D-BAL-8). A plan its payer cancelled
// renews again as what they choose now (§48.6): itself, or a smaller one that starts when it ends. Empty for a larger
// plan or a first one, which start at once.
func (self *ComputeTierReview) RenewalLine() string {
	current, ok := ParseComputeTier(self.Current.Tier)
	if !ok || current < self.Tier || self.Current.EndMs <= 0 {
		return ""
	}
	end := self.currentEndText()
	switch {
	case self.Current.State == "ending" && current == self.Tier:
		return fmt.Sprintf("%s was cancelled and renews again on %s", current.Name(), end)
	case self.Current.State == "ending":
		return fmt.Sprintf("%s was cancelled and ends on %s, and %s starts then", current.Name(), end, self.Tier.Name())
	case current == self.Tier:
		return fmt.Sprintf("%s renews on %s", current.Name(), end)
	}
	return fmt.Sprintf("%s starts when %s renews on %s", self.Tier.Name(), current.Name(), end)
}

// What the review of a larger plan adds where the running one was cancelled: the larger one starts, and is paid for,
// today, and renews at the running month's end, which the cancellation no longer stops. Empty for any other.
func (self *ComputeTierReview) RenewsAgainLine() string {
	current, ok := ParseComputeTier(self.Current.Tier)
	if !ok || self.Tier <= current || self.Current.State != "ending" || self.Current.EndMs <= 0 {
		return ""
	}
	return fmt.Sprintf("%s was cancelled, and %s renews on %s", current.Name(), self.Tier.Name(), self.currentEndText())
}

// The day the running month ends, in UTC as every plan's day is shown.
func (self *ComputeTierReview) currentEndText() string {
	return time.UnixMilli(self.Current.EndMs).UTC().Format("Jan 2, 2006")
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
