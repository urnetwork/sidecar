// GET /compute/tiers and POST /compute/request (§48.15, §48.17).
package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// What the network plans on either side of the compute tiers cost (§48.4). A zero is a
// number the source has none of, and the answer leaves it out: it never stands for a price.
type ComputeNetworkPlanSettings struct {
	ProMonthNanoUsd  int64
	ProYearNanoUsd   int64
	TeamMonthNanoUsd int64
	TeamYearNanoUsd  int64
	// the seats the Team's price covers, and each further seat's month and year
	TeamIncludedSeats    int64
	TeamSeatMonthNanoUsd int64
	TeamSeatYearNanoUsd  int64
	// a TiB past the pool of a Team paid by the month
	TeamTransferTibNanoUsd int64
	// the bytes stored without credit: the network's own Pro's, 0 while a Pro network can't move its
	// storage to the service; a compute plan's, which includes Pro; and a Team's for each paid seat
	ProStorageByteCount      int64
	ComputeStorageByteCount  int64
	TeamSeatStorageByteCount int64
}

// The decided prices (owner decision 922), for tests alone. An answer's prices are the
// server's own (RegisterComputeNetworkPlans).
func DefaultComputeNetworkPlanSettings() *ComputeNetworkPlanSettings {
	return &ComputeNetworkPlanSettings{
		ProMonthNanoUsd:        5_000_000_000,
		ProYearNanoUsd:         40_000_000_000,
		TeamMonthNanoUsd:       10_000_000_000,
		TeamYearNanoUsd:        80_000_000_000,
		TeamIncludedSeats:      3,
		TeamSeatMonthNanoUsd:   10_000_000_000,
		TeamSeatYearNanoUsd:    80_000_000_000,
		TeamTransferTibNanoUsd: 3_000_000_000,

		ProStorageByteCount:      10_000_000_000,
		ComputeStorageByteCount:  10_000_000_000,
		TeamSeatStorageByteCount: 10_000_000_000,
	}
}

// What the network plans cost now, as the server's checkout charges them. Asked for each
// answer, so a price the server changes is the one shown.
type ComputeNetworkPlans func() *ComputeNetworkPlanSettings

var computeNetworkPlans ComputeNetworkPlans

// Install the source once, before mounting the routes.
func RegisterComputeNetworkPlans(plans ComputeNetworkPlans) {
	computeApiStateLock.Lock()
	defer computeApiStateLock.Unlock()
	if plans == nil || computeNetworkPlans != nil {
		panic("compute tiers: a single source of the network plans' prices is required")
	}
	computeNetworkPlans = plans
}

// Without a source the network plans have no price, and are still listed.
func computeNetworkPlanSettings() *ComputeNetworkPlanSettings {
	computeApiStateLock.Lock()
	plans := computeNetworkPlans
	computeApiStateLock.Unlock()
	if plans != nil {
		if settings := plans(); settings != nil {
			return settings
		}
	}
	return &ComputeNetworkPlanSettings{}
}

// Public data has no fields for a caller, account or request.
type ComputePublicTiers struct {
	Plans     []*sidecar.ComputePlan  `json:"plans"`
	PriceList *model.ComputePriceList `json:"price_list"`
	// The privacy tiers' page as the signed policy has it, for ur.io; left out where it has none.
	PrivacyTiers *sidecar.ComputePublicModelTiers `json:"privacy_tiers,omitempty"`
}

// The public answer with what a network that isn't made yet could buy now, for a page without an account: the Compute
// plans, and credit.
type computePublicTiersOnSale struct {
	SalesOpen  bool `json:"sales_open"`
	CreditOpen bool `json:"credit_open"`
	*ComputePublicTiers
}

// The signed-in seller picker includes every verified retail quote and
// the exact reserve used in kind 19. The public list compares average
// months at the cheapest price and contains none of these extra rows.
type computeTierSeller struct {
	ShapeId        string `json:"shape_id"`
	Provider       string `json:"provider"`
	HourNanoUsd    int64  `json:"hour_nano_usd"`
	ReserveNanoUsd int64  `json:"reserve_nano_usd"`
	// The most the seller's pill may say; empty where the signed policy has no page of the tiers.
	Tier sidecar.ModelTier `json:"tier,omitempty"`
}

type computePrivatePriceList struct {
	*model.ComputePriceList
	EnclaveOffers []*computeTierSeller `json:"enclave_offers,omitempty"`
}

// Calculate the full 30-day hold at the same hourly rate shown at launch.
func computePrivatePrices(list *model.ComputePriceList, ledger *model.ComputeLedgerSettings) (*computePrivatePriceList, error) {
	prices := &computePrivatePriceList{ComputePriceList: list}
	start := time.UnixMilli(list.PublishedTimeMs)
	for _, offer := range list.EnclaveSellers {
		reserve, err := controller.ComputeEnclaveReserveAmount(offer.HourNanoUsd, start, start.Add(ledger.MonthReserveTime))
		if err != nil {
			return nil, err
		}
		prices.EnclaveOffers = append(prices.EnclaveOffers, &computeTierSeller{
			Provider: offer.Provider, ShapeId: offer.ShapeId, HourNanoUsd: offer.HourNanoUsd, ReserveNanoUsd: reserve, Tier: offer.Tier,
		})
	}
	return prices, nil
}

// The device's additional fields are constructed only after authorization.
type computePrivateTiers struct {
	// Whether the Compute plans are sold to the network, and whether credit is.
	SalesOpen   bool                      `json:"sales_open"`
	CreditOpen  bool                      `json:"credit_open"`
	Plans       []*sidecar.ComputePlan    `json:"plans"`
	PriceList   *computePrivatePriceList  `json:"price_list"`
	NetworkPlan string                    `json:"network_plan"`
	Period      *sidecar.ComputePeriod    `json:"period,omitempty"`
	OtherPlan   *sidecar.ComputeOtherPlan `json:"other_plan,omitempty"`
	Paygo       *ComputePaygoBody         `json:"paygo"`
	MayBuy      bool                      `json:"may_buy"`
	// ComputeApiCaller.BuysSignedIn; absent for every other caller.
	BuysSignedIn bool                          `json:"buys_signed_in,omitempty"`
	Requests     []*sidecar.ComputePlanRequest `json:"requests,omitempty"`
	// ComputeApiCaller.OwnerSignsIn; absent for every other caller.
	OwnerSignIn bool `json:"owner_sign_in,omitempty"`
}

// The mount supplies the same catalog reader for both surfaces.
type ComputeTierPrices func(env operator.Env, ctx context.Context) (*model.ComputePriceList, error)

var computeTierPrices ComputeTierPrices

// Install the reader once, before mounting the routes.
func RegisterComputeTierPrices(prices ComputeTierPrices) {
	computeApiStateLock.Lock()
	defer computeApiStateLock.Unlock()
	if prices == nil || computeTierPrices != nil {
		panic("compute tiers: a single price source is required")
	}
	computeTierPrices = prices
}

// The network plan the sheet marks as the caller's (§48.4), and whether it is known. It is read from the billing tier
// (§20.5) and never from where the network keeps its storage, which is its own on Pro as on Community (§11.13.1). A
// network with a live compute plan has Pro, which every compute plan includes, though its tier reads free while a
// payment is retried past Pro's grace. A tier that was not read, or that this build does not know, names no plan.
func computeNetworkPlanOf(caller *ComputeApiCaller, level model.ComputeTierLevel) (plan string, ok bool) {
	switch caller.NetworkTier {
	case "free":
		if !caller.Team && level == 0 {
			return "community", true
		}
	case "pro", "team":
	default:
		return "", false
	}
	if caller.Team {
		return "team", true
	}
	return "network_pro", true
}

// The grant is evaluated at the exact catalog version on the sheet.
type computeSheetPrice struct {
	list *model.ComputePriceList
}

// A shape has at most one entry, its cheapest verified seller.
func (self *computeSheetPrice) EnclaveHourNanoUsd(env operator.Env, ctx context.Context, shapeId string) (int64, bool, error) {
	for _, entry := range self.list.Enclaves {
		if entry.ShapeId == shapeId {
			return entry.HourNanoUsd, true, nil
		}
	}
	return 0, false, nil
}

// All six plans, with products and grants built from the same settings as checkout, and the
// network plans at the server's prices.
func ComputePublicTiersOf(env operator.Env, ctx context.Context, list *model.ComputePriceList) (*ComputePublicTiers, error) {
	settings := computeNetworkPlanSettings()
	ledger := model.DefaultComputeLedgerSettings()
	plans := []*sidecar.ComputePlan{
		{Plan: "community", Name: "Community"},
		{Plan: "network_pro", Name: "Pro", MonthNanoUsd: settings.ProMonthNanoUsd, YearNanoUsd: settings.ProYearNanoUsd, StorageByteCount: settings.ProStorageByteCount},
	}
	price := &computeSheetPrice{list: list}
	for _, product := range sidecar.ComputeStoreProducts(controller.ComputeTierProductSettings(ledger)) {
		grant, err := controller.ComputeTierGrant(env, ctx, ledger, nil, price, product)
		if err != nil {
			return nil, err
		}
		plans = append(plans, &sidecar.ComputePlan{
			Plan: product.Tier.String(), Name: product.Tier.Name(), Tier: product.Tier.String(),
			MonthNanoUsd: product.PriceNanoUsd, ComputeCredits: product.ComputeCredits, GrantNanoUsd: grant.GrantNanoUsd,
			AppStoreProductId: product.ProductId, PlayProductId: product.ProductId, StorageByteCount: settings.ComputeStorageByteCount,
		})
	}
	plans = append(plans, &sidecar.ComputePlan{
		Plan: "team", Name: "Team", MonthNanoUsd: settings.TeamMonthNanoUsd, YearNanoUsd: settings.TeamYearNanoUsd,
		IncludedSeats: settings.TeamIncludedSeats, SeatMonthNanoUsd: settings.TeamSeatMonthNanoUsd,
		SeatYearNanoUsd: settings.TeamSeatYearNanoUsd, TransferTibNanoUsd: settings.TeamTransferTibNanoUsd,
		StorageByteCount: settings.TeamSeatStorageByteCount,
	})
	return &ComputePublicTiers{Plans: plans, PriceList: list, PrivacyTiers: list.PrivacyTiers}, nil
}

// A failed catalog read never publishes a partial or hardcoded list.
func computePublicTiers(env operator.Env, ctx context.Context) (*ComputePublicTiers, error) {
	computeApiStateLock.Lock()
	prices := computeTierPrices
	computeApiStateLock.Unlock()
	if prices != nil {
		list, err := prices(env, ctx)
		if err == nil && list != nil {
			return ComputePublicTiersOf(env, ctx, list)
		}
	}
	return nil, computeApiRefusal(http.StatusServiceUnavailable, ComputeApiRefusalUnavailable)
}

// Called only for a GET without credentials, query or body (QD-1955).
func ServeComputePublicTiers(ctx context.Context) *ComputeApiAnswer {
	env := operator.GlobalEnv()
	public, err := computePublicTiers(env, ctx)
	if err != nil {
		return computeApiRefusalAnswer(computeApiRefusal(http.StatusServiceUnavailable, ComputeApiRefusalUnavailable))
	}
	return computePublicTiersAnswer(env, ctx, public, controller.ComputePlanSalesShown, controller.ComputeSalesShown)
}

func computePublicTiersAnswer(
	env operator.Env, ctx context.Context, public *ComputePublicTiers,
	plansShown func(operator.Env, context.Context, operator.Id) bool, creditShown func(operator.Env, context.Context, operator.Id) bool,
) *ComputeApiAnswer {
	body, err := json.Marshal(&computePublicTiersOnSale{
		SalesOpen:          plansShown(env, ctx, controller.ComputeSalesNewNetworkId),
		CreditOpen:         creditShown(env, ctx, controller.ComputeSalesNewNetworkId),
		ComputePublicTiers: public,
	})
	if err != nil {
		return computeApiRefusalAnswer(computeApiRefusal(http.StatusInternalServerError, ComputeApiRefusalInternal))
	}
	return &ComputeApiAnswer{Status: http.StatusOK, Body: body}
}

// Member devices get network state. Only current billing administrators
// get the inbox, including when another member has a compute:buy grant.
func computeTiersHandler(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
	public, err := computePublicTiers(env, ctx)
	if err != nil {
		return nil, err
	}
	return ComputePrivateTiersOf(env, ctx, caller, public)
}

// The verified caller is supplied afresh for every read.
func ComputePrivateTiersOf(env operator.Env, ctx context.Context, caller *ComputeApiCaller, public *ComputePublicTiers) (any, error) {
	if refusal := computeApiTiersMember(caller); refusal != nil {
		return nil, refusal
	}
	row, err := model.ComputeTierGet(env, ctx, caller.NetworkId)
	if err != nil {
		return nil, err
	}
	level := model.ComputeTierLevel(0)
	if row != nil && row.State != model.ComputeTierStateEnded {
		level = row.Tier
	}
	networkPlan, ok := computeNetworkPlanOf(caller, level)
	if !ok {
		// the apps mark the person's own plan by it, so a plan nobody read is no answer
		return nil, computeApiRefusal(http.StatusServiceUnavailable, ComputeApiRefusalUnavailable)
	}
	ledger := model.DefaultComputeLedgerSettings()
	paygo, err := controller.ComputePaygoOf(env, ctx, ledger, caller.NetworkId)
	if err != nil {
		return nil, err
	}
	prices, err := computePrivatePrices(public.PriceList, ledger)
	if err != nil {
		return nil, err
	}
	answer := &computePrivateTiers{
		SalesOpen:  controller.ComputePlanSalesShown(env, ctx, caller.NetworkId),
		CreditOpen: controller.ComputeSalesShown(env, ctx, caller.NetworkId),
		Plans:      public.Plans, PriceList: prices,
		MayBuy: caller.MayBuy(), BuysSignedIn: caller.BuysSignedIn(), OwnerSignIn: caller.OwnerSignsIn(),
		Paygo: ComputePaygoBodyOf(ledger, paygo), NetworkPlan: networkPlan,
	}
	if row != nil && level != 0 {
		answer.Period = &sidecar.ComputePeriod{Tier: row.Tier.String(), State: row.State.String(), Market: row.Market.String(), StartMs: row.PeriodStart.UnixMilli(), EndMs: row.PeriodEnd.UnixMilli()}
		if row.StoreSidecarId != nil && caller.MayBuy() {
			storeSidecarId := sidecar.Id(*row.StoreSidecarId)
			answer.Period.StoreSidecarId = &storeSidecarId
		}
		next, start, err := controller.ComputeTierNextOf(env, ctx, ledger, row)
		if err != nil {
			return nil, err
		}
		if next != 0 {
			answer.Period.NextTier, answer.Period.NextStartMs = next.String(), start.UnixMilli()
		}
	}
	other, err := controller.ComputeOtherPlanOf(env, ctx, ledger, caller.NetworkId)
	if err != nil {
		return nil, err
	}
	if other != nil {
		answer.OtherPlan = &sidecar.ComputeOtherPlan{Tier: other.Tier.String(), Market: other.Market.String(), Renewal: string(other.Renewal), EndMs: other.PeriodEnd.UnixMilli()}
	}
	if computeApiMayRefund(caller) == nil {
		answer.Requests, err = model.ComputePlanRequests(env, ctx, caller.NetworkId, level)
		if err != nil {
			return nil, err
		}
	}
	return answer, nil
}

// The one accepted argument is an action kind. The caller cannot name
// another member or an administrator or send the work.
func ComputeRequestHandler(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
	if refusal := computeApiMayRequest(caller); refusal != nil {
		return nil, refusal
	}
	action, ok := computeRequestAction(request.Body)
	if !ok {
		return nil, computeApiRefusal(http.StatusBadRequest, ComputeApiRefusalBadRequest)
	}
	row, err := model.ComputeTierGet(env, ctx, caller.NetworkId)
	if err != nil {
		return nil, err
	}
	current := ""
	if row != nil && row.State != model.ComputeTierStateEnded {
		current = row.Tier.String()
	}
	if err := model.ComputeRequestPlan(env, ctx, caller.NetworkId, *caller.MemberId, action, current); err != nil {
		return nil, err
	}
	if notifier := controller.ComputeRegisteredNotifier(); notifier != nil {
		notifier.HintDevices(env, ctx, caller.NetworkId)
	}
	return struct{}{}, nil
}

// Require one action key exactly once, even if its spelling is escaped.
func computeRequestAction(body []byte) (string, bool) {
	if !json.Valid(body) {
		return "", false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return "", false
	}
	if token, err := decoder.Token(); err != nil || token != "action" {
		return "", false
	}
	var action string
	if decoder.Decode(&action) != nil || decoder.More() || sidecar.ComputeSuggestedPlan(action, "") == "" {
		return "", false
	}
	return action, true
}

// Bind both routes to the common authorization frame.
func init() {
	RegisterComputeApiHandler(http.MethodGet, "/compute/tiers", computeTiersHandler)
	RegisterComputeApiHandler(http.MethodPost, "/compute/request", ComputeRequestHandler)
}
