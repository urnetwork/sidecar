// The one price list (DESIGN-COMPUTE §48.12 as entry 23 of DESIGN-SECOND-PASS.md amends it on 2026-12-16; D-TIER-24,
// D-TIER-34, D-TIER-35, D-TIER-37; UI-72, UI-73; entry 25's §50.11): what a credit buys, read live from one catalog
// version, never hardcoded, so ur.io's products page, the apps' plan sheets and `ur compute plan --prices` show one
// list. GET api/compute/tiers carries it as one field (its handler is the tiers route's); computeservice's
// ComputePriceListSource reads the inputs live and calls ComputePriceListOf.
//
//	enclaves  each CPU shape a verified seller offers, at the cheapest offer: its hourly price times the markup,
//	          rounded up to $0.001 an hour (ComputeRetailPrice), then a day's and about a month's of it (24 and 730
//	          hours); no row for a shape nobody offers, and GPU machines, priced per machine, left for later
//	models    every TEE model of the catalog version, the private models (Chutes' confidential_compute ones, which
//	          the catalog lists only while the signed policy pins them), each at the catalog's own retail prices,
//	          which are already the provider's price times the markup rounded up to $0.001 a million (§9.6), shown
//	          per TokenCount tokens (10 million, CO-127); a community build marked as such (UI-72)
//	blend     Input (blended) = (1 − h) × input + h × cached, h the model's expected cache use: the bench's measured h
//	          for it once the signed policy carries one (§50.5), else ProjectedCacheUseBasisPoints, 90%; rounded up to
//	          BlendStepNanoUsd, a cent per 10 million; the raw input, cached price and h, and whether h is measured,
//	          beside it for the tap that expands them; the list ordered by blended input
//	search    a web search's price from the same version's search section
//	plans     the compute tiers in §48.4's order, each one's price a month and the compute credits its month's grant
//	          holds, from ComputeLedgerSettings' TierPlans (§48.5); the network plans, Community, Pro and Team, are the
//	          tiers route's own rows, since their prices are the network's subscription's, not the ledger's
//	credits   a card purchase's $5 steps from $5 to $500, and a crypto invoice's $5 to $100 (§48.7, §48.8)
//	paygo     pay as you go's $5 block below 5 credits, invoiced at $50 (at most $50 until the first invoice is
//	          paid), under a $200 cap by default (§48.9)
//	storage   a GB a month of hosted storage, 0.05: the owner's set price (CO-126), not a provider's (§48.11)
//	frontier  the "Compared with frontier models" card under the list (D-TIER-36; compute_frontier_compare.go), drawn
//	          from the same catalog version, its community marks and the release's data file, where the version has
//	          a publishing time to take the labs' prices at; a version without one carries no card
//
// Expected cache use affects price comparisons only (D-TIER-37, QD-2078). The catalog version at admission prices
// actual fresh input, cache reads, cache writes and output. Each model has its own cached price. D-CACHE-25's monthly
// check moves that price to the seller's billed rate once confirmed, and marks the row with the bill's month (§50.11,
// §48.12). The next read uses that rate for both the cached price and the blend. Until then the list shows the
// seller's catalog price.
//
// Money is int64 nano-USD (D-BAL-2), never a float, and every product is taken in 128 bits. The plans', credits', pay
// as you go's and storage's figures are ComputeLedgerSettings' own, the ones the ledger charges and grants by, so the
// list cannot show one price and the ledger take another; a ledger whose figures cannot be shown refuses the list
// rather than show a plan wrong.

package model

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A price list that cannot be built: no catalog version, or settings or a ledger that do not hold.
var ErrComputePriceList = errors.New("compute price list")

// What the list's figures are drawn by. DefaultComputePriceListSettings is the only place a default is set.
type ComputePriceListSettings struct {
	// The tokens each model price on the list is for: 10 million (CO-127, "Private models, per 10 million tokens").
	// A positive whole number of millions, the catalog's price unit.
	TokenCount int64
	// What the frontier comparison card under the list is drawn by: its prices for the list's TokenCount tokens.
	Frontier *ComputeFrontierCompareSettings
	// A model's expected cache use until the bench measures it, in basis points: 9000, the "90% projected" §48.12
	// shows. Within 0 to 10,000.
	ProjectedCacheUseBasisPoints int64
	// The step blended input rounds up to, per TokenCount tokens: a cent, 10,000,000 nano-USD ($0.001 a million).
	// Positive.
	BlendStepNanoUsd int64
	// The period of the enclaves' "per day" column: 24 hours.
	Day time.Duration
	// The period of their "about a month" column: an average month, 730 hours (§48.5, §48.12).
	Month time.Duration
}

// The defaults, §48.12's figures.
func DefaultComputePriceListSettings() *ComputePriceListSettings {
	return &ComputePriceListSettings{
		TokenCount:                   10_000_000,
		Frontier:                     DefaultComputeFrontierCompareSettings(),
		ProjectedCacheUseBasisPoints: 9_000,
		BlendStepNanoUsd:             10_000_000,
		Day:                          24 * time.Hour,
		Month:                        730 * time.Hour,
	}
}

// Why the settings cannot draw a list, or nil.
func (self *ComputePriceListSettings) Validate() error {
	switch {
	case self.TokenCount <= 0 || self.TokenCount%computeTokensPerPriceUnit != 0:
		return fmt.Errorf("%w: the token count is a positive whole number of millions", ErrComputePriceList)
	case self.ProjectedCacheUseBasisPoints < 0 || computePriceListBasisPoints < self.ProjectedCacheUseBasisPoints:
		return fmt.Errorf("%w: the projected cache use is within 0 to 10,000 basis points", ErrComputePriceList)
	case self.BlendStepNanoUsd <= 0:
		return fmt.Errorf("%w: the blend's step is positive", ErrComputePriceList)
	case self.Day < time.Hour || self.Day%time.Hour != 0 || self.Month < time.Hour || self.Month%time.Hour != 0:
		return fmt.Errorf("%w: a day and a month are whole hours", ErrComputePriceList)
	case self.Frontier == nil || self.Frontier.TokenCount != self.TokenCount:
		return fmt.Errorf("%w: the frontier comparison's settings, for the list's token count", ErrComputePriceList)
	}
	if err := self.Frontier.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrComputePriceList, err)
	}
	return nil
}

// The web search engines a catalog version may price, the default first.
var computePriceListSearchEngines = []string{"brave", "parallel"}

// The whole of a share in basis points: a unit, not a limit.
const computePriceListBasisPoints int64 = 10_000

// GET api/compute/tiers' price list: what a credit buys, from one catalog version (see the file header). One credit is
// one US dollar of compute.
type ComputePriceList struct {
	// The free row is separate from paid providers and sorted first by the client.
	LocalModel *ComputeLocalModel `json:"local_model"`
	// The catalog version every price here is from, and when it was published, in Unix milliseconds.
	CatalogVersion  uint64 `json:"catalog_version"`
	PublishedTimeMs int64  `json:"published_time_ms"`
	// §9.6's markup every price carries, a ratio: 6/5, the 1.20 the page's method names.
	MarkupNumerator   int64 `json:"markup_numerator"`
	MarkupDenominator int64 `json:"markup_denominator"`
	// The tokens each model price is for: 10 million.
	TokenCount int64 `json:"token_count"`
	// The enclave shapes a verified seller offers, cheapest first.
	Enclaves []*ComputePriceListEnclave `json:"enclaves"`
	// The authenticated launch sheet also needs each verified seller.
	// Its exact 30-day reserve is calculated separately from the
	// 730-hour average month in the public rows.
	EnclaveSellers []*ComputePriceListEnclave `json:"-"`
	// The private models, by blended input, cheapest first.
	Models []*ComputePriceListModel `json:"models"`
	// The most a web search costs whichever engine answers it, in nano-USD; 0 where the catalog version lists no search.
	SearchNanoUsd int64 `json:"search_nano_usd"`
	// Each engine's price of a search, the default engine first; empty with SearchNanoUsd 0.
	Searches []*ComputePriceListSearch `json:"searches"`
	// The least private pill of the search engines (DESIGN-COMPUTE §59), each one's own in Searches; and the page's words and companies for the public answer beside
	// the list; empty and nil where the signed policy has no page.
	SearchTier   sidecar.ModelTier                `json:"search_tier,omitempty"`
	PrivacyTiers *sidecar.ComputePublicModelTiers `json:"-"`
	// The compute tiers, in §48.4's order: Compute Mini, Compute Pro, Compute Ultra.
	Plans []*ComputePriceListPlan `json:"plans"`
	// What a purchase of credits may be, by card and by crypto.
	Credits *ComputePriceListCredits `json:"credits"`
	// Pay as you go's block, billing and cap.
	Paygo *ComputePriceListPaygo `json:"paygo"`
	// Hosted storage's price for a GB (10^9 bytes) a month, in nano-USD: the owner's set price.
	StorageGbMonthNanoUsd int64 `json:"storage_gb_month_nano_usd"`
	// The "Compared with frontier models" card under the list; nil where the catalog version has no publishing time.
	FrontierComparison *ComputeFrontierComparison `json:"frontier_comparison"`
}

// One compute tier on the list (§48.5): monthly only, at one price everywhere (D-TIER-1).
type ComputePriceListPlan struct {
	// The tier's word, as §48.17 and `ur compute plan` name it: mini, pro or ultra.
	Tier string `json:"tier"`
	// Its price a month, in nano-USD.
	MonthNanoUsd int64 `json:"month_nano_usd"`
	// The compute credits each month's grant holds beside the mail enclave's month (D-TIER-12): plan contents are
	// shown in compute credits, never in dollars (CO-127).
	ComputeCredits int64 `json:"compute_credits"`
}

// What a purchase of credits may be (§48.7, §48.8), in nano-USD. One credit is one US dollar of compute.
type ComputePriceListCredits struct {
	// A purchase is a whole number of steps: $5.
	StepNanoUsd int64 `json:"step_nano_usd"`
	// By card: $5 to $500 a purchase.
	CardMinNanoUsd int64 `json:"card_min_nano_usd"`
	CardMaxNanoUsd int64 `json:"card_max_nano_usd"`
	// By crypto: $5 to $100 an invoice, the rail's own limit.
	CryptoMinNanoUsd int64 `json:"crypto_min_nano_usd"`
	CryptoMaxNanoUsd int64 `json:"crypto_max_nano_usd"`
}

// Pay as you go's figures (§48.9), in nano-USD.
type ComputePriceListPaygo struct {
	// A block of BlockNanoUsd is added when the balance, holds left out, falls below ThresholdNanoUsd: $5 below 5
	// credits.
	ThresholdNanoUsd int64 `json:"threshold_nano_usd"`
	BlockNanoUsd     int64 `json:"block_nano_usd"`
	// The period's blocks are invoiced monthly, or once they reach BillAtNanoUsd ($50); until the network's first
	// pay-as-you-go invoice is paid, at most FirstBillAtMaxNanoUsd ($50).
	BillAtNanoUsd         int64 `json:"bill_at_nano_usd"`
	FirstBillAtMaxNanoUsd int64 `json:"first_bill_at_max_nano_usd"`
	// The month's cap a payer starts with: $200.
	CapNanoUsd int64 `json:"cap_nano_usd"`
}

// One enclave shape on the list.
type ComputePriceListEnclave struct {
	// §11.5's shape, which names its least vCPU and memory: the room that meets it may be larger.
	ShapeId string `json:"shape_id"`
	// The verified seller whose offer is the cheapest.
	Provider string `json:"provider"`
	// The most the seller's pill may say; empty where the signed policy has no page of the tiers.
	Tier sidecar.ModelTier `json:"tier,omitempty"`
	// The network's price of an hour, of a day and of about a month (730 hours), in nano-USD.
	HourNanoUsd  int64 `json:"hour_nano_usd"`
	DayNanoUsd   int64 `json:"day_nano_usd"`
	MonthNanoUsd int64 `json:"month_nano_usd"`
}

// One private model on the list. Its prices are for the list's TokenCount tokens, in nano-USD.
type ComputePriceListModel struct {
	// The provider limits at this catalog version, in tokens.
	ContextWindow int64 `json:"context_window,omitempty"`
	MaxOutput     int64 `json:"max_output,omitempty"`
	// The provider's slug and the model part of the model's canonical names (§6.3), and the provider's own id for it.
	Provider        string `json:"provider"`
	Model           string `json:"model"`
	ProviderModelId string `json:"provider_model_id"`
	// The model's name as the apps show it (sidecar.InferModelShownName): "Qwen4 35B A3B".
	Name string `json:"name"`
	// The most the seller's pill may say; empty where the signed policy has no page of the tiers.
	Tier sidecar.ModelTier `json:"tier,omitempty"`
	// A third party's build of another model, shown "community build" (UI-72).
	CommunityBuild bool `json:"community_build"`
	// The catalog's three prices, and the blend the list shows for input.
	InputNanoUsd        int64 `json:"input_nano_usd"`
	CachedNanoUsd       int64 `json:"cached_nano_usd"`
	BlendedInputNanoUsd int64 `json:"blended_input_nano_usd"`
	OutputNanoUsd       int64 `json:"output_nano_usd"`
	// The expected cache use the blend is drawn at, in basis points, and whether the bench measured it: unmeasured,
	// it is the projected 90% ("90% projected").
	CacheUseBasisPoints int64 `json:"cache_use_basis_points"`
	CacheUseMeasured    bool  `json:"cache_use_measured"`
	// A price that varies by request, its prices then the most it charges (§6.3).
	PriceVaries bool `json:"price_varies"`
	// Whether the seller's bill confirmed the cached price (D-CACHE-25), and the first instant of the UTC month whose
	// bill did, in Unix milliseconds; false and 0 while the cached price is the one the seller's catalog lists.
	CachedBilled        bool  `json:"cached_billed"`
	CachedBilledMonthMs int64 `json:"cached_billed_month_ms"`
}

// One engine's price of a web search.
type ComputePriceListSearch struct {
	// brave or parallel.
	Engine string `json:"engine"`
	// In nano-USD.
	NanoUsd int64 `json:"nano_usd"`
	// Its pill (DESIGN-COMPUTE §59), empty where the signed policy has no page of them.
	Tier sidecar.ModelTier `json:"tier,omitempty"`
}

// One seller's offer of a shape, as the hour's read gave it.
type ComputePriceListShapeOffer struct {
	Provider string
	ShapeId  string
	// A GPU machine, which the list leaves out: priced per machine, later (§48.12).
	Gpu bool
	// The seller's price of an hour, in nano-USD, before the markup.
	HourNanoUsd int64
}

// What ComputePriceListOf reads.
type ComputePriceListArgs struct {
	// The catalog version, as the catalog route serves it.
	Catalog *protocol.InferCatalogAnswer
	// Each engine's price of a web search in the same version, in nano-USD; empty for none.
	SearchNanoUsd map[string]int64
	// The verified sellers' offers of each shape, from the hour's reads.
	Shapes []*ComputePriceListShapeOffer
	// The bench's measured cache use of a model, in basis points, from the signed policy, with true; false where it
	// has none. nil measures none, so every model shows the projected figure. A figure outside 0 to 10,000 counts
	// as none.
	CacheUse func(provider string, model string) (int64, bool)
	// Whether a model is a community build. nil marks none.
	CommunityBuild func(provider string, providerModelId string) bool
	// The signed policy, whose tiers the rows show. nil shows none.
	Policy *sidecar.ComputePolicy
	// The frontier comparison card's data. nil: the release's data file (ComputeFrontierReleaseData).
	Frontier *ComputeFrontierData
	// The local model's package labels and contexts, as the release cut exports them. nil: this release's file.
	Local []byte
	// The markup, the hour's step, and the plans', credits', pay as you go's and storage's figures. nil:
	// DefaultComputeLedgerSettings.
	Ledger *ComputeLedgerSettings
	// nil: DefaultComputePriceListSettings.
	Settings *ComputePriceListSettings
}

// The price list of args' catalog version (see the file header). An error where there is no version, or the
// settings or the ledger cannot price, or the frontier comparison's data does not hold; a model or offer with a price
// the format cannot hold is left out.
func ComputePriceListOf(args *ComputePriceListArgs) (*ComputePriceList, error) {
	if args == nil || args.Catalog == nil {
		return nil, fmt.Errorf("%w: no catalog version", ErrComputePriceList)
	}
	ledger := args.Ledger
	if ledger == nil {
		ledger = DefaultComputeLedgerSettings()
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultComputePriceListSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	if ledger.MarkupNumerator <= 0 || ledger.MarkupDenominator <= 0 || ledger.HourPriceStepNanoUsd <= 0 {
		return nil, fmt.Errorf("%w: the markup and the hour's step are positive", ErrComputePriceList)
	}
	plans, err := computePriceListPlans(ledger)
	if err != nil {
		return nil, err
	}
	credits, err := computePriceListCredits(ledger)
	if err != nil {
		return nil, err
	}
	paygo, err := computePriceListPaygo(ledger)
	if err != nil {
		return nil, err
	}
	if ledger.StorageGbMonthNanoUsd <= 0 {
		return nil, fmt.Errorf("%w: storage's price is positive", ErrComputePriceList)
	}
	localData := args.Local
	if localData == nil {
		localData = computeLocalPriceData
	}
	local, err := computeLocalPriceRow(localData)
	if err != nil {
		return nil, err
	}
	list := &ComputePriceList{LocalModel: local,
		Searches:          []*ComputePriceListSearch{},
		CatalogVersion:    args.Catalog.GetVersion(),
		PublishedTimeMs:   args.Catalog.GetPublishedMs(),
		MarkupNumerator:   ledger.MarkupNumerator,
		MarkupDenominator: ledger.MarkupDenominator,
		TokenCount:        settings.TokenCount,
		Enclaves:          ComputePriceListEnclaves(args.Shapes, ledger, settings),
		EnclaveSellers:    computePriceListSellers(args.Shapes, ledger, settings),
		Models:            computePriceListModels(args, settings),

		Plans:                 plans,
		Credits:               credits,
		Paygo:                 paygo,
		StorageGbMonthNanoUsd: ledger.StorageGbMonthNanoUsd,
	}
	for _, engine := range computePriceListSearchEngines {
		if price := args.SearchNanoUsd[engine]; 0 < price {
			list.Searches = append(list.Searches, &ComputePriceListSearch{Engine: engine, NanoUsd: price})
			list.SearchNanoUsd = max(list.SearchNanoUsd, price)
		}
	}
	if 0 < args.Catalog.GetPublishedMs() {
		// the labs' prices are taken as of the version's publishing, so a version without that time draws no card
		frontier, err := ComputeFrontierComparisonOf(&ComputeFrontierCompareArgs{
			Catalog:        args.Catalog,
			CommunityBuild: args.CommunityBuild,
			Data:           args.Frontier,
			Settings:       settings.Frontier,
		})
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrComputePriceList, err)
		}
		list.FrontierComparison = frontier
	}
	if args.Policy != nil {
		list.PrivacyTiers = args.Policy.PublicModelTiers()
		if list.PrivacyTiers != nil {
			for i, engine := range computePriceListSearchEngines {
				if tier := args.Policy.SearchTier(engine); i == 0 {
					list.SearchTier = tier
				} else {
					list.SearchTier = list.SearchTier.Lower(tier)
				}
			}
			for _, search := range list.Searches {
				search.Tier = args.Policy.SearchTier(search.Engine)
			}
		}
		for _, row := range list.Models {
			if list.PrivacyTiers != nil {
				row.Tier = args.Policy.TeeModelTier(row.Provider, row.Model)
			}
		}
		for _, row := range slices.Concat(list.Enclaves, list.EnclaveSellers) {
			row.Tier = args.Policy.PublicModelTier("enclave:" + row.Provider)
		}
	}
	return list, nil
}

// The compute tiers in §48.4's order, each tier once at a positive price and grant: a ledger with no tier, a tier
// §48.17 does not name, one listed twice, or a price or grant that is not positive refuses the list, since a page
// that shows a plan's price the stores do not charge is worse than none.
func computePriceListPlans(ledger *ComputeLedgerSettings) ([]*ComputePriceListPlan, error) {
	if len(ledger.TierPlans) == 0 {
		return nil, fmt.Errorf("%w: no compute tier", ErrComputePriceList)
	}
	tierPlans := make([]ComputeTierPlanSettings, len(ledger.TierPlans))
	copy(tierPlans, ledger.TierPlans)
	sort.SliceStable(tierPlans, func(i int, j int) bool {
		return tierPlans[i].Tier < tierPlans[j].Tier
	})
	plans := []*ComputePriceListPlan{}
	for i, tierPlan := range tierPlans {
		switch {
		case !tierPlan.Tier.Valid():
			return nil, fmt.Errorf("%w: the compute tier %s is not one §48.17 names", ErrComputePriceList, tierPlan.Tier)
		case 0 < i && tierPlans[i-1].Tier == tierPlan.Tier:
			return nil, fmt.Errorf("%w: the compute tier %s is listed twice", ErrComputePriceList, tierPlan.Tier)
		case tierPlan.PriceNanoUsd <= 0 || tierPlan.ComputeCredits <= 0:
			return nil, fmt.Errorf("%w: the compute tier %s's price and grant are positive", ErrComputePriceList, tierPlan.Tier)
		}
		plans = append(plans, &ComputePriceListPlan{
			Tier:           tierPlan.Tier.String(),
			MonthNanoUsd:   tierPlan.PriceNanoUsd,
			ComputeCredits: tierPlan.ComputeCredits,
		})
	}
	return plans, nil
}

// Credits' purchase limits: a card's from the ledger's step, least and most, a crypto invoice's its least and most
// counts of steps. Refused where a figure is not positive, a limit is not a whole number of steps, or a most is below
// its least.
func computePriceListCredits(ledger *ComputeLedgerSettings) (*ComputePriceListCredits, error) {
	step := ledger.CreditStepNanoUsd
	if step <= 0 || ledger.CreditMinNanoUsd <= 0 || ledger.CreditMaxNanoUsd < ledger.CreditMinNanoUsd ||
		ledger.CreditMinNanoUsd%step != 0 || ledger.CreditMaxNanoUsd%step != 0 {
		return nil, fmt.Errorf("%w: a card's credits are a positive range of whole steps", ErrComputePriceList)
	}
	if ledger.CryptoStepMinCount <= 0 || ledger.CryptoStepMaxCount < ledger.CryptoStepMinCount {
		return nil, fmt.Errorf("%w: a crypto invoice's steps are a positive range", ErrComputePriceList)
	}
	cryptoMin, minOk := computePriceListTimes(step, ledger.CryptoStepMinCount)
	cryptoMax, maxOk := computePriceListTimes(step, ledger.CryptoStepMaxCount)
	if !minOk || !maxOk {
		return nil, fmt.Errorf("%w: a crypto invoice's most passes the format", ErrComputePriceList)
	}
	return &ComputePriceListCredits{
		StepNanoUsd:      step,
		CardMinNanoUsd:   ledger.CreditMinNanoUsd,
		CardMaxNanoUsd:   ledger.CreditMaxNanoUsd,
		CryptoMinNanoUsd: cryptoMin,
		CryptoMaxNanoUsd: cryptoMax,
	}, nil
}

// Pay as you go's figures, each positive. Refused otherwise.
func computePriceListPaygo(ledger *ComputeLedgerSettings) (*ComputePriceListPaygo, error) {
	paygo := &ComputePriceListPaygo{
		ThresholdNanoUsd:      ledger.PaygoThresholdNanoUsd,
		BlockNanoUsd:          ledger.PaygoBlockNanoUsd,
		BillAtNanoUsd:         ledger.PaygoBillAtNanoUsd,
		FirstBillAtMaxNanoUsd: ledger.PaygoFirstBillAtMaxNanoUsd,
		CapNanoUsd:            ledger.PaygoCapNanoUsd,
	}
	if paygo.ThresholdNanoUsd <= 0 || paygo.BlockNanoUsd <= 0 || paygo.BillAtNanoUsd <= 0 ||
		paygo.FirstBillAtMaxNanoUsd <= 0 || paygo.CapNanoUsd <= 0 {
		return nil, fmt.Errorf("%w: pay as you go's figures are positive", ErrComputePriceList)
	}
	return paygo, nil
}

// The enclave rows: each CPU shape at its cheapest offer, cheapest first, then by shape. An offer whose price passes
// int64 at a month is left out.
func ComputePriceListEnclaves(offers []*ComputePriceListShapeOffer, ledger *ComputeLedgerSettings, settings *ComputePriceListSettings) []*ComputePriceListEnclave {
	if settings == nil {
		settings = DefaultComputePriceListSettings()
	}
	cheapestShapeOffers := map[string]*ComputePriceListShapeOffer{}
	for _, offer := range offers {
		if offer == nil || offer.Gpu || offer.ShapeId == "" || offer.HourNanoUsd <= 0 {
			continue
		}
		cheapest, found := cheapestShapeOffers[offer.ShapeId]
		if !found || offer.HourNanoUsd < cheapest.HourNanoUsd ||
			(offer.HourNanoUsd == cheapest.HourNanoUsd && offer.Provider < cheapest.Provider) {
			cheapestShapeOffers[offer.ShapeId] = offer
		}
	}
	dayHours := int64(settings.Day / time.Hour)
	monthHours := int64(settings.Month / time.Hour)
	enclaves := []*ComputePriceListEnclave{}
	for _, offer := range cheapestShapeOffers {
		hour, err := ComputeRetailPrice(ledger, ComputePriceClassHour, offer.HourNanoUsd)
		if err != nil {
			continue
		}
		day, dayOk := computePriceListTimes(hour, dayHours)
		month, monthOk := computePriceListTimes(hour, monthHours)
		if !dayOk || !monthOk {
			continue
		}
		enclaves = append(enclaves, &ComputePriceListEnclave{
			ShapeId:      offer.ShapeId,
			Provider:     offer.Provider,
			HourNanoUsd:  hour,
			DayNanoUsd:   day,
			MonthNanoUsd: month,
		})
	}
	sort.Slice(enclaves, func(i int, j int) bool {
		if enclaves[i].HourNanoUsd != enclaves[j].HourNanoUsd {
			return enclaves[i].HourNanoUsd < enclaves[j].HourNanoUsd
		}
		return enclaves[i].ShapeId < enclaves[j].ShapeId
	})
	return enclaves
}

// Keep only one offer per provider and shape. The same markup and
// completeness checks apply to the public comparison and the signed-in
// seller picker. Ties have a stable order across repeated reads.
func computePriceListSellers(offers []*ComputePriceListShapeOffer, ledger *ComputeLedgerSettings, settings *ComputePriceListSettings) []*ComputePriceListEnclave {
	byProvider := map[string][]*ComputePriceListShapeOffer{}
	for _, offer := range offers {
		if offer != nil && offer.Provider != "" {
			byProvider[offer.Provider] = append(byProvider[offer.Provider], offer)
		}
	}
	var sellers []*ComputePriceListEnclave
	for _, group := range byProvider {
		sellers = append(sellers, ComputePriceListEnclaves(group, ledger, settings)...)
	}
	sort.Slice(sellers, func(i int, j int) bool {
		left, right := sellers[i], sellers[j]
		if left.HourNanoUsd != right.HourNanoUsd {
			return left.HourNanoUsd < right.HourNanoUsd
		}
		if left.ShapeId != right.ShapeId {
			return left.ShapeId < right.ShapeId
		}
		return left.Provider < right.Provider
	})
	return sellers
}

// The model rows: the version's TEE models, by blended input, then output, a community build after the model it
// ties, then by name.
func computePriceListModels(args *ComputePriceListArgs, settings *ComputePriceListSettings) []*ComputePriceListModel {
	millions := settings.TokenCount / computeTokensPerPriceUnit
	models := []*ComputePriceListModel{}
	for _, catalogModel := range args.Catalog.GetModels() {
		if catalogModel.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE {
			continue
		}
		input, inputOk := computePriceListTimes(catalogModel.GetInputNanoUsdPerMillion(), millions)
		cached, cachedOk := computePriceListTimes(catalogModel.GetCachedInputNanoUsdPerMillion(), millions)
		output, outputOk := computePriceListTimes(catalogModel.GetOutputNanoUsdPerMillion(), millions)
		if !inputOk || !cachedOk || !outputOk {
			continue
		}
		cacheUse, measured := settings.ProjectedCacheUseBasisPoints, false
		if args.CacheUse != nil {
			if basisPoints, found := args.CacheUse(catalogModel.GetProvider(), catalogModel.GetModel()); found &&
				0 <= basisPoints && basisPoints <= computePriceListBasisPoints {
				cacheUse, measured = basisPoints, true
			}
		}
		blended, ok := ComputePriceListBlend(input, cached, cacheUse, settings.BlendStepNanoUsd)
		if !ok {
			continue
		}
		communityBuild := false
		if args.CommunityBuild != nil {
			communityBuild = args.CommunityBuild(catalogModel.GetProvider(), catalogModel.GetProviderModelId())
		}
		check := catalogModel.GetCachedPriceCheck()
		models = append(models, &ComputePriceListModel{
			ContextWindow:       catalogModel.GetContextWindow(),
			MaxOutput:           catalogModel.GetMaxOutput(),
			Provider:            catalogModel.GetProvider(),
			Model:               catalogModel.GetModel(),
			ProviderModelId:     catalogModel.GetProviderModelId(),
			Name:                sidecar.InferModelShownName(catalogModel.GetProvider(), catalogModel.GetModel()),
			CommunityBuild:      communityBuild,
			InputNanoUsd:        input,
			CachedNanoUsd:       cached,
			BlendedInputNanoUsd: blended,
			OutputNanoUsd:       output,
			CacheUseBasisPoints: cacheUse,
			CacheUseMeasured:    measured,
			PriceVaries:         catalogModel.GetPriceVaries(),
			CachedBilled:        check != nil,
			CachedBilledMonthMs: check.GetMonthMs(),
		})
	}
	sort.SliceStable(models, func(i int, j int) bool {
		a, b := models[i], models[j]
		switch {
		case a.BlendedInputNanoUsd != b.BlendedInputNanoUsd:
			return a.BlendedInputNanoUsd < b.BlendedInputNanoUsd
		case a.OutputNanoUsd != b.OutputNanoUsd:
			return a.OutputNanoUsd < b.OutputNanoUsd
		case a.CommunityBuild != b.CommunityBuild:
			return !a.CommunityBuild
		case a.Provider != b.Provider:
			return a.Provider < b.Provider
		}
		return strings.Compare(a.Model, b.Model) < 0
	})
	return models
}

// Blended input: (1 − h) × input + h × cached, h cacheUseBasisPoints of 10,000, rounded up to stepNanoUsd, exactly.
// False where a price or h is out of range, the step is not positive, or the result passes int64.
func ComputePriceListBlend(inputNanoUsd int64, cachedNanoUsd int64, cacheUseBasisPoints int64, stepNanoUsd int64) (int64, bool) {
	if inputNanoUsd < 0 || cachedNanoUsd < 0 || stepNanoUsd <= 0 ||
		cacheUseBasisPoints < 0 || computePriceListBasisPoints < cacheUseBasisPoints {
		return 0, false
	}
	uncachedHi, uncachedLo := bits.Mul64(uint64(inputNanoUsd), uint64(computePriceListBasisPoints-cacheUseBasisPoints))
	cachedHi, cachedLo := bits.Mul64(uint64(cachedNanoUsd), uint64(cacheUseBasisPoints))
	sumLo, carry := bits.Add64(uncachedLo, cachedLo, 0)
	sumHi, overflow := bits.Add64(uncachedHi, cachedHi, carry)
	if overflow != 0 {
		return 0, false
	}
	divisorHi, divisor := bits.Mul64(uint64(computePriceListBasisPoints), uint64(stepNanoUsd))
	if divisorHi != 0 {
		return 0, false
	}
	steps, ok := computeDivCeil(sumHi, sumLo, divisor)
	if !ok {
		return 0, false
	}
	blendedHi, blended := bits.Mul64(steps, uint64(stepNanoUsd))
	if blendedHi != 0 || math.MaxInt64 < blended {
		return 0, false
	}
	return int64(blended), true
}

// price × count, or false where price is negative or the product passes int64.
func computePriceListTimes(price int64, count int64) (int64, bool) {
	if price < 0 || count < 0 {
		return 0, false
	}
	productHi, product := bits.Mul64(uint64(price), uint64(count))
	if productHi != 0 || math.MaxInt64 < product {
		return 0, false
	}
	return int64(product), true
}
