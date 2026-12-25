// Each TEE model's cached price checked against the seller's bill (DESIGN-SECOND-PASS.md entry 25 §50.11, D-CACHE-25,
// built ahead of its fold as DESIGN-COMPUTE §50; PROMPT-CACHE-HANDOFF.md's build row 18). Chutes' own post says cached
// prefixes bill at half of input, a measurement through its encrypted path implied about 11%, and its documentation
// names no cached price, so no cached price is promised before the bill settles it.
//
// Once a month, for each TEE seller whose bill the deployment reads (ComputeSellerBill), the check compares, per model
// the catalog lists, the cached input tokens its kind 1 charges served (model.ComputeServedCachedTokenSums: sums per
// model, never a network's rows) with the cached tokens the seller's bill counts for it, and the bill's amount for
// them. Where the two counts agree within CountGapBasisPoints, the billed price a million, the bill's amount over its
// tokens rounded up, is confirmed: compute_provider_prices' next build lists the model's cached price at it times the
// markup, rounded up (§9.6), and marks the entry's cached_price_check with the month, so the price list's cached price
// and blended input follow the bill (§48.12, as entry 23 amends it on 2026-12-16; COMPUTE-PLANS-HANDOFF.md row 15).
// Until a model's first confirmed month its cached price is the one the seller's catalog lists.
//
// A count that disagrees, a billed price above the model's input price, or a bill that does not read confirms nothing:
// the model keeps what it had (its listed price, or an earlier month's confirmed one), and the month is reported for
// review. A confirmation lapses at the first build that finds the seller's listed cached or input price changed since,
// the model then back at its listed price until a later month's bill confirms one.
//
// The check reads only what URnetwork already holds: its own charge sums and the bill the seller sends anyway. It asks
// the seller nothing, which keeps the owner's "After launch" on Q-TEE-5. Reading Chutes' real bill through URnetwork's
// Chutes account is a deployment's adapter, which this file does not build; computetest's FakeSellerBill stands in for
// it in tests.
//
// The check holds no state of its own, so it is safe for concurrent use as its readers are.

package computeservice

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// A seller's bill export for one UTC month (D-CACHE-25): each model's cached input tokens and what it billed them,
// which the seller sends URnetwork whatever the check does. ErrComputeNotOffered: the seller sends no such bill, so its
// models keep the cached prices its catalog lists. ErrComputeSellerBillAwaited: nobody has entered the month's bill yet,
// and the next run asks again. Any other error: the month's bill is not whole yet, and a later run reads it again.
type ComputeSellerBill interface {
	CachedBill(ctx context.Context, month time.Time) ([]*ComputeSellerBillLine, error)
}

// The month's bill is still to be entered (compute_seller_bills.yml): no fault, and nothing to compare.
var ErrComputeSellerBillAwaited = errors.New("the seller's bill for the month is not entered yet")

// One line of a seller's monthly bill. A bill may carry several lines of one model, which the check sums.
type ComputeSellerBillLine struct {
	// The seller's own id for the model, the catalog's provider_model_id.
	ModelId string
	// The cached input tokens the line bills, and what it bills them, in nano-USD.
	CachedTokens  int64
	CachedNanoUsd int64
}

// The check's settings. DefaultComputeCachedPriceCheckSettings is the only place a default is set.
type ComputeCachedPriceCheckSettings struct {
	// How far the bill's cached tokens may stand from the served count and still confirm a price, in basis points of
	// the served count: 100, 1%, as compute_reconcile's daily gap (§10.7). Within 0 to 10,000.
	CountGapBasisPoints int64
	// How long after a month ends its check waits, so the month's last calls are booked and the seller's bill has
	// closed: 48 hours, past the 24 hours an operation may stay open before it is booked (§9.7). Positive.
	Delay time.Duration
}

// The defaults.
func DefaultComputeCachedPriceCheckSettings() *ComputeCachedPriceCheckSettings {
	return &ComputeCachedPriceCheckSettings{
		CountGapBasisPoints: 100,
		Delay:               48 * time.Hour,
	}
}

// Why the settings cannot check, or nil.
func (self *ComputeCachedPriceCheckSettings) Validate() error {
	if self.CountGapBasisPoints < 0 || computeCachedPriceBasisPoints < self.CountGapBasisPoints || self.Delay <= 0 {
		return fmt.Errorf("%w: a count gap within 0 to 10,000 basis points and a positive delay", ErrComputeCachedPriceCheck)
	}
	return nil
}

// The whole of a share in basis points: a unit, not a limit.
const computeCachedPriceBasisPoints int64 = 10_000

// A million tokens, the unit every catalog price is per (§6.3): a unit, not a limit.
const computeCachedPriceTokensPerMillion int64 = 1_000_000

// A check that cannot run: settings, readers or a month that do not hold.
var ErrComputeCachedPriceCheck = errors.New("compute cached price check")

// What a check reads.
type ComputeCachedPriceCheckArgs struct {
	// The TEE sellers whose bills the check reads, by provider. A seller with no entry is never checked, its models
	// keeping the cached prices its catalog lists.
	Bills map[ComputeProviderId]ComputeSellerBill
	// The cached input tokens served in [start, end), by provider and catalog id: a deployment's
	// model.ComputeServedCachedTokenSums over its Env.
	Served func(ctx context.Context, start time.Time, end time.Time) ([]*model.ComputeServedCachedTokens, error)
	// nil: DefaultComputeCachedPriceCheckSettings.
	Settings *ComputeCachedPriceCheckSettings
}

// What became of one model's month.
type ComputeCachedPriceOutcome string

const (
	// The counts agree and the billed price is the model's cached price from the next build.
	ComputeCachedPriceConfirmed ComputeCachedPriceOutcome = "confirmed"
	// Neither the charges nor the bill name a cached token of it: nothing to confirm.
	ComputeCachedPriceUnused ComputeCachedPriceOutcome = "unused"
	// The bill's cached tokens stand further from the served count than CountGapBasisPoints: reviewed, not confirmed.
	ComputeCachedPriceCountGap ComputeCachedPriceOutcome = "count_gap"
	// The billed price, times the markup, passes the model's input price, which no cached price may: reviewed.
	ComputeCachedPriceAboveInput ComputeCachedPriceOutcome = "above_input"
	// The charges or the bill name a model the catalog no longer lists: reported, since there is no price to move.
	ComputeCachedPriceUnlisted ComputeCachedPriceOutcome = "unlisted"
)

// One model's month: what was served, what was billed, and what the check made of them.
type ComputeCachedPriceCheckModel struct {
	Provider ComputeProviderId
	// The model part of its canonical names, empty for a bill line the catalog does not list.
	Model string
	// The seller's own id for it, empty for served charges the catalog does not list.
	ProviderModelId string
	// The cached input tokens its charges served, and those the bill counts with what it billed them, in nano-USD.
	ServedCachedTokens int64
	BilledCachedTokens int64
	BilledNanoUsd      int64
	// What the seller billed a million cached tokens, in nano-USD before the markup, rounded up, and the network's
	// price at it, times the markup rounded up; both 0 where the bill counts none.
	BilledNanoUsdPerMillion       int64
	BilledRetailNanoUsdPerMillion int64
	Outcome                       ComputeCachedPriceOutcome
	// Whether an operator reviews the month: a count gap, a price above input.
	NeedsReview bool
}

// A month's check over every seller it read.
type ComputeCachedPriceCheckReport struct {
	// The first instant of the UTC month.
	Month time.Time
	// Each model's month, by provider, then the catalog's order, then the bill's lines the catalog does not list, then
	// served charges neither lists.
	Models []*ComputeCachedPriceCheckModel
	// The sellers whose bill was read, those that send no such bill, those whose bill is still to be entered, and those
	// whose bill could not be read this time or did not read whole, the last two to be read again later; each in
	// provider order.
	Read        []ComputeProviderId
	NotOffered  []ComputeProviderId
	Awaited     []ComputeProviderId
	Unavailable []ComputeProviderId
	// Why each of Unavailable did not read.
	UnavailableErrs map[ComputeProviderId]error
}

// The month of a confirmed model of the report, by provider and seller's id; nil where it confirmed none.
func (self *ComputeCachedPriceCheckReport) Confirmed(provider ComputeProviderId, providerModelId string) *ComputeCachedPriceCheckModel {
	for _, checked := range self.Models {
		if checked.Provider == provider && checked.ProviderModelId == providerModelId && checked.Outcome == ComputeCachedPriceConfirmed {
			return checked
		}
	}
	return nil
}

// D-CACHE-25's comparison. See the file header.
type ComputeCachedPriceCheck struct {
	args     *ComputeCachedPriceCheckArgs
	settings *ComputeCachedPriceCheckSettings
	ledger   *model.ComputeLedgerSettings
}

// A check over args, its prices made by ledger's markup and step (nil: DefaultComputeLedgerSettings): settings that do
// not validate refuse it, and so does a check with no served reader.
func NewComputeCachedPriceCheck(args *ComputeCachedPriceCheckArgs, ledger *model.ComputeLedgerSettings) (*ComputeCachedPriceCheck, error) {
	if args == nil || args.Served == nil {
		return nil, fmt.Errorf("%w: a served reader", ErrComputeCachedPriceCheck)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultComputeCachedPriceCheckSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	for provider, bill := range args.Bills {
		if kind, known := ComputeProviderKindOf(provider); !known || kind != ComputeProviderKindInference || bill == nil {
			return nil, fmt.Errorf("%w: %s's bill is no inference seller's", ErrComputeCachedPriceCheck, provider)
		}
	}
	if ledger == nil {
		ledger = model.DefaultComputeLedgerSettings()
	}
	return &ComputeCachedPriceCheck{args: args, settings: settings, ledger: ledger}, nil
}

// The check's settings.
func (self *ComputeCachedPriceCheck) Settings() *ComputeCachedPriceCheckSettings {
	return self.settings
}

// The newest month whose check is due at now: the month before the one now.Add(-Delay) falls in.
func (self *ComputeCachedPriceCheck) DueMonth(now time.Time) time.Time {
	return model.ComputeUtcMonth(now.Add(-self.settings.Delay)).AddDate(0, -1, 0)
}

// The sellers the check reads, in provider order.
func (self *ComputeCachedPriceCheck) Providers() []ComputeProviderId {
	providers := []ComputeProviderId{}
	for provider := range self.args.Bills {
		providers = append(providers, provider)
	}
	slices.Sort(providers)
	return providers
}

// One catalog model of a seller, as the check compares it.
type computeCachedPriceListed struct {
	part            string
	providerModelId string
	input           int64
}

// The month's check for providers (nil: every seller with a bill) over answer's TEE models: each seller's bill read
// once, then the month's served sums once where a bill was read, so a run that only waits scans no charge. An error
// where the month is not a closed UTC month whose delay has passed at asOf, or the served sums do not read; a seller's
// bill that does not read is reported Unavailable, not an error.
func (self *ComputeCachedPriceCheck) Check(ctx context.Context, month time.Time, asOf time.Time, answer *protocol.InferCatalogAnswer, providers []ComputeProviderId) (*ComputeCachedPriceCheckReport, error) {
	// Add calendar months in UTC even if the caller passed the same instant in another zone.
	month = month.UTC()
	if month.IsZero() || !month.Equal(model.ComputeUtcMonth(month)) || asOf.Before(month.AddDate(0, 1, 0).Add(self.settings.Delay)) {
		return nil, fmt.Errorf("%w: a UTC month that closed %s ago", ErrComputeCachedPriceCheck, self.settings.Delay)
	}
	if providers == nil {
		providers = self.Providers()
	}
	report := &ComputeCachedPriceCheckReport{Month: month, Models: []*ComputeCachedPriceCheckModel{}, UnavailableErrs: map[ComputeProviderId]error{}}
	providerBilled := map[ComputeProviderId]map[string]*ComputeSellerBillLine{}
	for _, provider := range providers {
		bill := self.args.Bills[provider]
		if bill == nil {
			continue
		}
		lines, err := bill.CachedBill(ctx, month)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if errors.Is(err, ErrComputeNotOffered) {
			report.NotOffered = append(report.NotOffered, provider)
			continue
		}
		if errors.Is(err, ErrComputeSellerBillAwaited) {
			report.Awaited = append(report.Awaited, provider)
			continue
		}
		billed, readable := computeCachedPriceBillOf(lines)
		if err == nil && !readable {
			err = fmt.Errorf("%w: a bill line that names no model or does not sum", ErrComputeCachedPriceCheck)
		}
		if err != nil {
			report.Unavailable, report.UnavailableErrs[provider] = append(report.Unavailable, provider), err
			continue
		}
		report.Read = append(report.Read, provider)
		providerBilled[provider] = billed
	}
	if len(report.Read) == 0 {
		return report, nil
	}
	served, err := self.args.Served(ctx, month, month.AddDate(0, 1, 0))
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("%w: the served sums did not read: %w", ErrComputeCachedPriceCheck, err)
	}
	for _, provider := range report.Read {
		report.Models = append(report.Models, self.checkProvider(provider, answer, served, providerBilled[provider])...)
	}
	return report, nil
}

// A bill's lines summed by the seller's id: false where a line names no model, or carries a negative count or amount,
// or the sums pass int64, so the bill does not read whole.
func computeCachedPriceBillOf(lines []*ComputeSellerBillLine) (map[string]*ComputeSellerBillLine, bool) {
	billed := map[string]*ComputeSellerBillLine{}
	for _, line := range lines {
		if line == nil || strings.TrimSpace(line.ModelId) == "" || line.CachedTokens < 0 || line.CachedNanoUsd < 0 {
			return nil, false
		}
		sum, found := billed[line.ModelId]
		if !found {
			sum = &ComputeSellerBillLine{ModelId: line.ModelId}
			billed[line.ModelId] = sum
		}
		tokens, tokensOk := computeCachedPriceAdd(sum.CachedTokens, line.CachedTokens)
		amount, amountOk := computeCachedPriceAdd(sum.CachedNanoUsd, line.CachedNanoUsd)
		if !tokensOk || !amountOk {
			return nil, false
		}
		sum.CachedTokens, sum.CachedNanoUsd = tokens, amount
	}
	return billed, true
}

// a + b for nonnegative a and b, false past int64.
func computeCachedPriceAdd(a int64, b int64) (int64, bool) {
	sum := a + b
	return sum, a <= sum
}

// One seller's models: the catalog's TEE models of provider in its order, each against its served sum and bill line,
// then bill lines and served sums the catalog does not list.
func (self *ComputeCachedPriceCheck) checkProvider(provider ComputeProviderId, answer *protocol.InferCatalogAnswer,
	served []*model.ComputeServedCachedTokens, billed map[string]*ComputeSellerBillLine) []*ComputeCachedPriceCheckModel {
	code, _ := ComputeProviderCodeOf(provider)
	servedByCatalogId := map[string]int64{}
	for _, sum := range served {
		if sum != nil && sum.Provider == int16(code) {
			servedByCatalogId[sum.CatalogId] += max(0, sum.CachedTokens)
		}
	}
	listed := []*computeCachedPriceListed{}
	for _, catalogModel := range answer.GetModels() {
		if catalogModel.GetProvider() != string(provider) || catalogModel.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE {
			continue
		}
		listed = append(listed, &computeCachedPriceListed{
			part:            catalogModel.GetModel(),
			providerModelId: catalogModel.GetProviderModelId(),
			input:           catalogModel.GetInputNanoUsdPerMillion(),
		})
	}
	checked := []*ComputeCachedPriceCheckModel{}
	seenIds := map[string]bool{}
	seenCatalogIds := map[string]bool{}
	for _, entry := range listed {
		catalogId := string(provider) + "-" + entry.part
		seenIds[entry.providerModelId] = true
		seenCatalogIds[catalogId] = true
		line := billed[entry.providerModelId]
		if line == nil {
			line = &ComputeSellerBillLine{ModelId: entry.providerModelId}
		}
		checked = append(checked, self.compare(provider, entry, servedByCatalogId[catalogId], line))
	}
	unlistedIds := []string{}
	for modelId := range billed {
		if !seenIds[modelId] {
			unlistedIds = append(unlistedIds, modelId)
		}
	}
	slices.Sort(unlistedIds)
	for _, modelId := range unlistedIds {
		line := billed[modelId]
		checked = append(checked, &ComputeCachedPriceCheckModel{
			Provider: provider, ProviderModelId: modelId, BilledCachedTokens: line.CachedTokens, BilledNanoUsd: line.CachedNanoUsd,
			Outcome: ComputeCachedPriceUnlisted,
		})
	}
	unlistedCatalogIds := []string{}
	for catalogId := range servedByCatalogId {
		if !seenCatalogIds[catalogId] {
			unlistedCatalogIds = append(unlistedCatalogIds, catalogId)
		}
	}
	slices.Sort(unlistedCatalogIds)
	for _, catalogId := range unlistedCatalogIds {
		checked = append(checked, &ComputeCachedPriceCheckModel{
			Provider: provider, Model: strings.TrimPrefix(catalogId, string(provider)+"-"),
			ServedCachedTokens: servedByCatalogId[catalogId], Outcome: ComputeCachedPriceUnlisted,
		})
	}
	return checked
}

// One listed model's month: unused where neither side names a cached token; a count gap where the bill's tokens stand
// further from the served count than the settings allow (a bill against nothing served, or nothing billed against
// tokens served, among them); above input where the billed price, times the markup, passes the model's input price or
// cannot be priced; else confirmed.
func (self *ComputeCachedPriceCheck) compare(provider ComputeProviderId, entry *computeCachedPriceListed, served int64, line *ComputeSellerBillLine) *ComputeCachedPriceCheckModel {
	checked := &ComputeCachedPriceCheckModel{
		Provider:           provider,
		Model:              entry.part,
		ProviderModelId:    entry.providerModelId,
		ServedCachedTokens: served,
		BilledCachedTokens: line.CachedTokens,
		BilledNanoUsd:      line.CachedNanoUsd,
	}
	if served == 0 && line.CachedTokens == 0 && line.CachedNanoUsd == 0 {
		checked.Outcome = ComputeCachedPriceUnused
		return checked
	}
	// |billed − served| × 10,000 ≤ served × gap, exactly
	gap := new(big.Int).Sub(big.NewInt(line.CachedTokens), big.NewInt(served))
	gap.Abs(gap).Mul(gap, big.NewInt(computeCachedPriceBasisPoints))
	allowed := new(big.Int).Mul(big.NewInt(served), big.NewInt(self.settings.CountGapBasisPoints))
	if served == 0 || line.CachedTokens == 0 || allowed.Cmp(gap) < 0 {
		checked.Outcome, checked.NeedsReview = ComputeCachedPriceCountGap, true
		return checked
	}
	// ceil(amount × 10^6 / tokens), the billed price a million
	perMillion := new(big.Int).Mul(big.NewInt(line.CachedNanoUsd), big.NewInt(computeCachedPriceTokensPerMillion))
	perMillion.Add(perMillion, big.NewInt(line.CachedTokens-1))
	perMillion.Quo(perMillion, big.NewInt(line.CachedTokens))
	if !perMillion.IsInt64() {
		checked.Outcome, checked.NeedsReview = ComputeCachedPriceAboveInput, true
		return checked
	}
	checked.BilledNanoUsdPerMillion = perMillion.Int64()
	retail, err := model.ComputeRetailPrice(self.ledger, model.ComputePriceClassTokens, checked.BilledNanoUsdPerMillion)
	if err != nil || entry.input < retail {
		checked.BilledRetailNanoUsdPerMillion = retail
		checked.Outcome, checked.NeedsReview = ComputeCachedPriceAboveInput, true
		return checked
	}
	checked.BilledRetailNanoUsdPerMillion = retail
	checked.Outcome = ComputeCachedPriceConfirmed
	return checked
}

// Where a confirmed cached price is kept between builds: the seller and its own id for the model.
type computeCatalogCachedKey struct {
	provider        ComputeProviderId
	providerModelId string
}

// A cached price the bill confirmed, as a build applies it: the month, the network's billed price a million, and the
// model's input and listed cached prices it was confirmed against, at the network's prices.
type computeCatalogCachedCheck struct {
	month  time.Time
	billed int64
	input  int64
	listed int64
}

// The model's cached price and check at a build whose read lists input and listed: the billed price and its check
// while the seller's input and listed cached prices stand as they were confirmed against and the billed price passes
// no input, else listed and none, the confirmation lapsed. A nil check gives listed and none.
func (self *computeCatalogCachedCheck) apply(input int64, listed int64) (int64, *protocol.InferCatalogCachedPriceCheck) {
	if self == nil || self.input != input || self.listed != listed || input < self.billed || self.billed < 0 {
		return listed, nil
	}
	return self.billed, &protocol.InferCatalogCachedPriceCheck{MonthMs: self.month.UnixMilli(), ListedNanoUsdPerMillion: listed}
}

// The confirmations answer's TEE models carry, by seller and id, each as the build applies it again; none for nil.
func computeCatalogCachedChecksOf(answer *protocol.InferCatalogAnswer) map[computeCatalogCachedKey]*computeCatalogCachedCheck {
	checks := map[computeCatalogCachedKey]*computeCatalogCachedCheck{}
	for _, catalogModel := range answer.GetModels() {
		check := catalogModel.GetCachedPriceCheck()
		if check == nil || catalogModel.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE {
			continue
		}
		checks[computeCatalogCachedKey{provider: ComputeProviderId(catalogModel.GetProvider()), providerModelId: catalogModel.GetProviderModelId()}] = &computeCatalogCachedCheck{
			month:  time.UnixMilli(check.GetMonthMs()).UTC(),
			billed: catalogModel.GetCachedInputNanoUsdPerMillion(),
			input:  catalogModel.GetInputNanoUsdPerMillion(),
			listed: check.GetListedNanoUsdPerMillion(),
		}
	}
	return checks
}

// The confirmations report makes of answer's TEE models, by seller and id: each confirmed model at its billed price,
// against the input and listed cached prices the answer gives it, a model whose entry already carries the same month
// and price left out, since a build would change nothing.
func computeCatalogCachedChecksConfirmed(report *ComputeCachedPriceCheckReport, answer *protocol.InferCatalogAnswer) map[computeCatalogCachedKey]*computeCatalogCachedCheck {
	checks := map[computeCatalogCachedKey]*computeCatalogCachedCheck{}
	for _, catalogModel := range answer.GetModels() {
		if catalogModel.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE {
			continue
		}
		provider := ComputeProviderId(catalogModel.GetProvider())
		confirmed := report.Confirmed(provider, catalogModel.GetProviderModelId())
		if confirmed == nil {
			continue
		}
		// an unconfirmed entry lists the seller's price; a confirmed one keeps it in its check
		cached := catalogModel.GetCachedInputNanoUsdPerMillion()
		listed := cached
		if standing := catalogModel.GetCachedPriceCheck(); standing != nil {
			if standing.GetMonthMs() == report.Month.UnixMilli() && cached == confirmed.BilledRetailNanoUsdPerMillion {
				continue
			}
			listed = standing.GetListedNanoUsdPerMillion()
		}
		checks[computeCatalogCachedKey{provider: provider, providerModelId: catalogModel.GetProviderModelId()}] = &computeCatalogCachedCheck{
			month:  report.Month,
			billed: confirmed.BilledRetailNanoUsdPerMillion,
			input:  catalogModel.GetInputNanoUsdPerMillion(),
			listed: listed,
		}
	}
	return checks
}

// checks with confirmed over them, but for a confirmation of an earlier month than the one checks already carries for
// its model, which another process's newer check published.
func computeCatalogCachedChecksMerge(checks map[computeCatalogCachedKey]*computeCatalogCachedCheck, confirmed map[computeCatalogCachedKey]*computeCatalogCachedCheck) {
	for key, check := range confirmed {
		if standing := checks[key]; standing != nil && check.month.Before(standing.month) {
			continue
		}
		checks[key] = check
	}
}
