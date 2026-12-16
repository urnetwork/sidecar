// The "Compared with frontier models" card (DESIGN-COMPUTE §48.12 as entry 23 of DESIGN-SECOND-PASS.md amends it on
// 2026-12-16; D-TIER-36; UI-71): under the price list, each private model the owner chose beside each frontier lab's
// closest model, with the multiple by which it costs less, computed from one catalog version and the release's data
// file at each build of the list, never hardcoded.
//
//	data       compute_frontier_compare.json, embedded: each lab's current models with their list prices, as a run of
//	           dated periods so a price a lab has already announced takes over on its day, and Artificial Analysis'
//	           Terminal-Bench 4.1 and Intelligence Index scores; the private models' scores by their catalog names; the
//	           dates each was read; the owner's chosen rows and footnoted caveat. A release refreshes it by reading the
//	           labs' pricing pages and Artificial Analysis, an outside read that is the owner's; CheckReleaseCut refuses
//	           a file read before the release's cut.
//	rows       every scored private model the catalog version lists as a TEE model, community builds left out (they
//	           have no public score of their own), at the version's own input, cached-input and output prices
//	pairing    for each lab, of its current models its harness offers (Codex for OpenAI, Antigravity for Google) with a
//	           score and a price in effect when the version was published, the one with the nearest Terminal-Bench
//	           score, the cheaper on a tie
//	cost       on the agent mix: InputTokensPerOutputToken input tokens per output token, CachedInputBasisPoints of them
//	           cached, each model at its own prices, uncached input at the plain input price, so a cache write's
//	           surcharge is not counted
//	multiple   the dearer cost over the cheaper, in tenths rounded half up, a whole multiple from
//	           WholeMultipleFromTenths up ("one decimal under 10"); 1.0 reads as about the same
//	apart      a lab model at most 1/MuchApartRatio of the private score and at least MuchApartMinBasisPoints below it
//	           scores much lower; at least MuchApartRatio times it and as far above, much higher (the points keep
//	           scores of 0 to 2% from counting as twice)
//	favorable  every lab paired, each costing more than the private model, none scoring much higher
//	card       the owner's chosen rows that are favorable, highest score first: a chosen row that stops being favorable
//	           drops off until the owner chooses again; a chosen caveat shows while its row does and the Intelligence
//	           Index still finds that lab's nearest model elsewhere
//
// The card's copy, the column names and its footnote are the page's (ur.io's Products); this answers only what they
// show. Money is int64 nano-USD, never a float, and every ratio is taken exactly. Every function here is a function of
// its arguments, so safe for concurrent use.

package model

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The release's data file. See the file header.
//
//go:embed compute_frontier_compare.json
var computeFrontierCompareReleaseJson []byte

// A comparison that cannot be drawn, or a data file that does not hold.
var ErrComputeFrontierCompare = errors.New("compute frontier comparison")

// The labs the card compares with, its columns' identifiers: Claude, OpenAI (Codex), Google (Antigravity) and Grok.
const (
	ComputeFrontierLabClaude = "claude"
	ComputeFrontierLabOpenai = "openai"
	ComputeFrontierLabGoogle = "google"
	ComputeFrontierLabGrok   = "grok"
)

// How a cell reads: the private model costs the multiple less, the multiple more, or about the same.
const (
	ComputeFrontierDirectionLess = "less"
	ComputeFrontierDirectionMore = "more"
	ComputeFrontierDirectionSame = "same"
)

// A lab model whose score is far from the private model's: "Scores much lower", "Scores much higher".
const (
	ComputeFrontierApartMuchLower  = "much_lower"
	ComputeFrontierApartMuchHigher = "much_higher"
)

// The data file's format version.
const computeFrontierDataFormat = 1

// The data file's dates, days in UTC.
const computeFrontierDateLayout = "2006-01-02"

// The fractional digits of a price in dollars a million (nano-USD) and of a score in percent (basis points): units of
// the format, not limits.
const (
	computeFrontierUsdDigits   = 9
	computeFrontierScoreDigits = 2
)

// The whole of a share in basis points: a unit, not a limit.
const computeFrontierBasisPoints int64 = 10_000

// The labs, in the card's column order.
func computeFrontierLabs() []string {
	return []string{ComputeFrontierLabClaude, ComputeFrontierLabOpenai, ComputeFrontierLabGoogle, ComputeFrontierLabGrok}
}

// What the card is drawn by. DefaultComputeFrontierCompareSettings is the only place a default is set.
type ComputeFrontierCompareSettings struct {
	// The tokens each price the card shows is for: 10 million, as the price list's (CO-127). A positive whole number
	// of millions.
	TokenCount int64
	// The agent mix: 230 input tokens for each output token, 9,000 basis points (90%) of them cached. Positive, and
	// within 0 to 10,000.
	InputTokensPerOutputToken int64
	CachedInputBasisPoints    int64
	// "Scores much lower" and "higher": at most half, or at least twice, the score (2), and at least 500 basis points
	// (5 points) apart. Each positive.
	MuchApartRatio          int64
	MuchApartMinBasisPoints int64
	// From 10× (100 tenths) up a multiple is shown whole. At least 10 (1.0×).
	WholeMultipleFromTenths int64
}

// The defaults, §48.12's figures.
func DefaultComputeFrontierCompareSettings() *ComputeFrontierCompareSettings {
	return &ComputeFrontierCompareSettings{
		TokenCount:                10_000_000,
		InputTokensPerOutputToken: 230,
		CachedInputBasisPoints:    9_000,
		MuchApartRatio:            2,
		MuchApartMinBasisPoints:   500,
		WholeMultipleFromTenths:   100,
	}
}

// Why the settings cannot draw the card, or nil.
func (self *ComputeFrontierCompareSettings) Validate() error {
	switch {
	case self.TokenCount <= 0 || self.TokenCount%computeTokensPerPriceUnit != 0:
		return fmt.Errorf("%w: the token count is a positive whole number of millions", ErrComputeFrontierCompare)
	case self.InputTokensPerOutputToken <= 0:
		return fmt.Errorf("%w: the mix's input tokens per output token are positive", ErrComputeFrontierCompare)
	case self.CachedInputBasisPoints < 0 || computeFrontierBasisPoints < self.CachedInputBasisPoints:
		return fmt.Errorf("%w: the mix's cached share is within 0 to 10,000 basis points", ErrComputeFrontierCompare)
	case self.MuchApartRatio <= 0 || self.MuchApartMinBasisPoints <= 0:
		return fmt.Errorf("%w: the apart ratio and points are positive", ErrComputeFrontierCompare)
	case self.WholeMultipleFromTenths < 10:
		return fmt.Errorf("%w: whole multiples start at 1.0 or above", ErrComputeFrontierCompare)
	}
	return nil
}

// The release's data, parsed and held to its rules (ParseComputeFrontierData).
type ComputeFrontierData struct {
	// When the labs' pricing pages and the benchmark's pages were read, days in UTC.
	PricesRead time.Time
	ScoresRead []time.Time
	// The private models the benchmark scores, by their names in the catalog.
	PrivateModels []*ComputeFrontierPrivateModel
	// Each lab's current models, one entry per lab of computeFrontierLabs, in that order.
	Labs []*ComputeFrontierLab
	// The rows the owner chose to show (UI-71, "Only the two favorable rows"), each a private model above.
	ShownModels []*ComputeFrontierModelRef
	// The caveats the owner chose for the footnote: the Intelligence Index pairing a row's lab otherwise.
	FootnoteCaveats []*ComputeFrontierCaveatChoice
}

// A private model the benchmark scores.
type ComputeFrontierPrivateModel struct {
	// The provider's slug and the model part of its canonical names (§6.3), as the catalog lists it.
	Provider string
	Model    string
	// Its name on the card, as the benchmark and the price list name it.
	Name string
	// Its Terminal-Bench 4.1 score, in basis points of a percent's whole (53.0% is 5,300).
	ScoreBasisPoints int64
	// Its Intelligence Index score, where the index has one.
	IndexScore    int64
	HasIndexScore bool
}

// A private model's name in the catalog.
type ComputeFrontierModelRef struct {
	Provider string
	Model    string
}

// One lab's current models.
type ComputeFrontierLab struct {
	// One of computeFrontierLabs.
	Lab    string
	Models []*ComputeFrontierLabModel
}

// One of a lab's current models.
type ComputeFrontierLabModel struct {
	// Its name on the card: "Opus 5.5".
	Name string
	// Whether the lab's harness offers it: every Claude and Grok model; Codex's models for OpenAI, Antigravity's for
	// Google. A model it does not offer is never paired.
	InHarness bool
	// Its Terminal-Bench 4.1 score in basis points, where the benchmark has one; unscored, it is never paired.
	ScoreBasisPoints int64
	HasScore         bool
	// Its Intelligence Index score, where the index has one.
	IndexScore    int64
	HasIndexScore bool
	// Its list prices, earliest first; none for a model the lab lists no price for, which is never paired.
	Prices []*ComputeFrontierLabPrice
}

// One period of a lab model's list price, per million tokens in nano-USD.
type ComputeFrontierLabPrice struct {
	// The first day it is in effect, in UTC; zero for a first period in effect since before the read.
	From                         time.Time
	InputNanoUsdPerMillion       int64
	CachedInputNanoUsdPerMillion int64
	OutputNanoUsdPerMillion      int64
}

// A caveat the owner chose: on the Intelligence Index, a row's private model scores nearer another of the lab's models.
type ComputeFrontierCaveatChoice struct {
	Provider string
	Model    string
	Lab      string
}

// The card, as GET api/compute/tiers carries it beside the price list.
type ComputeFrontierComparison struct {
	// The days the labs' prices and the benchmark's scores were read, for the footnote: "2026-12-15".
	PricesReadDate  string   `json:"prices_read_date"`
	ScoresReadDates []string `json:"scores_read_dates"`
	// The tokens each price is for, and the agent mix the multiples are on.
	TokenCount                int64 `json:"token_count"`
	InputTokensPerOutputToken int64 `json:"input_tokens_per_output_token"`
	CachedInputBasisPoints    int64 `json:"cached_input_basis_points"`
	// The columns, in order.
	Labs []string `json:"labs"`
	// The rows shown, highest score first; none when no chosen row is favorable.
	Rows []*ComputeFrontierRow `json:"rows"`
	// The footnote's caveats.
	Caveats []*ComputeFrontierCaveat `json:"caveats"`
}

// One private model beside each lab's closest model.
type ComputeFrontierRow struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
	Name     string `json:"name"`
	// Its Terminal-Bench 4.1 score, in basis points.
	ScoreBasisPoints int64 `json:"score_basis_points"`
	// Its catalog prices for TokenCount tokens, input and output, in nano-USD.
	InputNanoUsd  int64 `json:"input_nano_usd"`
	OutputNanoUsd int64 `json:"output_nano_usd"`
	// One cell for each of Labs, in order; in an analysis, nil for a lab with no model to pair.
	Cells []*ComputeFrontierCell `json:"cells"`
}

// A lab's closest model, and how the private model's cost compares with it.
type ComputeFrontierCell struct {
	Lab   string `json:"lab"`
	Model string `json:"model"`
	// Its Terminal-Bench 4.1 score, in basis points.
	ScoreBasisPoints int64 `json:"score_basis_points"`
	// Its list prices for TokenCount tokens, input and output, in nano-USD.
	InputNanoUsd  int64 `json:"input_nano_usd"`
	OutputNanoUsd int64 `json:"output_nano_usd"`
	// The private model costs MultipleTenths/10 times less, or more, or about the same (10). From
	// WholeMultipleFromTenths up the multiple is whole: 1090 is 109×.
	Direction      string `json:"direction"`
	MultipleTenths int64  `json:"multiple_tenths"`
	// "", or the lab model scoring much lower or much higher.
	Apart string `json:"apart,omitempty"`
}

// A footnoted caveat: on the Intelligence Index the row's private model scores nearer IndexNearerModel than the
// PairedModel Terminal-Bench pairs it with.
type ComputeFrontierCaveat struct {
	Provider         string `json:"provider"`
	Model            string `json:"model"`
	Name             string `json:"name"`
	Lab              string `json:"lab"`
	PairedModel      string `json:"paired_model"`
	IndexNearerModel string `json:"index_nearer_model"`
}

// Every scored private model's row, as the design's full analysis has it, beside the card.
type ComputeFrontierAnalysis struct {
	Rows []*ComputeFrontierAnalysisRow
	// The data's scored models the catalog version does not list as a TEE model, or lists as a community build.
	Unlisted []*ComputeFrontierModelRef
	// The card these rows give.
	Comparison *ComputeFrontierComparison
}

// One row of the analysis.
type ComputeFrontierAnalysisRow struct {
	Row *ComputeFrontierRow
	// Every lab paired, each costing more, none scoring much higher.
	Favorable bool
	// Chosen by the owner.
	Chosen bool
}

// What ComputeFrontierAnalysisOf reads.
type ComputeFrontierCompareArgs struct {
	// The catalog version the price list is drawn from: its TEE models' prices, and its publishing time, at which
	// each lab's price in effect is taken.
	Catalog *protocol.InferCatalogAnswer
	// Whether a model is a community build, as the price list marks it. nil marks none.
	CommunityBuild func(provider string, providerModelId string) bool
	// The release's data. nil: ComputeFrontierReleaseData's.
	Data *ComputeFrontierData
	// nil: DefaultComputeFrontierCompareSettings.
	Settings *ComputeFrontierCompareSettings
}

// The card of args' catalog version (see the file header).
func ComputeFrontierComparisonOf(args *ComputeFrontierCompareArgs) (*ComputeFrontierComparison, error) {
	analysis, err := ComputeFrontierAnalysisOf(args)
	if err != nil {
		return nil, err
	}
	return analysis.Comparison, nil
}

// Every scored private model's row and the card they give (see the file header). An error where there is no catalog
// version or it has no publishing time, or the data or settings do not hold.
func ComputeFrontierAnalysisOf(args *ComputeFrontierCompareArgs) (*ComputeFrontierAnalysis, error) {
	if args == nil || args.Catalog == nil {
		return nil, fmt.Errorf("%w: no catalog version", ErrComputeFrontierCompare)
	}
	if args.Catalog.GetPublishedMs() <= 0 {
		return nil, fmt.Errorf("%w: the catalog version has no publishing time", ErrComputeFrontierCompare)
	}
	at := time.UnixMilli(args.Catalog.GetPublishedMs()).UTC()
	settings := args.Settings
	if settings == nil {
		settings = DefaultComputeFrontierCompareSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	data := args.Data
	if data == nil {
		releaseData, err := ComputeFrontierReleaseData()
		if err != nil {
			return nil, err
		}
		data = releaseData
	}
	if err := data.validate(); err != nil {
		return nil, err
	}
	mix := newComputeFrontierMix(settings)
	millions := settings.TokenCount / computeTokensPerPriceUnit

	analysis := &ComputeFrontierAnalysis{
		Rows:     []*ComputeFrontierAnalysisRow{},
		Unlisted: []*ComputeFrontierModelRef{},
	}
	for _, privateModel := range data.PrivateModels {
		catalogModel := computeFrontierCatalogModel(args, privateModel)
		if catalogModel == nil {
			analysis.Unlisted = append(analysis.Unlisted, &ComputeFrontierModelRef{Provider: privateModel.Provider, Model: privateModel.Model})
			continue
		}
		privatePrice := &ComputeFrontierLabPrice{
			InputNanoUsdPerMillion:       catalogModel.GetInputNanoUsdPerMillion(),
			CachedInputNanoUsdPerMillion: catalogModel.GetCachedInputNanoUsdPerMillion(),
			OutputNanoUsdPerMillion:      catalogModel.GetOutputNanoUsdPerMillion(),
		}
		privateCost, ok := mix.cost(privatePrice)
		input, inputOk := computeFrontierTimes(privatePrice.InputNanoUsdPerMillion, millions)
		output, outputOk := computeFrontierTimes(privatePrice.OutputNanoUsdPerMillion, millions)
		if !ok || !inputOk || !outputOk {
			// a free or unpriceable model compares with nothing
			analysis.Unlisted = append(analysis.Unlisted, &ComputeFrontierModelRef{Provider: privateModel.Provider, Model: privateModel.Model})
			continue
		}
		row := &ComputeFrontierRow{
			Provider:         privateModel.Provider,
			Model:            privateModel.Model,
			Name:             privateModel.Name,
			ScoreBasisPoints: privateModel.ScoreBasisPoints,
			InputNanoUsd:     input,
			OutputNanoUsd:    output,
			Cells:            []*ComputeFrontierCell{},
		}
		favorable := true
		for _, lab := range data.Labs {
			cell := computeFrontierPair(lab, privateModel, privateCost, at, mix, millions, settings)
			row.Cells = append(row.Cells, cell)
			if cell == nil || cell.Direction != ComputeFrontierDirectionLess || cell.Apart == ComputeFrontierApartMuchHigher {
				favorable = false
			}
		}
		analysis.Rows = append(analysis.Rows, &ComputeFrontierAnalysisRow{
			Row:       row,
			Favorable: favorable,
			Chosen:    slices.ContainsFunc(data.ShownModels, privateModel.is),
		})
	}
	slices.SortStableFunc(analysis.Rows, func(a *ComputeFrontierAnalysisRow, b *ComputeFrontierAnalysisRow) int {
		if a.Row.ScoreBasisPoints != b.Row.ScoreBasisPoints {
			return cmp.Compare(b.Row.ScoreBasisPoints, a.Row.ScoreBasisPoints)
		}
		return strings.Compare(a.Row.Name, b.Row.Name)
	})

	comparison := &ComputeFrontierComparison{
		PricesReadDate:            data.PricesRead.Format(computeFrontierDateLayout),
		ScoresReadDates:           []string{},
		TokenCount:                settings.TokenCount,
		InputTokensPerOutputToken: settings.InputTokensPerOutputToken,
		CachedInputBasisPoints:    settings.CachedInputBasisPoints,
		Labs:                      []string{},
		Rows:                      []*ComputeFrontierRow{},
		Caveats:                   []*ComputeFrontierCaveat{},
	}
	for _, read := range data.ScoresRead {
		comparison.ScoresReadDates = append(comparison.ScoresReadDates, read.Format(computeFrontierDateLayout))
	}
	for _, lab := range data.Labs {
		comparison.Labs = append(comparison.Labs, lab.Lab)
	}
	for _, analysisRow := range analysis.Rows {
		if analysisRow.Chosen && analysisRow.Favorable {
			comparison.Rows = append(comparison.Rows, analysisRow.Row)
		}
	}
	for _, choice := range data.FootnoteCaveats {
		if caveat := computeFrontierCaveatOf(choice, data, comparison.Rows, at, mix); caveat != nil {
			comparison.Caveats = append(comparison.Caveats, caveat)
		}
	}
	analysis.Comparison = comparison
	return analysis, nil
}

// The catalog version's TEE model a private model names, or nil where it lists none or lists a community build.
func computeFrontierCatalogModel(args *ComputeFrontierCompareArgs, privateModel *ComputeFrontierPrivateModel) *protocol.InferCatalogModel {
	for _, catalogModel := range args.Catalog.GetModels() {
		if catalogModel.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE ||
			catalogModel.GetProvider() != privateModel.Provider || catalogModel.GetModel() != privateModel.Model {
			continue
		}
		if args.CommunityBuild != nil && args.CommunityBuild(catalogModel.GetProvider(), catalogModel.GetProviderModelId()) {
			return nil
		}
		return catalogModel
	}
	return nil
}

// A lab model that can be paired at a time, with its price then and its cost on the mix.
type computeFrontierCandidate struct {
	model *ComputeFrontierLabModel
	price *ComputeFrontierLabPrice
	cost  *big.Int
}

// The lab's models that can be paired at at: offered by its harness, scored, priced then and costing something.
func computeFrontierCandidates(lab *ComputeFrontierLab, at time.Time, mix *computeFrontierMix) []*computeFrontierCandidate {
	candidates := []*computeFrontierCandidate{}
	for _, labModel := range lab.Models {
		if !labModel.InHarness || !labModel.HasScore {
			continue
		}
		price := labModel.priceAt(at)
		if price == nil {
			continue
		}
		cost, ok := mix.cost(price)
		if !ok {
			continue
		}
		candidates = append(candidates, &computeFrontierCandidate{model: labModel, price: price, cost: cost})
	}
	return candidates
}

// The candidate nearest score by distance, the cheaper on a tie, then by name; nil for none.
func computeFrontierNearest(candidates []*computeFrontierCandidate, distance func(candidate *computeFrontierCandidate) int64) *computeFrontierCandidate {
	var nearest *computeFrontierCandidate
	for _, candidate := range candidates {
		if nearest == nil {
			nearest = candidate
			continue
		}
		candidateDistance, nearestDistance := distance(candidate), distance(nearest)
		switch {
		case candidateDistance != nearestDistance:
			if candidateDistance < nearestDistance {
				nearest = candidate
			}
		case candidate.cost.Cmp(nearest.cost) != 0:
			if candidate.cost.Cmp(nearest.cost) < 0 {
				nearest = candidate
			}
		case candidate.model.Name < nearest.model.Name:
			nearest = candidate
		}
	}
	return nearest
}

// The lab's cell for a private model, or nil where the lab has no model to pair or a figure does not fit.
func computeFrontierPair(lab *ComputeFrontierLab, privateModel *ComputeFrontierPrivateModel, privateCost *big.Int, at time.Time, mix *computeFrontierMix, millions int64, settings *ComputeFrontierCompareSettings) *ComputeFrontierCell {
	nearest := computeFrontierNearest(computeFrontierCandidates(lab, at, mix), func(candidate *computeFrontierCandidate) int64 {
		return computeFrontierDistance(candidate.model.ScoreBasisPoints, privateModel.ScoreBasisPoints)
	})
	if nearest == nil {
		return nil
	}
	direction, tenths, ok := ComputeFrontierMultiple(privateCost, nearest.cost, settings)
	if !ok {
		return nil
	}
	input, inputOk := computeFrontierTimes(nearest.price.InputNanoUsdPerMillion, millions)
	output, outputOk := computeFrontierTimes(nearest.price.OutputNanoUsdPerMillion, millions)
	if !inputOk || !outputOk {
		return nil
	}
	return &ComputeFrontierCell{
		Lab:              lab.Lab,
		Model:            nearest.model.Name,
		ScoreBasisPoints: nearest.model.ScoreBasisPoints,
		InputNanoUsd:     input,
		OutputNanoUsd:    output,
		Direction:        direction,
		MultipleTenths:   tenths,
		Apart:            ComputeFrontierApart(privateModel.ScoreBasisPoints, nearest.model.ScoreBasisPoints, settings),
	}
}

// A chosen caveat, where its row is on the card and the Intelligence Index finds the lab's nearest model other than
// the one the row pairs; else nil.
func computeFrontierCaveatOf(choice *ComputeFrontierCaveatChoice, data *ComputeFrontierData, rows []*ComputeFrontierRow, at time.Time, mix *computeFrontierMix) *ComputeFrontierCaveat {
	rowIndex := slices.IndexFunc(rows, func(row *ComputeFrontierRow) bool {
		return row.Provider == choice.Provider && row.Model == choice.Model
	})
	labIndex := slices.IndexFunc(data.Labs, func(lab *ComputeFrontierLab) bool {
		return lab.Lab == choice.Lab
	})
	privateIndex := slices.IndexFunc(data.PrivateModels, func(privateModel *ComputeFrontierPrivateModel) bool {
		return privateModel.Provider == choice.Provider && privateModel.Model == choice.Model
	})
	if rowIndex < 0 || labIndex < 0 || privateIndex < 0 {
		return nil
	}
	row, lab, privateModel := rows[rowIndex], data.Labs[labIndex], data.PrivateModels[privateIndex]
	if !privateModel.HasIndexScore {
		return nil
	}
	cell := row.Cells[labIndex]
	indexed := slices.DeleteFunc(computeFrontierCandidates(lab, at, mix), func(candidate *computeFrontierCandidate) bool {
		return !candidate.model.HasIndexScore
	})
	nearest := computeFrontierNearest(indexed, func(candidate *computeFrontierCandidate) int64 {
		return computeFrontierDistance(candidate.model.IndexScore, privateModel.IndexScore)
	})
	if cell == nil || nearest == nil || nearest.model.Name == cell.Model {
		return nil
	}
	return &ComputeFrontierCaveat{
		Provider:         row.Provider,
		Model:            row.Model,
		Name:             row.Name,
		Lab:              lab.Lab,
		PairedModel:      cell.Model,
		IndexNearerModel: nearest.model.Name,
	}
}

// |a − b|.
func computeFrontierDistance(a int64, b int64) int64 {
	if a < b {
		return b - a
	}
	return a - b
}

// price × count, or false where either is negative or the product passes int64.
func computeFrontierTimes(price int64, count int64) (int64, bool) {
	if price < 0 || count < 0 {
		return 0, false
	}
	product := new(big.Int).Mul(big.NewInt(price), big.NewInt(count))
	if !product.IsInt64() {
		return 0, false
	}
	return product.Int64(), true
}

// The agent mix's weights: per output token, the uncached input tokens, the cached and the output, each scaled by
// computeFrontierBasisPoints so the cached share stays whole.
type computeFrontierMix struct {
	uncachedWeight *big.Int
	cachedWeight   *big.Int
	outputWeight   *big.Int
}

// The mix the settings name.
func newComputeFrontierMix(settings *ComputeFrontierCompareSettings) *computeFrontierMix {
	return &computeFrontierMix{
		uncachedWeight: big.NewInt(settings.InputTokensPerOutputToken * (computeFrontierBasisPoints - settings.CachedInputBasisPoints)),
		cachedWeight:   big.NewInt(settings.InputTokensPerOutputToken * settings.CachedInputBasisPoints),
		outputWeight:   big.NewInt(computeFrontierBasisPoints),
	}
}

// A price's cost on the mix, in scaled nano-USD; false for a negative price or a cost of nothing.
func (self *computeFrontierMix) cost(price *ComputeFrontierLabPrice) (*big.Int, bool) {
	if price.InputNanoUsdPerMillion < 0 || price.CachedInputNanoUsdPerMillion < 0 || price.OutputNanoUsdPerMillion < 0 {
		return nil, false
	}
	cost := new(big.Int).Mul(self.uncachedWeight, big.NewInt(price.InputNanoUsdPerMillion))
	cost.Add(cost, new(big.Int).Mul(self.cachedWeight, big.NewInt(price.CachedInputNanoUsdPerMillion)))
	cost.Add(cost, new(big.Int).Mul(self.outputWeight, big.NewInt(price.OutputNanoUsdPerMillion)))
	if cost.Sign() <= 0 {
		return nil, false
	}
	return cost, true
}

// How the private cost compares with the lab's: the direction and the multiple in tenths, the dearer over the
// cheaper rounded half up, whole from the settings' WholeMultipleFromTenths up, 1.0 about the same. False for a cost
// that is not positive or a multiple past int64.
func ComputeFrontierMultiple(privateCost *big.Int, labCost *big.Int, settings *ComputeFrontierCompareSettings) (string, int64, bool) {
	if privateCost == nil || labCost == nil || privateCost.Sign() <= 0 || labCost.Sign() <= 0 {
		return "", 0, false
	}
	direction, dearer, cheaper := ComputeFrontierDirectionLess, labCost, privateCost
	if labCost.Cmp(privateCost) < 0 {
		direction, dearer, cheaper = ComputeFrontierDirectionMore, privateCost, labCost
	}
	// round half up of scale × dearer / cheaper: ⌊(2 × scale × dearer + cheaper) / (2 × cheaper)⌋
	rounded := func(scale int64) *big.Int {
		numerator := new(big.Int).Mul(dearer, big.NewInt(2*scale))
		numerator.Add(numerator, cheaper)
		return numerator.Quo(numerator, new(big.Int).Mul(cheaper, big.NewInt(2)))
	}
	tenths := rounded(10)
	if 0 <= tenths.Cmp(big.NewInt(settings.WholeMultipleFromTenths)) {
		tenths = new(big.Int).Mul(rounded(1), big.NewInt(10))
	}
	if !tenths.IsInt64() {
		return "", 0, false
	}
	if tenths.Int64() <= 10 {
		return ComputeFrontierDirectionSame, 10, true
	}
	return direction, tenths.Int64(), true
}

// Whether a lab model's score is far from the private model's (see the file header): much lower, much higher, or "".
func ComputeFrontierApart(privateBasisPoints int64, labBasisPoints int64, settings *ComputeFrontierCompareSettings) string {
	switch {
	case labBasisPoints*settings.MuchApartRatio <= privateBasisPoints &&
		settings.MuchApartMinBasisPoints <= privateBasisPoints-labBasisPoints:
		return ComputeFrontierApartMuchLower
	case privateBasisPoints*settings.MuchApartRatio <= labBasisPoints &&
		settings.MuchApartMinBasisPoints <= labBasisPoints-privateBasisPoints:
		return ComputeFrontierApartMuchHigher
	}
	return ""
}

// Whether ref names the model.
func (self *ComputeFrontierPrivateModel) is(ref *ComputeFrontierModelRef) bool {
	return ref.Provider == self.Provider && ref.Model == self.Model
}

// The price in effect at at: the last period begun by then; nil for none.
func (self *ComputeFrontierLabModel) priceAt(at time.Time) *ComputeFrontierLabPrice {
	var inEffect *ComputeFrontierLabPrice
	for _, price := range self.Prices {
		if price.From.IsZero() || !at.Before(price.From) {
			inEffect = price
		}
	}
	return inEffect
}

// Refuses a release whose data was read before its cut: each of the labs' prices and the benchmark's scores must be
// read on the cut's day or later, in UTC (D-TIER-36, "refreshed at each release").
func (self *ComputeFrontierData) CheckReleaseCut(cut time.Time) error {
	cutDay := cut.UTC().Truncate(24 * time.Hour)
	reads := append([]time.Time{self.PricesRead}, self.ScoresRead...)
	for _, read := range reads {
		if read.Before(cutDay) {
			return fmt.Errorf("%w: the data was read %s, before the release's cut on %s; refresh the labs' prices and the benchmark's scores",
				ErrComputeFrontierCompare, read.Format(computeFrontierDateLayout), cutDay.Format(computeFrontierDateLayout))
		}
	}
	return nil
}

// Why the data cannot draw a card, or nil: ParseComputeFrontierData's rules, for data built in code.
func (self *ComputeFrontierData) validate() error {
	if self.PricesRead.IsZero() || len(self.ScoresRead) == 0 || slices.ContainsFunc(self.ScoresRead, time.Time.IsZero) {
		return fmt.Errorf("%w: the data has no read dates", ErrComputeFrontierCompare)
	}
	refs := map[ComputeFrontierModelRef]bool{}
	for _, privateModel := range self.PrivateModels {
		ref := ComputeFrontierModelRef{Provider: privateModel.Provider, Model: privateModel.Model}
		if privateModel.Provider == "" || privateModel.Model == "" || privateModel.Name == "" || refs[ref] {
			return fmt.Errorf("%w: a private model needs a provider, a model and a name, once each", ErrComputeFrontierCompare)
		}
		if privateModel.ScoreBasisPoints < 0 || computeFrontierBasisPoints < privateModel.ScoreBasisPoints {
			return fmt.Errorf("%w: %s's score is within 0 to 100%%", ErrComputeFrontierCompare, privateModel.Name)
		}
		refs[ref] = true
	}
	labs := computeFrontierLabs()
	if len(self.Labs) != len(labs) {
		return fmt.Errorf("%w: the data holds each of the labs %s, in that order", ErrComputeFrontierCompare, strings.Join(labs, ", "))
	}
	for i, lab := range self.Labs {
		if lab.Lab != labs[i] {
			return fmt.Errorf("%w: the data holds each of the labs %s, in that order", ErrComputeFrontierCompare, strings.Join(labs, ", "))
		}
		names := map[string]bool{}
		for _, labModel := range lab.Models {
			if labModel.Name == "" || names[labModel.Name] {
				return fmt.Errorf("%w: each of %s's models needs a name of its own", ErrComputeFrontierCompare, lab.Lab)
			}
			names[labModel.Name] = true
			if labModel.HasScore && (labModel.ScoreBasisPoints < 0 || computeFrontierBasisPoints < labModel.ScoreBasisPoints) {
				return fmt.Errorf("%w: %s's score is within 0 to 100%%", ErrComputeFrontierCompare, labModel.Name)
			}
			for j, price := range labModel.Prices {
				if price.InputNanoUsdPerMillion < 0 || price.CachedInputNanoUsdPerMillion < 0 || price.OutputNanoUsdPerMillion < 0 {
					return fmt.Errorf("%w: %s's prices are not negative", ErrComputeFrontierCompare, labModel.Name)
				}
				if 0 < j && (price.From.IsZero() || !labModel.Prices[j-1].From.Before(price.From)) {
					return fmt.Errorf("%w: %s's price periods each begin on a day of their own, earliest first", ErrComputeFrontierCompare, labModel.Name)
				}
			}
		}
	}
	shown := map[ComputeFrontierModelRef]bool{}
	for _, ref := range self.ShownModels {
		if !refs[*ref] || shown[*ref] {
			return fmt.Errorf("%w: a chosen row names a scored private model, once", ErrComputeFrontierCompare)
		}
		shown[*ref] = true
	}
	for _, choice := range self.FootnoteCaveats {
		if !refs[ComputeFrontierModelRef{Provider: choice.Provider, Model: choice.Model}] || !slices.Contains(labs, choice.Lab) {
			return fmt.Errorf("%w: a caveat names a scored private model and a lab", ErrComputeFrontierCompare)
		}
	}
	return nil
}

// The release's data file, parsed: a fresh copy each call, so a caller may keep or change it.
func ComputeFrontierReleaseData() (*ComputeFrontierData, error) {
	return ParseComputeFrontierData(computeFrontierCompareReleaseJson)
}

// The data file's form (compute_frontier_compare.json). Prices are dollars a million tokens and scores percent, both
// decimal text, so a refresh copies the labs' and the benchmark's figures as they print them.
type computeFrontierDataJson struct {
	Format          int                                `json:"format"`
	Notes           []string                           `json:"notes"`
	PricesRead      string                             `json:"prices_read"`
	ScoresRead      []string                           `json:"scores_read"`
	PrivateModels   []*computeFrontierPrivateModelJson `json:"private_models"`
	Labs            []*computeFrontierLabJson          `json:"labs"`
	Shown           []*computeFrontierModelRefJson     `json:"shown"`
	FootnoteCaveats []*computeFrontierCaveatChoiceJson `json:"footnote_caveats"`
}

// A private model's form: its score in percent, its Intelligence Index score if any, and a note for the reader.
type computeFrontierPrivateModelJson struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
	Name     string `json:"name"`
	Score    string `json:"score"`
	Index    *int64 `json:"index"`
	Note     string `json:"note"`
}

// A chosen row's form.
type computeFrontierModelRefJson struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
}

// A lab's form: one of the labs, a note naming its pages, and its current models.
type computeFrontierLabJson struct {
	Lab    string                         `json:"lab"`
	Note   string                         `json:"note"`
	Models []*computeFrontierLabModelJson `json:"models"`
}

// A lab model's form: whether its harness offers it, its scores where it has them, and its price periods.
type computeFrontierLabModelJson struct {
	Name    string                         `json:"name"`
	Harness bool                           `json:"harness"`
	Score   string                         `json:"score"`
	Index   *int64                         `json:"index"`
	Prices  []*computeFrontierLabPriceJson `json:"prices"`
	Note    string                         `json:"note"`
}

// A price period's form: dollars a million tokens, and the day it begins, none for the first.
type computeFrontierLabPriceJson struct {
	From   string `json:"from"`
	Input  string `json:"input"`
	Cached string `json:"cached"`
	Output string `json:"output"`
	Note   string `json:"note"`
}

// A chosen caveat's form.
type computeFrontierCaveatChoiceJson struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
	Lab      string `json:"lab"`
}

// The data file parsed and held to its rules: format 1, nothing it does not define, every date a day, every price
// exact dollars and every score exact percent, each lab once in the card's order, each private model once, and the
// owner's rows and caveats naming models it scores. Refused whole otherwise.
func ParseComputeFrontierData(dataJson []byte) (*ComputeFrontierData, error) {
	decoder := json.NewDecoder(bytes.NewReader(dataJson))
	decoder.DisallowUnknownFields()
	var form computeFrontierDataJson
	if err := decoder.Decode(&form); err != nil {
		return nil, fmt.Errorf("%w: the data does not parse: %w", ErrComputeFrontierCompare, err)
	}
	if decoder.More() {
		return nil, fmt.Errorf("%w: the data holds more than one document", ErrComputeFrontierCompare)
	}
	if form.Format != computeFrontierDataFormat {
		return nil, fmt.Errorf("%w: the data's format is %d, not %d", ErrComputeFrontierCompare, form.Format, computeFrontierDataFormat)
	}
	data := &ComputeFrontierData{
		ScoresRead:      []time.Time{},
		PrivateModels:   []*ComputeFrontierPrivateModel{},
		Labs:            []*ComputeFrontierLab{},
		ShownModels:     []*ComputeFrontierModelRef{},
		FootnoteCaveats: []*ComputeFrontierCaveatChoice{},
	}
	var err error
	if data.PricesRead, err = computeFrontierDate(form.PricesRead); err != nil {
		return nil, err
	}
	for _, read := range form.ScoresRead {
		scoresRead, err := computeFrontierDate(read)
		if err != nil {
			return nil, err
		}
		data.ScoresRead = append(data.ScoresRead, scoresRead)
	}
	for _, privateForm := range form.PrivateModels {
		if privateForm == nil {
			return nil, fmt.Errorf("%w: an empty private model", ErrComputeFrontierCompare)
		}
		score, err := computeFrontierDecimal(privateForm.Score, computeFrontierScoreDigits)
		if err != nil {
			return nil, fmt.Errorf("%w (%s's score)", err, privateForm.Name)
		}
		privateModel := &ComputeFrontierPrivateModel{
			Provider:         privateForm.Provider,
			Model:            privateForm.Model,
			Name:             privateForm.Name,
			ScoreBasisPoints: score,
		}
		if privateForm.Index != nil {
			privateModel.IndexScore, privateModel.HasIndexScore = *privateForm.Index, true
		}
		data.PrivateModels = append(data.PrivateModels, privateModel)
	}
	for _, labForm := range form.Labs {
		if labForm == nil {
			return nil, fmt.Errorf("%w: an empty lab", ErrComputeFrontierCompare)
		}
		lab := &ComputeFrontierLab{Lab: labForm.Lab, Models: []*ComputeFrontierLabModel{}}
		for _, modelForm := range labForm.Models {
			labModel, err := computeFrontierLabModelOf(modelForm)
			if err != nil {
				return nil, err
			}
			lab.Models = append(lab.Models, labModel)
		}
		data.Labs = append(data.Labs, lab)
	}
	for _, refForm := range form.Shown {
		if refForm == nil {
			return nil, fmt.Errorf("%w: an empty chosen row", ErrComputeFrontierCompare)
		}
		data.ShownModels = append(data.ShownModels, &ComputeFrontierModelRef{Provider: refForm.Provider, Model: refForm.Model})
	}
	for _, caveatForm := range form.FootnoteCaveats {
		if caveatForm == nil {
			return nil, fmt.Errorf("%w: an empty caveat", ErrComputeFrontierCompare)
		}
		data.FootnoteCaveats = append(data.FootnoteCaveats, &ComputeFrontierCaveatChoice{
			Provider: caveatForm.Provider,
			Model:    caveatForm.Model,
			Lab:      caveatForm.Lab,
		})
	}
	if err := data.validate(); err != nil {
		return nil, err
	}
	return data, nil
}

// One lab model from its form.
func computeFrontierLabModelOf(modelForm *computeFrontierLabModelJson) (*ComputeFrontierLabModel, error) {
	if modelForm == nil {
		return nil, fmt.Errorf("%w: an empty lab model", ErrComputeFrontierCompare)
	}
	labModel := &ComputeFrontierLabModel{
		Name:      modelForm.Name,
		InHarness: modelForm.Harness,
		Prices:    []*ComputeFrontierLabPrice{},
	}
	if modelForm.Score != "" {
		score, err := computeFrontierDecimal(modelForm.Score, computeFrontierScoreDigits)
		if err != nil {
			return nil, fmt.Errorf("%w (%s's score)", err, modelForm.Name)
		}
		labModel.ScoreBasisPoints, labModel.HasScore = score, true
	}
	if modelForm.Index != nil {
		labModel.IndexScore, labModel.HasIndexScore = *modelForm.Index, true
	}
	for _, priceForm := range modelForm.Prices {
		if priceForm == nil {
			return nil, fmt.Errorf("%w: an empty price of %s", ErrComputeFrontierCompare, modelForm.Name)
		}
		price := &ComputeFrontierLabPrice{}
		if priceForm.From != "" {
			from, err := computeFrontierDate(priceForm.From)
			if err != nil {
				return nil, err
			}
			price.From = from
		}
		var err error
		if price.InputNanoUsdPerMillion, err = computeFrontierDecimal(priceForm.Input, computeFrontierUsdDigits); err != nil {
			return nil, fmt.Errorf("%w (%s's input)", err, modelForm.Name)
		}
		if price.CachedInputNanoUsdPerMillion, err = computeFrontierDecimal(priceForm.Cached, computeFrontierUsdDigits); err != nil {
			return nil, fmt.Errorf("%w (%s's cached input)", err, modelForm.Name)
		}
		if price.OutputNanoUsdPerMillion, err = computeFrontierDecimal(priceForm.Output, computeFrontierUsdDigits); err != nil {
			return nil, fmt.Errorf("%w (%s's output)", err, modelForm.Name)
		}
		labModel.Prices = append(labModel.Prices, price)
	}
	return labModel, nil
}

// A day, "2026-12-15", at its start in UTC.
func computeFrontierDate(text string) (time.Time, error) {
	day, err := time.Parse(computeFrontierDateLayout, text)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %q is not a day, YYYY-MM-DD", ErrComputeFrontierCompare, text)
	}
	return day, nil
}

// Non-negative decimal text, digits with at most digits places after a point, as a whole number of its last place:
// "0.075" at 9 places is 75,000,000; "53.0" at 2 is 5,300. Exact; refused past int64 or in any other form.
func computeFrontierDecimal(text string, digits int) (int64, error) {
	whole, fraction, hasPoint := strings.Cut(text, ".")
	if whole == "" || (hasPoint && fraction == "") || digits < len(fraction) ||
		strings.Trim(whole, "0123456789") != "" || strings.Trim(fraction, "0123456789") != "" {
		return 0, fmt.Errorf("%w: %q is not a decimal of at most %d places", ErrComputeFrontierCompare, text, digits)
	}
	value, ok := new(big.Int).SetString(whole+fraction+strings.Repeat("0", digits-len(fraction)), 10)
	if !ok || !value.IsInt64() {
		return 0, fmt.Errorf("%w: %q does not fit", ErrComputeFrontierCompare, text)
	}
	return value.Int64(), nil
}
