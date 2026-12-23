//go:build !ios_extension && !sidecar_http

// What the release knows of the labs' models that their own lists leave out (DESIGN-THIRD-PASS §56.2, §56.6; D-OWN-3):
// prices, and for OpenAI the window, the longest answer and the efforts too. Each figure was read on the provider's own page
// on providerKeyTableDay:
//
//	Anthropic   https://platform.claude.com/docs/en/about-claude/pricing, .../docs/en/models/overview and
//	            .../docs/en/build-with-claude/effort
//	OpenAI      https://developers.openai.com/api/docs/models and https://developers.openai.com/api/docs/pricing
//	Google      https://aistudio.google.com/docs/pricing, .../docs/models and, for the efforts, .../docs/openai
//	xAI         https://docs.grok.com/developers/models and .../developers/model-capabilities/text/reasoning
//
// The labs' newest have their windows and efforts here too, though the lists of Anthropic, Google and xAI say them: they
// are what counts where no list is at hand, after a removed device's choices (ProviderKeyChoices.strictest).
//
// A row holds for its id and for that id's dated versions. A price that changes on a day already announced has a row for
// each time, by From. A model that is in neither the list nor the table keeps what is unknown unknown: nothing is
// guessed from a name or from the model before it. The release check (§18) reads the pages again.
//
// Functions here are pure.

package sidecar

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// The day the figures were read.
const providerKeyTableDay = "2026-12-23"

// One model's row, or one time of it.
type providerKeyTableRow struct {
	provider string
	id       string
	// the day its prices begin; empty for those that hold now
	from string
	// in thousandths of a dollar for a million tokens: input, cache read, cache write and output. A cache write that a
	// provider doesn't price is billed as input
	prices [4]int64
	// the prices of a whole call whose input is more than aboveTokens; 0 for none
	aboveTokens int64
	above       [4]int64
	// 0 and empty where the provider's list says it
	window    int64
	maxOutput int64
	efforts   []InferEffort
	images    bool
	// Anthropic's: thinks as much as the effort asks
	adaptive bool
	// ticked when a key is connected: the labs' newest (§56.5), best first
	newest int
}

// The efforts the labs' pages give their current models.
var (
	// Anthropic's, and OpenAI's with and without none
	providerKeyEffortsAnthropic = providerKeyEffortsOpenAi
	providerKeyEffortsOpenAi    = []InferEffort{InferEffortLow, InferEffortMedium, InferEffortHigh, InferEffortXhigh, InferEffortMax}
	providerKeyEffortsOpenAiOff = []InferEffort{InferEffortOff, InferEffortLow, InferEffortMedium, InferEffortHigh, InferEffortXhigh, InferEffortMax}
	// Google's compatible API takes these for each Gemini from 3 on, and more for some
	providerKeyEffortsGemini = []InferEffort{InferEffortLow, InferEffortMedium, InferEffortHigh}
	providerKeyEffortsXai    = []InferEffort{InferEffortLow, InferEffortMedium, InferEffortHigh, InferEffortXhigh}
)

var providerKeyTable = []*providerKeyTableRow{
	{
		provider: ProviderKeyAnthropic, id: "claude-fable-5-2", prices: [4]int64{8_000, 200, 10_000, 40_000},
		window: 1_000_000, maxOutput: 128_000, efforts: providerKeyEffortsAnthropic, images: true, adaptive: true, newest: 1,
	},
	{provider: ProviderKeyAnthropic, id: "claude-fable-5-1", prices: [4]int64{10_000, 250, 12_500, 50_000}},
	{provider: ProviderKeyAnthropic, id: "claude-fable-5", prices: [4]int64{10_000, 1_000, 12_500, 50_000}},
	{
		provider: ProviderKeyAnthropic, id: "claude-opus-5-6", prices: [4]int64{4_000, 200, 5_000, 20_000},
		window: 1_000_000, maxOutput: 128_000, efforts: providerKeyEffortsAnthropic, images: true, adaptive: true, newest: 2,
	},
	{provider: ProviderKeyAnthropic, id: "claude-opus-5-5", prices: [4]int64{4_000, 200, 5_000, 20_000}},
	{provider: ProviderKeyAnthropic, id: "claude-opus-5", prices: [4]int64{5_000, 500, 6_250, 25_000}},
	{provider: ProviderKeyAnthropic, id: "claude-opus-4-8", prices: [4]int64{5_000, 500, 6_250, 25_000}},
	{provider: ProviderKeyAnthropic, id: "claude-opus-4-7", prices: [4]int64{5_000, 500, 6_250, 25_000}},
	{provider: ProviderKeyAnthropic, id: "claude-opus-4-6", prices: [4]int64{5_000, 500, 6_250, 25_000}},
	{provider: ProviderKeyAnthropic, id: "claude-opus-4-5", prices: [4]int64{5_000, 500, 6_250, 25_000}},
	{
		provider: ProviderKeyAnthropic, id: "claude-sonnet-5-6", prices: [4]int64{2_000, 100, 2_500, 10_000},
		window: 1_000_000, maxOutput: 128_000, efforts: providerKeyEffortsAnthropic, images: true, adaptive: true, newest: 3,
	},
	{provider: ProviderKeyAnthropic, id: "claude-sonnet-5-5", prices: [4]int64{2_000, 100, 2_500, 10_000}},
	{provider: ProviderKeyAnthropic, id: "claude-sonnet-5", prices: [4]int64{2_000, 200, 2_500, 10_000}},
	{provider: ProviderKeyAnthropic, id: "claude-sonnet-4-6", prices: [4]int64{3_000, 300, 3_750, 15_000}},
	{
		provider: ProviderKeyAnthropic, id: "claude-haiku-5-5", prices: [4]int64{100, 10, 125, 500},
		aboveTokens: 100_000, above: [4]int64{500, 50, 625, 2_500},
		window: 1_000_000, maxOutput: 128_000, efforts: providerKeyEffortsAnthropic, images: true, adaptive: true, newest: 4,
	},
	{provider: ProviderKeyAnthropic, id: "claude-haiku-4-5", prices: [4]int64{1_000, 100, 1_250, 5_000}},

	// above 272,000 tokens of input its page gives no price for what is written to the cache, so that is billed as input
	{
		provider: ProviderKeyOpenAi, id: "gpt-6.3-astra", prices: [4]int64{8_000, 400, 10_000, 40_000},
		aboveTokens: 272_000, above: [4]int64{16_000, 800, 16_000, 60_000},
		window: 1_050_000, maxOutput: 128_000, efforts: providerKeyEffortsOpenAi, images: true, newest: 1,
	},
	{
		provider: ProviderKeyOpenAi, id: "gpt-6.2-sol", prices: [4]int64{2_000, 100, 2_500, 10_000},
		aboveTokens: 272_000, above: [4]int64{4_000, 200, 4_000, 15_000},
		window: 1_050_000, maxOutput: 128_000, efforts: providerKeyEffortsOpenAi, images: true, newest: 2,
	},
	{
		provider: ProviderKeyOpenAi, id: "gpt-6.1-terra", prices: [4]int64{1_000, 50, 1_250, 5_000},
		aboveTokens: 272_000, above: [4]int64{2_000, 100, 2_000, 7_500},
		window: 1_050_000, maxOutput: 128_000, efforts: providerKeyEffortsOpenAiOff, images: true, newest: 3,
	},
	{
		provider: ProviderKeyOpenAi, id: "gpt-6-luna", prices: [4]int64{100, 10, 125, 500},
		aboveTokens: 272_000, above: [4]int64{200, 20, 200, 750},
		window: 1_050_000, maxOutput: 128_000, efforts: providerKeyEffortsOpenAiOff, images: true, newest: 4,
	},

	{
		provider: ProviderKeyGemini, id: "gemini-4-carbon", prices: [4]int64{4_000, 200, 4_000, 20_000},
		window: 1_048_576, maxOutput: 65_536, efforts: providerKeyEffortsGemini, images: true, newest: 1,
	},
	{
		provider: ProviderKeyGemini, id: "gemini-4-carbon", from: "2027-01-12", prices: [4]int64{4_000, 200, 5_000, 20_000},
		window: 1_048_576, maxOutput: 65_536, efforts: providerKeyEffortsGemini, images: true, newest: 1,
	},
	{
		provider: ProviderKeyGemini, id: "gemini-4-neon", prices: [4]int64{3_000, 150, 3_000, 15_000},
		window: 1_048_576, maxOutput: 65_536, efforts: append(slices.Clone(providerKeyEffortsGemini), InferEffortXhigh), images: true, newest: 2,
	},
	{
		provider: ProviderKeyGemini, id: "gemini-4-neon", from: "2027-01-12", prices: [4]int64{3_000, 150, 3_750, 15_000},
		window: 1_048_576, maxOutput: 65_536, efforts: append(slices.Clone(providerKeyEffortsGemini), InferEffortXhigh), images: true, newest: 2,
	},
	{
		provider: ProviderKeyGemini, id: "gemini-4-hydrogen", prices: [4]int64{1_500, 75, 1_500, 7_500},
		window: 1_048_576, maxOutput: 65_536, efforts: append(slices.Clone(providerKeyEffortsGemini), InferEffortXhigh), images: true, newest: 3,
	},
	{
		provider: ProviderKeyGemini, id: "gemini-4-hydrogen", from: "2027-01-12", prices: [4]int64{1_500, 75, 1_875, 7_500},
		window: 1_048_576, maxOutput: 65_536, efforts: append(slices.Clone(providerKeyEffortsGemini), InferEffortXhigh), images: true, newest: 3,
	},

	// its list has the price that counts. The long prices hold from 200,000 tokens of input on, and what it stores is
	// billed as input
	{
		provider: ProviderKeyXai, id: "grok-4.7", prices: [4]int64{2_000, 500, 2_000, 6_000},
		aboveTokens: 199_999, above: [4]int64{4_000, 1_000, 4_000, 12_000},
		window: 500_000, efforts: providerKeyEffortsXai, newest: 1,
	},
}

// The row of provider's model id on day, nil for none: the row for the id itself, or for the id with a date after it,
// whose prices began last.
func providerKeyTableRowOf(provider string, id string, day string) *providerKeyTableRow {
	var found *providerKeyTableRow
	for _, row := range providerKeyTable {
		if row.provider != provider || row.id != id && !providerKeyDatedVersion(id, row.id) || day < row.from {
			continue
		}
		if found == nil || found.from < row.from {
			found = row
		}
	}
	return found
}

// Whether id is base with a date after it, as claude-haiku-4-5-20251001 and gpt-6-luna-2026-09-01 are.
func providerKeyDatedVersion(id string, base string) bool {
	date, found := strings.CutPrefix(id, base+"-")
	if !found {
		return false
	}
	for _, layout := range []string{"20060102", time.DateOnly} {
		if _, err := time.Parse(layout, date); err == nil {
			return true
		}
	}
	return false
}

// The row's prices as a model holds them.
func (self *providerKeyTableRow) price() *ProviderKeyPrice {
	const nanoUsd = 1_000_000
	price := &ProviderKeyPrice{
		InputNanoUsdPerMillion: self.prices[0] * nanoUsd, CacheReadNanoUsdPerMillion: self.prices[1] * nanoUsd,
		CacheWriteNanoUsdPerMillion: self.prices[2] * nanoUsd, OutputNanoUsdPerMillion: self.prices[3] * nanoUsd,
		Source: ProviderKeyPriceTable, ReadOn: providerKeyTableDay,
	}
	if 0 < self.aboveTokens {
		price.Above = &ProviderKeyPriceAbove{
			Tokens: self.aboveTokens, InputNanoUsdPerMillion: self.above[0] * nanoUsd, CacheReadNanoUsdPerMillion: self.above[1] * nanoUsd,
			CacheWriteNanoUsdPerMillion: self.above[2] * nanoUsd, OutputNanoUsdPerMillion: self.above[3] * nanoUsd,
		}
	}
	return price
}

// Fills in what listed leaves unknown from the release's table, on day: nothing the provider said is replaced.
func (self *ProviderKeyListed) complete(provider string, day string) {
	row := providerKeyTableRowOf(provider, self.Id, day)
	if row == nil {
		return
	}
	if self.Fit == ProviderKeyFitUnknown {
		self.Fit = ProviderKeyFitYes
	}
	self.Window, self.MaxOutput = cmp.Or(self.Window, row.window), cmp.Or(self.MaxOutput, row.maxOutput)
	if len(self.Efforts) == 0 {
		self.Efforts = slices.Clone(row.efforts)
	}
	self.Images = self.Images || row.images
	if self.Price == nil {
		self.Price = row.price()
	}
	self.Newest = row.newest
}
