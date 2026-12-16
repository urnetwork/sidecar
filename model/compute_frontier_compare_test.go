package model

// The "Compared with frontier models" card (DESIGN-COMPUTE §48.12 as entry 23 amends it on 2026-12-16; D-TIER-36;
// UI-71; TIER-20's comparison holds): the release's seeded data and a test catalog of §48.12's 16 private models,
// prices of 2026-12-16, reproduce the design's two rows and the mock's full analysis; nothing in the code holds a
// figure of either.

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One of §48.12's private models: its catalog name and its prices per 10 million tokens in dollars.
type testFrontierCatalogRow struct {
	model     string
	input     float64
	cached    float64
	output    float64
	community bool
}

// §48.12's 16 private models of 2026-12-16, under the names the seeded data gives them; the community builds under
// names of their own.
func testFrontierCatalogRows() []*testFrontierCatalogRow {
	return []*testFrontierCatalogRow{
		{model: "qwen4-35b-a3b-tee", input: 0.35, cached: 0.02, output: 2.10},
		{model: "gemma-4-26b-a4b-tee", input: 0.39, cached: 0.11, output: 1.41},
		{model: "inkling-2-mini-tee", input: 0.29, cached: 0.14, output: 1.16},
		{model: "qwen3.8-27b-tee", input: 0.72, cached: 0.20, output: 15.00},
		{model: "qwen3.8-27b-uncensored", input: 0.72, cached: 0.36, output: 18.00, community: true},
		{model: "qwen3.5-27b-tee", input: 2.16, cached: 0.54, output: 18.00},
		{model: "gemma-4-31b-turbo-tee", input: 1.44, cached: 0.85, output: 4.44},
		{model: "deepseek-v4.1-flash-1214-tee", input: 4.20, cached: 0.59, output: 16.80},
		{model: "deepseek-v4.1-flash-1017-uncensored", input: 4.20, cached: 0.59, output: 16.80, community: true},
		{model: "glm-5.3-flash-uncensored", input: 1.98, cached: 0.92, output: 6.60, community: true},
		{model: "qwen3.6-27b-tee", input: 2.99, cached: 1.14, output: 29.16},
		{model: "amazon-ergo-tee", input: 10.20, cached: 0.35, output: 31.80},
		{model: "gemma-4-31b-it-heretic", input: 4.80, cached: 2.40, output: 14.40, community: true},
		{model: "glm-5.2-tee", input: 15.00, cached: 1.50, output: 47.40},
		{model: "glm-5.1-tee", input: 11.28, cached: 2.05, output: 35.40},
		{model: "kimi-k3-tee", input: 22.20, cached: 1.69, output: 114.00},
	}
}

// Dollars per 10 million tokens as nano-USD per million.
func testFrontierPerMillion(dollarsPerTenMillion float64) int64 {
	return int64(math.Round(dollarsPerTenMillion*1e9)) / 10
}

// 2026-12-16, the catalog's read.
func testFrontierPublished() time.Time {
	return time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
}

// A catalog version of rows as chutes' TEE models published at published, beside a direct model the card leaves out.
func testFrontierCatalog(rows []*testFrontierCatalogRow, published time.Time) *protocol.InferCatalogAnswer {
	answer := &protocol.InferCatalogAnswer{Version: 9, PublishedMs: published.UnixMilli()}
	for _, row := range rows {
		answer.Models = append(answer.Models, &protocol.InferCatalogModel{
			Provider:                     "chutes",
			Model:                        row.model,
			Kind:                         protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE,
			Label:                        "AP",
			ProviderModelId:              "test/" + row.model,
			InputNanoUsdPerMillion:       testFrontierPerMillion(row.input),
			CachedInputNanoUsdPerMillion: testFrontierPerMillion(row.cached),
			OutputNanoUsdPerMillion:      testFrontierPerMillion(row.output),
		})
	}
	answer.Models = append(answer.Models, &protocol.InferCatalogModel{
		Provider:                     "saygm",
		Model:                        "deepseek-v4.1-flash-1214-tee",
		Kind:                         protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT,
		Label:                        "none",
		ProviderModelId:              "direct",
		InputNanoUsdPerMillion:       1,
		CachedInputNanoUsdPerMillion: 1,
		OutputNanoUsdPerMillion:      1,
	})
	return answer
}

// The rows' community builds, by the provider's id.
func testFrontierCommunity(rows []*testFrontierCatalogRow) func(provider string, providerModelId string) bool {
	community := map[string]bool{}
	for _, row := range rows {
		if row.community {
			community["test/"+row.model] = true
		}
	}
	return func(provider string, providerModelId string) bool {
		return provider == "chutes" && community[providerModelId]
	}
}

// Nano-USD for 10 million tokens as the card's dollars: "40.00".
func testFrontierUsd(nanoUsd int64) string {
	return fmt.Sprintf("%d.%02d", nanoUsd/1_000_000_000, nanoUsd%1_000_000_000/10_000_000)
}

// Basis points as the card's percent: "53.0%".
func testFrontierScore(basisPoints int64) string {
	return fmt.Sprintf("%d.%d%%", basisPoints/100, basisPoints%100/10)
}

// A cell as the mock's Notes write it: "Opus 5.5 59.1%, 40.00 / 200.00: private 6.5× less".
func testFrontierCellText(cell *ComputeFrontierCell) string {
	if cell == nil {
		return "none"
	}
	text := fmt.Sprintf("%s %s, %s / %s: private ", cell.Model, testFrontierScore(cell.ScoreBasisPoints),
		testFrontierUsd(cell.InputNanoUsd), testFrontierUsd(cell.OutputNanoUsd))
	if cell.Direction == ComputeFrontierDirectionSame {
		text += "about the same"
	} else {
		multiple := fmt.Sprintf("%d.%d", cell.MultipleTenths/10, cell.MultipleTenths%10)
		if 100 <= cell.MultipleTenths {
			multiple = fmt.Sprint(cell.MultipleTenths / 10)
		}
		text += fmt.Sprintf("%s× %s", multiple, cell.Direction)
	}
	switch cell.Apart {
	case ComputeFrontierApartMuchLower:
		text += ", scores much lower"
	case ComputeFrontierApartMuchHigher:
		text += ", scores much higher"
	}
	return text
}

// A row as the mock's Notes write it: its name, score and prices, then its cells.
func testFrontierRowText(row *ComputeFrontierRow) string {
	cells := []string{}
	for _, cell := range row.Cells {
		cells = append(cells, testFrontierCellText(cell))
	}
	return fmt.Sprintf("%s %s, %s / %s. %s", row.Name, testFrontierScore(row.ScoreBasisPoints),
		testFrontierUsd(row.InputNanoUsd), testFrontierUsd(row.OutputNanoUsd), strings.Join(cells, "; "))
}

// The design's analysis, every scored private model beside each lab's closest model, word for word from
// design/mocks/ui-products-compute.html's Notes ("The full analysis"), in its order.
func testFrontierFullAnalysis() []string {
	return []string{
		"DeepSeek V4.1 Flash 1214 53.0%, 4.20 / 16.80. Opus 5.5 59.1%, 40.00 / 200.00: private 6.5× less; GPT-6.1 Terra 56.6%, 10.00 / 50.00: private 1.6× less; Gemini 4 Hydrogen 55.1%, 15.00 / 75.00: private 2.4× less; Grok 4.7 24.2%, 20.00 / 60.00: private 6.6× less, scores much lower",
		"Amazon Ergo 49.0%, 10.20 / 31.80. Opus 5.5 59.1%, 40.00 / 200.00: private 4.5× less; GPT-6.1 Terra 56.6%, 10.00 / 50.00: private 1.1× less; Gemini 4 Hydrogen 55.1%, 15.00 / 75.00: private 1.7× less; Grok 4.7 24.2%, 20.00 / 60.00: private 4.6× less, scores much lower",
		"Qwen4 35B A3B 21.2%, 0.35 / 2.10. Haiku 5.5 33.3%, 1.00 / 5.00: private 3.4× less; GPT-6 Luna 12.6%, 1.00 / 5.00: private 3.4× less; Gemini 3.8 Flash 18.2%, 7.50 / 37.50: private 26× less; Grok 4.7 24.2%, 20.00 / 60.00: private 109× less",
		"Kimi K3 12.6%, 22.20 / 114.00. Haiku 5.5 33.3%, 1.00 / 5.00: private 20× more, scores much higher; GPT-6 Luna 12.6%, 1.00 / 5.00: private 20× more; Gemini 3.6 Flash 7.1%, 7.50 / 37.50: private 2.7× more; Grok 4.6 17.2%, 20.00 / 60.00: private 1.6× less",
		"Inkling 2 Mini 5.6%, 0.29 / 1.16. Haiku 5.5 33.3%, 1.00 / 5.00: private 1.3× less, scores much higher; GPT-6 Luna 12.6%, 1.00 / 5.00: private 1.3× less, scores much higher; Gemini 3.6 Flash 7.1%, 7.50 / 37.50: private 9.9× less; Grok 4.3 0.0%, 12.50 / 25.00: private 20× less, scores much lower",
		"Qwen3.8 27B 5.6%, 0.72 / 15.00. Haiku 5.5 33.3%, 1.00 / 5.00: private 1.5× more, scores much higher; GPT-6 Luna 12.6%, 1.00 / 5.00: private 1.5× more, scores much higher; Gemini 3.6 Flash 7.1%, 7.50 / 37.50: private 5.0× less; Grok 4.3 0.0%, 12.50 / 25.00: private 10× less, scores much lower",
		"GLM-5.1 2.0%, 11.28 / 35.40. Haiku 5.5 33.3%, 1.00 / 5.00: private 15× more, scores much higher; GPT-6 Luna 12.6%, 1.00 / 5.00: private 15× more, scores much higher; Gemini 3.6 Flash 7.1%, 7.50 / 37.50: private 2.0× more, scores much higher; Grok 4.3 0.0%, 12.50 / 25.00: private about the same",
		"GLM-5.2 1.0%, 15.00 / 47.40. Haiku 5.5 33.3%, 1.00 / 5.00: private 14× more, scores much higher; GPT-6 Luna 12.6%, 1.00 / 5.00: private 14× more, scores much higher; Gemini 3.6 Flash 7.1%, 7.50 / 37.50: private 1.9× more, scores much higher; Grok 4.3 0.0%, 12.50 / 25.00: private about the same",
		"Gemma 4 26B A4B 0.0%, 0.39 / 1.41. Haiku 5.5 33.3%, 1.00 / 5.00: private 1.5× less, scores much higher; GPT-6 Luna 12.6%, 1.00 / 5.00: private 1.5× less, scores much higher; Gemini 3.6 Flash 7.1%, 7.50 / 37.50: private 11× less, scores much higher; Grok 4.3 0.0%, 12.50 / 25.00: private 22× less",
		"Gemma 4 31B Turbo 0.0%, 1.44 / 4.44. Haiku 5.5 33.3%, 1.00 / 5.00: private 4.4× more, scores much higher; GPT-6 Luna 12.6%, 1.00 / 5.00: private 4.4× more, scores much higher; Gemini 3.6 Flash 7.1%, 7.50 / 37.50: private 1.7× less, scores much higher; Grok 4.3 0.0%, 12.50 / 25.00: private 3.4× less",
		"Qwen3.6 27B 0.0%, 2.99 / 29.16. Haiku 5.5 33.3%, 1.00 / 5.00: private 6.9× more, scores much higher; GPT-6 Luna 12.6%, 1.00 / 5.00: private 6.9× more, scores much higher; Gemini 3.6 Flash 7.1%, 7.50 / 37.50: private 1.1× less, scores much higher; Grok 4.3 0.0%, 12.50 / 25.00: private 2.2× less",
	}
}

// The analysis of the seeded data over the test catalog published at published.
func testFrontierAnalysis(t *testing.T, rows []*testFrontierCatalogRow, published time.Time, data *ComputeFrontierData) *ComputeFrontierAnalysis {
	t.Helper()
	analysis, err := ComputeFrontierAnalysisOf(&ComputeFrontierCompareArgs{
		Catalog:        testFrontierCatalog(rows, published),
		CommunityBuild: testFrontierCommunity(rows),
		Data:           data,
	})
	if err != nil {
		t.Fatal(err)
	}
	return analysis
}

// The seeded data's card over §48.12's catalog: §48.12's two rows, DeepSeek V4.1 Flash 1214 then Qwen4 35B A3B, each
// lab's closest model by Terminal-Bench 4.1 and the multiples on the agent mix, "scores much lower" on Grok 4.7 beside
// DeepSeek, and the footnote's one caveat; the columns in the card's order and the read dates for the footnote.
func TestComputeFrontierCompareReproducesTheTwoRows(t *testing.T) {
	analysis := testFrontierAnalysis(t, testFrontierCatalogRows(), testFrontierPublished(), nil)
	card := analysis.Comparison
	want := []string{testFrontierFullAnalysis()[0], testFrontierFullAnalysis()[2]}
	if len(card.Rows) != len(want) {
		t.Fatalf("%d rows, want %d", len(card.Rows), len(want))
	}
	for i, row := range card.Rows {
		if got := testFrontierRowText(row); got != want[i] {
			t.Errorf("row %d:\n got %s\nwant %s", i, got, want[i])
		}
	}
	if strings.Join(card.Labs, ",") != "claude,openai,google,grok" {
		t.Errorf("labs %v", card.Labs)
	}
	for _, row := range card.Rows {
		for i, cell := range row.Cells {
			if cell.Lab != card.Labs[i] {
				t.Errorf("%s: cell %d is %s's", row.Name, i, cell.Lab)
			}
		}
	}
	if len(card.Caveats) != 1 {
		t.Fatalf("%d caveats, want 1", len(card.Caveats))
	}
	caveat := card.Caveats[0]
	if caveat.Name != "DeepSeek V4.1 Flash 1214" || caveat.Lab != ComputeFrontierLabClaude ||
		caveat.PairedModel != "Opus 5.5" || caveat.IndexNearerModel != "Haiku 5.5" {
		t.Errorf("caveat %+v", caveat)
	}
	if card.PricesReadDate != "2026-12-15" || strings.Join(card.ScoresReadDates, ",") != "2026-12-15,2026-12-16" {
		t.Errorf("read %s and %v", card.PricesReadDate, card.ScoresReadDates)
	}
	if card.TokenCount != 10_000_000 || card.InputTokensPerOutputToken != 230 || card.CachedInputBasisPoints != 9_000 {
		t.Errorf("token count %d, mix %d at %d", card.TokenCount, card.InputTokensPerOutputToken, card.CachedInputBasisPoints)
	}
	if len(analysis.Unlisted) != 0 {
		t.Errorf("unlisted %+v", analysis.Unlisted[0])
	}
}

// Every scored private model's row as the mock's Notes give the full analysis, in its order (highest score first);
// favorable only where every lab costs more and none scores much higher: DeepSeek V4.1 Flash 1214, Amazon Ergo and
// Qwen4 35B A3B; the owner chose two of them; Qwen3.5 27B, unscored, and the community builds have no row.
func TestComputeFrontierCompareReproducesTheFullAnalysis(t *testing.T) {
	analysis := testFrontierAnalysis(t, testFrontierCatalogRows(), testFrontierPublished(), nil)
	want := testFrontierFullAnalysis()
	if len(analysis.Rows) != len(want) {
		t.Fatalf("%d rows, want %d", len(analysis.Rows), len(want))
	}
	favorable := map[string]bool{"DeepSeek V4.1 Flash 1214": true, "Amazon Ergo": true, "Qwen4 35B A3B": true}
	chosen := map[string]bool{"DeepSeek V4.1 Flash 1214": true, "Qwen4 35B A3B": true}
	for i, analysisRow := range analysis.Rows {
		if got := testFrontierRowText(analysisRow.Row); got != want[i] {
			t.Errorf("row %d:\n got %s\nwant %s", i, got, want[i])
		}
		name := analysisRow.Row.Name
		if analysisRow.Favorable != favorable[name] || analysisRow.Chosen != chosen[name] {
			t.Errorf("%s: favorable %t, chosen %t", name, analysisRow.Favorable, analysisRow.Chosen)
		}
	}
}

// A chosen row that stops being favorable drops off: Qwen4 35B A3B's output raised until Haiku 5.5 costs less on the
// mix (Claude's cell reads "more"), or its score fallen until Haiku 5.5 scores much higher, leaves DeepSeek V4.1 Flash
// 1214 alone; Amazon Ergo, favorable but not chosen, never takes its place.
func TestComputeFrontierCompareDropsARowThatStopsBeingFavorable(t *testing.T) {
	dearer := testFrontierCatalogRows()
	for _, row := range dearer {
		if row.model == "qwen4-35b-a3b-tee" {
			row.output = 40.00
		}
	}
	analysis := testFrontierAnalysis(t, dearer, testFrontierPublished(), nil)
	if len(analysis.Comparison.Rows) != 1 || analysis.Comparison.Rows[0].Name != "DeepSeek V4.1 Flash 1214" {
		t.Fatalf("rows %v", analysis.Comparison.Rows)
	}
	for _, analysisRow := range analysis.Rows {
		if analysisRow.Row.Name != "Qwen4 35B A3B" {
			continue
		}
		if analysisRow.Favorable || analysisRow.Row.Cells[0].Direction != ComputeFrontierDirectionMore {
			t.Errorf("Qwen4 35B A3B: %s", testFrontierRowText(analysisRow.Row))
		}
	}

	data, err := ComputeFrontierReleaseData()
	if err != nil {
		t.Fatal(err)
	}
	for _, privateModel := range data.PrivateModels {
		if privateModel.Model == "qwen4-35b-a3b-tee" {
			privateModel.ScoreBasisPoints = 1_000
		}
	}
	analysis = testFrontierAnalysis(t, testFrontierCatalogRows(), testFrontierPublished(), data)
	if len(analysis.Comparison.Rows) != 1 || analysis.Comparison.Rows[0].Name != "DeepSeek V4.1 Flash 1214" {
		t.Fatalf("rows %v", analysis.Comparison.Rows)
	}
	for _, analysisRow := range analysis.Rows {
		if analysisRow.Row.Name == "Qwen4 35B A3B" && analysisRow.Row.Cells[0].Apart != ComputeFrontierApartMuchHigher {
			t.Errorf("Qwen4 35B A3B at 10.0%%: %s", testFrontierRowText(analysisRow.Row))
		}
	}

	// the chosen caveat goes with its row
	for _, row := range dearer {
		if row.model == "deepseek-v4.1-flash-1214-tee" {
			row.output = 400.00
		}
	}
	analysis = testFrontierAnalysis(t, dearer, testFrontierPublished(), nil)
	if len(analysis.Comparison.Rows) != 0 || len(analysis.Comparison.Caveats) != 0 {
		t.Errorf("rows %d, caveats %d", len(analysis.Comparison.Rows), len(analysis.Comparison.Caveats))
	}
}

// A price a lab has announced takes over on its day: from 2027-01-01 Gemini 3.8 Flash is $1.50 / $0.15 / $7.50 a
// million, so Qwen4 35B A3B's Google cell reads 15.00 / 75.00 and 51× less.
func TestComputeFrontierComparePriceTakesOverOnItsDay(t *testing.T) {
	analysis := testFrontierAnalysis(t, testFrontierCatalogRows(), time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC), nil)
	for _, row := range analysis.Comparison.Rows {
		if row.Name != "Qwen4 35B A3B" {
			continue
		}
		if got := testFrontierCellText(row.Cells[2]); got != "Gemini 3.8 Flash 18.2%, 15.00 / 75.00: private 51× less" {
			t.Errorf("Google: %s", got)
		}
		return
	}
	t.Fatal("no Qwen4 35B A3B row")
}

// A community build, or a model the catalog version does not list, has no row: listed as unlisted, never matched by
// another provider's model of the same name.
func TestComputeFrontierCompareLeavesOutCommunityBuildsAndUnlisted(t *testing.T) {
	data, err := ComputeFrontierReleaseData()
	if err != nil {
		t.Fatal(err)
	}
	data.PrivateModels = append(data.PrivateModels, &ComputeFrontierPrivateModel{
		Provider: "chutes", Model: "glm-5.3-flash-uncensored", Name: "GLM-5.3 Flash Uncensored", ScoreBasisPoints: 3_280,
	})
	rows := []*testFrontierCatalogRow{}
	for _, row := range testFrontierCatalogRows() {
		if row.model != "amazon-ergo-tee" {
			rows = append(rows, row)
		}
	}
	analysis := testFrontierAnalysis(t, rows, testFrontierPublished(), data)
	unlisted := []string{}
	for _, ref := range analysis.Unlisted {
		unlisted = append(unlisted, ref.Provider+"/"+ref.Model)
	}
	if strings.Join(unlisted, ",") != "chutes/amazon-ergo-tee,chutes/glm-5.3-flash-uncensored" {
		t.Errorf("unlisted %v", unlisted)
	}
	for _, analysisRow := range analysis.Rows {
		if analysisRow.Row.Name == "GLM-5.3 Flash Uncensored" || analysisRow.Row.Name == "Amazon Ergo" {
			t.Errorf("a row for %s", analysisRow.Row.Name)
		}
	}
	if len(analysis.Rows) != len(testFrontierFullAnalysis())-1 || len(analysis.Comparison.Rows) != 2 {
		t.Errorf("%d rows, %d shown", len(analysis.Rows), len(analysis.Comparison.Rows))
	}
}

// Two lab models as near by score: the cheaper is paired, whichever side of the score it is on; an unpriced or
// unscored model, or one the harness does not offer, is never paired however near.
func TestComputeFrontierComparePairsTheCheaperOnATie(t *testing.T) {
	data, err := ComputeFrontierReleaseData()
	if err != nil {
		t.Fatal(err)
	}
	price := func(input int64) []*ComputeFrontierLabPrice {
		return []*ComputeFrontierLabPrice{{InputNanoUsdPerMillion: input, CachedInputNanoUsdPerMillion: input / 10, OutputNanoUsdPerMillion: input * 5}}
	}
	claude := data.Labs[0]
	claude.Models = []*ComputeFrontierLabModel{
		{Name: "Above", InHarness: true, ScoreBasisPoints: 2_620, HasScore: true, Prices: price(200_000_000)},
		{Name: "Below", InHarness: true, ScoreBasisPoints: 1_620, HasScore: true, Prices: price(100_000_000)},
		{Name: "Unpriced", InHarness: true, ScoreBasisPoints: 2_120, HasScore: true},
		{Name: "Unscored", InHarness: true, Prices: price(1)},
		{Name: "Elsewhere", InHarness: false, ScoreBasisPoints: 2_120, HasScore: true, Prices: price(1)},
	}
	pairing := func() string {
		analysis := testFrontierAnalysis(t, testFrontierCatalogRows(), testFrontierPublished(), data)
		for _, analysisRow := range analysis.Rows {
			if analysisRow.Row.Name == "Qwen4 35B A3B" {
				return analysisRow.Row.Cells[0].Model
			}
		}
		return ""
	}
	if got := pairing(); got != "Below" {
		t.Errorf("paired %s, want Below", got)
	}
	claude.Models[0].Prices, claude.Models[1].Prices = price(100_000_000), price(200_000_000)
	if got := pairing(); got != "Above" {
		t.Errorf("paired %s, want Above", got)
	}
}

// The multiple: the dearer over the cheaper in tenths, rounded half up; whole from 10× up, so 9.957 reads 10 and
// 108.82 reads 109; 1.0 reads about the same either way; "more" where the private model is the dearer.
func TestComputeFrontierCompareMultipleRounds(t *testing.T) {
	settings := DefaultComputeFrontierCompareSettings()
	cases := []struct {
		labCost     int64
		privateCost int64
		direction   string
		tenths      int64
	}{
		{9_957, 1_000, ComputeFrontierDirectionLess, 100},
		{9_940, 1_000, ComputeFrontierDirectionLess, 99},
		{9_950, 1_000, ComputeFrontierDirectionLess, 100},
		{108_820, 1_000, ComputeFrontierDirectionLess, 1_090},
		{1_050, 1_000, ComputeFrontierDirectionLess, 11},
		{1_049, 1_000, ComputeFrontierDirectionSame, 10},
		{1_000, 1_000, ComputeFrontierDirectionSame, 10},
		{1_000, 1_049, ComputeFrontierDirectionSame, 10},
		{1_000, 1_100, ComputeFrontierDirectionMore, 11},
		{4_870, 97_443, ComputeFrontierDirectionMore, 200},
	}
	for _, c := range cases {
		direction, tenths, ok := ComputeFrontierMultiple(big.NewInt(c.privateCost), big.NewInt(c.labCost), settings)
		if !ok || direction != c.direction || tenths != c.tenths {
			t.Errorf("lab %d, private %d: %s %d %t, want %s %d", c.labCost, c.privateCost, direction, tenths, ok, c.direction, c.tenths)
		}
	}
	for _, costs := range [][2]int64{{0, 1}, {1, 0}, {-1, 1}} {
		if _, _, ok := ComputeFrontierMultiple(big.NewInt(costs[0]), big.NewInt(costs[1]), settings); ok {
			t.Errorf("costs %v gave a multiple", costs)
		}
	}
	if _, _, ok := ComputeFrontierMultiple(nil, big.NewInt(1), settings); ok {
		t.Error("no cost gave a multiple")
	}
}

// "Scores much lower" and "higher": at most half or at least twice the score, and at least 5 points apart, so scores
// of 0 to 2% never count as twice.
func TestComputeFrontierCompareMuchApart(t *testing.T) {
	settings := DefaultComputeFrontierCompareSettings()
	cases := []struct {
		private int64
		lab     int64
		apart   string
	}{
		{5_300, 2_420, ComputeFrontierApartMuchLower},
		{1_000, 500, ComputeFrontierApartMuchLower},
		{1_000, 510, ""},
		{800, 400, ""},
		{200, 0, ""},
		{560, 0, ComputeFrontierApartMuchLower},
		{560, 3_330, ComputeFrontierApartMuchHigher},
		{1_260, 2_520, ComputeFrontierApartMuchHigher},
		{1_260, 2_510, ""},
		{0, 710, ComputeFrontierApartMuchHigher},
		{0, 490, ""},
		{0, 0, ""},
		{2_120, 3_330, ""},
	}
	for _, c := range cases {
		if got := ComputeFrontierApart(c.private, c.lab, settings); got != c.apart {
			t.Errorf("private %d, lab %d: %q, want %q", c.private, c.lab, got, c.apart)
		}
	}
}

// The card's wire form, as GET api/compute/tiers carries it beside the price list.
func TestComputeFrontierCompareWireForm(t *testing.T) {
	card, err := ComputeFrontierComparisonOf(&ComputeFrontierCompareArgs{
		Catalog:        testFrontierCatalog(testFrontierCatalogRows(), testFrontierPublished()),
		CommunityBuild: testFrontierCommunity(testFrontierCatalogRows()),
	})
	if err != nil {
		t.Fatal(err)
	}
	cardJson, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(cardJson, &wire); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"prices_read_date", "scores_read_dates", "token_count", "input_tokens_per_output_token",
		"cached_input_basis_points", "labs", "rows", "caveats"} {
		if _, found := wire[key]; !found {
			t.Errorf("no %s", key)
		}
	}
	firstCell := wire["rows"].([]any)[0].(map[string]any)["cells"].([]any)[0].(map[string]any)
	if firstCell["model"] != "Opus 5.5" || firstCell["direction"] != "less" || firstCell["multiple_tenths"] != float64(65) ||
		firstCell["input_nano_usd"] != float64(40_000_000_000) {
		t.Errorf("first cell %v", firstCell)
	}
	if _, found := firstCell["apart"]; found {
		t.Errorf("apart on a cell that is not apart: %v", firstCell)
	}
}

// A release whose data was read before its cut is refused, day by day in UTC: read 2026-12-15 and 2026-12-16, the
// seeded file passes a cut on 2026-12-15 and fails one on 2026-12-16.
func TestComputeFrontierCompareReleaseCut(t *testing.T) {
	data, err := ComputeFrontierReleaseData()
	if err != nil {
		t.Fatal(err)
	}
	for _, cut := range []time.Time{
		time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 15, 23, 59, 0, 0, time.UTC),
		time.Date(2026, 12, 15, 17, 0, 0, 0, time.FixedZone("CST", -6*60*60)),
	} {
		if err := data.CheckReleaseCut(cut); err != nil {
			t.Errorf("cut %s: %v", cut, err)
		}
	}
	for _, cut := range []time.Time{
		time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 15, 19, 0, 0, 0, time.FixedZone("CST", -6*60*60)),
		time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC),
	} {
		if err := data.CheckReleaseCut(cut); !errors.Is(err, ErrComputeFrontierCompare) {
			t.Errorf("cut %s: %v", cut, err)
		}
	}
	data.PricesRead = time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	data.ScoresRead = []time.Time{time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)}
	if err := data.CheckReleaseCut(time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Error(err)
	}
}

// The release's check: at a release's cut, SIDECAR_RELEASE_CUT=YYYY-MM-DD runs it on the embedded data, which must
// have been read that day or later. Without the variable there is no cut to check against.
func TestComputeFrontierReleaseDataIsReadAtTheReleaseCut(t *testing.T) {
	cutText, set := os.LookupEnv("SIDECAR_RELEASE_CUT")
	if !set {
		t.Skip("SIDECAR_RELEASE_CUT names no release's cut; a release sets it to check compute_frontier_compare.json")
	}
	cut, err := time.Parse(computeFrontierDateLayout, cutText)
	if err != nil {
		t.Fatalf("SIDECAR_RELEASE_CUT %q is not a day, YYYY-MM-DD", cutText)
	}
	data, err := ComputeFrontierReleaseData()
	if err != nil {
		t.Fatal(err)
	}
	if err := data.CheckReleaseCut(cut); err != nil {
		t.Fatal(err)
	}
}

// The data file is refused whole for anything it does not define or does not hold: another format, an unknown field,
// a price or score that is not exact decimal text, a model twice, the labs out of order or missing, price periods out
// of order, chosen rows or caveats naming what it does not score; and the card refuses no catalog version, one with no
// publishing time, and settings that cannot draw it.
func TestComputeFrontierCompareRefusals(t *testing.T) {
	seeded := string(computeFrontierCompareReleaseJson)
	edits := map[string][2]string{
		"another format":        {`"format": 1`, `"format": 2`},
		"an unknown field":      {`"prices_read":`, `"price": 1, "prices_read":`},
		"a bad day":             {`"prices_read": "2026-12-15"`, `"prices_read": "2026-12-32"`},
		"too many places":       {`"input": "0.10", "cached": "0.01"`, `"input": "0.1000000001", "cached": "0.01"`},
		"a negative price":      {`"input": "0.10", "cached": "0.01"`, `"input": "-0.10", "cached": "0.01"`},
		"an exponent":           {`"input": "0.10", "cached": "0.01"`, `"input": "1e-1", "cached": "0.01"`},
		"no whole part":         {`"input": "0.10", "cached": "0.01"`, `"input": ".10", "cached": "0.01"`},
		"a bare point":          {`"score": "53.0"`, `"score": "53."`},
		"a score past 100%":     {`"score": "53.0"`, `"score": "153.0"`},
		"a score's places":      {`"score": "53.0"`, `"score": "53.001"`},
		"a model twice":         {`"model": "amazon-ergo-tee"`, `"model": "deepseek-v4.1-flash-1214-tee"`},
		"labs out of order":     {`"lab": "openai"`, `"lab": "google"`},
		"an unknown lab":        {`"lab": "grok"`, `"lab": "mistral"`},
		"periods out of order":  {`{"from": "2027-01-01", "input"`, `{"input"`},
		"an unknown chosen row": {`"model": "qwen4-35b-a3b-tee"}`, `"model": "qwen4-35b-a3b-free"}`},
		"an unknown caveat lab": {`"lab": "claude"}`, `"lab": "anthropic"}`},
	}
	if _, err := ParseComputeFrontierData(computeFrontierCompareReleaseJson); err != nil {
		t.Fatalf("the seeded file: %v", err)
	}
	for name, edit := range edits {
		if !strings.Contains(seeded, edit[0]) {
			t.Errorf("%s: the seeded file has no %q", name, edit[0])
			continue
		}
		edited := strings.Replace(seeded, edit[0], edit[1], 1)
		if _, err := ParseComputeFrontierData([]byte(edited)); !errors.Is(err, ErrComputeFrontierCompare) {
			t.Errorf("%s: %v", name, err)
		}
	}
	labUnknownField := strings.Replace(seeded, `"lab": "grok"`, `"lab": "grok", "x": 1`, 1)
	if _, err := ParseComputeFrontierData([]byte(labUnknownField)); err == nil {
		t.Error("a lab's unknown field passed")
	}
	if _, err := ParseComputeFrontierData([]byte(seeded + "{}")); err == nil {
		t.Error("two documents passed")
	}

	data, err := ComputeFrontierReleaseData()
	if err != nil {
		t.Fatal(err)
	}
	data.Labs = data.Labs[:3]
	if _, err := ComputeFrontierComparisonOf(&ComputeFrontierCompareArgs{
		Catalog: testFrontierCatalog(testFrontierCatalogRows(), testFrontierPublished()),
		Data:    data,
	}); !errors.Is(err, ErrComputeFrontierCompare) {
		t.Errorf("three labs: %v", err)
	}
	if _, err := ComputeFrontierComparisonOf(nil); !errors.Is(err, ErrComputeFrontierCompare) {
		t.Errorf("no args: %v", err)
	}
	if _, err := ComputeFrontierComparisonOf(&ComputeFrontierCompareArgs{}); !errors.Is(err, ErrComputeFrontierCompare) {
		t.Errorf("no catalog: %v", err)
	}
	unpublished := testFrontierCatalog(testFrontierCatalogRows(), testFrontierPublished())
	unpublished.PublishedMs = 0
	if _, err := ComputeFrontierComparisonOf(&ComputeFrontierCompareArgs{Catalog: unpublished}); !errors.Is(err, ErrComputeFrontierCompare) {
		t.Errorf("no publishing time: %v", err)
	}
	for name, edit := range map[string]func(settings *ComputeFrontierCompareSettings){
		"a part of a million":  func(settings *ComputeFrontierCompareSettings) { settings.TokenCount = 1_500_000 },
		"no input tokens":      func(settings *ComputeFrontierCompareSettings) { settings.InputTokensPerOutputToken = 0 },
		"a share past whole":   func(settings *ComputeFrontierCompareSettings) { settings.CachedInputBasisPoints = 10_001 },
		"no apart ratio":       func(settings *ComputeFrontierCompareSettings) { settings.MuchApartRatio = 0 },
		"no apart points":      func(settings *ComputeFrontierCompareSettings) { settings.MuchApartMinBasisPoints = 0 },
		"whole below one time": func(settings *ComputeFrontierCompareSettings) { settings.WholeMultipleFromTenths = 9 },
	} {
		settings := DefaultComputeFrontierCompareSettings()
		edit(settings)
		if _, err := ComputeFrontierComparisonOf(&ComputeFrontierCompareArgs{
			Catalog:  testFrontierCatalog(testFrontierCatalogRows(), testFrontierPublished()),
			Settings: settings,
		}); !errors.Is(err, ErrComputeFrontierCompare) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
