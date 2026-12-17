package model

// The "Compared with frontier models" card (DESIGN-COMPUTE §48.12 as entry 23 amends it on 2026-12-16, at 13:35 last;
// D-TIER-36; UI-71, UI-76, UI-79, UI-81 to UI-83, UI-85; TIER-20's comparison holds): the release's seeded data and a
// test catalog of §48.12's 16 private models, prices of 2026-12-16, reproduce the design's local row, its two private
// rows with their Good for lines and the footnote's caveats, and the mock's full analysis; a score that no longer
// supports a line flags it; nothing in the code holds a figure of any of them.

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
	if cell.MuchHigher {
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
// design/mocks/ui-products-compute.html's Notes ("The full analysis"), in its order, with "scores much lower" dropped
// (UI-83); "scores much higher" stays the analysis' reading of a row that is not favorable.
func testFrontierFullAnalysis() []string {
	return []string{
		"DeepSeek V4.1 Flash 1214 53.0%, 4.20 / 16.80. Opus 5.5 59.1%, 40.00 / 200.00: private 6.5× less; GPT-6.1 Terra 56.6%, 10.00 / 50.00: private 1.6× less; Gemini 4 Hydrogen 55.1%, 15.00 / 75.00: private 2.4× less; Grok 4.7 24.2%, 20.00 / 60.00: private 6.6× less",
		"Amazon Ergo 49.0%, 10.20 / 31.80. Opus 5.5 59.1%, 40.00 / 200.00: private 4.5× less; GPT-6.1 Terra 56.6%, 10.00 / 50.00: private 1.1× less; Gemini 4 Hydrogen 55.1%, 15.00 / 75.00: private 1.7× less; Grok 4.7 24.2%, 20.00 / 60.00: private 4.6× less",
		"Qwen4 35B A3B 21.2%, 0.35 / 2.10. Haiku 5.5 33.3%, 1.00 / 5.00: private 3.4× less; GPT-6 Luna 12.6%, 1.00 / 5.00: private 3.4× less; Gemini 3.8 Flash 18.2%, 7.50 / 37.50: private 26× less; Grok 4.7 24.2%, 20.00 / 60.00: private 109× less",
		"Kimi K3 12.6%, 22.20 / 114.00. Haiku 5.5 33.3%, 1.00 / 5.00: private 20× more, scores much higher; GPT-6 Luna 12.6%, 1.00 / 5.00: private 20× more; Gemini 3.6 Flash 7.1%, 7.50 / 37.50: private 2.7× more; Grok 4.6 17.2%, 20.00 / 60.00: private 1.6× less",
		"Inkling 2 Mini 5.6%, 0.29 / 1.16. Haiku 5.5 33.3%, 1.00 / 5.00: private 1.3× less, scores much higher; GPT-6 Luna 12.6%, 1.00 / 5.00: private 1.3× less, scores much higher; Gemini 3.6 Flash 7.1%, 7.50 / 37.50: private 9.9× less; Grok 4.3 0.0%, 12.50 / 25.00: private 20× less",
		"Qwen3.8 27B 5.6%, 0.72 / 15.00. Haiku 5.5 33.3%, 1.00 / 5.00: private 1.5× more, scores much higher; GPT-6 Luna 12.6%, 1.00 / 5.00: private 1.5× more, scores much higher; Gemini 3.6 Flash 7.1%, 7.50 / 37.50: private 5.0× less; Grok 4.3 0.0%, 12.50 / 25.00: private 10× less",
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

// The local row as §48.12's table writes it: its name, then each lab's smallest model and its prices.
func testFrontierLocalText(local *ComputeFrontierLocalRow) string {
	if local == nil {
		return "none"
	}
	cells := []string{}
	for _, cell := range local.Cells {
		cells = append(cells, fmt.Sprintf("%s, %s / %s", cell.Model, testFrontierUsd(cell.InputNanoUsd), testFrontierUsd(cell.OutputNanoUsd)))
	}
	return fmt.Sprintf("%s (%s). %s", local.Name, strings.Join(local.GoodFor, ", "), strings.Join(cells, "; "))
}

// A caveat as the footnote reads it: "DeepSeek V4.1 Flash 1214 nearer Haiku 5.5 than Opus 5.5 (claude, 41 / 59)".
func testFrontierCaveatText(caveat *ComputeFrontierCaveat) string {
	if caveat.Kind == ComputeFrontierCaveatNearer {
		return fmt.Sprintf("%s nearer %s than %s (%s, %d / %d)", caveat.Name, caveat.IndexNearerModel, caveat.PairedModel, caveat.Lab,
			caveat.IndexScore, caveat.PairedIndexScore)
	}
	return fmt.Sprintf("%s %s %s (%s, %d / %d)", caveat.Name, caveat.Kind, caveat.PairedModel, caveat.Lab, caveat.IndexScore, caveat.PairedIndexScore)
}

// The card's caveats as the footnote reads them.
func testFrontierCaveatsText(card *ComputeFrontierComparison) string {
	caveats := []string{}
	for _, caveat := range card.Caveats {
		caveats = append(caveats, testFrontierCaveatText(caveat))
	}
	return strings.Join(caveats, "; ")
}

// The seeded data's card over §48.12's catalog: the local row first, Gemma 4 beside each lab's smallest current model
// at its list price; §48.12's two rows, DeepSeek V4.1 Flash 1214 then Qwen4 35B A3B, each lab's closest model by
// Terminal-Bench 4.1 and the multiples on the agent mix, no "scores much lower" (UI-83), each row's Good for lines; the
// footnote's Intelligence Index caveat for both rows; the columns in the card's order and the read dates.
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
	wantLocal := "Gemma 4 (quick_research_web_search, personal_information_processing). Haiku 5.5, 1.00 / 5.00; " +
		"GPT-6 Luna, 1.00 / 5.00; Gemini 3.8 Flash, 7.50 / 37.50; Grok 4.3, 12.50 / 25.00"
	if got := testFrontierLocalText(card.Local); got != wantLocal {
		t.Errorf("local:\n got %s\nwant %s", got, wantLocal)
	}
	wantGoodFor := []string{
		"product_development,it_operations,document_processing",
		"support_center_triage,data_tagging_routing,sales_operations",
	}
	for i, row := range card.Rows {
		if got := strings.Join(row.GoodFor, ","); got != wantGoodFor[i] {
			t.Errorf("%s good for %s, want %s", row.Name, got, wantGoodFor[i])
		}
	}
	if strings.Join(card.Labs, ",") != "claude,openai,google,grok" {
		t.Errorf("labs %v", card.Labs)
	}
	for _, row := range card.Rows {
		for i, cell := range row.Cells {
			if cell.Lab != card.Labs[i] || cell.MuchHigher {
				t.Errorf("%s: cell %d is %s's, much higher %t", row.Name, i, cell.Lab, cell.MuchHigher)
			}
		}
	}
	for i, cell := range card.Local.Cells {
		if cell.Lab != card.Labs[i] {
			t.Errorf("local: cell %d is %s's", i, cell.Lab)
		}
	}
	wantCaveats := "DeepSeek V4.1 Flash 1214 nearer Haiku 5.5 than Opus 5.5 (claude, 41 / 59); " +
		"Qwen4 35B A3B below GPT-6 Luna (openai, 25 / 28); Qwen4 35B A3B below Haiku 5.5 (claude, 25 / 37)"
	if got := testFrontierCaveatsText(card); got != wantCaveats {
		t.Errorf("caveats:\n got %s\nwant %s", got, wantCaveats)
	}
	if card.PricesReadDate != "2026-12-15" || strings.Join(card.ScoresReadDates, ",") != "2026-12-15,2026-12-16" ||
		card.CatalogReadDate != "2026-12-16" {
		t.Errorf("read %s, %v and %s", card.PricesReadDate, card.ScoresReadDates, card.CatalogReadDate)
	}
	if card.TokenCount != 10_000_000 || card.InputTokensPerOutputToken != 230 || card.CachedInputBasisPoints != 9_000 {
		t.Errorf("token count %d, mix %d at %d", card.TokenCount, card.InputTokensPerOutputToken, card.CachedInputBasisPoints)
	}
	if len(analysis.Unlisted) != 0 {
		t.Errorf("unlisted %+v", analysis.Unlisted[0])
	}
	for _, analysisRow := range analysis.Rows {
		if len(analysisRow.Flagged) != 0 {
			t.Errorf("%s flags %v", analysisRow.Row.Name, analysisRow.Flagged)
		}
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
		if analysisRow.Row.Name == "Qwen4 35B A3B" && !analysisRow.Row.Cells[0].MuchHigher {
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
	// Claude's own models stay listed, for the local row and the lines' claims, but out of the harness: never paired
	claude := data.Labs[0]
	for _, labModel := range claude.Models {
		labModel.InHarness = false
	}
	above := &ComputeFrontierLabModel{Name: "Above", InHarness: true, ScoreBasisPoints: 2_620, HasScore: true, Prices: price(200_000_000)}
	below := &ComputeFrontierLabModel{Name: "Below", InHarness: true, ScoreBasisPoints: 1_620, HasScore: true, Prices: price(100_000_000)}
	claude.Models = append(claude.Models, above, below,
		&ComputeFrontierLabModel{Name: "Unpriced", InHarness: true, ScoreBasisPoints: 2_120, HasScore: true},
		&ComputeFrontierLabModel{Name: "Unscored", InHarness: true, Prices: price(1)},
		&ComputeFrontierLabModel{Name: "Elsewhere", InHarness: false, ScoreBasisPoints: 2_120, HasScore: true, Prices: price(1)},
	)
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
	above.Prices, below.Prices = price(100_000_000), price(200_000_000)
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

// "Scores much higher", the analysis' reading that keeps a row from being favorable: at least twice the score and at
// least 5 points above it, so scores of 0 to 2% never count as twice; a lab model scoring lower never counts (UI-83
// dropped "Scores much lower").
func TestComputeFrontierCompareMuchHigher(t *testing.T) {
	settings := DefaultComputeFrontierCompareSettings()
	cases := []struct {
		private    int64
		lab        int64
		muchHigher bool
	}{
		{5_300, 2_420, false},
		{1_000, 500, false},
		{560, 0, false},
		{560, 3_330, true},
		{1_260, 2_520, true},
		{1_260, 2_510, false},
		{0, 710, true},
		{0, 490, false},
		{0, 0, false},
		{2_120, 3_330, false},
		{200, 500, false},
	}
	for _, c := range cases {
		if got := ComputeFrontierMuchHigher(c.private, c.lab, settings); got != c.muchHigher {
			t.Errorf("private %d, lab %d: %t, want %t", c.private, c.lab, got, c.muchHigher)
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
	for _, key := range []string{"prices_read_date", "scores_read_dates", "catalog_read_date", "token_count",
		"input_tokens_per_output_token", "cached_input_basis_points", "labs", "local", "rows", "caveats"} {
		if _, found := wire[key]; !found {
			t.Errorf("no %s", key)
		}
	}
	firstCell := wire["rows"].([]any)[0].(map[string]any)["cells"].([]any)[0].(map[string]any)
	if firstCell["model"] != "Opus 5.5" || firstCell["direction"] != "less" || firstCell["multiple_tenths"] != float64(65) ||
		firstCell["input_nano_usd"] != float64(40_000_000_000) {
		t.Errorf("first cell %v", firstCell)
	}
	for _, key := range []string{"apart", "much_higher", "MuchHigher"} {
		if _, found := firstCell[key]; found {
			t.Errorf("%s on the wire: %v", key, firstCell)
		}
	}
	firstRow := wire["rows"].([]any)[0].(map[string]any)
	if goodFor := firstRow["good_for"].([]any); len(goodFor) != 3 || goodFor[0] != "product_development" {
		t.Errorf("first row's good for %v", firstRow["good_for"])
	}
	local := wire["local"].(map[string]any)
	localCell := local["cells"].([]any)[2].(map[string]any)
	if local["name"] != "Gemma 4" || localCell["model"] != "Gemini 3.8 Flash" || localCell["input_nano_usd"] != float64(7_500_000_000) {
		t.Errorf("local %v", local)
	}
	caveats := wire["caveats"].([]any)
	nearer, below := caveats[0].(map[string]any), caveats[1].(map[string]any)
	if nearer["kind"] != "nearer" || nearer["index_nearer_model"] != "Haiku 5.5" || nearer["paired_index_score"] != float64(59) {
		t.Errorf("first caveat %v", nearer)
	}
	if _, found := below["index_nearer_model"]; found || below["kind"] != "below" || below["index_score"] != float64(25) {
		t.Errorf("second caveat %v", below)
	}

	data, err := ComputeFrontierReleaseData()
	if err != nil {
		t.Fatal(err)
	}
	data.Local = nil
	card, err = ComputeFrontierComparisonOf(&ComputeFrontierCompareArgs{
		Catalog: testFrontierCatalog(testFrontierCatalogRows(), testFrontierPublished()),
		Data:    data,
	})
	if err != nil {
		t.Fatal(err)
	}
	if cardJson, err = json.Marshal(card); err != nil || !strings.Contains(string(cardJson), `"local":null`) {
		t.Errorf("no local row: %s %v", cardJson, err)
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
// have been read that day or later and still support every Good for line. Without the variable there is no cut to check
// against (the lines are checked at every build, below).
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
	if err := data.CheckGoodFor(); err != nil {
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
		"another format":         {`"format": 1`, `"format": 2`},
		"an unknown field":       {`"prices_read":`, `"price": 1, "prices_read":`},
		"a bad day":              {`"prices_read": "2026-12-15"`, `"prices_read": "2026-12-32"`},
		"too many places":        {`"input": "0.10", "cached": "0.01"`, `"input": "0.1000000001", "cached": "0.01"`},
		"a negative price":       {`"input": "0.10", "cached": "0.01"`, `"input": "-0.10", "cached": "0.01"`},
		"an exponent":            {`"input": "0.10", "cached": "0.01"`, `"input": "1e-1", "cached": "0.01"`},
		"no whole part":          {`"input": "0.10", "cached": "0.01"`, `"input": ".10", "cached": "0.01"`},
		"a bare point":           {`"score": "53.0"`, `"score": "53."`},
		"a score past 100%":      {`"score": "53.0"`, `"score": "153.0"`},
		"a score's places":       {`"score": "53.0"`, `"score": "53.001"`},
		"a model twice":          {`"model": "amazon-ergo-tee"`, `"model": "deepseek-v4.1-flash-1214-tee"`},
		"labs out of order":      {`"lab": "openai"`, `"lab": "google"`},
		"an unknown lab":         {`"lab": "grok"`, `"lab": "mistral"`},
		"periods out of order":   {`{"from": "2027-01-01", "input"`, `{"input"`},
		"an unknown chosen row":  {`"model": "qwen4-35b-a3b-tee"}`, `"model": "qwen4-35b-a3b-free"}`},
		"an unknown caveat lab":  {`"lab": "claude", "kind": "nearer"}`, `"lab": "anthropic", "kind": "nearer"}`},
		"an unknown caveat":      {`"kind": "nearer"}`, `"kind": "farther"}`},
		"a caveat twice":         {`"lab": "openai", "kind": "below"}`, `"lab": "claude", "kind": "below"}`},
		"an unscored caveat":     {`"model": "qwen4-35b-a3b-tee", "lab": "openai"`, `"model": "glm-5.1-tee", "lab": "openai"`},
		"an unknown smallest":    {`"smallest": "Grok 4.3"`, `"smallest": "Grok 4.1"`},
		"an unpriced smallest":   {`"smallest": "Gemini 3.8 Flash"`, `"smallest": "Gemini 3.7 Flash"`},
		"another lab's smallest": {`"smallest": "GPT-6 Luna"`, `"smallest": "Haiku 5.5"`},
		"a local row unnamed":    {`"name": "Gemma 4"`, `"name": ""`},
		"a line not an id":       {`"line": "it_operations"`, `"line": "IT operations"`},
		"a local line twice":     {`"personal_information_processing"]`, `"quick_research_web_search"]`},
		"a line twice":           {`"line": "document_processing"`, `"line": "product_development"`},
		"an unknown claim":       {`{"kind": "cost"}`, `{"kind": "vibes"}`},
		"a cost claim's score":   {`{"kind": "cost"}`, `{"kind": "cost", "score": "1"}`},
		"a line on no claim": {`"claims": [
        {"kind": "cost"}]}`, `"claims": []}`},
		"an unknown relation": {`"relation": "above"}]}]},
      {"line": "data_tagging_routing"`, `"relation": "beside"}]}]},
      {"line": "data_tagging_routing"`},
		"above with points":     {`{"model": "Haiku 5.5", "score": "33.3", "relation": "above"}`, `{"model": "Haiku 5.5", "score": "33.3", "relation": "above", "points": "1"}`},
		"within without points": {`"score": "55.1", "relation": "within", "points": "6.1"}`, `"score": "55.1", "relation": "within"}`},
		"an unlisted lab model": {`{"model": "GPT-6.1 Terra", "score": "1396"`, `{"model": "GPT-7", "score": "1396"`},
		"a Terminal-Bench score not the data's": {`"benchmark": "terminal-bench-4.1", "score": "53.0", "compared": [
          {"model": "Gemini 4 Hydrogen", "score": "55.1", "relation": "within", "points": "6.1"},
          {"model": "GPT-6.1 Terra", "score": "56.6", "relation": "within", "points": "6.1"},
          {"model": "Opus 5.5", "score": "59.1", "relation": "within", "points": "6.1"}]}`, `"benchmark": "terminal-bench-4.1", "score": "53.0", "compared": [
          {"model": "Gemini 4 Hydrogen", "score": "55.1", "relation": "within", "points": "6.1"},
          {"model": "GPT-6.1 Terra", "score": "56.6", "relation": "within", "points": "6.1"},
          {"model": "Opus 5.5", "score": "58.1", "relation": "within", "points": "6.1"}]}`},
		"a private Terminal-Bench score not the data's": {`"benchmark": "terminal-bench-4.1", "score": "53.0", "compared": [
          {"model": "Gemini 4 Hydrogen", "score": "55.1", "relation": "within", "points": "6.1"},
          {"model": "GPT-6.1 Terra", "score": "56.6", "relation": "within", "points": "6.1"},
          {"model": "Opus 5.5", "score": "59.1", "relation": "within", "points": "6.1"}]}`, `"benchmark": "terminal-bench-4.1", "score": "52.0", "compared": [
          {"model": "Gemini 4 Hydrogen", "score": "55.1", "relation": "within", "points": "6.1"},
          {"model": "GPT-6.1 Terra", "score": "56.6", "relation": "within", "points": "6.1"},
          {"model": "Opus 5.5", "score": "59.1", "relation": "within", "points": "6.1"}]}`},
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
		"a part of a million":   func(settings *ComputeFrontierCompareSettings) { settings.TokenCount = 1_500_000 },
		"no input tokens":       func(settings *ComputeFrontierCompareSettings) { settings.InputTokensPerOutputToken = 0 },
		"a share past whole":    func(settings *ComputeFrontierCompareSettings) { settings.CachedInputBasisPoints = 10_001 },
		"no much higher ratio":  func(settings *ComputeFrontierCompareSettings) { settings.MuchHigherRatio = 0 },
		"no much higher points": func(settings *ComputeFrontierCompareSettings) { settings.MuchHigherMinBasisPoints = 0 },
		"whole below one time":  func(settings *ComputeFrontierCompareSettings) { settings.WholeMultipleFromTenths = 9 },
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

// The private model's Good for line a test data's score claim names.
func testFrontierClaim(t *testing.T, data *ComputeFrontierData, model string, line string, benchmark string) *ComputeFrontierClaim {
	t.Helper()
	for _, privateModel := range data.PrivateModels {
		if privateModel.Model != model {
			continue
		}
		for _, goodFor := range privateModel.GoodFor {
			if goodFor.Line != line {
				continue
			}
			for _, claim := range goodFor.Claims {
				if claim.Benchmark == benchmark {
					return claim
				}
			}
		}
	}
	t.Fatalf("no %s claim of %s's %s", benchmark, model, line)
	return nil
}

// The analysis row of a private model's name.
func testFrontierAnalysisRow(t *testing.T, analysis *ComputeFrontierAnalysis, name string) *ComputeFrontierAnalysisRow {
	t.Helper()
	for _, analysisRow := range analysis.Rows {
		if analysisRow.Row.Name == name {
			return analysisRow
		}
	}
	t.Fatalf("no %s row", name)
	return nil
}

// The seeded data supports every Good for line, so the release check that reads the lines against the scores passes;
// it runs at every build, so a refresh that breaks a line fails here until the owner chooses again (§48.12).
func TestComputeFrontierReleaseDataSupportsEveryGoodForLine(t *testing.T) {
	data, err := ComputeFrontierReleaseData()
	if err != nil {
		t.Fatal(err)
	}
	if err := data.CheckGoodFor(); err != nil {
		t.Fatal(err)
	}
}

// A score that no longer supports a line flags it (TIER-20): Qwen4 35B A3B's AutomationBench-AA at GPT-6 Luna's 53.2%
// no longer puts it above Luna, so "Sales operations" is flagged and left off its row while the row stays; DeepSeek V4.1
// Flash 1214 behind Opus 5.5 by 7.0 Terminal-Bench points, past the 6.1 the line rests on, flags both lines resting on
// Terminal-Bench; the release check names each. A cost claim breaks with the multiples: Qwen4 35B A3B dearer than Haiku
// 5.5 flags "Data tagging and routing" in the analysis as the row leaves the card.
func TestComputeFrontierCompareFlagsAGoodForLine(t *testing.T) {
	data, err := ComputeFrontierReleaseData()
	if err != nil {
		t.Fatal(err)
	}
	testFrontierClaim(t, data, "qwen4-35b-a3b-tee", "sales_operations", "automationbench-aa").ScoreHundredths = 5_320
	analysis := testFrontierAnalysis(t, testFrontierCatalogRows(), testFrontierPublished(), data)
	qwen := testFrontierAnalysisRow(t, analysis, "Qwen4 35B A3B")
	if strings.Join(qwen.Flagged, ",") != "sales_operations" ||
		strings.Join(qwen.Row.GoodFor, ",") != "support_center_triage,data_tagging_routing" {
		t.Errorf("flagged %v, good for %v", qwen.Flagged, qwen.Row.GoodFor)
	}
	if len(analysis.Comparison.Rows) != 2 || strings.Join(analysis.Comparison.Rows[1].GoodFor, ",") != "support_center_triage,data_tagging_routing" {
		t.Errorf("card rows %d", len(analysis.Comparison.Rows))
	}
	err = data.CheckGoodFor()
	if !errors.Is(err, ErrComputeFrontierCompare) || !strings.Contains(err.Error(), "Qwen4 35B A3B's sales_operations (automationbench-aa)") {
		t.Errorf("check: %v", err)
	}

	data, err = ComputeFrontierReleaseData()
	if err != nil {
		t.Fatal(err)
	}
	for _, labModel := range data.Labs[0].Models {
		if labModel.Name == "Opus 5.5" {
			labModel.ScoreBasisPoints = 6_000
		}
	}
	for _, line := range []string{"product_development", "it_operations"} {
		for _, compared := range testFrontierClaim(t, data, "deepseek-v4.1-flash-1214-tee", line, ComputeFrontierBenchmarkTerminalBench).Compared {
			if compared.Model == "Opus 5.5" {
				compared.ScoreHundredths = 6_000
			}
		}
	}
	analysis = testFrontierAnalysis(t, testFrontierCatalogRows(), testFrontierPublished(), data)
	deepseek := testFrontierAnalysisRow(t, analysis, "DeepSeek V4.1 Flash 1214")
	if strings.Join(deepseek.Flagged, ",") != "product_development,it_operations" || strings.Join(deepseek.Row.GoodFor, ",") != "document_processing" {
		t.Errorf("flagged %v, good for %v", deepseek.Flagged, deepseek.Row.GoodFor)
	}
	if deepseek.Row.Cells[0].Model != "Opus 5.5" {
		t.Errorf("Claude's cell %s", deepseek.Row.Cells[0].Model)
	}
	err = data.CheckGoodFor()
	if !errors.Is(err, ErrComputeFrontierCompare) || !strings.Contains(err.Error(), "product_development") || !strings.Contains(err.Error(), "it_operations") {
		t.Errorf("check: %v", err)
	}

	dearer := testFrontierCatalogRows()
	for _, row := range dearer {
		if row.model == "qwen4-35b-a3b-tee" {
			row.output = 40.00
		}
	}
	analysis = testFrontierAnalysis(t, dearer, testFrontierPublished(), nil)
	qwen = testFrontierAnalysisRow(t, analysis, "Qwen4 35B A3B")
	if strings.Join(qwen.Flagged, ",") != "data_tagging_routing" || qwen.Favorable {
		t.Errorf("dearer: flagged %v, favorable %t", qwen.Flagged, qwen.Favorable)
	}
}

// The local row (UI-82): Gemma 4 beside each lab's smallest current model at its list price then, so from 2027-01-01
// Gemini 3.8 Flash reads 15.00 / 75.00; a lab whose smallest has no price yet, or data with no local row, gives none,
// never a row with a lab missing; the private rows are drawn as before either way.
func TestComputeFrontierCompareLocalRow(t *testing.T) {
	analysis := testFrontierAnalysis(t, testFrontierCatalogRows(), time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC), nil)
	want := "Gemma 4 (quick_research_web_search, personal_information_processing). Haiku 5.5, 1.00 / 5.00; " +
		"GPT-6 Luna, 1.00 / 5.00; Gemini 3.8 Flash, 15.00 / 75.00; Grok 4.3, 12.50 / 25.00"
	if got := testFrontierLocalText(analysis.Comparison.Local); got != want {
		t.Errorf("local:\n got %s\nwant %s", got, want)
	}

	data, err := ComputeFrontierReleaseData()
	if err != nil {
		t.Fatal(err)
	}
	for _, labModel := range data.Labs[3].Models {
		if labModel.Name == "Grok 4.3" {
			labModel.Prices[0].From = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
		}
	}
	analysis = testFrontierAnalysis(t, testFrontierCatalogRows(), testFrontierPublished(), data)
	if analysis.Comparison.Local != nil || len(analysis.Comparison.Rows) != 2 {
		t.Errorf("local %s, %d rows", testFrontierLocalText(analysis.Comparison.Local), len(analysis.Comparison.Rows))
	}
	analysis = testFrontierAnalysis(t, testFrontierCatalogRows(), time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC), data)
	if analysis.Comparison.Local == nil || analysis.Comparison.Local.Cells[3].Model != "Grok 4.3" {
		t.Errorf("local on 2026-12-21: %s", testFrontierLocalText(analysis.Comparison.Local))
	}

	data.Local = nil
	analysis = testFrontierAnalysis(t, testFrontierCatalogRows(), testFrontierPublished(), data)
	if analysis.Comparison.Local != nil || len(analysis.Comparison.Rows) != 2 {
		t.Errorf("no local row: %s, %d rows", testFrontierLocalText(analysis.Comparison.Local), len(analysis.Comparison.Rows))
	}
}

// A footnoted caveat shows while the Intelligence Index still disagrees as the owner footnoted it: Qwen4 35B A3B at
// 30 on the index no longer scores below GPT-6 Luna (28), so only Haiku 5.5's caveat stays; DeepSeek V4.1 Flash 1214
// at 58 sits nearest Opus 5.5 (59), its paired model, so its caveat goes; a caveat of a row off the card goes with it.
func TestComputeFrontierCompareCaveatsHoldWhileTheIndexDisagrees(t *testing.T) {
	data, err := ComputeFrontierReleaseData()
	if err != nil {
		t.Fatal(err)
	}
	for _, privateModel := range data.PrivateModels {
		switch privateModel.Model {
		case "qwen4-35b-a3b-tee":
			privateModel.IndexScore = 30
		case "deepseek-v4.1-flash-1214-tee":
			privateModel.IndexScore = 58
		}
	}
	analysis := testFrontierAnalysis(t, testFrontierCatalogRows(), testFrontierPublished(), data)
	if got := testFrontierCaveatsText(analysis.Comparison); got != "Qwen4 35B A3B below Haiku 5.5 (claude, 30 / 37)" {
		t.Errorf("caveats %s", got)
	}

	dearer := testFrontierCatalogRows()
	for _, row := range dearer {
		if row.model == "qwen4-35b-a3b-tee" {
			row.output = 40.00
		}
	}
	analysis = testFrontierAnalysis(t, dearer, testFrontierPublished(), nil)
	if got := testFrontierCaveatsText(analysis.Comparison); got != "DeepSeek V4.1 Flash 1214 nearer Haiku 5.5 than Opus 5.5 (claude, 41 / 59)" {
		t.Errorf("caveats without Qwen4 35B A3B's row: %s", got)
	}
}
