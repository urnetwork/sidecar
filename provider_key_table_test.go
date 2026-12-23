//go:build !ios_extension && !sidecar_http

// The release's table of the labs' models (DESIGN-THIRD-PASS §56.6; OWN-11): its rows hold together, it fills in only
// what a list leaves out, and an announced price begins on its day.

package sidecar

import (
	"slices"
	"testing"
	"time"
)

// Every row is one a key's choices would take, of a listed provider, once for each time.
func TestProviderKeyTableRows(t *testing.T) {
	settings := DefaultProviderKeySettings()
	seen := map[[3]string]bool{}
	newest := map[string][]int{}
	for _, row := range providerKeyTable {
		key := [3]string{row.provider, row.id, row.from}
		if seen[key] || ProviderKeyDefinitionOf(row.provider) == nil {
			t.Errorf("%v stands twice, or for no provider", key)
		}
		seen[key] = true
		if row.from != "" {
			if _, err := time.Parse(time.DateOnly, row.from); err != nil || row.from <= providerKeyTableDay {
				t.Errorf("%s begins on %q", row.id, row.from)
			}
			if !seen[[3]string{row.provider, row.id, ""}] {
				t.Errorf("%s has a later price and none now", row.id)
			}
		}
		if row.prices[1] > row.prices[0] || row.prices[2] < row.prices[0] || row.prices[3] <= row.prices[0] || row.prices[1] <= 0 {
			t.Errorf("%s: prices in another order: %v", row.id, row.prices)
		}
		if 0 < row.aboveTokens {
			for index, amount := range row.above {
				if amount < row.prices[index] {
					t.Errorf("%s is cheaper above %d tokens: %v", row.id, row.aboveTokens, row.above)
				}
			}
		}
		model := &ProviderKeyModel{Id: row.id, Name: "model", Window: max(1, row.window), MaxOutput: row.maxOutput, Efforts: row.efforts, Price: row.price()}
		if err := model.check(settings); err != nil {
			t.Errorf("%s: %v", row.id, err)
		}
		if row.from == "" && 0 < row.newest {
			newest[row.provider] = append(newest[row.provider], row.newest)
		}
	}
	for provider, places := range newest {
		slices.Sort(places)
		for index, place := range places {
			if place != index+1 {
				t.Errorf("%s's newest are %v", provider, places)
				break
			}
		}
	}
}

// What a list says stands, what it leaves out comes from the table by the id or its dated version, and an id the table
// doesn't have stays unknown, however near its name is.
func TestProviderKeyTableCompletes(t *testing.T) {
	settings := DefaultProviderKeySettings()
	read := func(provider string, day string, body string) []*ProviderKeyListed {
		t.Helper()
		page, err := parseProviderKeyList(provider, []byte(body), day, settings)
		if err != nil {
			t.Fatal(err)
		}
		return page.models
	}
	openAi := read(ProviderKeyOpenAi, "2026-12-23", `{"data":[{"id":"gpt-6-luna"},{"id":"gpt-6-luna-2026-09-01"},{"id":"gpt-6-luna-audio"},{"id":"gpt-6"}]}`)
	for _, listed := range openAi[:2] {
		if listed.Window != 1_050_000 || listed.MaxOutput != 128_000 || listed.Price == nil || listed.Price.InputNanoUsdPerMillion != 100_000_000 ||
			listed.Price.Source != ProviderKeyPriceTable || listed.Price.Above == nil || listed.Price.Above.Tokens != 272_000 || listed.Fit != ProviderKeyFitYes {
			t.Errorf("%s: %+v", listed.Id, listed)
		}
	}
	for _, listed := range openAi[2:] {
		if listed.Window != 0 || listed.Price != nil || listed.Fit != ProviderKeyFitUnknown {
			t.Errorf("%s was guessed: %+v", listed.Id, listed)
		}
	}
	anthropic := read(ProviderKeyAnthropic, "2026-12-23", `{"data":[{"id":"claude-haiku-4-5-20251001","display_name":"Claude Haiku 4.5","max_input_tokens":200000,"max_tokens":64000}]}`)[0]
	if anthropic.Window != 200_000 || anthropic.Price == nil || anthropic.Price.OutputNanoUsdPerMillion != 5_000_000_000 || len(anthropic.Efforts) != 0 {
		t.Errorf("Anthropic's: %+v", anthropic)
	}
	for day, write := range map[string]int64{"2026-12-23": 4_000_000_000, "2027-01-11": 4_000_000_000, "2027-01-12": 5_000_000_000, "2028-03-01": 5_000_000_000} {
		gemini := read(ProviderKeyGemini, day, `{"models":[{"name":"models/gemini-4-carbon","inputTokenLimit":7,"supportedGenerationMethods":["generateContent"]}]}`)[0]
		if gemini.Price == nil || gemini.Price.CacheWriteNanoUsdPerMillion != write || gemini.Window != 7 || gemini.Newest != 1 {
			t.Errorf("Google's on %s: %+v", day, gemini.Price)
		}
	}
	// xAI and OpenRouter price their own, so the table never speaks for them
	for _, provider := range []string{ProviderKeyXai, ProviderKeyOpenRouter, ProviderKeyCustom} {
		if row := providerKeyTableRowOf(provider, "gpt-6-luna", "2026-12-23"); row != nil {
			t.Errorf("%s: %+v", provider, row)
		}
	}
}
