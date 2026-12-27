//go:build !ios_extension && !sidecar_http

package sidecar

// Brave's engine (decision 1498): its one query, its answer's whitelist, and the two gateways' real 402s of 2026-12-26,
// kept without the ids of their requests, held to the line that pins Brave's payee.

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The queries become one of at most 600 characters and 75 words: a word given before left out, whole queries that no
// longer fit left out and named, and quoted phrases kept as they were written.
func TestWebSearchBraveQuery(t *testing.T) {
	settings := DefaultWebSearchSettings()
	long := strings.Repeat("x", 190)
	for _, c := range []struct {
		name    string
		queries []string
		text    string
		left    []int
	}{
		{name: "one", queries: []string{"  berlin   weather "}, text: "berlin weather"},
		{name: "a word given before", queries: []string{"berlin weather", "Weather berlin tomorrow"}, text: "berlin weather tomorrow"},
		{name: "a phrase", queries: []string{`"to be or not to be"`, "be brief"}, text: `"to be or not to be" be brief`},
		{name: "past its characters", queries: []string{long + "a", long + "b", long + "c", long + "d", "short"},
			text: long + "a " + long + "b " + long + "c short", left: []int{4}},
	} {
		if text, left := webSearchBraveQuery(c.queries, settings); text != c.text || !slices.Equal(left, c.left) {
			t.Errorf("%s: %q, left %v", c.name, text, left)
		}
	}
	words := []string{}
	for i := range settings.BraveQueryMaxWordCount + 5 {
		words = append(words, string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	if text, _ := webSearchBraveQuery([]string{strings.Join(words, " ")}, settings); len(strings.Fields(text)) != settings.BraveQueryMaxWordCount {
		t.Errorf("%d words", len(strings.Fields(text)))
	}
	request, err := (&webSearchBrave{}).Request(&WebSearchQuery{Objective: "a synthetic objective", Queries: []string{long + "a", long + "b", long + "c", long + "d"}}, WebSearchModeFast, settings)
	if err != nil || len(request.warnings) != 1 || !strings.Contains(request.warnings[0], "by number: 4") || strings.Contains(request.params.Encode(), "objective") || request.body != nil {
		t.Fatalf("the request %+v, %v", request, err)
	}
}

// The answer keeps each page's url, title, passages and date, and nothing else; an answer with no grounding doesn't read,
// and an empty one has no results.
func TestWebSearchBraveAnswer(t *testing.T) {
	answer, err := (&webSearchBrave{}).Read([]byte(`{"grounding":{"generic":[
		{"url":"https://one.example/a","title":"One","snippets":["first","second"],"extra":"dropped"},
		{"url":"javascript:alert(1)","title":"Bad","snippets":["no"]},
		{"url":"http://two.example/b","title":"Two","snippets":["third"]}],
		"poi":{"name":"a place"},"map":[]},
		"sources":{"https://one.example/a":{"title":"One","hostname":"one.example","age":["Monday","2026-01-02","long ago"]},
		"http://two.example/b":{"age":"not a list"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(answer.Results) != 2 || answer.Results[0].PublishDate != "2026-01-02" || !slices.Equal(answer.Results[0].Excerpts, []string{"first", "second"}) ||
		answer.Results[1].PublishDate != "" || answer.Results[1].Url != "http://two.example/b" {
		t.Fatalf("results %+v", answer.Results)
	}
	if encoded, _ := json.Marshal(answer); strings.Contains(string(encoded), "a place") || strings.Contains(string(encoded), "dropped") {
		t.Fatalf("kept %s", encoded)
	}
	if empty, err := (&webSearchBrave{}).Read([]byte(`{"grounding":{"generic":[]},"sources":{}}`)); err != nil || len(empty.Results) != 0 {
		t.Fatalf("no results: %v", err)
	}
	for _, planted := range []string{`{}`, `{"grounding":null}`, `[]`, `not json`} {
		if _, err := (&webSearchBrave{}).Read([]byte(planted)); err == nil {
			t.Errorf("%s read", planted)
		}
	}
}

// What each gateway really asked on 2026-12-26 is an offer a search takes under a line of the same day: USDC on Base,
// Brave's at the address the line pins and at half of Parallel's price; and Brave's is none under a line that pins
// another address. (Brave's was made for its other search path, at the same price.)
func TestWebSearchRealOffers(t *testing.T) {
	settings := DefaultWebSearchSettings()
	line := testWebSearchLine(t)
	line.Network, line.ChainId, line.AssetName, line.AssetVersion = "eip155:8453", 8453, "USD Coin", "2"
	asset, err := ParseWebSearchAddress("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")
	if err != nil {
		t.Fatal(err)
	}
	payee, err := ParseWebSearchAddress("0xFFa76529d7e733C7671190b374819d8eDA2b9D04")
	if err != nil {
		t.Fatal(err)
	}
	line.Asset = asset
	brave := &WebSearchPolicyEngine{Engine: WebSearchEngineBrave, Host: "search.agent.s.brave.app", CeilingAmount: 5000, Payees: []WebSearchAddress{payee}}
	parallel := &WebSearchPolicyEngine{Engine: WebSearchEngineParallel, Host: "parallelmpp.dev", CeilingAmount: 15000, PayeeFresh: true}
	for _, c := range []struct {
		entry *WebSearchPolicyEngine
		path  string
		price int64
		value uint64
	}{{entry: brave, path: "/res/v1/web/search", price: 6_000_000, value: 5000}, {entry: parallel, path: webSearchParallelPath, price: 12_000_000, value: 10000}} {
		raw, err := os.ReadFile(filepath.Join("testdata", "websearch", c.entry.Engine+"_402.json"))
		if err != nil {
			t.Fatal(err)
		}
		challenge, err := webSearchReadChallenge(base64.StdEncoding.EncodeToString(raw), nil, settings)
		if err != nil {
			t.Fatalf("%s: %v", c.entry.Engine, err)
		}
		offer, err := webSearchTakeOffer(challenge, line, c.entry, c.path, &WebSearchPrice{NanoUsdPerSearch: c.price}, settings)
		if err != nil || offer.amount != c.value {
			t.Fatalf("%s: %+v, %v", c.entry.Engine, offer, err)
		}
		if c.entry == brave {
			other := *brave
			other.Payees = []WebSearchAddress{{0x01}}
			_, err := webSearchTakeOffer(challenge, line, &other, c.path, &WebSearchPrice{NanoUsdPerSearch: c.price}, settings)
			if reason, over := webSearchPassedReason(err); !over || reason != WebSearchPassedPayee {
				t.Fatalf("a payee the line doesn't name: %v", err)
			}
		}
	}
}
