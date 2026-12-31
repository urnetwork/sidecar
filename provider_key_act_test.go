//go:build !ios_extension && !sidecar_http

// A person's whole acts on their provider keys (provider_key_act.go; DESIGN-THIRD-PASS §56.4, §56.5) over the test world's
// devices and a provider on loopback, and what a view says of a key (provider_key_view.go).

package sidecar

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// A typed Anthropic key with what the person chose.
func testProviderKeyDraft(key string, choice *ProviderKeyChoice) *ProviderKeyDraft {
	return &ProviderKeyDraft{Provider: ProviderKeyAnthropic, Key: []byte(key), Choice: choice}
}

// The key is asked about before it is saved, and what the person ticked is completed from the provider's list.
func TestProviderKeyConnected(t *testing.T) {
	online, desktop := newTestProviderKeyOnline(t, nil)
	online.serve(testProviderKeyAnthropicHost, testProviderKeyAnthropicList)
	draft := testProviderKeyDraft(testProviderKeyCanary, &ProviderKeyChoice{
		LimitNanoUsd: 5_000_000_000, Models: []*ProviderKeyModelChoice{{Id: "claude-haiku-5-5"}, {Id: "claude-opus-5-5"}},
	})
	if _, err := desktop.keys.Connect(t.Context(), draft, false); !errors.Is(err, ErrProviderKeyUnconfirmed) || len(online.requests(testProviderKeyAnthropicHost)) != 0 {
		t.Fatalf("a key nobody confirmed: %v", err)
	}
	if harnessSavesInBrowser && len(desktop.person.asked) != 0 {
		t.Errorf("a browser asks about a key nobody confirmed: %v", desktop.person.asked)
	}
	entry, err := desktop.keys.Connect(t.Context(), draft, true)
	if err != nil {
		t.Fatal(err)
	}
	if harnessSavesInBrowser && !slices.Equal(desktop.person.asked, []HarnessSave{HarnessSaveProviderKey}) {
		t.Errorf("a browser asks the person %v for a connected key, not once", desktop.person.asked)
	}
	models := entry.Choices.Models
	if entry.Check != ProviderKeyCheckPassed || entry.Choices.LimitNanoUsd != 5_000_000_000 || entry.Choices.NoLimit || len(models) != 2 {
		t.Fatalf("what stands: %+v", entry.Choices)
	}
	if models[0].Id != "claude-haiku-5-5" || models[1].Id != "claude-opus-5-5" || models[1].Window != 1_000_000 || models[1].WindowAssumed ||
		models[1].Price == nil || models[1].Price.InputNanoUsdPerMillion != 4_000_000_000 {
		t.Errorf("the models: %+v %+v", models[0], models[1])
	}
	if key, err := desktop.openKey(t, entry.RepoId); err != nil || key != testProviderKeyCanary {
		t.Errorf("the key: %v", err)
	}
	if string(draft.Key) != testProviderKeyCanary {
		t.Error("the caller's own bytes were changed")
	}
}

// A key the provider refuses is never saved, whatever the person asked for; one it could not be asked about only where
// they did, and then it stands as unchecked.
func TestProviderKeyConnectWithoutAnAnswer(t *testing.T) {
	online, desktop := newTestProviderKeyOnline(t, nil)
	online.serve(testProviderKeyAnthropicHost, testProviderKeyAnthropicList)
	none := func(when string) {
		t.Helper()
		if entries, err := desktop.keys.List(t.Context()); err != nil || len(entries) != 0 {
			t.Fatalf("%s left %d keys: %v", when, len(entries), err)
		}
	}
	refused := testProviderKeyDraft(testProviderKeyCanaryNext, nil)
	refused.Unchecked = true
	if _, err := desktop.keys.Connect(t.Context(), refused, true); !errors.Is(err, ErrProviderKeyRefused) {
		t.Errorf("a refused key: %v", err)
	}
	none("a refused key")

	online.stateLock.Lock()
	online.openErr = ErrServiceEgressUnavailable
	online.stateLock.Unlock()
	draft := testProviderKeyDraft(testProviderKeyCanary, nil)
	if _, err := desktop.keys.Connect(t.Context(), draft, true); !errors.Is(err, ErrProviderKeyUnreachable) {
		t.Errorf("a provider out of reach: %v", err)
	}
	none("a provider out of reach")
	draft.Unchecked = true
	entry, err := desktop.keys.Connect(t.Context(), draft, true)
	if err != nil || entry.Check != ProviderKeyCheckUnchecked {
		t.Errorf("saved unchecked: %+v %v", entry, err)
	}
	for fault, unanswered := range map[ProviderKeyFault]bool{
		ProviderKeyFaultServer: true, ProviderKeyFaultBusy: true, ProviderKeyFaultRefused: false, ProviderKeyFaultLimit: false,
		ProviderKeyFaultRegion: false, ProviderKeyFaultWorkspace: false, ProviderKeyFaultRequest: false,
	} {
		if providerKeyUnanswered(&ProviderKeyError{Fault: fault}) != unanswered {
			t.Errorf("%s says something of the key: %v", fault, !unanswered)
		}
	}
}

// What the person leaves out stays as it is: names, windows, prices, the limit. What they add is looked up, and what
// they typed of it wins.
func TestProviderKeyChosen(t *testing.T) {
	online, desktop := newTestProviderKeyOnline(t, nil)
	online.serve(testProviderKeyAnthropicHost, testProviderKeyAnthropicList)
	ctx := t.Context()
	first, err := desktop.keys.Connect(ctx, testProviderKeyDraft(testProviderKeyCanary, &ProviderKeyChoice{Models: []*ProviderKeyModelChoice{{Id: "claude-opus-5-5"}}}), true)
	if err != nil {
		t.Fatal(err)
	}
	standing := first.Choices.Models[0]
	cacheRead := int64(1)
	entry, err := desktop.keys.Choose(ctx, "anthropickey", &ProviderKeyChoice{Models: []*ProviderKeyModelChoice{
		{Id: "claude-next-1", Window: 50_000, Price: &ProviderKeyPriceEntered{InputNanoUsdPerMillion: 7, OutputNanoUsdPerMillion: 9, CacheReadNanoUsdPerMillion: &cacheRead}},
		{Id: "claude-opus-5-5"}, {Id: "claude-opus-5-5"},
	}}, true)
	if err != nil {
		t.Fatal(err)
	}
	models := entry.Choices.Models
	if entry.Choices.LimitNanoUsd != first.Choices.LimitNanoUsd || len(models) != 2 || models[0].Id != "claude-next-1" || models[1].Name != standing.Name ||
		models[1].Window != standing.Window || *models[1].Price != *standing.Price {
		t.Fatalf("what stands: %+v", entry.Choices)
	}
	if price := models[0].Price; models[0].Window != 50_000 || models[0].WindowAssumed || price == nil || price.Source != ProviderKeyPricePerson ||
		price.InputNanoUsdPerMillion != 7 || price.OutputNanoUsdPerMillion != 9 || price.CacheReadNanoUsdPerMillion != 1 || price.CacheWriteNanoUsdPerMillion != 7 {
		t.Errorf("the typed model: %+v %+v", models[0], models[0].Price)
	}

	// a change of the limit alone asks the provider nothing
	asked := len(online.requests(testProviderKeyAnthropicHost))
	entry, err = desktop.keys.Choose(ctx, "anthropickey", &ProviderKeyChoice{NoLimit: true}, true)
	if err != nil || !entry.Choices.NoLimit || entry.Choices.LimitNanoUsd != 0 || len(entry.Choices.Models) != 2 || len(online.requests(testProviderKeyAnthropicHost)) != asked {
		t.Errorf("no limit: %+v %v", entry, err)
	}
	// an empty list is a choice too: the key stays, with no model
	entry, err = desktop.keys.Choose(ctx, "anthropickey", &ProviderKeyChoice{Models: []*ProviderKeyModelChoice{}}, true)
	if err != nil || len(entry.Choices.Models) != 0 {
		t.Errorf("no models: %+v %v", entry, err)
	}

	for name, choice := range map[string]*ProviderKeyChoice{
		"both a limit and none":  {NoLimit: true, LimitNanoUsd: 1},
		"a limit below 0":        {LimitNanoUsd: -1},
		"a window below 0":       {Models: []*ProviderKeyModelChoice{{Id: "claude-opus-5-5", Window: -1}}},
		"a price below 0":        {Models: []*ProviderKeyModelChoice{{Id: "claude-opus-5-5", Price: &ProviderKeyPriceEntered{InputNanoUsdPerMillion: -1}}}},
		"a model that is absent": {Models: []*ProviderKeyModelChoice{nil}},
	} {
		if _, err := desktop.keys.Choose(ctx, "anthropickey", choice, true); !errors.Is(err, ErrProviderKeyInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := desktop.keys.Choose(ctx, "anthropickey", &ProviderKeyChoice{NoLimit: true}, false); !errors.Is(err, ErrProviderKeyUnconfirmed) {
		t.Errorf("a choice nobody confirmed: %v", err)
	}
	if _, err := desktop.keys.Choose(ctx, "openaikey", &ProviderKeyChoice{NoLimit: true}, true); !errors.Is(err, ErrProviderKeyNotFound) {
		t.Errorf("a key there isn't: %v", err)
	}
}

// A new key for a provider keeps the person's limit and models. Another address under the same name keeps the limit
// alone.
func TestProviderKeyReplacedKeepsTheChoices(t *testing.T) {
	online, desktop := newTestProviderKeyOnline(t, nil)
	list := testProviderKeyAnswer(http.StatusOK, `{"object":"list","data":[{"id":"one","object":"model"}]}`)
	online.serve("one.example.com", list)
	online.serve("two.example.com", list)
	ctx := t.Context()
	draft := &ProviderKeyDraft{
		Provider: ProviderKeyCustom, Label: "work", Address: "https://one.example.com/v1", Key: []byte(testProviderKeyCanaryWork),
		Choice: &ProviderKeyChoice{LimitNanoUsd: 3_000_000_000, Models: []*ProviderKeyModelChoice{{Id: "one", Price: &ProviderKeyPriceEntered{InputNanoUsdPerMillion: 1, OutputNanoUsdPerMillion: 2}}}},
	}
	if _, err := desktop.keys.Connect(ctx, draft, true); err != nil {
		t.Fatal(err)
	}
	draft.Choice = &ProviderKeyChoice{}
	entry, err := desktop.keys.Connect(ctx, draft, true)
	if err != nil || entry.Choices.LimitNanoUsd != 3_000_000_000 || len(entry.Choices.Models) != 1 || entry.Choices.Models[0].Price == nil {
		t.Fatalf("the same address again: %+v %v", entry, err)
	}
	draft.Address = "https://two.example.com/v1"
	entry, err = desktop.keys.Connect(ctx, draft, true)
	if err != nil || entry.Choices.LimitNanoUsd != 3_000_000_000 || len(entry.Choices.Models) != 0 {
		t.Errorf("another address: %+v %v", entry, err)
	}
}

// The four things a row says of a key, and that no view holds any of it.
func TestProviderKeyViewStates(t *testing.T) {
	model := testProviderKeyModel("claude-known", nil)
	world, member, desktop, laptop := newTestProviderKeyWorld(t, &testProviderKeyDeviceArgs{defaults: []*ProviderKeyModel{model}})
	ctx := t.Context()
	args := testProviderKeySave(testProviderKeyCanary)
	args.Choices = &ProviderKeyChoices{LimitNanoUsd: 20_000_000_000, Models: []*ProviderKeyModel{model}}
	entry := desktop.save(t, args)
	view := func(device *testProviderKeyDevice) *ProviderKeyView {
		t.Helper()
		entry, err := device.keys.Get(ctx, "anthropickey")
		if err != nil {
			t.Fatal(err)
		}
		view := providerKeyViewOf(entry, device.id)
		raw, err := json.Marshal(view)
		if err != nil || testProviderKeyShows(string(raw), testProviderKeyCanary) {
			t.Errorf("a view shows part of the key: %v", err)
		}
		return view
	}
	own := view(desktop)
	if own.State != ProviderKeyViewActive || own.Company != "Anthropic" || own.Slug != "anthropickey" || own.DisclosureId != "key:anthropic" || own.KeyPageUrl == "" ||
		own.NoLimit || own.LimitNanoUsd != 20_000_000_000 || own.Unconfirmed != nil {
		t.Errorf("the key's own device: %+v", own)
	}
	if raw, _ := json.Marshal(own); !strings.Contains(string(raw), `"spent_nano_usd":null`) || !strings.Contains(string(raw), `"price":null`) {
		t.Errorf("what isn't known has to be null: %s", raw)
	}
	if other := view(laptop); other.State != ProviderKeyViewActive {
		t.Errorf("another device of the person's: %s", other.State)
	}
	tablet := testProviderKeyAnotherDevice(t, world, member)
	if other := view(tablet); other.State != ProviderKeyViewWaiting {
		t.Errorf("a device without its copy: %s", other.State)
	}
	testProviderKeyShare(t, entry.RepoId, desktop, tablet)
	if other := view(tablet); other.State != ProviderKeyViewActive {
		t.Errorf("a device with its copy: %s", other.State)
	}
	if err := desktop.keys.Refused(ctx, entry.RepoId, entry.Generation); err != nil {
		t.Fatal(err)
	}
	if refused := view(laptop); refused.State != ProviderKeyViewRefused || refused.StateMs == 0 {
		t.Errorf("a refused key: %+v", refused)
	}
	if _, err := desktop.keys.SetChoices(ctx, "anthropickey", true, func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
		choices.NoLimit, choices.LimitNanoUsd = true, 0
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	world.withdraw(member, desktop.id)
	again := view(laptop)
	if again.State != ProviderKeyViewTypeAgain || again.NoLimit || again.Unconfirmed == nil || !again.Unconfirmed.NoLimit || again.Unconfirmed.SavedMs == 0 {
		t.Errorf("a key a removed device typed: %+v", again)
	}
}

// The address that a removed device typed is not shown as the key's: a key typed again would go there.
func TestProviderKeyViewForgetsARemovedDevicesAddress(t *testing.T) {
	world, member, desktop, _ := newTestProviderKeyWorld(t, nil)
	desktop.save(t, testProviderKeySaveAddress("work", "https://models.acme-hosting.example.com/v1", testProviderKeyCanaryWork))
	tablet := testProviderKeyAnotherDevice(t, world, member)
	for _, test := range []struct {
		state   string
		address string
	}{{state: ProviderKeyViewWaiting, address: "https://models.acme-hosting.example.com/v1"}, {state: ProviderKeyViewTypeAgain, address: ""}} {
		entry, err := tablet.keys.Get(t.Context(), "workkey")
		if err != nil {
			t.Fatal(err)
		}
		if view := providerKeyViewOf(entry, tablet.id); view.State != test.state || view.Address != test.address || view.Label != "work" || view.Slug != "workkey" {
			t.Errorf("%s: %+v", test.state, view)
		}
		world.withdraw(member, desktop.id)
	}
}

// A price the person leaves out for the cache is the input's, never nothing.
func TestProviderKeyPriceEntered(t *testing.T) {
	zero := int64(0)
	price := (&ProviderKeyPriceEntered{InputNanoUsdPerMillion: 5, OutputNanoUsdPerMillion: 6, CacheWriteNanoUsdPerMillion: &zero}).price("2026-12-23")
	if price.CacheReadNanoUsdPerMillion != 5 || price.CacheWriteNanoUsdPerMillion != 0 || price.ReadOn != "2026-12-23" || price.Source != ProviderKeyPricePerson {
		t.Errorf("the price: %+v", price)
	}
	if _, err := time.Parse(time.DateOnly, price.ReadOn); err != nil {
		t.Error(err)
	}
}

// Amounts as people type them.
func TestProviderKeyUsdTyped(t *testing.T) {
	for text, want := range map[string]int64{"$20": 20_000_000_000, " 0.025 ": 25_000_000, "0": 0, "$1.50": 1_500_000_000} {
		if got, err := ParseProviderKeyUsd(text); err != nil || got != want {
			t.Errorf("%q: %d %v", text, got, err)
		}
	}
	for _, text := range []string{"", "$", "-1", "none", "1/2", "$$1", "2000000", "NaN"} {
		if got, err := ParseProviderKeyUsd(text); !errors.Is(err, ErrProviderKeyInvalid) {
			t.Errorf("%q: %d %v", text, got, err)
		}
	}
}

// Silence of the provider's is told as such, and a refusal as one, each with its words; any other error stays an error.
func TestProviderKeyCheckViews(t *testing.T) {
	source := &ProviderKeySource{Provider: ProviderKeyAnthropic}
	view, err := providerKeyCheckView(nil, &ProviderKeyError{Fault: ProviderKeyFaultServer, Provider: ProviderKeyAnthropic, Status: 529, Text: NewProviderWords("overloaded")}, source)
	if err != nil || view.Check != ProviderKeyCheckUnchecked || !strings.Contains(view.Unanswered, "529") || view.Models == nil || view.Fault != ProviderKeyFaultServer || view.ProviderText.Shown() != "overloaded" {
		t.Errorf("a provider that failed: %+v %v", view, err)
	}
	view, err = providerKeyCheckView(nil, &ProviderKeyError{Fault: ProviderKeyFaultRefused, Text: NewProviderWords("invalid key")}, source)
	if err != nil || view.Check != "" || view.Unanswered != "" || view.Refused != "the provider doesn't take your Anthropic key" || view.Fault != ProviderKeyFaultRefused || view.ProviderText.Shown() != "invalid key" || view.Models == nil {
		t.Errorf("a refused key: %+v %v", view, err)
	}
	if view, err := providerKeyCheckView(nil, ErrProviderKeyNotFound, source); view != nil || err != ErrProviderKeyNotFound {
		t.Errorf("an error that is no answer: %+v %v", view, err)
	}
	if view, err := providerKeyCheckView(&ProviderKeyChecked{Check: ProviderKeyCheckPassed}, nil, source); err != nil || view.Unanswered != "" || view.Refused != "" || view.Models == nil {
		t.Errorf("a key that passed: %+v %v", view, err)
	}
}

// An address that turns private while it is checked is not "out of reach": it isn't saved unchecked either.
func TestProviderKeyConnectToAPrivateAddress(t *testing.T) {
	online, desktop := newTestProviderKeyOnline(t, nil)
	online.serve("inside.example.com", testProviderKeyAnswer(http.StatusOK, `{"data":[]}`))
	online.answer("inside.example.com", []netip.Addr{netip.MustParseAddr("192.168.1.10")})
	draft := &ProviderKeyDraft{Provider: ProviderKeyCustom, Label: "work", Address: "https://inside.example.com/v1", Key: []byte(testProviderKeyCanaryWork), Unchecked: true}
	if _, err := desktop.keys.Connect(t.Context(), draft, true); err == nil {
		t.Error("an address inside the network was saved unchecked")
	}
	if entries, err := desktop.keys.List(t.Context()); err != nil || len(entries) != 0 || len(online.dialed()) != 0 {
		t.Errorf("%d keys, dialed %q: %v", len(entries), online.dialed(), err)
	}
}
