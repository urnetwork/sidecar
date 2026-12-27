//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// What a browser saves of the person's own provider keys takes their presence key (owner decision 1449): a key, and
// whatever lets agents do more with one. What only takes away asks nobody, and the key is in nothing that is shown.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Has the device's store ask saver's person, as a browser's store does.
func (self *testProviderKeyDevice) asks(core *Sidecar) {
	self.keys.gate = core.openHarnessSave
}

func TestProviderKeyInABrowserTakesPresenceWhereAgentsGetMore(t *testing.T) {
	_, _, desktop, _ := newTestProviderKeyWorld(t, nil)
	browser, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	desktop.asks(browser.core)
	ctx := t.Context()
	provider := "provider: " + ProviderKeyDefinitionOf(ProviderKeyAnthropic).Name

	// what each change says to the person; nil for one that nobody is asked about
	expect := func(name string, want []string) {
		t.Helper()
		asked := saver.facts
		saver.facts, saver.asked = nil, nil
		if want == nil {
			if len(asked) != 0 {
				t.Errorf("%s: the person was asked %q", name, testFactTexts(asked[0]))
			}
			return
		}
		if len(asked) != 1 || !slices.Equal(testFactTexts(asked[0]), want) {
			t.Errorf("%s: %d questions, the last says %q, not %q", name, len(asked), testFactTexts(slices.Concat(asked...)), want)
		}
	}
	change := func(name string, want []string, change func(choices *ProviderKeyChoices)) {
		t.Helper()
		if _, err := desktop.keys.SetChoices(ctx, "anthropickey", true, func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
			change(choices)
			return nil
		}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		expect(name, want)
	}

	desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	for _, message := range saver.seen {
		if strings.Contains(string(message), testProviderKeyCanary) {
			t.Error("the key is in what is signed")
		}
	}
	expect("a new key", []string{"act: key_connected", provider, "model: none", "budget: 20000000000", "budget_period: per_month"})
	large, small := testProviderKeyModel("large", testProviderKeyPrice(5)), testProviderKeyModel("small", nil)
	change("models", []string{"act: key_changed", provider, "model: large | small", "budget: 20000000000", "budget_period: per_month"}, func(choices *ProviderKeyChoices) {
		choices.Models = []*ProviderKeyModel{large, small}
	})
	change("the same again", nil, func(choices *ProviderKeyChoices) {})
	change("a model fewer and a lower limit", nil, func(choices *ProviderKeyChoices) {
		choices.Models, choices.LimitNanoUsd = choices.Models[:1], 5_000_000_000
	})
	change("a higher limit", []string{"act: key_changed", provider, "model: large", "budget: 5000000001", "budget_period: per_month"}, func(choices *ProviderKeyChoices) {
		choices.LimitNanoUsd += 1
	})
	change("another price", []string{"act: key_changed", provider, "model: large", "model_price: large | 1 | 1", "budget: 5000000001", "budget_period: per_month"}, func(choices *ProviderKeyChoices) {
		choices.Models[0].Price = testProviderKeyPrice(1)
		choices.Models[0].Price.Source = ProviderKeyPricePerson
	})
	change("no limit", []string{"act: key_changed", provider, "model: large", "model_price: large | 1 | 1", "budget: no_limit"}, func(choices *ProviderKeyChoices) {
		choices.NoLimit, choices.LimitNanoUsd = true, 0
	})
	desktop.save(t, testProviderKeySave(testProviderKeyCanaryNext))
	expect("another key", []string{"act: key_replaced", provider, "model: large", "model_price: large | 1 | 1", "budget: no_limit"})
	if err := desktop.keys.Remove(ctx, "anthropickey", true); err != nil {
		t.Fatal(err)
	}
	expect("the key's removal", nil)
}

func TestProviderKeyInABrowserWithoutAYes(t *testing.T) {
	_, _, desktop, _ := newTestProviderKeyWorld(t, nil)
	browser, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	desktop.asks(browser.core)
	ctx := t.Context()
	key := saver.key

	saver.key = nil
	if _, err := desktop.keys.Save(ctx, testProviderKeySave(testProviderKeyCanary)); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("a key without the person's yes: %v", err)
	}
	if entries, err := desktop.keys.List(ctx); err != nil || len(entries) != 0 {
		t.Fatalf("it left %d keys: %v", len(entries), err)
	}
	saver.key = key
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	raise := func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
		choices.LimitNanoUsd += 1
		return nil
	}
	saver.key = nil
	if _, err := desktop.keys.SetChoices(ctx, entry.Slug, true, raise); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("a higher limit without the person's yes: %v", err)
	}

	// another device of the person is faster while they read the question: what they said yes to isn't what comes out
	saver.key = key
	saver.open = func(context.Context) {
		saver.open, desktop.keys.gate = nil, (*Sidecar)(nil).openHarnessSave
		if _, err := desktop.keys.SetChoices(ctx, entry.Slug, true, raise); err != nil {
			t.Error(err)
		}
	}
	if _, err := desktop.keys.SetChoices(ctx, entry.Slug, true, raise); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("another limit than the confirmed one: %v", err)
	}
	standing, err := desktop.keys.Get(ctx, entry.Slug)
	if err != nil || standing.Choices.LimitNanoUsd != entry.Choices.LimitNanoUsd+1 {
		t.Errorf("the limit after it: %+v %v", standing, err)
	}
}

// The word that a removed device's copy may stay in use, and what such a device wrote, are asked about too.
func TestProviderKeyInABrowserKeptForARemovedDevice(t *testing.T) {
	world, member, desktop, laptop := newTestProviderKeyWorld(t, nil)
	browser, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	ctx := t.Context()
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	testProviderKeyShare(t, entry.RepoId, desktop, laptop)
	if _, err := laptop.keys.SetChoices(ctx, entry.Slug, true, func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
		choices.NoLimit, choices.LimitNanoUsd = true, 0
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	world.withdraw(member, laptop.id)
	desktop.asks(browser.core)
	desktop.keys.deviceNames = func() map[Id]string { return map[Id]string{laptop.id: "old laptop"} }
	standing, err := desktop.keys.Get(ctx, entry.Slug)
	if err != nil || standing.Unconfirmed == nil {
		t.Fatalf("what the laptop wrote: %+v %v", standing, err)
	}
	if _, err := desktop.keys.ConfirmChoices(ctx, entry.Slug, true, standing.Unconfirmed.SavedMs, true); err != nil {
		t.Fatal(err)
	}
	if _, err := desktop.keys.AcceptFormer(ctx, entry.Slug, true, []Id{laptop.id}); err != nil {
		t.Fatal(err)
	}
	if len(saver.facts) != 2 || !slices.Contains(testFactTexts(saver.facts[0]), "budget: no_limit") ||
		!slices.Contains(testFactTexts(saver.facts[1]), "act: key_kept") || !slices.Contains(testFactTexts(saver.facts[1]), "device: old laptop | "+laptop.id.String()) {
		t.Errorf("the person was asked %q", testFactTexts(slices.Concat(saver.facts...)))
	}
}
