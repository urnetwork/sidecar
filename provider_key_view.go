//go:build !ios_extension && !sidecar_http

// The person's own provider keys as a screen and `ur provider-key` show them (DESIGN-THIRD-PASS §56.4 to §56.6, §56.11):
// one JSON, the same in process and from the daemon. Nothing here can hold a key: a view is built field by field from the
// record's clear files, and the sealed record gives only its state.
//
// What a month cost is about, and is null where this device can't read its own count, which no screen may show as zero.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"sync"
)

// What a key's row says of the key: identifiers.
const (
	ProviderKeyViewActive  = "active"
	ProviderKeyViewRefused = "refused"
	// A device the person removed typed it, so it has to be typed again.
	ProviderKeyViewTypeAgain = "type_again"
	// This device has no copy yet and waits for another of the person's.
	ProviderKeyViewWaiting = "waiting"
)

// One key.
type ProviderKeyView struct {
	Slug     string `json:"slug"`
	Provider string `json:"provider"`
	// The company; empty for an address, whose label and address stand for it.
	Company string `json:"company,omitempty"`
	Label   string `json:"label,omitempty"`
	Address string `json:"address,omitempty"`
	// One of the four above, and when it began.
	State   string                `json:"state"`
	StateMs int64                 `json:"state_ms"`
	Check   ProviderKeyCheckState `json:"check"`
	CheckMs int64                 `json:"check_ms,omitempty"`
	SavedMs int64                 `json:"saved_ms,omitempty"`
	// What counts now.
	ProviderKeyLimitView
	Models []*ProviderKeyModelView `json:"models"`
	// What a device the person has removed wrote, until they answer; absent where nothing waits.
	Unconfirmed *ProviderKeyUnconfirmedView `json:"unconfirmed,omitempty"`
	// The devices the person removed that had this key, until they replace it or say it is fine.
	FormerSidecarIds []Id `json:"former_sidecar_ids"`
	// This calendar month (UTC) as 2026-12, what it cost about on all the person's devices as far as this one heard, null
	// where that isn't known, and when it ends.
	Month        string `json:"month"`
	SpentNanoUsd *int64 `json:"spent_nano_usd"`
	// How much of it is calls on this device that ended while their cost couldn't be written, each at the most it could
	// cost; 0 for none. It is written, at the real cost, with the next call's.
	UnsettledNanoUsd int64 `json:"unsettled_nano_usd"`
	EndsMs           int64 `json:"ends_ms"`
	// The other programs that have a switch for this key: those on this device, and those another computer turned on.
	Apps []*ProviderKeyAppView `json:"apps"`
	// The text the person says yes to, its version now, and whether they did.
	DisclosureId           string `json:"disclosure_id"`
	DisclosureVersion      uint32 `json:"disclosure_version,omitempty"`
	DisclosureAcknowledged bool   `json:"disclosure_acknowledged"`
	// Where the person makes and deletes keys; empty for an address.
	KeyPageUrl string `json:"key_page_url,omitempty"`
}

// A month's limit: an amount, or none by the person's choice.
type ProviderKeyLimitView struct {
	NoLimit      bool  `json:"no_limit"`
	LimitNanoUsd int64 `json:"limit_nano_usd"`
}

// What waits for the person's answer.
type ProviderKeyUnconfirmedView struct {
	ProviderKeyLimitView
	Models  []*ProviderKeyModelView `json:"models"`
	SavedMs int64                   `json:"saved_ms"`
}

// One model of a key. Its price is null where nobody said one.
type ProviderKeyModelView struct {
	Id string `json:"id"`
	// What an agent is given, without the effort: anthropickey-claude-opus-5-5.
	Name          string            `json:"name"`
	Title         string            `json:"title,omitempty"`
	Window        int64             `json:"window"`
	WindowAssumed bool              `json:"window_assumed,omitempty"`
	Efforts       []InferEffort     `json:"efforts"`
	Price         *ProviderKeyPrice `json:"price"`
}

// The models of a key as its views show them.
func providerKeyModelViews(slug string, models []*ProviderKeyModel) []*ProviderKeyModelView {
	views := []*ProviderKeyModelView{}
	for _, model := range models {
		views = append(views, &ProviderKeyModelView{
			Id: model.Id, Name: slug + "-" + model.Name, Title: model.Title, Window: model.Window, WindowAssumed: model.WindowAssumed,
			Efforts: append([]InferEffort{}, model.Efforts...), Price: model.Price.clone(),
		})
	}
	return views
}

// The key in words, as its gateway text names it: your Anthropic key, or your "work" key.
func (self *ProviderKeyView) KeyName() string {
	name, _ := providerKeyWords(&ProviderKeySource{Provider: self.Provider, Label: self.Label, Address: self.Address})
	return name
}

// entry as sidecarId sees it, without what it cost, its programs and its disclosure.
func providerKeyViewOf(entry *ProviderKeyEntry, sidecarId Id) *ProviderKeyView {
	view := &ProviderKeyView{
		Slug: entry.Slug, State: ProviderKeyViewActive, StateMs: entry.StateMs, Check: entry.Check, CheckMs: entry.CheckMs,
		ProviderKeyLimitView: ProviderKeyLimitView{NoLimit: entry.Choices.NoLimit, LimitNanoUsd: entry.Choices.LimitNanoUsd},
		Models:               providerKeyModelViews(entry.Slug, entry.Choices.Models),
		FormerSidecarIds:     append([]Id{}, entry.FormerSidecarIds...),
	}
	record := entry.record
	if record != nil {
		view.Provider = record.Provider
	}
	if source := entry.Source; source != nil {
		view.Provider, view.Label, view.Address, view.SavedMs = source.Provider, source.Label, source.Address, source.SavedMs
	}
	if definition := ProviderKeyDefinitionOf(view.Provider); definition != nil {
		view.Company, view.KeyPageUrl, view.DisclosureId = definition.Name, definition.KeyPageUrl, definition.DisclosureId()
	}
	if waits := entry.Unconfirmed; waits != nil {
		view.Unconfirmed = &ProviderKeyUnconfirmedView{
			ProviderKeyLimitView: ProviderKeyLimitView{NoLimit: waits.NoLimit, LimitNanoUsd: waits.LimitNanoUsd},
			Models:               providerKeyModelViews(entry.Slug, waits.Models), SavedMs: waits.SavedMs,
		}
	}
	switch usable := entry.Usable(); {
	case errors.Is(usable, ErrProviderKeyTypeAgain):
		// an address that a removed device typed never counts, so nobody is offered to type a key for it
		view.State, view.Address = ProviderKeyViewTypeAgain, ""
	case usable != nil:
		view.State = ProviderKeyViewRefused
	case record == nil || record.Key == nil || record.Key.Entry(sidecarId) == nil:
		view.State = ProviderKeyViewWaiting
	}
	return view
}

// The person's keys, in the store's order.
func (self *Sidecar) ProviderKeyViews(ctx context.Context) ([]*ProviderKeyView, error) {
	store, err := self.ProviderKeyStore()
	if err != nil {
		return nil, err
	}
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	entries, err := store.List(ctx)
	if err != nil {
		return nil, err
	}
	check, _ := self.ComputeDisclosureCheck()
	spending, err := self.providerKeySpending()
	if err != nil {
		self.log.Warningf("[provider-key]what this device's keys cost can't be read: %s", err)
	}
	views := []*ProviderKeyView{}
	for _, entry := range entries {
		view := providerKeyViewOf(entry, identity.SidecarId)
		view.Month, view.EndsMs = providerKeyMonth(store.clock.Now())
		if spending != nil {
			if month, spent, unsettled, err := spending.month(ctx, entry.RepoId); err == nil && month == view.Month {
				view.SpentNanoUsd, view.UnsettledNanoUsd = &spent, unsettled
			}
		}
		view.Apps = self.providerKeyApps(store, spending, entry, identity.SidecarId)
		if check != nil && view.DisclosureId != "" {
			if verdict, err := check.Check(ctx, view.DisclosureId); err == nil {
				view.DisclosureVersion = verdict.Version
				view.DisclosureAcknowledged = verdict.Covered && verdict.Scope == ComputeDisclosureScopePerson
			}
		}
		views = append(views, view)
	}
	return views, nil
}

// The component that counts what the keys cost.
const providerKeySpendingComponentName = "provider_key_spending"

// Its directory in a network's store and the class of its files, whose names take no underscore.
const providerKeySpendingStoreName = "provider-key-spending"

// What the keys cost, one count for each network this Sidecar is enrolled in, made at its first use.
type sidecarProviderKeySpending struct {
	sidecar *Sidecar

	stateLock  sync.Mutex
	closed     bool
	byNetworks map[Id]*providerKeySpending
}

// Every device keeps the count of its own keys.
func init() {
	registerComputeComponent(providerKeySpendingComponentName, func(sidecar *Sidecar) (*sidecarProviderKeySpending, error) {
		return &sidecarProviderKeySpending{sidecar: sidecar, byNetworks: map[Id]*providerKeySpending{}}, nil
	}, (*sidecarProviderKeySpending).close)
}

// The count of networkId.
func (self *sidecarProviderKeySpending) of(networkId Id) (*providerKeySpending, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if spending := self.byNetworks[networkId]; spending != nil {
		return spending, nil
	}
	if self.closed {
		return nil, ErrComputeComponentUnavailable
	}
	keys, err := self.sidecar.ProviderKeyStore()
	if err != nil {
		return nil, err
	}
	store, err := self.sidecar.instance.Store(&networkId).Directory(providerKeySpendingStoreName, providerKeySpendingStoreName)
	if err != nil {
		return nil, err
	}
	meter, err := newProviderKeyMeter(&providerKeyMeterArgs{Store: store, Settings: keys.settings, Clock: self.sidecar.clock})
	if err != nil {
		return nil, err
	}
	spending := newProviderKeySpending(context.Background(), keys, meter, func(ctx context.Context, repoId Id) ([]string, error) {
		return self.sidecar.providerKeyHarnessesOn(ctx, keys, repoId)
	})
	self.byNetworks[networkId] = spending
	return spending, nil
}

// Stops every count, and waits for what runs outside the lock.
func (self *sidecarProviderKeySpending) close() {
	counts := []*providerKeySpending{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		for _, spending := range self.byNetworks {
			counts = append(counts, spending)
		}
		clear(self.byNetworks)
	}()
	for _, spending := range counts {
		spending.close()
	}
}

// What the keys cost in this Sidecar's network.
func (self *Sidecar) providerKeySpending() (*providerKeySpending, error) {
	component, err := sidecarComputeComponent[sidecarProviderKeySpending](self, providerKeySpendingComponentName)
	if err != nil {
		return nil, err
	}
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	return component.of(identity.NetworkId)
}
