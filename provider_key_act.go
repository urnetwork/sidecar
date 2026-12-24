//go:build !ios_extension && !sidecar_http

// What a person does with their provider keys, whole acts for the apps' screens and for the daemon that `ur provider-key`
// talks to (DESIGN-THIRD-PASS §56.4, §56.5): check, connect or replace, choose the models and the limit, answer what a
// removed device wrote, check again, remove. Each is confirmed by the person, and none is an agent's.
//
//	connect   checks the key first, whatever was checked before: refused, nothing is saved. Where the provider gives no
//	          word on it the key is saved only if the person asked for that, and stands as unchecked
//	models    are named by the provider's id. One that stands keeps its name; a new one is taken from the list the check
//	          just gave, so that its window and price are the provider's; one that is on no list is taken as typed
//	price     entered by the person, for each million tokens; the cache's, where they gave none, are the input's, which is
//	          never less than what it costs
//
// The typed key is in a draft's Key alone. It is the caller's to clear, and no error or view here holds a byte of it.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// The key a person typed, where it belongs, and what they chose for it.
type ProviderKeyDraft struct {
	// The provider's id; Label and Address for custom alone, Workspace for Anthropic alone.
	Provider  string `json:"provider"`
	Label     string `json:"label,omitempty"`
	Address   string `json:"address,omitempty"`
	Workspace string `json:"workspace,omitempty"`
	Key       []byte `json:"key"`
	// Save the key though the provider gave no word on it (providerKeyUnanswered).
	Unchecked bool `json:"unchecked,omitempty"`
	// Nil for what stands, or what a new key starts with.
	Choice *ProviderKeyChoice `json:"choice,omitempty"`
}

// A reply never carries a draft, since it holds the key.
func (self *ProviderKeyDraft) daemonSecret() {}

// What a person chose for a key. What is left out stays as it is.
type ProviderKeyChoice struct {
	// The month's limit: an amount above 0, or none; neither leaves it.
	NoLimit      bool  `json:"no_limit,omitempty"`
	LimitNanoUsd int64 `json:"limit_nano_usd,omitempty"`
	// All the key's models from now on; nil leaves them.
	Models []*ProviderKeyModelChoice `json:"models"`
}

// One chosen model.
type ProviderKeyModelChoice struct {
	// The provider's own id.
	Id string `json:"id"`
	// What the person entered, 0 and nil for nothing.
	Window int64                    `json:"window,omitempty"`
	Price  *ProviderKeyPriceEntered `json:"price,omitempty"`
}

// A price the person entered, in billionths of a dollar for a million tokens. A cache's price left out is the input's.
type ProviderKeyPriceEntered struct {
	InputNanoUsdPerMillion      int64  `json:"input_nano_usd_per_million"`
	OutputNanoUsdPerMillion     int64  `json:"output_nano_usd_per_million"`
	CacheReadNanoUsdPerMillion  *int64 `json:"cache_read_nano_usd_per_million,omitempty"`
	CacheWriteNanoUsdPerMillion *int64 `json:"cache_write_nano_usd_per_million,omitempty"`
}

// Dollars as a person types them, "$4" or "0.025", as billionths of one.
func ParseProviderKeyUsd(text string) (int64, error) {
	nanoUsd, ok := providerKeyDollars(strings.TrimPrefix(strings.TrimSpace(text), "$"))
	if !ok {
		return 0, fmt.Errorf("%w: %q is no amount in dollars", ErrProviderKeyInvalid, text)
	}
	return nanoUsd, nil
}

// The price as a model keeps it, entered on day.
func (self *ProviderKeyPriceEntered) price(day string) *ProviderKeyPrice {
	or := func(given *int64) int64 {
		if given == nil {
			return self.InputNanoUsdPerMillion
		}
		return *given
	}
	return &ProviderKeyPrice{
		InputNanoUsdPerMillion: self.InputNanoUsdPerMillion, OutputNanoUsdPerMillion: self.OutputNanoUsdPerMillion,
		CacheReadNanoUsdPerMillion: or(self.CacheReadNanoUsdPerMillion), CacheWriteNanoUsdPerMillion: or(self.CacheWriteNanoUsdPerMillion),
		Source: ProviderKeyPricePerson, ReadOn: day,
	}
}

// What a free check says to the person.
type ProviderKeyCheckView struct {
	// Empty for a key its provider refused.
	Check  ProviderKeyCheckState `json:"check"`
	Models []*ProviderKeyListed  `json:"models"`
	ProviderKeyAnswer
}

// How a check ended that didn't pass: not answered, or refused. Empty where it passed.
type ProviderKeyAnswer struct {
	// Why the provider gave no word on the key.
	Unanswered string `json:"unanswered,omitempty"`
	// What its word was: it doesn't take the key, or doesn't let it be used.
	Refused string `json:"refused,omitempty"`
	// Which of the two kinds of answer it was, where there was one, for the apps' own words.
	Fault ProviderKeyFault `json:"fault,omitempty"`
	// What it said, for the person's screen.
	ProviderText ProviderWords `json:"provider_text,omitempty"`
}

// err as the answer of source's provider; false for an error that is none.
func providerKeyAnswerOf(err error, source *ProviderKeySource) (*ProviderKeyAnswer, bool) {
	answer := &ProviderKeyAnswer{}
	answered := (*ProviderKeyError)(nil)
	if errors.As(err, &answered) {
		answer.Fault, answer.ProviderText = answered.Fault, answered.Text
	}
	switch {
	case providerKeyUnanswered(err):
		answer.Unanswered = err.Error()
	case answered != nil && source != nil:
		name, _ := providerKeyWords(source)
		answer.Refused = providerKeyInferError(err, "", name, time.Time{}).Message
	default:
		return nil, false
	}
	return answer, true
}

// What connecting a key ended with: the key as it stands, or why it doesn't. Then nothing was kept, and the person may save
// one its provider gave no word on unchecked (ProviderKeyDraft.Unchecked).
type ProviderKeyConnected struct {
	Key *ProviderKeyView `json:"key"`
	ProviderKeyAnswer
}

// Changes choices to what the person chose for a key of provider, with the list its check gave.
func (self *ProviderKeyChoice) apply(choices *ProviderKeyChoices, provider string, listed []*ProviderKeyListed, now time.Time, settings *ProviderKeySettings) error {
	refuse := func(message string) error { return fmt.Errorf("%w: %s", ErrProviderKeyInvalid, message) }
	switch {
	case self.NoLimit && self.LimitNanoUsd != 0 || self.LimitNanoUsd < 0:
		return refuse("a limit is an amount above 0, or none")
	case self.NoLimit:
		choices.NoLimit, choices.LimitNanoUsd = true, 0
	case 0 < self.LimitNanoUsd:
		choices.NoLimit, choices.LimitNanoUsd = false, self.LimitNanoUsd
	}
	if self.Models == nil {
		return nil
	}
	if settings.ModelMaxCount < len(self.Models) {
		return refuse(fmt.Sprintf("a key has at most %d models", settings.ModelMaxCount))
	}
	// the names that stand are kept first, so a new model never takes one of theirs
	models := []*ProviderKeyModel{}
	for _, chosen := range self.Models {
		if chosen == nil {
			return refuse("a model that is none")
		}
		if standing := slices.IndexFunc(choices.Models, func(model *ProviderKeyModel) bool { return model.Id == chosen.Id }); 0 <= standing {
			models = append(models, choices.Models[standing].Clone())
		}
	}
	for _, chosen := range self.Models {
		index := slices.IndexFunc(models, func(model *ProviderKeyModel) bool { return model.Id == chosen.Id })
		if index < 0 {
			found := &ProviderKeyListed{Id: chosen.Id, Fit: ProviderKeyFitUnknown}
			if at := slices.IndexFunc(listed, func(model *ProviderKeyListed) bool { return model.Id == chosen.Id }); 0 <= at {
				found = listed[at]
			}
			model, err := PickProviderKeyModel(provider, found, models, now, settings)
			if err != nil {
				return err
			}
			models = append(models, model)
			index = len(models) - 1
		}
		model := models[index]
		if chosen.Window < 0 {
			return refuse("a window that is none")
		}
		if 0 < chosen.Window {
			model.Window, model.WindowAssumed = chosen.Window, false
			model.MaxOutput = min(model.MaxOutput, model.Window)
		}
		if chosen.Price != nil {
			model.Price = chosen.Price.price(now.UTC().Format(time.DateOnly))
		}
	}
	// in the order the person gave, each once
	order := func(id string) int {
		return slices.IndexFunc(self.Models, func(chosen *ProviderKeyModelChoice) bool { return chosen.Id == id })
	}
	slices.SortStableFunc(models, func(a *ProviderKeyModel, b *ProviderKeyModel) int { return order(a.Id) - order(b.Id) })
	choices.Models = slices.CompactFunc(models, func(a *ProviderKeyModel, b *ProviderKeyModel) bool { return a.Id == b.Id })
	return nil
}

// The draft as the store takes it.
func (self *ProviderKeyDraft) saveArgs(confirmed bool) *ProviderKeySaveArgs {
	return &ProviderKeySaveArgs{Confirmed: confirmed, Provider: self.Provider, Label: self.Label, Address: self.Address, Workspace: self.Workspace, Key: self.Key}
}

// Whose key the draft holds, for the words that name it.
func (self *ProviderKeyDraft) source() *ProviderKeySource {
	return &ProviderKeySource{Provider: self.Provider, Label: self.Label, Address: self.Address}
}

// Checks draft, keeps it and what the person chose for it, and answers what stands then.
func (self *ProviderKeyStore) Connect(ctx context.Context, draft *ProviderKeyDraft, confirmed bool) (*ProviderKeyEntry, error) {
	if draft == nil || !confirmed {
		return nil, ErrProviderKeyUnconfirmed
	}
	args := draft.saveArgs(true)
	checked, err := self.CheckTyped(ctx, args)
	switch {
	case err == nil:
		args.Check = checked.Check
	case draft.Unchecked && providerKeyUnanswered(err) && ctx.Err() == nil:
		checked, args.Check = &ProviderKeyChecked{}, ProviderKeyCheckUnchecked
	default:
		return nil, err
	}
	if draft.Choice != nil {
		if args.Choices, err = self.drafted(ctx, draft); err != nil {
			return nil, err
		}
		if err := draft.Choice.apply(args.Choices, draft.Provider, checked.Models, self.clock.Now(), self.settings); err != nil {
			return nil, err
		}
	}
	return self.Save(ctx, args)
}

// Whether a check ended without the provider's word on the key: it wasn't reached, it failed, or it was asked too often.
func providerKeyUnanswered(err error) bool {
	answered := (*ProviderKeyError)(nil)
	if errors.As(err, &answered) {
		return answered.Fault == ProviderKeyFaultServer || answered.Fault == ProviderKeyFaultBusy
	}
	return errors.Is(err, ErrProviderKeyUnreachable)
}

// What draft's choice changes: what stands for its slug, or what a new key starts with, and for an address that isn't
// the one that stands no model of it.
func (self *ProviderKeyStore) drafted(ctx context.Context, draft *ProviderKeyDraft) (*ProviderKeyChoices, error) {
	source, key, err := self.draft(ctx, draft.saveArgs(true))
	if err != nil {
		return nil, err
	}
	clear(key)
	entry, err := self.Get(ctx, source.Slug())
	if errors.Is(err, ErrProviderKeyNotFound) {
		choices := &ProviderKeyChoices{LimitNanoUsd: self.settings.LimitDefaultNanoUsd, Models: []*ProviderKeyModel{}}
		for _, model := range self.defaults(source) {
			choices.Models = append(choices.Models, model.Clone())
		}
		return choices, nil
	}
	if err != nil {
		return nil, err
	}
	choices := entry.Choices.Clone()
	if entry.Source == nil || entry.Source.Address != source.Address {
		choices.Models = []*ProviderKeyModel{}
	}
	return choices, nil
}

// Changes the limit and the models of slug's key. A model that doesn't stand yet is looked up in the provider's list
// first; where that can't be read, it is taken as typed.
func (self *ProviderKeyStore) Choose(ctx context.Context, slug string, choice *ProviderKeyChoice, confirmed bool) (*ProviderKeyEntry, error) {
	if choice == nil || !confirmed {
		return nil, ErrProviderKeyUnconfirmed
	}
	entry, err := self.Get(ctx, slug)
	if err != nil {
		return nil, err
	}
	listed := []*ProviderKeyListed{}
	added := slices.ContainsFunc(choice.Models, func(chosen *ProviderKeyModelChoice) bool {
		return chosen != nil && !slices.ContainsFunc(entry.Choices.Models, func(model *ProviderKeyModel) bool { return model.Id == chosen.Id })
	})
	if added && entry.Usable() == nil {
		if checked, err := self.CheckSaved(ctx, entry.RepoId); err == nil {
			listed = checked.Models
		} else if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return self.SetChoices(ctx, slug, true, func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
		if entry.Source == nil {
			return ErrProviderKeyTypeAgain
		}
		return choice.apply(choices, entry.Source.Provider, listed, self.clock.Now(), self.settings)
	})
}

// The view of slug's key after an act that ended with err.
func (self *Sidecar) providerKeyActed(ctx context.Context, entry *ProviderKeyEntry, err error) (*ProviderKeyView, error) {
	if err != nil {
		return nil, err
	}
	views, err := self.ProviderKeyViews(ctx)
	if err != nil {
		return nil, err
	}
	for _, view := range views {
		if view.Slug == entry.Slug {
			return view, nil
		}
	}
	return nil, ErrProviderKeyNotFound
}

// The whole text a person says yes to before a key of provider is sent anywhere, in their locale, and whether they did
// for the version that stands. An address's text stands for every address. The yes goes through AckComputeDisclosureShown,
// with the id, version, locale and revision shown.
func (self *Sidecar) ProviderKeyText(ctx context.Context, provider string, locale string) (*ComputeDisclosureView, error) {
	definition := ProviderKeyDefinitionOf(provider)
	if definition == nil {
		return nil, fmt.Errorf("%w: no such provider", ErrProviderKeyInvalid)
	}
	registry, err := self.ComputeDisclosureRegistry()
	if err != nil {
		return nil, err
	}
	view, err := registry.View(definition.DisclosureId(), locale)
	if err != nil {
		return nil, err
	}
	check, err := self.ComputeDisclosureCheck()
	if err != nil {
		return nil, err
	}
	// an acknowledgment that can't be read is one that isn't there, so the text is shown again
	if verdict, err := check.Check(ctx, view.Id); err == nil {
		view.Scope, view.Acknowledged = verdict.Scope, verdict.Acknowledged
		view.Covered = verdict.Covered && verdict.Scope == ComputeDisclosureScopePerson
	}
	return view, nil
}

// What a check of source's key answers the person: an error only for what neither the provider's answer nor its silence is.
func providerKeyCheckView(checked *ProviderKeyChecked, err error, source *ProviderKeySource) (*ProviderKeyCheckView, error) {
	if err != nil {
		answer, ok := providerKeyAnswerOf(err, source)
		if !ok {
			return nil, err
		}
		view := &ProviderKeyCheckView{Models: []*ProviderKeyListed{}, ProviderKeyAnswer: *answer}
		if answer.Unanswered != "" {
			view.Check = ProviderKeyCheckUnchecked
		}
		return view, nil
	}
	return &ProviderKeyCheckView{Check: checked.Check, Models: append([]*ProviderKeyListed{}, checked.Models...)}, nil
}

// Asks the provider whether it takes the typed key, and which models it has. Nothing is kept.
func (self *Sidecar) CheckProviderKey(ctx context.Context, draft *ProviderKeyDraft, origin SidecarActOrigin) (*ProviderKeyCheckView, error) {
	store, err := self.ProviderKeyStore()
	if err != nil {
		return nil, err
	}
	if draft == nil {
		return nil, ErrProviderKeyUnconfirmed
	}
	checked, err := store.CheckTyped(ctx, draft.saveArgs(origin == SidecarActConfirmed))
	return providerKeyCheckView(checked, err, draft.source())
}

// Connects draft's key, or replaces the one that stands for its slug (ProviderKeyStore.Connect).
func (self *Sidecar) ConnectProviderKey(ctx context.Context, draft *ProviderKeyDraft, origin SidecarActOrigin) (*ProviderKeyConnected, error) {
	store, err := self.ProviderKeyStore()
	if err != nil {
		return nil, err
	}
	if draft == nil {
		return nil, ErrProviderKeyUnconfirmed
	}
	entry, err := store.Connect(ctx, draft, origin == SidecarActConfirmed)
	if err != nil && ctx.Err() == nil {
		if answer, ok := providerKeyAnswerOf(err, draft.source()); ok {
			return &ProviderKeyConnected{ProviderKeyAnswer: *answer}, nil
		}
	}
	view, err := self.providerKeyActed(ctx, entry, err)
	if err != nil {
		return nil, err
	}
	return &ProviderKeyConnected{Key: view}, nil
}

// Changes what the person chose for slug's key (ProviderKeyStore.Choose).
func (self *Sidecar) ChooseProviderKey(ctx context.Context, slug string, choice *ProviderKeyChoice, origin SidecarActOrigin) (*ProviderKeyView, error) {
	store, err := self.ProviderKeyStore()
	if err != nil {
		return nil, err
	}
	entry, err := store.Choose(ctx, slug, choice, origin == SidecarActConfirmed)
	return self.providerKeyActed(ctx, entry, err)
}

// The person's answer to what a device they removed wrote (ProviderKeyStore.ConfirmChoices).
func (self *Sidecar) AnswerProviderKey(ctx context.Context, slug string, savedMs int64, keep bool, origin SidecarActOrigin) (*ProviderKeyView, error) {
	store, err := self.ProviderKeyStore()
	if err != nil {
		return nil, err
	}
	entry, err := store.ConfirmChoices(ctx, slug, origin == SidecarActConfirmed, savedMs, keep)
	return self.providerKeyActed(ctx, entry, err)
}

// The person's word that slug's key needn't be replaced though the devices shown had it (ProviderKeyStore.AcceptFormer).
func (self *Sidecar) KeepProviderKey(ctx context.Context, slug string, sidecarIds []Id, origin SidecarActOrigin) (*ProviderKeyView, error) {
	store, err := self.ProviderKeyStore()
	if err != nil {
		return nil, err
	}
	entry, err := store.AcceptFormer(ctx, slug, origin == SidecarActConfirmed, sidecarIds)
	return self.providerKeyActed(ctx, entry, err)
}

// Asks the provider again whether it takes slug's key, and which models it has. It costs nothing and goes only where the
// person already said yes to, so it needs no confirmation of its own.
func (self *Sidecar) RecheckProviderKey(ctx context.Context, slug string) (*ProviderKeyCheckView, error) {
	store, err := self.ProviderKeyStore()
	if err != nil {
		return nil, err
	}
	entry, err := store.Get(ctx, slug)
	if err != nil {
		return nil, err
	}
	checked, err := store.CheckSaved(ctx, entry.RepoId)
	return providerKeyCheckView(checked, err, entry.Source)
}

// Removes slug's key from every device. It still works at its provider until the person deletes it there.
func (self *Sidecar) RemoveProviderKey(ctx context.Context, slug string, origin SidecarActOrigin) error {
	store, err := self.ProviderKeyStore()
	if err != nil {
		return err
	}
	return store.Remove(ctx, slug, origin == SidecarActConfirmed)
}
