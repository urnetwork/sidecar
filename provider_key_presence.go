//go:build !ios_extension && !sidecar_http

package sidecar

// provider_key_presence.go -- the person's own provider keys among what a browser saves on their presence key alone
// (harness_save.go): agents spend from such a key by themselves, up to its limit and with its models, so whoever runs the
// page could have them do so otherwise.
//
//	asked      for a key that is connected or takes another's place, for a higher limit or none, a model more or another
//	           price of one, and for the word that a removed device's copy may stay in use
//	not asked  for what only takes away: a lower limit, a model fewer, the key's removal
//	said       whose key it is, the address that it goes to, its models and its limit. The key itself is in no line, in no
//	           content and in no error
//
// The question stands before the change takes the store's lock: a run's own writes don't wait for the person. A change
// that no longer comes to what was confirmed, since another device was faster, is refused.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// The words and lines of a provider key's save, beside harness_save_facts.go's.
const (
	HarnessSaveWordKeyConnected = "key_connected"
	HarnessSaveWordKeyReplaced  = "key_replaced"
	HarnessSaveWordKeyChanged   = "key_changed"
	HarnessSaveWordKeyKept      = "key_kept"
	HarnessSaveWordNoLimit      = "no_limit"
	// A model's price as the person typed it, for a million tokens in and out, which the limit is counted by.
	HarnessSaveFactModelPrice = "model_price"
)

// What the person confirms: choices holds for source's key once word happened, and the devices that had it stay.
type providerKeySaving struct {
	word        string
	source      *ProviderKeySource
	choices     *ProviderKeyChoices
	unchecked   bool
	formerNames map[Id]string
	formerIds   []Id
}

// Everything that the save writes but the key, whose own proof is that the person typed it here.
func (self *providerKeySaving) content() ([]byte, error) {
	choices := self.choices.Clone()
	choices.Format, choices.SavedMs = 0, 0
	return json.Marshal(&struct {
		Word      string              `json:"word"`
		Provider  string              `json:"provider"`
		Label     string              `json:"label"`
		Address   string              `json:"address"`
		Workspace string              `json:"workspace"`
		Unchecked bool                `json:"unchecked"`
		Choices   *ProviderKeyChoices `json:"choices"`
		Former    []Id                `json:"former"`
	}{
		Word: self.word, Provider: self.source.Provider, Label: self.source.Label, Address: self.source.Address, Workspace: self.source.Workspace,
		Unchecked: self.unchecked, Choices: choices, Former: self.formerIds,
	})
}

// The lines a person reads on their presence key about this change to their own provider keys.
func (self *providerKeySaving) facts() []*ApprovalLine {
	return harnessSaveFact(func(facts *harnessSaveFacts) {
		facts.part(self.word, map[string]string{
			HarnessSaveWordKeyConnected: "your own key of a provider is connected", HarnessSaveWordKeyReplaced: "your own key of a provider is replaced",
			HarnessSaveWordKeyChanged: "what your own key may be used for changes", HarnessSaveWordKeyKept: "a key that a removed device had stays in use",
		}[self.word])
		if definition := ProviderKeyDefinitionOf(self.source.Provider); definition != nil && self.source.Provider != ProviderKeyCustom {
			facts.name(ApprovalLineProvider, definition.Name)
		} else {
			facts.name(ApprovalLineProvider, self.source.Label)
			facts.name(ApprovalFieldUrl, self.source.Address)
		}
		if len(self.formerIds) != 0 {
			facts.devices(ApprovalLineDevice, self.formerNames, self.formerIds...)
		}
		models := []string{}
		for _, model := range self.choices.Models {
			models = append(models, model.Id)
		}
		facts.names(ApprovalLineModel, models)
		for _, model := range self.choices.Models {
			if price := model.Price; price != nil && price.Source == ProviderKeyPricePerson {
				facts.add(HarnessSaveFactModelPrice, HarnessSaveFactModelPrice, append(approvalFactText(HarnessSaveFactModelPrice, model.Id),
					approvalLineUsd(HarnessSaveFactModelPrice, uint64(max(0, price.InputNanoUsdPerMillion))),
					approvalLineUsd(HarnessSaveFactModelPrice, uint64(max(0, price.OutputNanoUsdPerMillion))))...)
			}
		}
		if self.choices.NoLimit {
			facts.word(ApprovalLineBudget, ApprovalLineBudget, HarnessSaveWordNoLimit, "no limit")
			return
		}
		facts.usd(ApprovalLineBudget, ApprovalLineBudget, uint64(max(0, self.choices.LimitNanoUsd)))
		facts.word(ApprovalLineBudgetPeriod, ApprovalLineBudgetPeriod, ApprovalWordPerMonth, "per month")
	})
}

// Whether agents may do more with a key under self than under from: no limit or a higher one, a model that wasn't there, or
// one at another price or of another size.
func (self *ProviderKeyChoices) raises(from *ProviderKeyChoices) bool {
	if self.NoLimit && !from.NoLimit || !self.NoLimit && !from.NoLimit && from.LimitNanoUsd < self.LimitNanoUsd {
		return true
	}
	return slices.ContainsFunc(self.Models, func(model *ProviderKeyModel) bool {
		return !slices.ContainsFunc(from.Models, func(standing *ProviderKeyModel) bool {
			return standing.Id == model.Id && standing.Window == model.Window && standing.Price.same(model.Price)
		})
	})
}

// Whether both cost the same, whoever said so and when.
func (self *ProviderKeyPrice) same(other *ProviderKeyPrice) bool {
	if self == nil || other == nil {
		return self == other
	}
	a, b := *self, *other
	a.Source, a.ReadOn, a.Above, b.Source, b.ReadOn, b.Above = "", "", nil, "", "", nil
	if self.Above == nil || other.Above == nil {
		return a == b && self.Above == other.Above
	}
	return a == b && *self.Above == *other.Above
}

// Whether a save waits for the person here at all: an app and ur have asked them by now.
func (self *ProviderKeyStore) asksPerson() (*harnessSaveGate, bool, error) {
	gate, err := self.gate(&harnessSaving{save: HarnessSaveProviderKey})
	if err != nil {
		return nil, false, err
	}
	return gate, !gate.confirmed, nil
}

// Has the person confirm saving, which is about the key in repoId, none for a new one. Answers what they confirmed.
func (self *ProviderKeyStore) confirmSave(ctx context.Context, gate *harnessSaveGate, repoId Id, saving *providerKeySaving) ([]byte, error) {
	content, err := saving.content()
	if err != nil {
		return nil, err
	}
	gate.saving.content, gate.saving.facts = content, saving.facts()
	return content, gate.confirm(ctx, repoId)
}

// Asks for a key that was typed, before it is written. choices are nil where those that stand, or a new key's first ones,
// stay.
func (self *ProviderKeyStore) confirmKey(ctx context.Context, source *ProviderKeySource, choices *ProviderKeyChoices, check ProviderKeyCheckState) error {
	gate, asks, err := self.asksPerson()
	if err != nil || !asks {
		return err
	}
	word, repoId := HarnessSaveWordKeyReplaced, Id{}
	entry, err := self.Get(ctx, source.Slug())
	switch {
	case errors.Is(err, ErrProviderKeyNotFound):
		word = HarnessSaveWordKeyConnected
		if choices == nil {
			choices = &ProviderKeyChoices{LimitNanoUsd: self.settings.LimitDefaultNanoUsd, Models: self.defaults(source)}
		}
	case err != nil:
		return err
	default:
		repoId = entry.RepoId
		if choices == nil {
			choices = entry.Choices.Clone()
			if entry.Source == nil || entry.Source.Address != source.Address {
				choices.Models = []*ProviderKeyModel{}
			}
		}
	}
	_, err = self.confirmSave(ctx, gate, repoId, &providerKeySaving{word: word, source: source, choices: choices, unchecked: check == ProviderKeyCheckUnchecked})
	return err
}

// Asks for a change of slug's choices, before it takes the store's lock, and answers what holds a later look at the same
// change to what the person confirmed.
func (self *ProviderKeyStore) confirmChoices(ctx context.Context, slug string, change func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error) (func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error, error) {
	gate, asks, err := self.asksPerson()
	if err != nil {
		return nil, err
	}
	if !asks {
		return func(*ProviderKeyEntry, *ProviderKeyChoices) error { return nil }, nil
	}
	entry, err := self.Get(ctx, slug)
	if err != nil {
		return nil, err
	}
	savingOf := func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) *providerKeySaving {
		saving := &providerKeySaving{word: HarnessSaveWordKeyChanged, source: entry.Source, choices: choices}
		if saving.source == nil {
			saving.source = &ProviderKeySource{Provider: entry.record.Provider}
		}
		standing := entry.Choices.accepted(entry.Generation)
		for _, sidecarId := range choices.accepted(entry.Generation) {
			if !slices.Contains(standing, sidecarId) {
				saving.word, saving.formerIds = HarnessSaveWordKeyKept, append(saving.formerIds, sidecarId)
			}
		}
		if len(saving.formerIds) != 0 && self.deviceNames != nil {
			saving.formerNames = self.deviceNames()
		}
		return saving
	}
	draft := entry.Choices.Clone()
	if err := change(entry, draft); err != nil {
		return nil, err
	}
	if draft, err = self.chosen(draft); err != nil {
		return nil, err
	}
	saving, confirmed := savingOf(entry, draft), []byte(nil)
	if len(saving.formerIds) != 0 || draft.raises(entry.Choices) {
		if confirmed, err = self.confirmSave(ctx, gate, entry.RepoId, saving); err != nil {
			return nil, err
		}
	}
	return func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
		saving := savingOf(entry, choices)
		if len(saving.formerIds) == 0 && !choices.raises(entry.Choices) {
			return nil
		}
		content, err := saving.content()
		if err != nil {
			return err
		}
		if confirmed == nil || string(content) != string(confirmed) {
			return fmt.Errorf("%w: what stands changed after the person confirmed", ErrSidecarActPresence)
		}
		return nil
	}, nil
}
