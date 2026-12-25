//go:build !ios_extension && !sidecar_http

// The models of a person's own provider keys as catalog rows (DESIGN-THIRD-PASS §56.5, §56.6; R-OWN-4, D-OWN-5), beside
// the broker's and a plan's:
//
//	named     by the key's slug, which ends in key, and the name its model was given when the person picked it. No other
//	          kind of entry may have such a slug (InferCatalogEntry.fault), so a name always says who pays
//	bound     to the key it is read from, its generation and the provider's own id for the model. Nothing decoded from a
//	          list or a wire holds that binding, so no such row can reach a key
//	priced    as the person's choices say. No price is "price unknown", a nil, and never a zero
//	unsigned  no policy vouches for one: no bench result, tag, strength or family is lent to it, so nothing recommends
//	          it, makes it a default or puts it beside another provider as an alternate
//
// Pure functions of their arguments, safe for concurrent use.

package sidecar

import (
	"slices"
)

// What a key's row says beyond any model's: JSON on every surface.
type InferKeyModel struct {
	// The provider's id, custom for an address.
	Provider string `json:"provider"`
	// The key in words: your Anthropic key, or your "work" key.
	Name string `json:"name"`
	// Who reads what is sent: the company, or the address's host.
	Reader string `json:"reader"`
	// The name the provider shows for the model; empty for none. Untrusted text.
	Title string `json:"title,omitempty"`
	// Null is "price unknown".
	Price *ProviderKeyPrice `json:"price"`
	// Nobody said how long its context is, so the entry's window is assumed.
	WindowAssumed bool `json:"window_assumed,omitempty"`
}

// What a listing for an agent says of the person's keys: that their models exist, and which can't be used now. Neither
// whose key it is, nor its price, its limit or what stopped it (DESIGN-THIRD-PASS §56.12).
func (self *InferModelsListing) hideKeys() {
	hidden := func(entry *InferModelsEntry) *InferModelsEntry {
		if entry == nil || entry.Kind != InferCatalogKindKey {
			return entry
		}
		clone := *entry
		clone.Key = nil
		if clone.Unavailable != "" {
			clone.Unavailable = providerKeyUnavailableToAgent
		}
		return &clone
	}
	for i, entry := range self.Entries {
		self.Entries[i] = hidden(entry)
	}
	if self.Picker == nil {
		return
	}
	for i, row := range self.Picker.Rows {
		if row == nil || row.Worker == nil || row.Worker.Kind != InferCatalogKindKey && (row.Mentor == nil || row.Mentor.Kind != InferCatalogKindKey) {
			continue
		}
		clone := *row
		clone.Worker, clone.Mentor = hidden(row.Worker), hidden(row.Mentor)
		clone.Price, clone.Privacy = "On the person's own key", ""
		if clone.Disabled != "" {
			clone.Disabled = providerKeyUnavailableToAgent
		}
		self.Picker.Rows[i] = &clone
	}
}

// Why a key's model is greyed, as an agent hears it.
const providerKeyUnavailableToAgent = "This model can't be used now."

// A copy.
func (self *InferKeyModel) clone() *InferKeyModel {
	if self == nil {
		return nil
	}
	clone := *self
	clone.Price = self.Price.clone()
	return &clone
}

// The private binding of a row to the key behind it.
type providerKeySelection struct {
	repoId     Id
	generation uint64
	// the provider's own id, which its calls send
	modelId string
	// whether the model thinks as much as it decides to where a request asks (ProviderKeyModel.Adaptive)
	adaptive bool
}

// The key of source in words, and who reads what is sent to it.
func providerKeyWords(source *ProviderKeySource) (name string, reader string) {
	definition := ProviderKeyDefinitionOf(source.Provider)
	if definition == nil || definition.Id == ProviderKeyCustom {
		address, err := readProviderKeyAddress(source.Address)
		if err != nil {
			return `your "` + source.Label + `" key`, "whoever runs it"
		}
		return `your "` + source.Label + `" key`, address.Host
	}
	return "your " + definition.Name + " key", definition.Name
}

// The entries of the models picked for entry's key. A model that makes no whole entry is left out, and an entry whose
// source doesn't count has none, since nothing says where its calls would go.
func (self *ProviderKeyEntry) catalogEntries(settings *ProviderKeySettings, infer *InferSettings) []*InferCatalogEntry {
	entries := []*InferCatalogEntry{}
	if self.Source == nil || self.TypeAgain {
		return entries
	}
	name, reader := providerKeyWords(self.Source)
	for _, model := range self.Choices.Models {
		efforts := slices.Clone(model.Efforts)
		if len(efforts) == 0 {
			efforts = []InferEffort{InferEffortOff}
		}
		output := model.MaxOutput
		if output == 0 {
			output = min(model.Window, int64(settings.MaxOutputAssumed))
		}
		modalities := []InferModality{InferModalityText}
		if model.Images {
			modalities = append(modalities, InferModalityImage)
		}
		entry := &InferCatalogEntry{
			Kind: InferCatalogKindKey, Provider: self.Slug, Model: model.Name, Label: ComputeLabelNone,
			Efforts: efforts, DefaultEffort: providerKeyDefaultEffort(efforts), ContextWindow: model.Window, MaxOutput: output,
			Tools: true, Modalities: modalities, HarnessStrength: HarnessStrengthStrong,
			Key: &InferKeyModel{Provider: self.Source.Provider, Name: name, Reader: reader, Title: model.Title,
				Price: model.Price.clone(), WindowAssumed: model.WindowAssumed},
			key: &providerKeySelection{repoId: self.RepoId, generation: self.Generation, modelId: model.Id, adaptive: model.Adaptive},
		}
		if entry.fault(infer) == "" {
			entries = append(entries, entry)
		}
	}
	return entries
}

// The effort a model of a key runs at where nobody named one: high where it has it, as a harness's work asks for, else
// medium, else the lowest it has.
func providerKeyDefaultEffort(efforts []InferEffort) InferEffort {
	for _, effort := range []InferEffort{InferEffortHigh, InferEffortMedium} {
		if slices.Contains(efforts, effort) {
			return effort
		}
	}
	return efforts[0]
}

// base with the rows of the person's keys, or of slug's alone where slug is not empty. Of two keys for one slug the
// store's first is the one that is used. A row that doesn't join is left out.
func providerKeyJoin(base *InferCatalog, keys []*ProviderKeyEntry, slug string, settings *ProviderKeySettings) *InferCatalog {
	joined := map[string]bool{}
	for _, entry := range keys {
		if joined[entry.Slug] || slug != "" && entry.Slug != slug {
			continue
		}
		joined[entry.Slug] = true
		rows := entry.catalogEntries(settings, base.settings)
		if len(rows) == 0 {
			continue
		}
		if catalog := base.withKeyRows(rows); catalog != nil {
			base = catalog
			continue
		}
		// one row that doesn't join takes no other with it
		for _, row := range rows {
			if catalog := base.withKeyRows([]*InferCatalogEntry{row}); catalog != nil {
				base = catalog
			}
		}
	}
	return base
}

// The catalog with rows beside its own entries, nil where one of them has a name that is taken.
func (self *InferCatalog) withKeyRows(rows []*InferCatalogEntry) *InferCatalog {
	catalog, err := newInferCatalog(slices.Concat(self.entries, rows), self.device, self.localUnavailable, self.settings)
	if err != nil {
		return nil
	}
	catalog.remoteUnavailable, catalog.remoteUnread, catalog.remoteRefused = self.remoteUnavailable, self.remoteUnread, self.remoteRefused
	return catalog
}
