//go:build !ios_extension && !sidecar_http

// How a model of a provider's list, or one a person names, becomes one of a key's (DESIGN-THIRD-PASS §56.5; D-OWN-5): its
// name here, fixed from then on, and what is taken for granted where nobody said, marked as assumed.
//
// The name is the provider's id as a model name here may be written: lowercase, the maker before the first slash left
// out, every other sign a hyphen, and no word that says TEE, since no key's model is in one. qwen/qwen3.8-27b is
// qwen3-8-27b. A name that is taken keeps its maker, and after that gets a number. A model that is already picked is
// never renamed for a new one.
//
// Pure functions, safe for concurrent use.

package sidecar

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// listed as one of a key's models, beside those picked already. A listed one is completed from the release's table on now's
// day first. Refused: one that takes no tools, one picked already, and an id that no name can be made of.
func PickProviderKeyModel(provider string, listed *ProviderKeyListed, beside []*ProviderKeyModel, now time.Time, settings *ProviderKeySettings) (*ProviderKeyModel, error) {
	refuse := func(message string) (*ProviderKeyModel, error) {
		return nil, fmt.Errorf("%w: %s", ErrProviderKeyInvalid, message)
	}
	if listed == nil || slices.ContainsFunc(beside, func(model *ProviderKeyModel) bool { return model.Id == listed.Id }) {
		return refuse("no model, or one that is picked already")
	}
	whole := *listed
	whole.complete(provider, now.UTC().Format(time.DateOnly))
	if whole.Fit == ProviderKeyFitNo {
		return refuse("the model takes no tools, or gives no text")
	}
	name := providerKeyModelName(whole.Id, beside)
	if name == "" {
		return refuse("an id that no name can be made of")
	}
	model := &ProviderKeyModel{
		Id: whole.Id, Name: name, Title: whole.Title, Window: whole.Window, MaxOutput: whole.MaxOutput,
		Efforts: slices.Clone(whole.Efforts), Adaptive: whole.Adaptive, Images: whole.Images, Price: whole.Price.clone(),
	}
	if model.Window <= 0 {
		model.Window, model.WindowAssumed = settings.WindowAssumed, true
	}
	model.MaxOutput = min(model.MaxOutput, model.Window)
	return model, model.check(settings)
}

// The models a new key of provider has ticked: the newest of the release's table, in its order; none for OpenRouter and
// an address.
func providerKeyDefaultModels(provider string, now time.Time, settings *ProviderKeySettings) []*ProviderKeyModel {
	rows := []*providerKeyTableRow{}
	for _, row := range providerKeyTable {
		if row.provider == provider && 0 < row.newest && row == providerKeyTableRowOf(provider, row.id, now.UTC().Format(time.DateOnly)) {
			rows = append(rows, row)
		}
	}
	slices.SortStableFunc(rows, func(a *providerKeyTableRow, b *providerKeyTableRow) int { return a.newest - b.newest })
	models := []*ProviderKeyModel{}
	for _, row := range rows {
		if model, err := PickProviderKeyModel(provider, &ProviderKeyListed{Id: row.id, Adaptive: row.adaptive, Fit: ProviderKeyFitUnknown}, models, now, settings); err == nil {
			models = append(models, model)
		}
	}
	return models
}

// id's name beside the picked ones; empty where nothing of it can stand in a name.
func providerKeyModelName(id string, beside []*ProviderKeyModel) string {
	written := func(text string) string {
		text = inferDropTeeMarks(inferNormalizeModelText(strings.ReplaceAll(text, ".", "-")))
		if inferModelPartFault(text) != "" {
			return ""
		}
		return text
	}
	bare := id
	if _, model, found := strings.Cut(id, "/"); found {
		bare = model
	}
	names := []string{written(bare), written(id)}
	for _, name := range names {
		if name != "" && !providerKeyNameTaken(name, beside) {
			return name
		}
	}
	base := names[1]
	if base == "" {
		return ""
	}
	// at most one more try than there are names to be taken, each of them taking two
	for number := 2; number <= 2*len(beside)+2; number += 1 {
		if name := base + "-" + strconv.Itoa(number); !providerKeyNameTaken(name, beside) {
			return name
		}
	}
	return ""
}

// Whether name can't stand beside the picked models' names: the same, or one that reads as the other at an effort, as
// glm and glm-high do.
func providerKeyNameTaken(name string, beside []*ProviderKeyModel) bool {
	atEffort := func(long string, short string) bool {
		rest, found := strings.CutPrefix(long, short+"-")
		return found && InferEffort(rest).Valid()
	}
	return slices.ContainsFunc(beside, func(model *ProviderKeyModel) bool {
		return model.Name == name || atEffort(name, model.Name) || atEffort(model.Name, name)
	})
}
