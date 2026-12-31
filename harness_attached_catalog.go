//go:build !ios_extension && !sidecar_http

// A model in an attached session is a destination for a task. Its row
// belongs to the listing, never to the inference router's catalog.
package sidecar

import (
	"context"
	"errors"
)

// A task sent to a session on one of this member's devices (§7.12).
const InferCatalogKindAttached InferCatalogKind = "attached"

// The terminal and the picker read the same human description. Device,
// project and model labels are display data from another machine.
func (self *AttachedModelChoice) Display() string {
	return self.Model + " · " + self.Harness + " · " + self.Project + " on " + self.Device
}

// Keep one row per session and model. The default choice has that session's
// greatest effort. A different effort requires its own current offer id.
func attachedModelRows(choices []*AttachedModelChoice, provider string, allowed func(string) error) []*InferModelsEntry {
	rows := []*InferModelsEntry{}
	for _, choice := range choices {
		if choice == nil || choice.model == nil || len(choice.model.Efforts) == 0 || !choice.matchesEffort("") {
			continue
		}
		selector := "harness:" + choice.Binary
		if provider != "" && provider != selector {
			continue
		}
		entry := &InferModelsEntry{Name: choice.Name, Names: []string{choice.Name}, Attached: choice,
			Kind: InferCatalogKindAttached, Label: ComputeLabelNone, Tier: ModelTierNotPrivate, Provider: selector,
			DefaultEffort: InferEffort(choice.Effort), DisclosureId: selector}
		for _, effort := range choice.model.Efforts {
			entry.Efforts = append(entry.Efforts, InferEffort(effort))
		}
		if err := allowed(choice.Binary); err != nil {
			entry.Unavailable = "model_refused"
			if refusal, ok := errors.AsType[*ComputeModelRefusedError](err); ok {
				entry.RefusedBy = refusal.Rule
			}
		} else if choice.Closed {
			entry.Unavailable = "session closed"
		} else if choice.Disclosure == nil {
			entry.Unavailable = "disclosure_required"
		}
		if choice.Disclosure != nil {
			entry.onPage = choice.Disclosure.OnPage
			entry.DisclosureLine = choice.Disclosure.summary
		}
		rows = append(rows, entry)
	}
	return rows
}

// Failure to verify the vault suppresses its offers only. A caller asking
// for local or TEE models cannot be given an attached session.
func (self *Sidecar) appendAttachedModels(ctx context.Context, filter *InferModelsFilter, listing *InferModelsListing) {
	provider := ""
	if filter != nil {
		if filter.Harness {
			*listing = InferModelsListing{Entries: []*InferModelsEntry{}}
		}
		if filter.Local || filter.Tee || filter.Provider != "" && !aclAttachedProvider(filter.Provider) {
			return
		}
		provider = filter.Provider
	}
	vault, err := self.attachedVault()
	if err != nil {
		return
	}
	choices, err := self.attachedChoices(ctx, vault)
	if err != nil {
		return
	}
	rows := attachedModelRows(choices, provider, func(binary string) error {
		return self.checkAttachedModel(ctx, binary)
	})
	listing.Entries = append(listing.Entries, rows...)
}
