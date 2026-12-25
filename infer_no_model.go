//go:build !ios_extension && !sidecar_http

// What a person sees who has no model to run anything with (owner decisions 1213 and 1248): URnetwork may sell none, as
// before its first private model opens, and this device may have none of its own. That is a state with its ways out,
// never an error: InferModelsListing.NoModel, which every backend answers alike, `ur models` prints and an app shows
// before the person writes a first message.
package sidecar

import (
	"context"
	"slices"
)

// Why URnetwork offers this person no model (InferNoModel.Why).
const (
	// It has none for sale, or none right now.
	InferNoModelNoneYet = "none_yet"
	// It has, and the network's rules or the person's own settings leave none (InferNoModel.Rules).
	InferNoModelRules = "rules"
	// This device couldn't read what it has. The next look asks again.
	InferNoModelUnread = "unread"
)

// Whose rules leave no model (InferNoModel.Rules).
const (
	InferNoModelRulesNetwork = "network"
	InferNoModelRulesPerson  = "person"
)

// What gives a person a model on this device (InferNoModelWay.Way), in the order they are offered.
const (
	// Download the model that fits this device.
	InferNoModelWayDownload = "download"
	// Connect a plan or a provider's key of their own.
	InferNoModelWayPlans = "plans"
	// Run the work on another of their computers.
	InferNoModelWayComputer = "computer"
)

// The state of a person who has no model. Nil in a listing that has one, and in one that was asked for a part alone.
type InferNoModel struct {
	Why string `json:"why"`
	// Whose rules, where Why is rules.
	Rules string `json:"rules,omitempty"`
	// What gives them a model, in order: only what this device can offer right now, so it may be empty.
	Ways []*InferNoModelWay `json:"ways"`
}

// One way to a model.
type InferNoModelWay struct {
	Way string `json:"way"`
	// The model to download, its size in bytes and whether a part of it is here already.
	Model     string `json:"model,omitempty"`
	ByteCount int64  `json:"byte_count,omitempty"`
	Started   bool   `json:"started,omitempty"`
}

// Whether entry can be used as it is: a local model once its file is here whole, any other while nothing speaks against
// it. One that only waits for a connection counts, since the person has a model and hears that at it.
func (self *InferModelsEntry) usable() bool {
	if self.NeedsConnection {
		return true
	}
	if self.Unavailable != "" {
		return false
	}
	return self.Kind != InferCatalogKindLocal || self.Local != nil && self.Local.State == InferPullFileWhole
}

// A refusal by the network's own switch of a tier, among the reasons a list keeps (limit): the person's is
// ComputeModelRuleTier.
const inferRefusedNetworkTier = "network_tier"

// Why catalog offers nothing of URnetwork's, and for rules whose they are: refused holds the reasons its models were
// refused with (inferSourceChecker.limit).
func inferNoModelWhy(catalog *InferCatalog) (string, string) {
	if catalog.remoteUnread {
		return InferNoModelUnread, ""
	}
	has := func(rules ...ComputeModelRule) bool {
		return slices.ContainsFunc(rules, func(rule ComputeModelRule) bool {
			return slices.Contains(catalog.remoteRefused, string(rule))
		})
	}
	switch {
	case has(ComputeModelRuleTier, ComputeModelRuleAllow):
		// a model the network's rules let through, and the person's own don't
		return InferNoModelRules, InferNoModelRulesPerson
	case has(ComputeModelRuleFloor, ComputeModelRuleProvider, inferRefusedNetworkTier):
		return InferNoModelRules, InferNoModelRulesNetwork
	}
	return InferNoModelNoneYet, ""
}

// Says in listing that the person has no model, where they have none. RemoteUnavailable stays beside it for a reader of
// the details: a surface that shows this state doesn't show that text, which may hold an error's words.
func (self *Sidecar) addInferNoModel(ctx context.Context, catalog *InferCatalog, filter *InferModelsFilter, listing *InferModelsListing, pull *InferPull) {
	listing.NoModel = inferNoModelOf(catalog, filter, listing, pull != nil, func() bool { return self.hasOtherComputer(ctx) })
}

// Whether the person has another computer in this network that may be asked to run work: a listing's reading, which asks
// none of them whether it answers. False where that can't be read.
func (self *Sidecar) hasOtherComputer(ctx context.Context) bool {
	identity := self.currentIdentity()
	state, err := self.verifiedConfigState()
	if identity == nil || err != nil || state.NetworkId() != identity.NetworkId {
		return false
	}
	member, ok := configRowMember(state.SidecarRow(identity.SidecarId))
	if !ok {
		return false
	}
	rows, err := self.remoteHarnessViews(ctx, self.CaptureMemberTeamScope, member)
	return err == nil && 0 < len(rows)
}

// The state for listing, nil where it has a model. Only a whole listing with its files' state tells: one asked for a
// part, or whose files weren't read, says nothing. otherComputer says whether the person has another one here.
func inferNoModelOf(catalog *InferCatalog, filter *InferModelsFilter, listing *InferModelsListing, filesRead bool, otherComputer func() bool) *InferNoModel {
	if !filesRead || filter != nil && (filter.Harness || filter.Local || filter.Tee || filter.Provider != "") ||
		slices.ContainsFunc(listing.Entries, (*InferModelsEntry).usable) {
		return nil
	}
	state := &InferNoModel{Ways: []*InferNoModelWay{}}
	state.Why, state.Rules = inferNoModelWhy(catalog)
	for _, entry := range listing.Entries {
		if listing.Recommended != "" && entry.Name == listing.Recommended && entry.Local != nil && entry.Local.File != "" && entry.Unavailable == "" {
			state.Ways = append(state.Ways, &InferNoModelWay{Way: InferNoModelWayDownload, Model: entry.Name,
				ByteCount: entry.Local.ByteCount, Started: entry.Local.State == InferPullFilePart})
		}
	}
	state.Ways = append(state.Ways, &InferNoModelWay{Way: InferNoModelWayPlans})
	if otherComputer() {
		state.Ways = append(state.Ways, &InferNoModelWay{Way: InferNoModelWayComputer})
	}
	return state
}
