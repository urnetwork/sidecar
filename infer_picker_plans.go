//go:build !ios_extension && !sidecar_http

// A person's plans in the model picker (DESIGN-COMPUTE §30.7, §40.13): which of a plan's models carry the release's tags,
// and, before a sign-in, what one would bring and why the person may not have it. Nothing here routes a call: the router's
// catalog holds a plan's model only once the company lists it to the person's own login.
package sidecar

import (
	"context"
	"errors"
	"slices"
)

// The table's price line of a plan's model named id, nil where the release prices no such model of that plan.
func (self *PickerTable) planModel(planId string, id string) *PickerModel {
	if self == nil {
		return nil
	}
	model, ok := self.prices[id]
	if !ok || model.Route != string(InferCatalogKindPlan) || model.Provider != planId {
		return nil
	}
	return &model
}

// Marks each plan's model this release prices by the name the company gives it. The company's list is the person's own
// and unsigned, so its other names stay unvouched for and take no tag.
func (self *PickerTable) vouchPlans(listing *InferModelsListing) {
	for _, entry := range listing.Entries {
		if entry.Kind == InferCatalogKindPlan &&
			slices.ContainsFunc(entry.Names, func(name string) bool { return self.planModel(entry.Provider, name) != nil }) {
			entry.Signed = true
		}
	}
}

// The plans whose models a person's login lists.
func inferPickerPlanIds() []string {
	return []string{PlanIdChatGpt, PlanIdGrok}
}

// Whether planGate can judge a plan's model on this device.
func (self *planPath) gated() bool {
	return self.checker != nil && self.checker.sourcesErr == nil &&
		self.checker.sources.ModelsKey != nil && self.checker.sources.ComputeBlock != nil
}

// Why a plan's model that the catalog lacks is refused, where the person's own list or their network's rules refuse it
// whatever they sign in to: by the rule the picker names under Show all (§6.4). Nil leaves the name unknown.
func (self *inferRouter) unlistedPlanRefusal(ctx context.Context, model string, unlisted error) *InferError {
	if self.remotePaths == nil || !errors.Is(unlisted, ErrInferModelUnknown) {
		return nil
	}
	path, _ := self.remotePaths.paths[InferCatalogKindPlan].(*planPath)
	name, err := InferParseModelName(model, self.settings)
	if err != nil || path == nil || !path.gated() || !slices.Contains(inferPickerPlanIds(), name.Provider) {
		return nil
	}
	_, _, refused := path.checker.planGate(ctx, &InferCall{Name: name.String()})
	return refused
}

// What a sign-in would bring, by the release's own table: see planPath.offers.
func (self *Sidecar) planOffers(ctx context.Context, table *PickerTable) []*InferModelsEntry {
	router, err := self.InferRouter()
	if err != nil || table == nil {
		return nil
	}
	core, ok := router.(*inferRouter)
	if !ok || core.remotePaths == nil {
		return nil
	}
	path, _ := core.remotePaths.paths[InferCatalogKindPlan].(*planPath)
	if path == nil {
		return nil
	}
	return path.offers(ctx, table)
}

// The models this release prices of each plan the policy offers and the person has no live login of, each refused: by
// the rule their team or their own list refuses it under, or else until they sign in, which connect names. A login that
// can't be read offers nothing, since nobody can say whether a sign-in would help.
func (self *planPath) offers(ctx context.Context, table *PickerTable) []*InferModelsEntry {
	if !self.gated() {
		return nil
	}
	store, err := self.store()
	if err != nil {
		return nil
	}
	offers := []*InferModelsEntry{}
	for _, id := range inferPickerPlanIds() {
		definition, _, err := store.Definition(id)
		if err != nil {
			continue
		}
		login, err := store.Get(ctx, id)
		if err != nil && !errors.Is(err, ErrPlanNotConnected) ||
			err == nil && (login.Connection.State == ConnectionStateActive || login.Connection.State == ConnectionStateLimited) {
			continue
		}
		for _, model := range table.release.Models {
			if table.planModel(id, model.Id) == nil {
				continue
			}
			name, err := InferParseModelName(model.Id, self.infer)
			if err != nil || name.IsAlias() {
				continue
			}
			offer := &InferModelsEntry{
				Name: model.Id, Names: []string{model.Id}, Provider: id, Kind: InferCatalogKindPlan, Label: ComputeLabelNone,
				// the plan's company reads what the model gets, before the sign-in as after it
				Tier:    ModelTierNotPrivate,
				Efforts: []InferEffort{name.Effort}, DefaultEffort: name.Effort, PlanName: "your " + definition.Name + " plan",
				DisclosureId: PlanDisclosureId(id), Signed: true,
			}
			// the row says how strong a harness the model would run in, as every other row does (§42.5)
			signed := definition.namedModelStrength(name.Model)
			offer.HarnessStrength, offer.Measured, _ = signed.harness()
			offer.MeasuredOn, offer.Frontier = signed.MeasuredOn, signed.Frontier
			if signed.HarnessSettings.supports(offer.Efforts) {
				offer.HarnessSettings = signed.HarnessSettings.clone()
			}
			if _, _, refused := self.checker.planGate(ctx, &InferCall{Name: model.Id}); refused != nil {
				offer.Unavailable, offer.RefusedBy = refused.Message, ComputeModelRule(refused.Reason)
			} else {
				offer.Unavailable, offer.connect = "Sign in to "+definition.Name+" to use it", id
			}
			offers = append(offers, offer)
		}
	}
	return offers
}
