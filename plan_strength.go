//go:build !ios_extension && !sidecar_http

// What the signed policy says of a plan's models (DESIGN-COMPUTE §42.6, §42.12): the frontier mark that starts one in a
// weak harness, and the strength, settings and effort the harness bench measured. The company's own list names a login's
// models and their efforts (§30.7). A row here only describes a model of that list, and a model without a row runs in a
// strong harness, not measured.
package sidecar

import (
	"slices"
)

// One exact, case-sensitive Responses model id of a plan, with the members a provider's model line carries (§5.4).
type PlanModel struct {
	ModelId         string                `json:"model_id"`
	HarnessStrength HarnessStrength       `json:"harness,omitempty"`
	Measured        bool                  `json:"measured,omitempty"`
	MeasuredOn      string                `json:"measured_on,omitempty"`
	Frontier        bool                  `json:"frontier,omitempty"`
	HarnessSettings *HarnessModelSettings `json:"harness_settings,omitempty"`
}

// A row of its own, sharing no settings.
func (self *PlanModel) clone() *PlanModel {
	clone := *self
	clone.HarnessSettings = self.HarnessSettings.clone()
	return &clone
}

// Whether every row names a model of its own and claims a strength as a provider's model line may.
func (self *PlanDefinition) validModels() bool {
	ids := make([]string, 0, len(self.Models))
	for _, model := range self.Models {
		if model == nil || !model.HarnessSettings.valid() {
			return false
		}
		if _, _, valid := inferHarnessStrength(model.HarnessStrength, model.Measured, model.MeasuredOn, model.Frontier, ""); !valid {
			return false
		}
		ids = append(ids, model.ModelId)
	}
	return planModelIdsDistinct(self.Id, ids)
}

// Whether each id is one a plan may list and no two of them read as one name once normalized (§6.3).
func planModelIdsDistinct(planId string, modelIds []string) bool {
	if len(modelIds) == 0 {
		return true
	}
	maxId := DefaultAttestSettings().PolicyMaxIdByteCount
	ids := make([]*InferProviderModel, 0, len(modelIds))
	for _, id := range modelIds {
		if !planModelIdPattern.MatchString(id) || maxId < len(id) {
			return false
		}
		ids = append(ids, &InferProviderModel{Id: id, Label: ComputeLabelNone})
	}
	names, err := InferNormalizeModelId(planId, ids, DefaultInferSettings())
	return err == nil && !slices.ContainsFunc(names, func(name *InferNormalizedModel) bool {
		return name.Refused != "" || name.Collides
	})
}

// The strength and settings a plan's catalog row was given from its signed definition. Comparable, as the selection that
// holds it is, so a call is admitted only on the claims its context was built from.
type planModelClaims struct {
	strength   HarnessStrength
	measured   bool
	measuredOn string
	frontier   bool
	settings   HarnessModelSettings
}

// What the entry claims now.
func (self *InferCatalogEntry) planClaims() planModelClaims {
	claims := planModelClaims{strength: self.HarnessStrength, measured: self.Measured, measuredOn: self.MeasuredOn, frontier: self.Frontier}
	if self.HarnessSettings != nil {
		claims.settings = *self.HarnessSettings
	}
	return claims
}

// Gives a plan's row what definition says of its model.
func (self *InferCatalogEntry) takePlanModel(definition *PlanDefinition) {
	for _, model := range definition.Models {
		if model.ModelId != self.plan.modelId {
			continue
		}
		self.HarnessStrength, self.Measured, _ = inferHarnessStrength(model.HarnessStrength, model.Measured, model.MeasuredOn, model.Frontier, "")
		self.MeasuredOn, self.Frontier = model.MeasuredOn, model.Frontier
		// the company may have changed the model's efforts since the bench measured it, and then the settings are of
		// another model
		if model.HarnessSettings.supports(self.Efforts) {
			self.HarnessSettings = model.HarnessSettings.clone()
		}
	}
	self.plan.claims = self.planClaims()
}

// Whether the entry still claims what its signed definition gave it. A plan's row matches no provider's model line, so
// the catalog asks this of it before it discards a strength.
func (self *InferCatalogEntry) matchesPlanModel() bool {
	return self.Kind == InferCatalogKindPlan && self.plan != nil && self.plan.claims.strength.valid() && self.plan.claims == self.planClaims()
}
