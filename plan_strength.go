//go:build !ios_extension && !sidecar_http

// The harness strength of a plan's models (DESIGN-COMPUTE §7.4, §42.6). The company's own list names the models a login
// may use and says nothing of a strength, and no broker or catalog lists them, so the signed policy's definition of the
// plan carries it: the frontier mark of the company's top tier, which starts in a weak harness, or what the harness
// bench measured, which replaces that default, with the settings it measured beside it, the model's effort first (§42.9,
// §42.12). A model it does not list runs in a strong harness.
package sidecar

import (
	"slices"
)

// What the signed policy says of one exact, case-sensitive Responses model id.
type PlanModelStrength struct {
	ModelId string `json:"model_id"`
	// The company sells it as its top tier.
	Frontier bool `json:"frontier,omitempty"`
	// The harness bench measured HarnessStrength, on the day MeasuredOn names. Unmeasured, the mark alone decides.
	HarnessStrength HarnessStrength `json:"harness,omitempty"`
	Measured        bool            `json:"measured,omitempty"`
	MeasuredOn      string          `json:"measured_on,omitempty"`
	// The settings the harness bench measured the model best at, nil for none.
	HarnessSettings *HarnessModelSettings `json:"harness_settings,omitempty"`
}

// The strength a run on the model starts in, whether the bench measured it, and whether the row is well formed. The
// zero row is an unlisted model's: strong and not measured.
func (self PlanModelStrength) harness() (HarnessStrength, bool, bool) {
	return inferHarnessStrength(self.HarnessStrength, self.Measured, self.MeasuredOn, self.Frontier, "")
}

// The definition's row for one exact model id, or the zero row.
func (self *PlanDefinition) modelStrength(modelId string) PlanModelStrength {
	for _, row := range self.ModelStrengths {
		if row.ModelId == modelId {
			return row
		}
	}
	return PlanModelStrength{}
}

// The definition's row for a model by the name the company's list would give it (§6.3), or the zero row: what a release
// that prices the model says of it before the person signed in.
func (self *PlanDefinition) namedModelStrength(model string) PlanModelStrength {
	for _, row := range self.ModelStrengths {
		names, err := InferNormalizeModelId(self.Id, []*InferProviderModel{{Id: row.ModelId, Label: ComputeLabelNone}}, DefaultInferSettings())
		if err == nil && len(names) == 1 && names[0].Refused == "" && names[0].Model == model {
			return row
		}
	}
	return PlanModelStrength{}
}

// Whether each row says something of a model no other row names. Two spellings that normalize to one name are refused,
// as the company's list would be.
func (self *PlanDefinition) validModelStrengths() bool {
	if len(self.ModelStrengths) == 0 {
		return true
	}
	ids := make([]string, 0, len(self.ModelStrengths))
	for _, row := range self.ModelStrengths {
		if _, _, ok := row.harness(); !ok || !row.Frontier && !row.Measured || !row.HarnessSettings.valid() {
			return false
		}
		ids = append(ids, row.ModelId)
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

// A list whose rows share no settings with rows.
func clonePlanModelStrengths(rows []PlanModelStrength) []PlanModelStrength {
	clones := slices.Clone(rows)
	for i := range clones {
		clones[i].HarnessSettings = clones[i].HarnessSettings.clone()
	}
	return clones
}

// Binds what definition says of the selection's model to it, and answers the settings its row runs with: nil once the
// company no longer offers the effort they were measured at, since they are then of another model.
func (self *planSelection) bindStrength(definition *PlanDefinition, efforts []InferEffort) *HarnessModelSettings {
	self.strength = definition.modelStrength(self.modelId)
	settings := self.strength.HarnessSettings
	// held by value beside the row, so two selections of one definition are equal
	self.strength.HarnessSettings, self.settings = nil, HarnessModelSettings{}
	if settings == nil || !settings.supports(efforts) {
		return nil
	}
	self.settings = *settings
	return settings.clone()
}

// Whether a plan's entry claims exactly what the signed definition says of its model, and nothing the policy signs for
// other models alone. A caller can edit the fields of a copied entry, and its private selection it cannot.
func (self *InferCatalogEntry) matchesPlanStrength() bool {
	if self.Kind != InferCatalogKindPlan || self.plan == nil || self.plan.modelId == "" || self.plan.strength.ModelId != self.plan.modelId {
		return false
	}
	signed := self.plan.strength
	strength, measured, ok := signed.harness()
	settings := HarnessModelSettings{}
	if self.HarnessSettings != nil {
		settings = *self.HarnessSettings
	}
	return ok && settings == self.plan.settings && self.HarnessStrength == strength && self.Measured == measured && self.MeasuredOn == signed.MeasuredOn && self.Frontier == signed.Frontier &&
		self.Family == "" && len(self.BenchCache) == 0 && self.Amplifiers == (InferAmplifiers{})
}
