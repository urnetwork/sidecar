//go:build !ios_extension && !sidecar_http

// The tier a model's pill says (DESIGN-COMPUTE §59.2), from the signed policy and this device's own checks. A server's
// catalog has no part in it.
//
//	local                enterprise: it runs on a device of the person's
//	TEE                  its provider's line in the policy, and enterprise only where the policy pins a custody registry
//	                     for a provider whose code is all measured. A call of such a model then takes A2 as its floor, so
//	                     each instance proves its holder or gets nothing (allowsVerifiedPlacement). Else light
//	direct, plan, key,   not_private: whoever runs it reads what it is sent
//	attached
//
// A web search's pill is its engine's line (ComputePolicy.SearchTier).
package sidecar

// The tier of entry under policy. One that policy doesn't cover is not private, and unusable.
func modelTierOf(policy *ComputePolicy, entry *InferCatalogEntry) ModelTier {
	if entry == nil {
		return ModelTierNotPrivate
	}
	switch entry.Kind {
	case InferCatalogKindLocal:
		return ModelTierEnterprise
	case InferCatalogKindTee:
		if policy == nil {
			return ModelTierNotPrivate
		}
		label, _, uncovered := inferPolicyCovers(policy, entry)
		if uncovered != "" || !label.Tee() {
			return ModelTierNotPrivate
		}
		tier := policy.highestTier(string(ComputeDisclosureFamilyInference) + ":" + entry.Provider)
		if label != ComputeLabelA2 {
			tier = tier.Lower(ModelTierLight)
		}
		return tier
	}
	return ModelTierNotPrivate
}

// The most a model that provider serves in protected hardware may show under this policy, what the broker holds a
// network's switches to (§59.5): the device's own word may only be lower.
func (self *ComputePolicy) TeeModelTier(provider string, model string) ModelTier {
	return modelTierOf(self, &InferCatalogEntry{Kind: InferCatalogKindTee, Provider: provider, Model: model})
}

// The tier of entry under the policy it was joined with. A call judges it under the policy that admits it.
func (self *InferCatalogEntry) modelTier() ModelTier {
	if self.policyModel == nil {
		return modelTierOf(nil, self)
	}
	return modelTierOf(self.policyModel.policy, self)
}

// The least a call of a model of tier runs on: an instance whose code and holder this device checked, for the first
// tier, so a call never falls below the pill it was started under.
func modelTierFloor(tier ModelTier, kind InferCatalogKind, floor ComputeLabel) ComputeLabel {
	if tier == ModelTierEnterprise && kind == InferCatalogKindTee {
		return ComputeLabelA2
	}
	return floor
}

// The lowest tier of the ones a run reads with: its worker's and its mentor's or backup's.
func inferPickerTier(worker *InferModelsEntry, mentor *InferModelsEntry) ModelTier {
	if mentor == nil {
		return worker.Tier
	}
	return worker.Tier.Lower(mentor.Tier)
}
