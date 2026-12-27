// The privacy tiers of models and providers (DESIGN-COMPUTE §59; CO-196 to CO-201). Everything that can read a
// person's work wears one of three pills:
//
//	enterprise   it runs on a device of the person's, or this device checked all the code that reads their work and
//	             who holds the machine
//	light        it runs in protected hardware, and part of that isn't proven; or its company can read what it is sent
//	             and the owner vouches for how it treats that, as for Cathedral's machines and for Brave's search
//	not_private  the provider reads what it is sent
//
// The signed policy's tiers line names the highest tier each provider may have, by its disclosure's id, and its
// disclosure models:tiers is the one page that explains them (attest_policy_tiers.go). This device's own checks lower a
// tier and never raise it, and nothing a server sends sets one.
//
// A person's models key and the network's compute block each say which tiers are on, every one by default. Both must
// have it on. The gate asks where a call is admitted (models_gate.go), so every run, child, schedule, program, mentor,
// reviewer and alternate meets it. No run moves to another tier by itself.
//
// Values, safe for concurrent use. The forwarding leg links them with the access rules (check/testdata/ios_extension_leg.txt).

package sidecar

import (
	"slices"
)

// One of the three pills, as the policy, the settings and every surface write it.
type ModelTier string

const (
	ModelTierEnterprise ModelTier = "enterprise"
	ModelTierLight      ModelTier = "light"
	ModelTierNotPrivate ModelTier = "not_private"
)

// The page's disclosure: its acceptance is the one permission for every tier that is on.
const ComputeDisclosureIdModelTiers = "models:tiers"

// Every tier, the most private first, which is the order every surface shows.
func ModelTiersAll() []ModelTier {
	return []ModelTier{ModelTierEnterprise, ModelTierLight, ModelTierNotPrivate}
}

// Whether it is one of the three.
func (self ModelTier) Valid() bool {
	return slices.Contains(ModelTiersAll(), self)
}

// The pill's words in English, for an error and a terminal.
func (self ModelTier) Words() string {
	switch self {
	case ModelTierEnterprise:
		return "Enterprise privacy"
	case ModelTierLight:
		return "Privacy light"
	case ModelTierNotPrivate:
		return "Not private"
	}
	return ""
}

// The less private of two tiers. One this build doesn't know is not private.
func (self ModelTier) Lower(other ModelTier) ModelTier {
	if !self.Valid() || !other.Valid() {
		return ModelTierNotPrivate
	}
	tiers := ModelTiersAll()
	return tiers[max(slices.Index(tiers, self), slices.Index(tiers, other))]
}

// Whether tiers, a setting of the person or the network, has tier on. Nil has every one on.
func modelTierOn(tiers []ModelTier, tier ModelTier) bool {
	return tier.Valid() && (tiers == nil || slices.Contains(tiers, tier))
}

// The tiers both settings have on, in the pills' order: none may be left.
func modelTiersOnOf(person []ModelTier, network []ModelTier) []ModelTier {
	return slices.DeleteFunc(ModelTiersAll(), func(tier ModelTier) bool {
		return !modelTierOn(person, tier) || !modelTierOn(network, tier)
	})
}

// The setting that has these tiers on, in the pills' order: nil where it is every one, as a setting left out is.
func modelTiersSetting(tiers []ModelTier) []ModelTier {
	on := slices.DeleteFunc(ModelTiersAll(), func(tier ModelTier) bool { return !slices.Contains(tiers, tier) })
	if len(on) == len(ModelTiersAll()) {
		return nil
	}
	return on
}

// The tiers that aren't among on, in the pills' order.
func modelTiersOff(on []ModelTier) []ModelTier {
	return slices.DeleteFunc(ModelTiersAll(), func(tier ModelTier) bool { return slices.Contains(on, tier) })
}
