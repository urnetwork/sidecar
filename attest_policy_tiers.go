//go:build !ios_extension && !sidecar_http

// The compute policy's tiers line (DESIGN-COMPUTE §59.2, §5.4): the most each provider's pill may say.
//
//	"tiers": [{"id": "inference:chutes", "tier": "light", "name": "Chutes", "since_ms": …}, …]
//
// The id is the provider's disclosure, so one list names model sellers, enclave providers, plans, attached harnesses and
// web search. A provider it doesn't name is Not private. What stands above that has protected hardware, with one
// exception by the owner's word (decision 1557): Brave's search may be Privacy light, though Brave reads each search on
// machines of its own. No other search engine may be above Not private, and none is Enterprise privacy. Enterprise
// privacy is taken only where this device's own checks bear it out (modelTierOf and its callers), so a policy can't
// promise what no device proved.
//
// The line and the disclosure models:tiers, the page that explains the pills, come together or not at all. In a policy
// from before them a provider in protected hardware is Privacy light, all others are Not private, and each provider's
// own disclosure asks as it did.

package sidecar

import (
	"slices"
	"strings"
)

// One provider's line.
type ComputePolicyTier struct {
	// The provider's disclosure, such as enclave:cathedral.
	Id string `json:"id"`
	// The highest tier it may have.
	Tier ModelTier `json:"tier"`
	// The company's name, as every surface shows it.
	Name string `json:"name"`
	// When it joined, which marks it new on the page until the person opens that again.
	SinceMs int64 `json:"since_ms"`
}

// The families whose providers the tiers line may name.
var computePolicyTierFamilies = []ComputeDisclosureFamily{
	ComputeDisclosureFamilyInference, ComputeDisclosureFamilyEnclave, ComputeDisclosureFamilySearch,
	ComputeDisclosureFamilyPlan, ComputeDisclosureFamilyHarness, ComputeDisclosureFamilyKey,
}

// How the page's text fills a disclosure's lists, in each locale: what Enterprise privacy means under Private, and
// under Could be exposed what Privacy light means, what Not private means, and what a model reads.
const (
	computePolicyTiersPrivateCount = 1
	computePolicyTiersExposedCount = 3
)

// The policy's page, nil in one from before it.
func (self *ComputePolicy) tiersPage() *ComputePolicyDisclosure {
	if self == nil {
		return nil
	}
	return self.Disclosure(ComputeDisclosureIdModelTiers)
}

// The line of the provider whose disclosure is id, nil for none.
func (self *ComputePolicy) tierLine(id string) *ComputePolicyTier {
	if i := slices.IndexFunc(self.Tiers, func(line *ComputePolicyTier) bool { return line.Id == id }); 0 <= i {
		return self.Tiers[i]
	}
	return nil
}

// The most the provider whose disclosure is id may have. A nil policy names none.
func (self *ComputePolicy) highestTier(id string) ModelTier {
	if self == nil {
		return ModelTierNotPrivate
	}
	if line := self.tierLine(id); line != nil {
		return line.Tier.Lower(ModelTierEnterprise)
	}
	family, slug, _ := strings.Cut(id, ":")
	if self.tiersPage() != nil {
		return ModelTierNotPrivate
	}
	// a policy from before the line
	switch provider := self.Provider(slug); ComputeDisclosureFamily(family) {
	case ComputeDisclosureFamilyInference:
		if provider != nil && provider.Label.Tee() {
			return ModelTierLight
		}
	case ComputeDisclosureFamilyEnclave:
		if provider != nil && provider.Label.Tee() || self.enclaves[slug] != nil {
			return ModelTierLight
		}
	}
	return ModelTierNotPrivate
}

// The pill of a web search by engine: its line's, and Not private for an engine without one or with one that isn't known.
func (self *ComputePolicy) SearchTier(engine string) ModelTier {
	return self.highestTier(WebSearchDisclosureId(engine)).Lower(ModelTierLight)
}

// The tiers line and the page together, each provider once, with a name, and none above what its kind can show.
func (self *ComputePolicy) checkTiers(settings *AttestSettings) error {
	page := self.tiersPage()
	if (page == nil) != (len(self.Tiers) == 0) {
		return computePolicyFormatError("tiers and the disclosure %s come together", ComputeDisclosureIdModelTiers)
	}
	ids := []string{}
	for _, line := range self.Tiers {
		if line == nil || settings.PolicyMaxIdByteCount < len(line.Id) || !computePolicyDisclosureIdPattern.MatchString(line.Id) {
			return computePolicyFormatError("tiers holds an id that is not family:slug")
		}
		family, slug, _ := strings.Cut(line.Id, ":")
		if !slices.Contains(computePolicyTierFamilies, ComputeDisclosureFamily(family)) {
			return computePolicyFormatError("tiers holds an id of a family that is no provider's")
		}
		ids = append(ids, line.Id)
		if family != string(ComputeDisclosureFamilyKey) && self.Disclosure(line.Id) == nil {
			// the page opens it, and a key's is this build's own
			return computePolicyFormatError("tiers.%s has no disclosure to open", line.Id)
		}
		if !line.Tier.Valid() {
			return computePolicyFormatError("tiers.%s has an unknown tier", line.Id)
		}
		if line.Name == "" || !inferTeeText(line.Name, settings.PolicyMaxIdByteCount) {
			return computePolicyFormatError("tiers.%s has no name to show", line.Id)
		}
		if line.SinceMs <= 0 {
			return computePolicyFormatError("tiers.%s has no instant it joined", line.Id)
		}
		if line.Tier == ModelTierNotPrivate || line.Id == ComputeDisclosureIdLocal {
			continue
		}
		switch ComputeDisclosureFamily(family) {
		case ComputeDisclosureFamilyInference:
			if provider := self.Provider(slug); provider != nil && provider.Label.Tee() {
				continue
			}
		case ComputeDisclosureFamilyEnclave:
			continue
		case ComputeDisclosureFamilySearch:
			if slug == WebSearchEngineBrave && line.Tier == ModelTierLight {
				continue
			}
		}
		return computePolicyFormatError("tiers.%s has a tier its provider can't show", line.Id)
	}
	if computePolicyDuplicate(ids) {
		return computePolicyFormatError("tiers names a provider twice")
	}
	if page == nil {
		return nil
	}
	for _, text := range page.Locales {
		if len(text.Private) != computePolicyTiersPrivateCount || len(text.Exposed) != computePolicyTiersExposedCount {
			return computePolicyFormatError("disclosure %s doesn't say in each locale what each tier means and what a model reads", page.Id)
		}
	}
	return nil
}

// What the pipeline holds a policy with the page to beyond a device's own check: every provider it carries a disclosure
// for has its line, so the page names whom a person's work can reach.
func (self *ComputePolicy) checkTiersWhole() error {
	if self.tiersPage() == nil {
		return nil
	}
	for _, disclosure := range self.Disclosures {
		family, _, _ := strings.Cut(disclosure.Id, ":")
		if slices.Contains(computePolicyTierFamilies, ComputeDisclosureFamily(family)) && self.tierLine(disclosure.Id) == nil {
			return computePolicyBuildError(errComputePolicyBuildChange, "the policy carries %s and no tier for it, so the page wouldn't name it", disclosure.Id)
		}
	}
	return nil
}
