//go:build !ios_extension && !sidecar_http

// The page "Who can read your work" (DESIGN-COMPUTE §59.4): the signed text of models:tiers, what each pill means, which
// companies have it, and which tiers are on. The apps, `ur models tiers` and the page Worker draw this one read, so no
// surface writes a company or a promise of its own.
//
// It is accepted like any disclosure, by the person's own act (Sidecar.AckComputeDisclosureShown), and opened like one,
// which ends the marks of the companies that joined since (Sidecar.OpenedComputeDisclosureShown). A policy from before
// the page answers ErrComputeDisclosureNotCarried, and each provider's own disclosure asks as it did.
package sidecar

import (
	"context"
	"strings"
	"time"
)

// Whose acceptance of the page counts for this device's runs.
const (
	ModelTiersAcceptedByPerson  = "person"
	ModelTiersAcceptedBySponsor = "sponsor"
	ModelTiersAcceptedByNetwork = "network"
)

// What a company on the page is.
const (
	ModelTierCompanyModel     = "model"
	ModelTierCompanyEnclave   = "enclave"
	ModelTierCompanySearch    = "search"
	ModelTierCompanyPlan      = "plan"
	ModelTierCompanyHarness   = "harness"
	ModelTierCompanyKey       = "key"
	ModelTierCompanyOwnDevice = "own_device"
	ModelTierCompanyOwnCloud  = "own_cloud"
)

// ModelTierCompany.OffRule where a network billed in the EEA or the UK takes no machine whose holder isn't named.
const ModelTierOffRuleAnonymousEu = "anonymous_eu"

// The page as this device shows it now.
type ModelTiersPage struct {
	// models:tiers itself: the id, version, revision and locale an acceptance names.
	Text *ComputeDisclosureView `json:"text"`
	// Its words: the title, and the line below the tiers on what a model reads.
	Title string `json:"title"`
	Note  string `json:"note"`
	// Whether the acceptance covers this device's runs, whose it is, and when it was given where that is known: a
	// person's vault keeps the version alone.
	Accepted   bool   `json:"accepted"`
	AcceptedMs int64  `json:"accepted_ms,omitempty"`
	AcceptedBy string `json:"accepted_by,omitempty"`
	// Whether the person can accept it and set the switches here: on a device of theirs, not in an enclave or on a
	// tagged sidecar.
	CanAccept bool `json:"can_accept"`
	CanSet    bool `json:"can_set"`
	// All three, the most private first.
	Tiers []*ModelTierState `json:"tiers"`
}

// One tier on the page.
type ModelTierState struct {
	Tier ModelTier `json:"tier"`
	// What its pill means.
	Text string `json:"text"`
	// The person's own switch, and whether the tier can be used: on, and the network allows it.
	On   bool `json:"on"`
	Used bool `json:"used"`
	// The network has it off, and who set that and when, where this device knows.
	NetworkOff     bool   `json:"network_off,omitempty"`
	NetworkOffBy   string `json:"network_off_by,omitempty"`
	NetworkOffAtMs int64  `json:"network_off_at_ms,omitempty"`
	// Every company the signed policy gives this tier, on or off.
	Companies []*ModelTierCompany `json:"companies"`
}

// One company of a tier.
type ModelTierCompany struct {
	// The disclosure to open, such as inference:chutes.
	DisclosureId string `json:"disclosure_id"`
	// The bare name, as the signed policy has it.
	Name string `json:"name"`
	Kind string `json:"kind"`
	// It joined since the person last opened the page on this device.
	New bool `json:"new,omitempty"`
	// The rule that keeps it off here though its tier is on.
	OffRule string `json:"off_rule,omitempty"`
}

// The tiers off for a person, by their own setting or their network's, in the pills' order.
func ModelTiersOffOf(settings *InferModelsSettings, network *ComputeNetworkModels) []ModelTier {
	var person, limit []ModelTier
	if settings != nil {
		person = settings.Tiers
	}
	if network != nil {
		limit = network.Tiers
	}
	return modelTiersOff(modelTiersOnOf(person, limit))
}

// The tiers as the server shows them in public, for ur.io's page and its price list: the signed policy's own words and
// lines, with no switch and no person.
type ComputePublicModelTiers struct {
	Version  uint32 `json:"version"`
	Revision uint32 `json:"revision"`
	// The page's words in each locale the policy has.
	Locales []*ComputePublicModelTiersText `json:"locales"`
	// Every company, by tier, the most private first.
	Providers []*ComputePublicModelTier `json:"providers"`
}

// The page's words in one locale.
type ComputePublicModelTiersText struct {
	Locale     string `json:"locale"`
	Title      string `json:"title"`
	Enterprise string `json:"enterprise"`
	Light      string `json:"light"`
	NotPrivate string `json:"not_private"`
	Note       string `json:"note"`
}

// One company: the most its pill may say.
type ComputePublicModelTier struct {
	Id      string    `json:"id"`
	Kind    string    `json:"kind"`
	Tier    ModelTier `json:"tier"`
	Name    string    `json:"name"`
	SinceMs int64     `json:"since_ms"`
}

// The policy's tiers for the public, nil where it has no page.
func (self *ComputePolicy) PublicModelTiers() *ComputePublicModelTiers {
	page := self.tiersPage()
	if page == nil {
		return nil
	}
	public := &ComputePublicModelTiers{Version: page.Version, Revision: page.Revision, Locales: []*ComputePublicModelTiersText{}, Providers: []*ComputePublicModelTier{}}
	for _, text := range page.Locales {
		if len(text.Private) != computePolicyTiersPrivateCount || len(text.Exposed) != computePolicyTiersExposedCount {
			return nil
		}
		public.Locales = append(public.Locales, &ComputePublicModelTiersText{
			Locale: text.Locale, Title: ApprovalPrintable(text.Summary), Enterprise: ApprovalPrintable(text.Private[0]),
			Light: ApprovalPrintable(text.Exposed[0]), NotPrivate: ApprovalPrintable(text.Exposed[1]), Note: ApprovalPrintable(text.Exposed[2]),
		})
	}
	for _, tier := range ModelTiersAll() {
		for _, line := range self.Tiers {
			if self.highestTier(line.Id) == tier {
				public.Providers = append(public.Providers, &ComputePublicModelTier{
					Id: line.Id, Kind: modelTierCompanyKind(line.Id), Tier: tier, Name: ApprovalPrintable(line.Name), SinceMs: line.SinceMs,
				})
			}
		}
	}
	return public
}

// The most the provider whose disclosure is id may show, empty in a policy without the page: a price list then says
// nothing.
func (self *ComputePolicy) PublicModelTier(id string) ModelTier {
	if self.tiersPage() == nil {
		return ""
	}
	return self.highestTier(id)
}

// What the company whose disclosure is id is.
func modelTierCompanyKind(id string) string {
	family, slug, _ := strings.Cut(id, ":")
	switch ComputeDisclosureFamily(family) {
	case ComputeDisclosureFamilyEnclave:
		if slug == "gcp" || slug == "aws" {
			return ModelTierCompanyOwnCloud
		}
		return ModelTierCompanyEnclave
	case ComputeDisclosureFamilySearch:
		return ModelTierCompanySearch
	case ComputeDisclosureFamilyPlan:
		return ModelTierCompanyPlan
	case ComputeDisclosureFamilyHarness:
		return ModelTierCompanyHarness
	case ComputeDisclosureFamilyKey:
		return ModelTierCompanyKey
	}
	if id == ComputeDisclosureIdLocal {
		return ModelTierCompanyOwnDevice
	}
	return ModelTierCompanyModel
}

// The page in the person's locale. Settings that don't read show every tier unused, as the gate has them.
func (self *Sidecar) ModelTiersPage(ctx context.Context, locale string) (*ModelTiersPage, error) {
	component, err := self.computeDisclosures()
	if err != nil {
		return nil, err
	}
	view, err := self.ComputePolicy()
	if err != nil {
		return nil, err
	}
	read, err := self.ModelsKey(ctx)
	if err != nil {
		return nil, err
	}
	acks, err := (&computeDisclosureInferAcks{sidecar: self}).Covering(ctx)
	if err != nil {
		return nil, err
	}
	whose := ModelTiersAcceptedByPerson
	switch {
	case acks.Scope == InferAcknowledgmentNetwork:
		whose = ModelTiersAcceptedByNetwork
	case self.enclaveInferenceSponsor() != nil || self.webFetchEnclave():
		whose = ModelTiersAcceptedBySponsor
	}
	return component.tiersPage(locale, view.NetworkModels(), read, whose, acks.Versions[ComputeDisclosureIdModelTiers])
}

// The page from one policy: the network's tiers, the person's key as read, and the version of the page accepted by
// whose, 0 for none.
func (self *computeDisclosureComponent) tiersPage(locale string, network *ComputeNetworkModels, read *HarnessModelsKeyRead, whose string, accepted uint32) (*ModelTiersPage, error) {
	snapshot, err := self.registry.current()
	if err != nil {
		return nil, err
	}
	disclosure, err := snapshot.disclosure(ComputeDisclosureIdModelTiers)
	if err != nil {
		return nil, err
	}
	text := NewComputeDisclosureView(disclosure, locale)
	if len(text.Private) != computePolicyTiersPrivateCount || len(text.Exposed) != computePolicyTiersExposedCount {
		return nil, ErrComputeDisclosureRefused
	}
	text.Scope, text.Acknowledged = ComputeDisclosureScopePerson, accepted
	if whose == ModelTiersAcceptedByNetwork {
		text.Scope = ComputeDisclosureScopeNetwork
	}
	text.Covered, _ = computeDisclosureCovered(accepted, disclosure, self.check.now())
	own := whose == ModelTiersAcceptedByPerson
	page := &ModelTiersPage{Text: text, Title: text.Summary, Note: text.Exposed[2], Accepted: text.Covered, CanAccept: own, CanSet: own}
	if page.Accepted {
		page.AcceptedBy = whose
	}
	unread := read == nil || read.Unreadable && !read.ToConfirm
	var on []ModelTier
	if !unread {
		on = read.Key.TiersOn()
	}
	opened := self.marks.openedAt(ComputeDisclosureIdModelTiers)
	placement := inferTeePlacementOf(network, read)
	means := []string{text.Private[0], text.Exposed[0], text.Exposed[1]}
	for i, tier := range ModelTiersAll() {
		state := &ModelTierState{Tier: tier, Text: means[i], On: !unread && modelTierOn(on, tier), NetworkOff: !modelTierOn(network.Tiers, tier), Companies: []*ModelTierCompany{}}
		state.Used = state.On && !state.NetworkOff
		for _, line := range snapshot.policy.Tiers {
			if snapshot.policy.highestTier(line.Id) != tier {
				continue
			}
			company := &ModelTierCompany{DisclosureId: line.Id, Name: ApprovalPrintable(line.Name), Kind: modelTierCompanyKind(line.Id)}
			company.New = !opened.IsZero() && opened.Before(time.UnixMilli(line.SinceMs))
			if tier == ModelTierLight && company.Kind == ModelTierCompanyModel && !placement.outsideEuAndUk && !placement.anonymousEu {
				company.OffRule = ModelTierOffRuleAnonymousEu
			}
			state.Companies = append(state.Companies, company)
		}
		page.Tiers = append(page.Tiers, state)
	}
	return page, nil
}
