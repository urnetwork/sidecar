//go:build !ios_extension && !sidecar_http

// What a production release's compute policy is held to beyond the pipeline's own rules (DESIGN-COMPUTE §5.4's
// codenames, D-TEEP-7; DESIGN-SECOND-PASS entry 10's Q-TEEP-1, Q-TEEP-3 and D-TEEP-6; Appendix K's K-109 and K-111),
// checked when a production policy is signed and again when it is published (sidecarctl compute policy sign and
// publish):
//
//   - no JSON string holds an entry of the operator's registry of staging-only identifiers
//     (attest_policy_production_deny.go);
//   - every display identity it names is one this build approves for production: each TEE provider's id, each direct
//     provider's slug, each custody line's provider, each provider the enclaves line pins, and the slug of each
//     inference, enclave and search disclosure but inference:local, which is a person's own device. A provider is
//     approved by the owner's decision on the terms it is used under, recorded beside its name below: its public terms,
//     the person's own contract with it, or, for Partner P, its written agreement to be named (Q-TEEP-3, K-109). The
//     signer refuses every other name, a provider the design plans included, until a decision is recorded here;
//   - each TEE provider that serves a catalog model carries its inference:<id> disclosure, and while the external audit
//     of the code that checks the TEE is pending (K-111) the English text of each TEE provider's inference disclosure
//     says so, ComputePolicyExternalAuditLine among what could be exposed; once the audit passes, none does;
//   - each direct provider's inference disclosure says the same of the code that makes its calls
//     (ComputePolicyDirectAuditLine), which that audit covers too, and each enclave disclosure of the code that sets an
//     enclave up (ComputePolicyEnclaveAuditLine), whose audit is its own (§19.2; owner decision 1196);
//   - a TEE provider's disclosure says what is true of its machines' GPUs, in the words that every app shows beside its
//     models, and nothing of it that isn't: that their driver has a known hole (attestGpuDriverNote; owner decision
//     1703), and that others may use other cards in the same machine (attestGpuSharedNote; 1705). Each machine that
//     Chutes may serve from names its GPUs: for one that names none no GPU is checked and nothing says so.
//
// The builder (attest_policy_build.go) holds the audit's line and the labels to versions as §2.8 holds a fact: putting
// the line in or taking it out is a new version, never a revision of words, and so is a TEE provider's label moving
// between A1 and AP, which its disclosure's header and summary state ("AP: in a TEE, <slug> trusted").
//
// A refusal names the identity or the disclosure it is about, which are the policy's own and public once signed, and
// never an entry of the operator's registry.

package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The reasons a production release's policy is refused, beside the deny list's.
var (
	// A display identity the policy names is not on the approved list.
	errComputePolicyProductionIdentity = errors.New("the production policy names a display identity not approved for production")
	// A TEE provider's disclosure is missing, or does not state the external audit as it stands (K-111).
	errComputePolicyProductionAudit = errors.New("the production policy's disclosures do not state the external audits as they stand")
	// A TEE provider's disclosure leaves out what is true of its machines' GPUs or says what isn't, or one of Chutes'
	// profiles names no GPU, so that neither a check nor a word would cover them.
	errComputePolicyProductionGpu = errors.New("the production policy leaves a provider's GPUs unchecked or does not say what is true of them")
)

// The line each TEE provider's inference disclosure carries among what could be exposed until the external audit of
// the code on a device that checks the TEE passes, its findings fixed (DESIGN-SECOND-PASS entry 10: Q-TEEP-1, Q-TEEP-5,
// D-TEEP-6; K-111). English, the reference locale; each translation carries its own words for it.
const ComputePolicyExternalAuditLine = "The external audit of the code on your device that checks the TEE is still pending."

// The line each direct provider's inference disclosure carries until that audit, which covers the direct path too
// (§19.2), passes.
const ComputePolicyDirectAuditLine = "The external audit of the code on your device that makes these calls is still pending."

// The line each enclave disclosure carries until the external audit of enclave provisioning (§19.2) passes. A text for an
// enclave whose TEE the device checks carries ComputePolicyExternalAuditLine beside it.
const ComputePolicyEnclaveAuditLine = "The external audit of the code on your device that sets up the enclave and lets it in is still pending."

// Every audit's line: one of them coming or going is a fact, so a new version.
var computePolicyAuditLines = []string{ComputePolicyExternalAuditLine, ComputePolicyDirectAuditLine, ComputePolicyEnclaveAuditLine}

// Whether the external audit of enclave provisioning has passed, its findings fixed: not yet.
const ComputePolicyEnclaveAuditPassed = false

// Whether the external audit of §5 and §6.6 has passed, its findings fixed (K-111): not yet, so every TEE provider's
// disclosure carries ComputePolicyExternalAuditLine. Its record turns this, and the next policy drops the line in a
// new version.
const ComputePolicyExternalAuditPassed = false

// The display identities this build approves for a production policy, each by the owner's decision on its terms. A name
// here only lets a policy carry it: whether anything of the provider's is sold is still its gate's to say (§4.7). Left
// out until the owner decides or the provider commits: engy and saygm, whose gates ask for written terms (N4), hippius
// and lium (QD-1633, "Hold until a provider commits"), and Partner P, which has to agree to be named (Q-TEEP-3, K-109).
var computePolicyProductionApprovedIdentities = []string{
	// CO-83, Q-TEEP-13, R-TEEP-7: "No, launch under their public terms"
	"chutes",
	// CO-143: "Public terms for now"
	"cathedral",
	// QD-1632, "Own cloud + Cathedral as offered", and owner decision 817: the person's own account and contract (§2.3)
	"gcp",
	"aws",
	// CO-27, CO-28, and decision 1235: web search under its published terms, with no agreement
	"parallel",
	// decision 1498: the default web search from the first day, under its published terms, with no agreement
	"brave",
}

// This build's approved display identities, a copy.
func ComputePolicyProductionApprovedIdentities() []string {
	return slices.Clone(computePolicyProductionApprovedIdentities)
}

// What a production release's policy is held to beyond the pipeline's rules (see the file header).
type ComputePolicyProductionRelease struct {
	// The operator's registry of staging-only identifiers, one entry each. An empty or malformed list refuses every
	// policy.
	DenyIdentifiers []string
	// The display identities the policy may name. Nil takes ComputePolicyProductionApprovedIdentities, this build's
	// list; a test gives its own synthetic ones.
	ApprovedIdentities []string
	// Whether the external audit has passed: false while it is pending, as ComputePolicyExternalAuditPassed has it.
	ExternalAuditPassed bool
	// Whether the external audit of enclave provisioning has passed, as ComputePolicyEnclaveAuditPassed has it.
	EnclaveAuditPassed bool
}

// A production release as a builder holds it, copied when the builder is made.
type computePolicyProductionCheck struct {
	// nil where the registry was refused, denyErr saying why
	deny    *ComputePolicyProductionDenyList
	denyErr error
	// sorted
	approved           []string
	auditPassed        bool
	enclaveAuditPassed bool
}

// release as a builder holds it; nil for nil.
func newComputePolicyProductionCheck(release *ComputePolicyProductionRelease) *computePolicyProductionCheck {
	if release == nil {
		return nil
	}
	check := &computePolicyProductionCheck{auditPassed: release.ExternalAuditPassed, enclaveAuditPassed: release.EnclaveAuditPassed}
	check.deny, check.denyErr = NewComputePolicyProductionDenyList(release.DenyIdentifiers)
	approved := release.ApprovedIdentities
	if approved == nil {
		approved = ComputePolicyProductionApprovedIdentities()
	}
	check.approved = slices.Clone(approved)
	slices.Sort(check.approved)
	return check
}

// document as a production release may carry it, parsed as a device parses it: its text held to the operator's
// registry, then each display identity to the approved list and each TEE provider's disclosure to the external audit's
// state (see the file header). A staging builder, or one given no release, parses alone.
func (self *ComputePolicyBuilder) CheckProductionRelease(document []byte) (*ComputePolicy, error) {
	if err := self.CheckProductionPolicyText(document); err != nil {
		return nil, err
	}
	policy, err := parseComputePolicy(document, self.settings.Attest)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %w", ErrComputePolicyBuildRefused, errComputePolicyBuildFormat, err)
	}
	if err := self.checkSupportDestination(policy); err != nil {
		return nil, err
	}
	if self.staging || self.production == nil {
		return policy, nil
	}
	if err := self.production.checkIdentities(policy); err != nil {
		return nil, err
	}
	if err := self.production.checkAudit(policy); err != nil {
		return nil, err
	}
	if err := self.production.checkGpus(policy); err != nil {
		return nil, err
	}
	return policy, nil
}

// One display identity a policy names, and where.
type computePolicyDisplayIdentity struct {
	identity string
	where    string
}

// Each display identity policy names, in the document's order.
func computePolicyDisplayIdentities(policy *ComputePolicy) []computePolicyDisplayIdentity {
	identities := []computePolicyDisplayIdentity{}
	for _, provider := range policy.Providers {
		identities = append(identities, computePolicyDisplayIdentity{identity: provider.Id, where: "the TEE provider " + provider.Id})
	}
	for _, provider := range policy.Direct.Providers {
		identities = append(identities, computePolicyDisplayIdentity{identity: provider.Slug, where: "the direct provider " + provider.Slug})
	}
	for _, custody := range policy.Custody {
		identities = append(identities, computePolicyDisplayIdentity{identity: custody.Provider, where: "the custody line of " + custody.Provider})
	}
	if len(policy.Enclaves) != 0 {
		// the one provider the line can name
		identities = append(identities, computePolicyDisplayIdentity{identity: EnclaveProviderCathedral, where: "the enclaves line of " + EnclaveProviderCathedral})
	}
	for _, disclosure := range policy.Disclosures {
		family, slug, _ := strings.Cut(disclosure.Id, ":")
		switch ComputeDisclosureFamily(family) {
		case ComputeDisclosureFamilyInference:
			if slug == computeLocalProvider {
				continue
			}
		case ComputeDisclosureFamilyEnclave, ComputeDisclosureFamilySearch:
		default:
			continue
		}
		identities = append(identities, computePolicyDisplayIdentity{identity: slug, where: "the disclosure " + disclosure.Id})
	}
	return identities
}

// Refuses the first display identity policy names that is not approved, naming it and where.
func (self *computePolicyProductionCheck) checkIdentities(policy *ComputePolicy) error {
	for _, named := range computePolicyDisplayIdentities(policy) {
		if _, approved := slices.BinarySearch(self.approved, named.identity); !approved {
			return computePolicyBuildError(errComputePolicyProductionIdentity,
				"%s names %s, which no recorded agreement approves for production", named.where, named.identity)
		}
	}
	return nil
}

// The audits' lines disclosure's English text carries among what could be exposed, in computePolicyAuditLines' order.
func computePolicyCarriedAuditLines(disclosure *ComputePolicyDisclosure) []string {
	carried := []string{}
	if disclosure == nil {
		return carried
	}
	if english := disclosure.English(); english != nil {
		for _, line := range computePolicyAuditLines {
			if slices.Contains(english.Exposed, line) {
				carried = append(carried, line)
			}
		}
	}
	return carried
}

// Whether disclosure's English text says sentence among what could be exposed.
func computePolicyExposes(disclosure *ComputePolicyDisclosure, sentence string) bool {
	english := disclosure.English()
	return english != nil && slices.ContainsFunc(english.Exposed, func(item string) bool { return strings.Contains(item, sentence) })
}

// Refuses a TEE provider serving models without its inference disclosure, and a TEE provider's inference disclosure
// that does not state the external audit as it stands: its line while pending, none once passed. A direct provider's
// disclosure and an enclave's are held to their own lines the same way.
func (self *computePolicyProductionCheck) checkAudit(policy *ComputePolicy) error {
	for _, provider := range policy.Providers {
		id := string(ComputeDisclosureFamilyInference) + ":" + provider.Id
		disclosure := policy.Disclosure(id)
		if disclosure == nil {
			if len(provider.Models) != 0 {
				return computePolicyBuildError(errComputePolicyProductionAudit,
					"the TEE provider %s serves %d models and the policy carries no %s for them", provider.Id, len(provider.Models), id)
			}
			continue
		}
		carries := slices.Contains(computePolicyCarriedAuditLines(disclosure), ComputePolicyExternalAuditLine)
		switch {
		case !self.auditPassed && !carries:
			return computePolicyBuildError(errComputePolicyProductionAudit,
				"%s's English text does not say the external audit is pending, which it is until K-111 passes", id)
		case self.auditPassed && carries:
			return computePolicyBuildError(errComputePolicyProductionAudit,
				"%s's English text still says the external audit is pending, and it has passed: a new version drops the line", id)
		}
	}
	for _, disclosure := range policy.Disclosures {
		family, slug, _ := strings.Cut(disclosure.Id, ":")
		line, passed := "", false
		switch ComputeDisclosureFamily(family) {
		case ComputeDisclosureFamilyInference:
			if policy.DirectProvider(slug) == nil {
				continue
			}
			line, passed = ComputePolicyDirectAuditLine, self.auditPassed
		case ComputeDisclosureFamilyEnclave:
			line, passed = ComputePolicyEnclaveAuditLine, self.enclaveAuditPassed
		default:
			continue
		}
		if slices.Contains(computePolicyCarriedAuditLines(disclosure), line) == passed {
			return computePolicyBuildError(errComputePolicyProductionAudit,
				"%s's English text does not state its external audit as it stands (passed: %t)", disclosure.Id, passed)
		}
	}
	return nil
}

// Refuses a TEE provider of Chutes' machines where one of its profiles names no GPU, since a machine that matched it
// would be taken with no GPU checked and nothing said; and a TEE provider whose disclosure leaves out what is true of its
// machines (attest_gpu_notes.go), the driver's hole and that others have cards in the same machine, or still says it
// when it isn't.
func (self *computePolicyProductionCheck) checkGpus(policy *ComputePolicy) error {
	for _, provider := range policy.Providers {
		unrepaired, shared := false, false
		for _, profile := range provider.Profiles {
			if provider.chutes() && profile.GpuCount == 0 {
				return computePolicyBuildError(errComputePolicyProductionGpu,
					"the TEE provider %s's profile %s names no GPU, so no check and no word would cover the GPU a model runs on", provider.Id, profile.Id)
			}
			unrepaired = unrepaired || profile.takesUnrepairedDriver()
			shared = shared || slices.ContainsFunc(provider.Models, func(model *ComputePolicyModel) bool { return model.sharesMachine(profile) })
		}
		id := string(ComputeDisclosureFamilyInference) + ":" + provider.Id
		disclosure := policy.Disclosure(id)
		if disclosure == nil {
			continue
		}
		for _, said := range []struct {
			note AttestGpuNote
			true bool
		}{
			{note: attestGpuDriverNote(provider.Id), true: unrepaired},
			{note: attestGpuSharedNote(), true: shared},
		} {
			switch says := computePolicyExposes(disclosure, said.note.Text); {
			case said.true && !says:
				return computePolicyBuildError(errComputePolicyProductionGpu, "%s's English text does not say what is true of its machines: %q", id, said.note.Text)
			case !said.true && says:
				return computePolicyBuildError(errComputePolicyProductionGpu, "%s's English text says what is not true of its machines: %q", id, said.note.Text)
			}
		}
	}
	return nil
}
