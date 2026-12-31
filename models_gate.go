//go:build !ios_extension && !sidecar_http

// ComputeModelGate (DESIGN-COMPUTE §16.4, D-CACL-4; CACL-M11-01): which inference may run on this device, by the four
// limits D-CACL-4 names, the network's assurance_floor and providers and the person's tee_only and allow, and by the
// privacy tiers that both have on (§59.5, which replaced tee_only: Not private off), the one check
// the router and the gateway ask before a call (INFER §6.4, GW §8.6):
//
//	local   passes the floor, the providers and tee_only whatever they say, since nothing leaves the device (CO-9,
//	        D-INFER-7), and is checked against allow alone
//	remote  its label at or above the network's floor (none < AP < A1 < A2), and AP where the person's tee_only is set;
//	        its provider among the network's providers, `*` for every one; its name matching one of allow's globs
//
// A glob is never read as a label (R1-56: SayGM's -tee names are labeled none), so TEE-only is tee_only or the floor,
// never a glob. The network's two come from its compute block through ComputePolicyView.NetworkModels (CACL-M12-03),
// which the router reads at each check through its compute block source, and where a network has no block, or its
// block leaves them out, they are CO-18's defaults, none and `*` (Q-CACL-3's (a)); a device that has not read its head
// refuses every remote model rather than reading the defaults (ErrComputePolicyUnread). A refusal names its rule,
// floor, provider, tee_only or allow, for the router's error. A key that does not read refuses every model under rule
// allow, the closed reading. An enclave enforces its sponsor's key, read from the vault as their other devices read
// it (ENC's).
//
// A gate is a value built for one check or one run: safe for concurrent use, since nothing changes it.

package sidecar

import (
	"errors"
	"fmt"
	"slices"
)

// The rule a refusal names (§16.4; D-CACL-4).
type ComputeModelRule string

const (
	// The network's assurance_floor.
	ComputeModelRuleFloor ComputeModelRule = "floor"
	// The network's providers.
	ComputeModelRuleProvider        ComputeModelRule = "provider"
	ComputeModelRuleProviderStopped ComputeModelRule = "provider_stopped"
	ComputeModelRuleProviderPaused  ComputeModelRule = "provider_paused"
	// The person's tiers or the network's, one of which has the model's tier off (§59.5).
	ComputeModelRuleTier ComputeModelRule = "tier"
	// The older name of that rule, from when Not private off was tee_only.
	ComputeModelRuleTeeOnly = ComputeModelRuleTier
	// The person's allow.
	ComputeModelRuleAllow ComputeModelRule = "allow"
	// The person's settings, which a device that counts no longer wrote last and which aren't known to their end: they
	// wait for the person's answer (models_member_unconfirmed.go).
	ComputeModelRuleToConfirm ComputeModelRule = "settings_to_confirm"
)

// A model the gate refuses: ComputeModelRefusedError says by which rule.
var ErrComputeModelRefused = errors.New("model refused")

// A refusal, naming its rule and why, never the person's globs.
type ComputeModelRefusedError struct {
	Rule   ComputeModelRule
	Reason string
}

// The rule and why.
func (self *ComputeModelRefusedError) Error() string {
	return fmt.Sprintf("%s by rule %s: %s", ErrComputeModelRefused, self.Rule, self.Reason)
}

// ErrComputeModelRefused.
func (self *ComputeModelRefusedError) Unwrap() error {
	return ErrComputeModelRefused
}

// The network's part of the gate: its assurance_floor and providers, as its compute block gives them.
type ComputeNetworkModels struct {
	Residency ComputeResidency
	// The tiers its members may use; nil is every one.
	Tiers []ModelTier
	// The network said anonymous_private false and nobody has set its tiers since: a private run takes no machine whose
	// holder isn't named.
	PrivateNamedOnly bool
	// The signed policy's request alone grants no exception. Both
	// proofs are device-local and supplied only by the trusted source
	// for the current auth pin. Missing proof keeps the rule in force.
	AnonymousEu              bool
	outsideEuAndUk           bool
	ownerApprovedAnonymousEu bool
	// AnonymousEu is on in the current policy and no Owner's device
	// turned it on, which the refusal says, since saving it again
	// approves nothing.
	unapprovedAnonymousEu bool
	// True only when the signed projection is enforced by a current
	// compatible broker, or no broker projection applies to the path.
	ResidencyEnforced bool
	// The Team's routing restriction. Empty means any.
	Egress AclComputeModelEgress
	// none, AP, A1 or A2.
	Floor ComputeLabel
	// Provider slugs, `*` for every one, and AclComputeNoProviderKeys beside them; empty names none.
	Providers     []string
	DirectStopped []string
	DirectPaused  []string
}

// CO-18's defaults, which a network with no compute block takes: every label and every provider (Q-CACL-3's (a)).
func DefaultComputeNetworkModels() *ComputeNetworkModels {
	return &ComputeNetworkModels{Floor: ComputeLabelNone, Providers: []string{computeEveryProvider}}
}

// D-CACL-4's four limits for one device and one person.
type ComputeModelGate struct {
	residency            bool
	unsupportedResidency bool
	floor                ComputeLabel
	providers            []string
	directStopped        []string
	directPaused         []string
	// the tiers the person and the network both have on, and the network's own
	tiers        []ModelTier
	networkTiers []ModelTier
	// nil allows every model
	allow []string
	// the key did not read, and nothing is allowed; or it waits for the person's answer, and why
	unreadable bool
	toConfirm  string
	// only how calls leave this device waits, so a local model runs
	localRuns bool
	infer     *InferSettings
}

// The gate over the network's floor and providers, nil for CO-18's defaults, and the person's key as read, nil for the
// defaults. infer holds names to §6.3's grammar; nil is its defaults.
func NewComputeModelGate(network *ComputeNetworkModels, key *HarnessModelsKeyRead, infer *InferSettings) *ComputeModelGate {
	if network == nil {
		network = DefaultComputeNetworkModels()
	}
	if infer == nil {
		infer = DefaultInferSettings()
	}
	gate := &ComputeModelGate{floor: network.Floor, providers: slices.Clone(network.Providers), directStopped: slices.Clone(network.DirectStopped), directPaused: slices.Clone(network.DirectPaused), infer: infer}
	gate.tiers, gate.networkTiers = modelTiersOnOf(nil, network.Tiers), network.Tiers
	gate.residency = network.Residency != ""
	gate.unsupportedResidency = gate.residency && !network.ResidencyEnforced
	if key != nil {
		gate.unreadable = key.Unreadable && !(key.ToConfirm && key.LocalRuns)
		if key.ToConfirm {
			gate.toConfirm, gate.localRuns = key.Reason, key.LocalRuns
		}
		if key.Key != nil {
			gate.tiers = modelTiersOnOf(key.Key.TiersOn(), network.Tiers)
			gate.residency = gate.residency || key.Key.Residency != ""
			if key.Key.Allow != nil {
				gate.allow = slices.Clone(key.Key.Allow)
			}
		}
	}
	return gate
}

// The network's floor and providers, and whether Not private is off, as INFER's catalog limits its list by them
// (InferCatalog.Limit); allow, which names models rather than labels, it checks through Allows.
func (self *ComputeModelGate) Assurance() *ComputeAssurance {
	return &ComputeAssurance{Floor: self.floor, Providers: slices.Clone(self.providers), TeeOnly: !slices.Contains(self.tiers, ModelTierNotPrivate)}
}

// Nil where a use of tier is on for the person and their network; else the refusal, naming whose switch it is. tier is
// this device's own word (modelTierOf and its like), never a server's.
func (self *ComputeModelGate) AllowsTier(tier ModelTier) error {
	switch {
	case !tier.Valid():
		return &ComputeModelRefusedError{Rule: ComputeModelRuleTier, Reason: "it has no privacy tier"}
	case !modelTierOn(self.networkTiers, tier):
		return &ComputeModelRefusedError{Rule: ComputeModelRuleTier, Reason: "your network turned " + tier.Words() + " off"}
	case !slices.Contains(self.tiers, tier):
		return &ComputeModelRefusedError{Rule: ComputeModelRuleTier, Reason: tier.Words() + " is off in your model settings"}
	}
	return nil
}

// AllowsTier for a web search engine of tier. An engine carries no label, so a network's floor above none, which leaves
// out everything that is Not private, binds it as Not private off does (§47.6, §59.5).
func (self *ComputeModelGate) AllowsSearch(tier ModelTier) error {
	if self.floor != ComputeLabelNone && tier == ModelTierNotPrivate {
		return &ComputeModelRefusedError{Rule: ComputeModelRuleFloor, Reason: "your network lets nothing that is Not private read your work"}
	}
	return self.AllowsTier(tier)
}

// Nil where a model named name, of label, may run here; else a *ComputeModelRefusedError naming the rule, or a name
// outside §6.3's grammar. name is the canonical name the call runs, which the router resolves an alias to first; the
// provider is its first part.
func (self *ComputeModelGate) Allows(name string, label ComputeLabel) error {
	parsed, err := InferParseModelName(name, self.infer)
	if err != nil {
		return err
	}
	refuse := func(rule ComputeModelRule, reason string) error {
		return &ComputeModelRefusedError{Rule: rule, Reason: reason}
	}
	local := parsed.Provider == computeLocalProvider
	switch {
	case !label.Valid():
		return refuse(ComputeModelRuleFloor, "an unknown label")
	case local != (label == ComputeLabelLocal):
		return refuse(ComputeModelRuleFloor, "the local label is this device's models' alone")
	}
	if !local {
		switch {
		case self.unsupportedResidency:
			return refuse(ComputeModelRuleFloor, "this device can't check your network's rule for where models may run yet")
		case self.residency && label == ComputeLabelNone:
			return refuse(ComputeModelRuleFloor, "the rule for where models may run needs a TEE, and this model has none")
		case !label.Meets(self.floor):
			return refuse(ComputeModelRuleFloor, computeFloorRefusal(self.floor))
		case computeProvidersRefusal(self.providers, parsed.Provider) != "":
			return refuse(ComputeModelRuleProvider, computeProvidersRefusal(self.providers, parsed.Provider))
		case label == ComputeLabelNone && slices.Contains(self.directStopped, parsed.Provider):
			return refuse(ComputeModelRuleProviderStopped, "your network stopped using "+inferProviderWord(parsed.Provider))
		case label == ComputeLabelNone && slices.Contains(self.directPaused, parsed.Provider):
			return refuse(ComputeModelRuleProviderPaused, inferProviderWord(parsed.Provider)+" is paused for your network")
		}
	}
	// what this device can say from the label alone: a model outside protected hardware is Not private whatever its
	// provider is listed as, and one on this device is Enterprise privacy. The caller holds the rest to AllowsTier
	tierRefusal := error(nil)
	switch label {
	case ComputeLabelNone:
		tierRefusal = self.AllowsTier(ModelTierNotPrivate)
	case ComputeLabelLocal:
		tierRefusal = self.AllowsTier(ModelTierEnterprise)
	}
	switch {
	case self.toConfirm != "" && !(local && self.localRuns):
		return refuse(ComputeModelRuleToConfirm, self.toConfirm)
	case tierRefusal != nil:
		return tierRefusal
	case self.unreadable:
		return refuse(ComputeModelRuleAllow, "the models key does not read")
	case self.allow == nil:
		return nil
	case slices.ContainsFunc(self.allow, func(glob string) bool { return harnessModelsGlobMatch(glob, name) }):
		return nil
	}
	return refuse(ComputeModelRuleAllow, "no glob of allow matches it")
}
