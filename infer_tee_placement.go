//go:build !ios_extension && !sidecar_http

// What the catalog may offer, and what a specific verified chip may
// actually process. A seller claim never creates custody evidence.
package sidecar

import (
	"context"
	"errors"
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// Values shared by the catalog and the model record (§5.8).
const (
	inferTeeAnonymous    = "anonymous"
	inferTeeCustodian    = "custodian"
	inferTierInteractive = "interactive"
	inferTierBatch       = "batch"
)

// Prices per million tokens for one advertised tier. Routing also
// requires independent price confirmation against the seller.
type InferOfferTier struct {
	Name                         string `json:"name"`
	WindowSeconds                int64  `json:"window_seconds,omitempty"`
	InputNanoUsdPerMillion       int64  `json:"input_nano_usd_per_million"`
	OutputNanoUsdPerMillion      int64  `json:"output_nano_usd_per_million"`
	CachedInputNanoUsdPerMillion int64  `json:"cached_input_nano_usd_per_million"`
}

// Refuse control characters and directional overrides in displayed claims.
func inferTeeText(text string, limit int) bool {
	return len(text) <= limit && strings.TrimSpace(text) == text && utf8.ValidString(text) && strings.IndexFunc(text, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

// Legacy interactive prices are authoritative for compatibility. An
// anonymous claim stays anonymous and a claimed custodian also stays
// anonymous until confirmed independently at the instance.
func (self *InferCatalogEntry) readPlacementClaims(model *protocol.InferCatalogModel, settings *InferSettings) error {
	if self.Kind != InferCatalogKindTee {
		return nil
	}
	remote := self.Remote
	remote.Holder = inferTeeAnonymous
	if inferTeeText(model.GetRegion(), settings.NameMaxByteCount) {
		remote.RegionClaim = model.GetRegion()
	}
	seen := map[string]bool{}
	for _, tier := range model.GetTiers() {
		name := tier.GetName()
		if tier == nil || seen[name] || name != inferTierInteractive && name != inferTierBatch || tier.GetWindowSeconds() < 0 ||
			(name == inferTierBatch) != (tier.GetWindowSeconds() > 0) || tier.GetWindowSeconds() > int64((time.Duration(math.MaxInt64))/time.Second) ||
			tier.GetInputNanoUsdPerMillion() < 0 || tier.GetOutputNanoUsdPerMillion() < 0 || tier.GetCachedInputNanoUsdPerMillion() < 0 {
			return errors.New("invalid or repeated TEE tier")
		}
		seen[name] = true
		if name == inferTierInteractive && (tier.GetInputNanoUsdPerMillion() != remote.InputNanoUsdPerMillion || tier.GetOutputNanoUsdPerMillion() != remote.OutputNanoUsdPerMillion || tier.GetCachedInputNanoUsdPerMillion() != remote.CachedInputNanoUsdPerMillion) {
			return errors.New("the TEE interactive prices disagree")
		}
		remote.Tiers = append(remote.Tiers, InferOfferTier{Name: name, WindowSeconds: tier.GetWindowSeconds(), InputNanoUsdPerMillion: tier.GetInputNanoUsdPerMillion(), OutputNanoUsdPerMillion: tier.GetOutputNanoUsdPerMillion(), CachedInputNanoUsdPerMillion: tier.GetCachedInputNanoUsdPerMillion()})
	}
	if seen[inferTierBatch] && !seen[inferTierInteractive] {
		return errors.New("batch without an interactive tier")
	}
	return nil
}

// Display the distinction without giving a seller credit for proving a
// location. Non-TEE routes have no holder label.
func InferHolderLine(label ComputeLabel, attestation *protocol.AttestationResult) string {
	if label != ComputeLabelAp && label != ComputeLabelA1 && label != ComputeLabelA2 {
		return ""
	}
	line := string(label) + " · anonymous holder"
	if attestation.GetLabel() == string(label) && attestation.GetHolder() == inferTeeCustodian && attestation.GetCustodian() != "" {
		line = string(label) + " · custodian: " + ApprovalPrintable(attestation.GetCustodian())
	}
	if claim := attestation.GetRegionClaim(); claim != "" {
		line += " · seller says it’s in " + ApprovalPrintable(claim)
	}
	return line
}

// A custody verifier's local result. No raw chip identifier, owner proof
// or member restriction is sent to the seller or put into a model record.
type inferTeeCustody struct {
	licenseRequired  bool
	licenseVerified  bool
	prohibitedEntity bool
	name             string
	place            string
	country          string
	eea              bool
	chipKind         string
	chipId           string
	policy           *ComputePolicy
	expires          time.Time
}

// Current proof, under the same verified policy and for this physical
// endpoint only. Evidence that is missing means anonymous, and evidence
// that is there but not valid refuses the host (unread).
func (self *inferTeeCustody) valid(pass *AttestPass, policy *ComputePolicy, now time.Time) bool {
	return self != nil && policy != nil && self.policy == policy && policy.Current(now) && clockBeforeEnd(now, self.expires) &&
		pass != nil && self.chipKind == pass.ChipKind && self.chipId != "" && self.chipId == pass.ChipId &&
		self.name != "" && self.place != "" && computeResidencyCountry(self.country)
}

// Device-only data revalidated through the last check before sealing.
type inferTeePlacement struct {
	network ComputeResidency
	member  ComputeResidency
	// a private run takes a named holder's machine alone: a network's older word (ComputeNetworkModels)
	privateNamedOnly bool
	anonymousEu      bool
	unapprovedEu     bool
	outsideEuAndUk   bool
	private          bool
}

// A model gate supplies its immutable network and member snapshot.
func inferTeePlacementOf(network *ComputeNetworkModels, key *HarnessModelsKeyRead) inferTeePlacement {
	var result inferTeePlacement
	if network != nil {
		result.network = network.Residency
		result.privateNamedOnly = network.PrivateNamedOnly
		result.outsideEuAndUk = network.outsideEuAndUk
		result.anonymousEu = network.AnonymousEu && network.ownerApprovedAnonymousEu
		result.unapprovedEu = network.AnonymousEu && network.unapprovedAnonymousEu
	}
	if key != nil && key.Key != nil {
		result.member = key.Key.Residency
	}
	return result
}

// The intersection can only narrow the network's choice. The region
// claim does not enter this decision, including for a negative list.
func (self inferTeePlacement) refusal(custody *inferTeeCustody) string {
	if reason := custody.refusal(); reason != "" {
		return reason
	}
	if custody != nil {
		if !self.network.AllowsCustodian(custody.country, custody.eea) || !self.member.AllowsCustodian(custody.country, custody.eea) {
			return "the rule for where models may run excludes where this machine is"
		}
		return ""
	}
	switch {
	case self.network != "" || self.member != "":
		return "the rule for where models may run needs a machine that a named company holds"
	case self.private && self.privateNamedOnly:
		return "the network keeps private runs from a machine whose holder isn't named"
	case !self.outsideEuAndUk && !self.anonymousEu && self.unapprovedEu:
		return "anonymous_eu is on, but not by a current device of the network's Owner, who can approve it by turning it off and on again"
	case !self.outsideEuAndUk && !self.anonymousEu:
		return "anonymous_eu has no verified exception for this network"
	}
	return ""
}

// Preserve the stricter of the initial and current private marks.
func (self *inferSourceChecker) currentPlacement(ctx context.Context, call *InferCall) (inferTeePlacement, error) {
	network, err := self.sources.ComputeBlock.ComputeNetworkModels(ctx)
	if err != nil {
		return inferTeePlacement{}, err
	}
	key, err := self.sources.ModelsKey.ModelsKey(ctx)
	if err != nil {
		return inferTeePlacement{}, err
	}
	marks, err := self.callMarks(ctx, call.Request)
	if err != nil {
		return inferTeePlacement{}, err
	}
	if key != nil && key.Unreadable || network != nil && network.Residency != "" && !network.ResidencyEnforced {
		return inferTeePlacement{}, ErrComputeResidency
	}
	placement := inferTeePlacementOf(network, key)
	placement.private = call.placement.private || HarnessMarkOf(marks)&HarnessMarkPrivate != 0
	return placement, nil
}

// A warm admission, a move at capacity and a new call all re-evaluate
// which instances they may use. Failure is decided before sealing.
func (self *InferCall) placementAllows(ctx context.Context, inv *inferTeeVerifiedInvocation, now time.Time) error {
	current, err := self.placementNow(ctx)
	if err != nil {
		return err
	}
	return self.allowsVerifiedPlacement(current, inv, now)
}

// Read one snapshot for a draw, and a new one at each actual send.
// Never read a person's vault once per candidate on an untrusted list.
func (self *InferCall) placementNow(ctx context.Context) (inferTeePlacement, error) {
	if self.placementSource != nil {
		current, err := self.placementSource.currentPlacement(ctx, self)
		if err != nil {
			return inferTeePlacement{}, newInferError(InferErrorTeeUnverified, "the current placement rules do not read")
		}
		return current, nil
	}
	return self.placement, nil
}

// Both the initial and the current restrictions apply, including
// positive proof for an A2 floor and denials for known host regions.
func (self *InferCall) allowsVerifiedPlacement(current inferTeePlacement, inv *inferTeeVerifiedInvocation, now time.Time) error {
	if inv == nil {
		return newInferError(InferErrorTeeUnverified, "missing verified instance")
	}
	if self.Entry != nil && self.Entry.Remote != nil {
		if reason := inferTeePlaceRefusal(self.Entry.Remote.RegionClaim); reason != "" {
			return newInferError(InferErrorTeeUnverified, "%s", reason)
		}
	}
	proof := inv.currentCustody(now)
	if inv.custody != nil && proof == nil {
		// not an anonymous holder's: the rules for those never apply
		return newInferError(InferErrorTeeUnverified, "custody evidence expired")
	}
	if cause := current.refusal(proof); cause != "" {
		return newInferError(InferErrorTeeUnverified, "%s", cause)
	}
	if cause := self.placement.refusal(proof); cause != "" {
		return newInferError(InferErrorTeeUnverified, "%s", cause)
	}
	if self.Floor == ComputeLabelA2 && proof == nil {
		return newInferError(InferErrorTeeUnverified, "the A2 floor requires custody evidence")
	}
	return nil
}

// Evidence bound under an older policy cannot carry a name forward.
func (self *inferTeeVerifiedInvocation) currentCustody(now time.Time) *inferTeeCustody {
	if self.custody != nil && self.scope != nil && self.custody.policy == self.scope.policy && clockBeforeEnd(now, self.custody.expires) {
		return self.custody
	}
	return nil
}

// No catalog can certify a holder. Show a region as what the seller
// says, and replace this line at call time only with the verified receipt.
func InferCatalogHolderLine(label ComputeLabel, remote *InferRemoteModel) string {
	claim := ""
	if remote != nil {
		claim = remote.RegionClaim
	}
	return InferHolderLine(label, &protocol.AttestationResult{Label: string(label), Holder: inferTeeAnonymous, RegionClaim: claim})
}
