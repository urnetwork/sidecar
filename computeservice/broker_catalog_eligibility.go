// A TEE provider's production eligibility at the broker's catalog (DESIGN-SECOND-PASS entry 10; §4.7's gates as the
// 2026-12-07 plan revises them, TEE-LAUNCH-M12B's catalog row and its implementation boundaries for the revised gate).
// The signed policy pins a provider's models, label and profiles, and proves nothing more: no gate result, no account,
// no fresh technical check. So beside the policy's pins, a TEE row reaches a production catalog only while its
// provider's own production gate passes now:
//
//   - Chutes: K-112's two independent results, a verified USDC account and a verified technical check, each current;
//     the signed pin never stands in for either, and no historical gamma setting or generic pass record does;
//   - any other TEE provider: its own gate, G-PROV-<slug>, which for the unnamed provider waits on K-104 to K-110 and
//     its naming on K-109, so its rows stay out until then.
//
// A failed, expired or absent gate keeps the provider's rows out of production whatever the policy pins, and a gate
// that lapses withdraws them at every boundary the catalog has: the build, the prune, the publication and each reply of
// GET compute/v1/catalog, so a version published while the gate passed never answers a row once it fails. Joining
// takes a passing gate and a policy that pins the provider, never a release (TEEP-11): the next build lists its rows.
//
// The deployment answers each gate through ComputeCatalogTeeEligibility. A policy signed under the staging namespace
// asks no gate: staging and CI run a provider's adapter against its development account (TEEP-11's first step), and the
// staging policy alone decides what they list. Under any other namespace, the production one, a deployment that
// installs no eligibility lists no TEE row: the fail-closed answer until a gate's verifiers are approved and installed.
// A provider the policy pins stays a TEE provider whatever its gate answers, so its rows never fall back to direct ones
// (computeCatalogDirectTeeReason).
//
// Every log line a refusal here writes is a fixed reason that names no provider or model: a staging-only identifier
// must not reach a production log through a refused row.

package computeservice

import (
	"bytes"
	"context"
	"slices"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The fixed reasons a TEE row is left out while its provider's production gate does not pass, and while its provider
// offers less isolation than its signed label promises.
const (
	computeCatalogTeeEligibilityReason = "a TEE provider lacks current production eligibility"
	computeCatalogTeeIsolationReason   = "a TEE model is offered below the isolation its signed label promises"
)

// The instant, exclusive, until which provider's production gate passes for the line policy pins (see the file header):
// for Chutes, the earlier expiry of K-112's verified account and technical results. The zero time where the gate does
// not pass, cannot be read, or ctx ends. Called at each catalog boundary under a production policy, once for each TEE
// provider the policy pins and before the boundary reads its clock, so it answers from the gate's latest verified
// results rather than verifying anew, within ctx's bound. Safe for concurrent use.
type ComputeCatalogTeeEligibility func(ctx context.Context, policy *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) time.Time

// The policy, gate results and clock for one catalog boundary. Immutable once read.
type computeCatalogPolicyView struct {
	// the policy that names one of two colliding ids. After a gate call only a verified confirmation can name one.
	given *sidecar.ComputePolicy
	// the latest policy where a verifier attached its signature, else nil
	verified *sidecar.ComputePolicy
	// the earlier policy if confirmation failed. Neither policy can approve a TEE row, but both reserve their ids.
	prior *sidecar.ComputePolicy
	// whether the initial verified policy requires a production gate for each TEE provider
	production bool
	// under a production policy, the instant each pinned provider's gate stops passing, by provider id; a provider
	// absent here does not pass
	eligibleUntils map[string]time.Time
	// the clock, read after the policy and every gate answered
	now time.Time
}

// The instant a gate of independent results passes until: the earliest result's expiry, or the zero time where any
// result is absent (zero) or none is given. K-112's Chutes gate is two such results, its verified USDC account and its
// verified technical check, so either alone passes nothing and the earlier expiry withdraws the rows.
func ComputeCatalogGateUntil(results ...time.Time) time.Time {
	if len(results) == 0 {
		return time.Time{}
	}
	until := results[0]
	for _, result := range results {
		if result.IsZero() {
			return time.Time{}
		}
		if result.Before(until) {
			until = result
		}
	}
	return until
}

// The view args judges by: its Policy, else one of no policy.
func (self *computeCatalogBuildArgs) view() *computeCatalogPolicyView {
	if self.Policy == nil {
		return &computeCatalogPolicyView{eligibleUntils: map[string]time.Time{}}
	}
	return self.Policy
}

// Installs the production gates GET /v1/catalog answers TEE rows by (see the file header), the job's TeeEligibility
// for the engine: the deployment's host calls it once at start, before it serves. Until it does, or after it installs
// nil, a production policy's TEE rows are left out of every reply. Safe for concurrent use.
func (self *ComputeEngine) SetCatalogTeeEligibility(eligibility ComputeCatalogTeeEligibility) {
	self.catalog.eligibility.Store(&eligibility)
}

// The production gates installed for the engine's replies, nil for none.
func (self *computeCatalogCache) teeEligibility() ComputeCatalogTeeEligibility {
	if eligibility := self.eligibility.Load(); eligibility != nil {
		return *eligibility
	}
	return nil
}

// Why a TEE row of the current catalog may not be admitted now, by the same view GET /v1/catalog answers by: its
// pin, label, live profile, production gate and route, and so the reason a TEE call's admission refuses a model the
// version it names still lists after its gate lapsed or its pin was withdrawn. Empty where it may; the reason is one
// of the fixed ones, naming no provider or model.
func (self *ComputeEngine) computeCatalogTeeRefusal(ctx context.Context, row *protocol.InferCatalogModel) string {
	if row.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE {
		return computeCatalogTeePolicyReason
	}
	return computeCatalogReadPolicyView(ctx, self.deps.Policy, self.catalog.teeEligibility(), self.clock.Now).refusal(row)
}

// Two verified, immutable snapshots may be separate parses of the same signed policy. A version alone cannot
// identify the signed bytes or the signer that authorized them.
func computeCatalogSamePolicy(first *sidecar.ComputePolicy, last *sidecar.ComputePolicy) bool {
	if first == nil || last == nil {
		return false
	}
	return first == last || first.Signer() == last.Signer() &&
		bytes.Equal(first.Document(), last.Document()) && bytes.Equal(first.Signature(), last.Signature())
}

// A gate can take time to answer. Confirm its policy once after all the gates return, then sample the clock.
// If the policy changed, disappeared or could not be confirmed within ctx, leave approval to a later boundary.
func computeCatalogReadPolicyView(ctx context.Context, read func() *sidecar.ComputePolicy, eligibility ComputeCatalogTeeEligibility, now func() time.Time) *computeCatalogPolicyView {
	view := &computeCatalogPolicyView{eligibleUntils: map[string]time.Time{}}
	if read != nil {
		view.given = read()
	}
	view.verified = computeCatalogVerifiedPolicy(view.given)
	if view.verified != nil && view.verified.Signer().Namespace != sidecar.ComputePolicyStagingNamespace {
		view.production = true
		asked := false
		for _, provider := range view.verified.Providers {
			if provider == nil || eligibility == nil {
				continue
			}
			asked = true
			if until := eligibility(ctx, view.verified, provider); !until.IsZero() {
				view.eligibleUntils[provider.Id] = until
			}
		}
		if asked {
			first := view.verified
			view.verified = computeCatalogVerifiedPolicy(read())
			view.given = view.verified
			if ctx.Err() != nil || !computeCatalogSamePolicy(first, view.verified) {
				view.prior = first
				clear(view.eligibleUntils)
			}
		}
	}
	view.now = now()
	return view
}

// Either verified snapshot reserves a TEE provider's id against Direct fallback and keeps its names out of
// normalization diagnostics. Only teeLabel can approve a TEE row.
func (self *computeCatalogPolicyView) teeProvider(provider ComputeProviderId) *sidecar.ComputePolicyProvider {
	if self.verified != nil {
		if pinned := self.verified.Provider(string(provider)); pinned != nil {
			return pinned
		}
	}
	if self.prior != nil {
		return self.prior.Provider(string(provider))
	}
	return nil
}

// The label a TEE row of provider's model part, under its provider's id, takes from the verified policy, or where it
// takes none the fixed reason it is left out: no current pin, label or live profile, else under a production policy
// the provider's gate, which must pass at the view's clock.
func (self *computeCatalogPolicyView) teeLabel(provider *sidecar.ComputePolicyProvider, part string, id string) (sidecar.ComputeLabel, string) {
	policy := self.verified
	now := self.now
	if self.prior != nil || policy == nil || provider == nil || id == "" || provider.ProviderModelId(part) != id || now.IsZero() || !policy.Current(now) {
		return "", computeCatalogTeePolicyReason
	}
	if provider.Label != sidecar.ComputeLabelA1 && provider.Label != sidecar.ComputeLabelAp {
		return "", computeCatalogTeePolicyReason
	}
	nowMs := now.UnixMilli()
	live := slices.ContainsFunc(provider.Profiles, func(profile *sidecar.ComputePolicyProfile) bool {
		return profile != nil && nowMs < profile.ExpiresMs && !policy.ProfileRevoked(profile.Id)
	})
	if !live {
		return "", computeCatalogTeePolicyReason
	}
	// a provider absent from eligibleUntils compares to the zero time, which no clock is before
	if self.production && !now.Before(self.eligibleUntils[provider.Id]) {
		return "", computeCatalogTeeEligibilityReason
	}
	return provider.Label, ""
}

// Which condition, if any, rules out keeping an already priced row with its original metadata: a TEE row's pin, label,
// profile, gate and serving-code mark as teeLabel judges them, and no direct route on it, since a TEE model's route is
// the policy's alone (§6.6); a direct row of a provider the policy pins as TEE.
func (self *computeCatalogPolicyView) refusal(row *protocol.InferCatalogModel) string {
	provider := ComputeProviderId(row.GetProvider())
	switch row.GetKind() {
	case protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE:
		label, reason := self.teeLabel(self.teeProvider(provider), row.GetModel(), row.GetProviderModelId())
		if label == "" {
			return reason
		}
		if row.GetLabel() != string(label) || row.GetServingCodeUnmeasured() != (label == sidecar.ComputeLabelAp) ||
			row.GetHost() != "" || row.GetReceiverHotkey() != "" || len(row.GetTargets()) != 0 {
			return computeCatalogTeePolicyReason
		}
	case protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT:
		if self.teeProvider(provider) != nil {
			return computeCatalogDirectTeeReason
		}
	}
	return ""
}

// Filters a caller-owned answer in place, keeping its version, sections and the order and prices of its retained rows.
func (self *computeCatalogPolicyView) filter(answer *protocol.InferCatalogAnswer) {
	answer.Models = slices.DeleteFunc(answer.Models, func(row *protocol.InferCatalogModel) bool {
		return self.refusal(row) != ""
	})
}
