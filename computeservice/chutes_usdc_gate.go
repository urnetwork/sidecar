// Chutes eligibility under G-PROV-chutes or the K-112 fallback. The account verifier and technical gate independently attest to
// the configured production account. The signed TEE policy separately authorizes publication of its model rows.
//
// Three boundaries ask it, each answering from both checks on the clock read after each: before a production policy is
// signed (qualified) or published (eligible, over the policy's signed bytes); at each catalog boundary under a
// production policy (eligibleUntil, the instant the earlier result or the policy expires); and for each new call
// (chutes_usdc_account.go's admission).

package computeservice

import (
	"context"
	"time"

	"github.com/urnetwork/sidecar"
)

// The account binding and exclusive expiry established by one approved evidence verifier.
type computeChutesUsdcEvidence struct {
	account   computeUsdcAccountRef
	expiresAt time.Time
}

// Checks scope and freshness of the verified result at the time it will be used.
func (self computeChutesUsdcEvidence) currentFor(account computeUsdcAccountRef, now time.Time) bool {
	return self.account == account && !self.expiresAt.IsZero() && now.Before(self.expiresAt)
}

// The deployment supplies an advancing clock and independent verifiers after the authorities are approved.
// Each verifier authenticates its evidence and returns the account binding and verified expiry, or refuses.
// The technical check receives the TEE provider definition so it can validate coverage of that definition.
type computeChutesUsdcGate struct {
	account             computeUsdcAccountRef
	now                 func() time.Time
	verifyAccount       func(context.Context, computeUsdcAccountRef, time.Time) (computeChutesUsdcEvidence, error)
	verifyTechnicalGate func(context.Context, computeUsdcAccountRef, *sidecar.ComputePolicyProvider, time.Time) (computeChutesUsdcEvidence, error)
}

// Checks both independent inputs before signing a production policy.
func (self computeChutesUsdcGate) qualified(ctx context.Context, provider *sidecar.ComputePolicyProvider) bool {
	if self.now == nil {
		return false
	}
	return self.qualifiedAt(ctx, provider, self.now(), time.Time{})
}

// Rechecks the two independent bindings and any signed policy expiry after the blocking checks.
func (self computeChutesUsdcGate) qualifiedAt(ctx context.Context, provider *sidecar.ComputePolicyProvider,
	startedAt time.Time, policyExpiresAt time.Time) bool {
	return !self.qualifiedUntil(ctx, provider, startedAt, policyExpiresAt).IsZero()
}

// The exclusive instant until which the two independent bindings qualify provider: the earlier of the verified
// account's and technical result's expiries, cut to policyExpiresAt where one is set, once both checks pass on the
// clock read after each. The zero time where either check refuses or binds another account, the clock steps back,
// ctx ends, or the policy expires first. Never zero once both pass, since each expiry is after the last clock read.
func (self computeChutesUsdcGate) qualifiedUntil(ctx context.Context, provider *sidecar.ComputePolicyProvider,
	startedAt time.Time, policyExpiresAt time.Time) time.Time {
	if !computeChutesUsdcGateCurrent(ctx, startedAt, startedAt, policyExpiresAt) ||
		self.account.provider != ComputeProviderIdChutes || !self.account.valid() ||
		provider == nil || provider.Id != string(ComputeProviderIdChutes) || len(provider.Models) == 0 ||
		self.verifyAccount == nil || self.verifyTechnicalGate == nil {
		return time.Time{}
	}

	accountEvidence, err := self.verifyAccount(ctx, self.account, startedAt)
	accountCheckedAt := self.now()
	if err != nil || !computeChutesUsdcGateCurrent(ctx, startedAt, accountCheckedAt, policyExpiresAt) ||
		!accountEvidence.currentFor(self.account, accountCheckedAt) {
		return time.Time{}
	}
	technicalEvidence, err := self.verifyTechnicalGate(ctx, self.account, provider, accountCheckedAt)
	finishedAt := self.now()
	if err != nil || !computeChutesUsdcGateCurrent(ctx, accountCheckedAt, finishedAt, policyExpiresAt) ||
		!accountEvidence.currentFor(self.account, finishedAt) || !technicalEvidence.currentFor(self.account, finishedAt) {
		return time.Time{}
	}
	until := accountEvidence.expiresAt
	if technicalEvidence.expiresAt.Before(until) {
		until = technicalEvidence.expiresAt
	}
	if !policyExpiresAt.IsZero() && policyExpiresAt.Before(until) {
		until = policyExpiresAt
	}
	return until
}

// Until when the gate qualifies Chutes for the line policy pins, in the form a catalog boundary asks of each TEE
// provider a production policy pins (teep-m12b-catalog's per-provider eligibility): the earlier of the two verified
// results' expiries, within the policy's not_after. The zero time where policy is nil, provider is not policy's own
// Chutes line, or the gate does not qualify it now. The caller verified policy and reads its own clock after this
// answers, so a row it lists never outlives the instant answered.
func (self computeChutesUsdcGate) eligibleUntil(ctx context.Context, policy *sidecar.ComputePolicy,
	provider *sidecar.ComputePolicyProvider) time.Time {
	if self.now == nil || policy == nil || provider == nil || provider != policy.Provider(string(ComputeProviderIdChutes)) {
		return time.Time{}
	}
	return self.qualifiedUntil(ctx, provider, self.now(), policy.NotAfter())
}

// A timed check may proceed on the same or a later clock sample before the applicable policy expiry.
func computeChutesUsdcGateCurrent(ctx context.Context, previous time.Time, now time.Time, policyExpiresAt time.Time) bool {
	return ctx.Err() == nil && !now.IsZero() && !now.Before(previous) &&
		(policyExpiresAt.IsZero() || now.Before(policyExpiresAt))
}

// Checks the newest policy's signed bytes at the publication boundary. The caller supplies the deployment verifier
// and the policy selected by its monotonic current-policy source. Normal catalog checks still apply to each row.
func (self computeChutesUsdcGate) eligible(ctx context.Context, verifier *sidecar.ComputePolicyVerifier,
	document []byte, signature []byte) bool {
	if self.now == nil || ctx.Err() != nil || verifier == nil || verifier.Staging() ||
		verifier.Namespace() != sidecar.ComputePolicyNamespace {
		return false
	}
	verifyStartedAt := self.now()
	if verifyStartedAt.IsZero() {
		return false
	}
	policy, err := verifier.Verify(document, signature, verifyStartedAt)
	if err != nil {
		return false
	}
	verifiedAt := self.now()
	if !computeChutesUsdcGateCurrent(ctx, verifyStartedAt, verifiedAt, policy.NotAfter()) {
		return false
	}
	return self.qualifiedAt(ctx, policy.Provider(string(ComputeProviderIdChutes)), verifiedAt, policy.NotAfter())
}
