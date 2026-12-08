// Chutes production eligibility under K-112. The account verifier and technical gate independently attest to
// the configured production account. The signed TEE policy separately authorizes publication of its model rows.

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

// Checks both K-112 inputs before signing a production policy.
func (self computeChutesUsdcGate) qualified(ctx context.Context, provider *sidecar.ComputePolicyProvider) bool {
	if self.now == nil {
		return false
	}
	return self.qualifiedAt(ctx, provider, self.now(), time.Time{})
}

// Rechecks the two independent bindings and any signed policy expiry after the blocking checks.
func (self computeChutesUsdcGate) qualifiedAt(ctx context.Context, provider *sidecar.ComputePolicyProvider,
	startedAt time.Time, policyExpiresAt time.Time) bool {
	if !computeChutesUsdcGateCurrent(ctx, startedAt, startedAt, policyExpiresAt) ||
		self.account.provider != ComputeProviderIdChutes || !self.account.valid() ||
		provider == nil || provider.Id != string(ComputeProviderIdChutes) || len(provider.Models) == 0 ||
		self.verifyAccount == nil || self.verifyTechnicalGate == nil {
		return false
	}

	accountEvidence, err := self.verifyAccount(ctx, self.account, startedAt)
	accountCheckedAt := self.now()
	if err != nil || !computeChutesUsdcGateCurrent(ctx, startedAt, accountCheckedAt, policyExpiresAt) ||
		!accountEvidence.currentFor(self.account, accountCheckedAt) {
		return false
	}
	technicalEvidence, err := self.verifyTechnicalGate(ctx, self.account, provider, accountCheckedAt)
	finishedAt := self.now()
	return err == nil && computeChutesUsdcGateCurrent(ctx, accountCheckedAt, finishedAt, policyExpiresAt) &&
		accountEvidence.currentFor(self.account, finishedAt) && technicalEvidence.currentFor(self.account, finishedAt)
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
