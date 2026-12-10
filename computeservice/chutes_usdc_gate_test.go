package computeservice

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

var errTestChutesUsdcEvidence = errors.New("test gate evidence unavailable or failed")

// Independent synthetic evidence inputs. A zero account means the authority has no verified account binding.
type testChutesUsdcAuthorities struct {
	account          computeUsdcAccountRef
	accountExpires   time.Time
	technical        computeUsdcAccountRef
	technicalExpires time.Time
	technicalModel   string
	technicalModelId string
	technicalFail    bool
}

// Gives the check a configured account, clock and both independent authorities.
func (self *testChutesUsdcAuthorities) gate(account computeUsdcAccountRef, now func() time.Time) computeChutesUsdcGate {
	return computeChutesUsdcGate{
		account: account,
		now:     now,
		verifyAccount: func(_ context.Context, _ computeUsdcAccountRef, now time.Time) (computeChutesUsdcEvidence, error) {
			if !now.Before(self.accountExpires) {
				return computeChutesUsdcEvidence{}, errTestChutesUsdcEvidence
			}
			return computeChutesUsdcEvidence{account: self.account, expiresAt: self.accountExpires}, nil
		},
		verifyTechnicalGate: func(_ context.Context, _ computeUsdcAccountRef,
			provider *sidecar.ComputePolicyProvider, now time.Time) (computeChutesUsdcEvidence, error) {
			if self.technicalFail || !now.Before(self.technicalExpires) ||
				provider.ProviderModelId(self.technicalModel) != self.technicalModelId {
				return computeChutesUsdcEvidence{}, errTestChutesUsdcEvidence
			}
			return computeChutesUsdcEvidence{account: self.technical, expiresAt: self.technicalExpires}, nil
		},
	}
}

func testChutesUsdcProviderDefinition() *sidecar.ComputePolicyProvider {
	return &sidecar.ComputePolicyProvider{
		Id:     string(ComputeProviderIdChutes),
		Models: []*sidecar.ComputePolicyModel{{Model: "test-model", ProviderModelId: "test-provider-model"}},
	}
}

func TestComputeChutesUsdcGateRequiresBothIndependentChecks(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, time.January, 4, 12, 0, 0, 0, time.UTC)
	clock := sidecartest.NewFakeClock(now)
	account := newTestComputeUsdcAccount(ComputeProviderIdChutes).ref
	otherAccount := newTestComputeUsdcAccount(ComputeProviderIdReference).ref
	wrongUnit := account
	wrongUnit.unitId = "another-test-unit"
	provider := testChutesUsdcProviderDefinition()

	authorities := testChutesUsdcAuthorities{
		accountExpires:   now.Add(time.Hour),
		technicalExpires: now.Add(time.Hour),
		technicalModel:   "test-model",
		technicalModelId: "test-provider-model",
	}
	gate := authorities.gate(account, clock.Now)
	if gate.eligible(ctx, nil, nil, nil) {
		t.Fatal("missing production verifier was accepted")
	}
	if gate.qualified(ctx, provider) {
		t.Fatal("missing account evidence qualified")
	}
	authorities.technical = account
	if gate.qualified(ctx, provider) {
		t.Fatal("technical gate alone qualified")
	}
	authorities.account = otherAccount
	if gate.qualified(ctx, provider) {
		t.Fatal("evidence from a different provider qualified")
	}
	authorities.account = account
	authorities.account.accountId = "test-staging-account"
	if gate.qualified(ctx, provider) {
		t.Fatal("account evidence for another environment qualified")
	}
	authorities.account = wrongUnit
	if gate.qualified(ctx, provider) {
		t.Fatal("evidence for a different unit qualified")
	}
	authorities.account = account
	authorities.technical = computeUsdcAccountRef{}
	if gate.qualified(ctx, provider) {
		t.Fatal("verified account alone qualified")
	}
	authorities.technical = account
	if !gate.qualified(ctx, provider) {
		t.Fatal("both account-bound checks passed and Chutes was refused")
	}
	if authorities.gate(account, nil).qualified(ctx, provider) {
		t.Fatal("missing clock qualified")
	}
	if authorities.gate(computeUsdcAccountRef{}, clock.Now).qualified(ctx, provider) ||
		authorities.gate(otherAccount, clock.Now).qualified(ctx, provider) {
		t.Fatal("missing or foreign configured account qualified")
	}
	missingVerifier := gate
	missingVerifier.verifyTechnicalGate = nil
	if missingVerifier.qualified(ctx, provider) {
		t.Fatal("technical verifier was optional")
	}
	missingVerifier = gate
	missingVerifier.verifyAccount = nil
	if missingVerifier.qualified(ctx, provider) {
		t.Fatal("account verifier was optional")
	}
	authorities.technical.accountId = "another-test-account"
	if gate.qualified(ctx, provider) {
		t.Fatal("technical evidence for a different account qualified")
	}
	authorities.technical = account
	authorities.technicalModelId = "another-test-model-id"
	if gate.qualified(ctx, provider) {
		t.Fatal("technical evidence for a different model pin qualified")
	}
	authorities.technicalModelId = "test-provider-model"
	authorities.accountExpires = now
	if gate.qualified(ctx, provider) {
		t.Fatal("expired account evidence qualified")
	}
	authorities.accountExpires = now.Add(time.Hour)
	authorities.technicalExpires = now
	if gate.qualified(ctx, provider) {
		t.Fatal("expired technical evidence qualified")
	}
	authorities.technicalExpires = now.Add(time.Hour)
	authorities.technicalFail = true
	if gate.qualified(ctx, provider) {
		t.Fatal("technical failure left Chutes qualified")
	}
}

func TestComputeChutesUsdcGateRefusesEvidenceExpiringDuringVerification(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, time.January, 4, 12, 0, 0, 0, time.UTC)
	account := newTestComputeUsdcAccount(ComputeProviderIdChutes).ref
	provider := testChutesUsdcProviderDefinition()
	for _, variant := range []struct {
		name            string
		accountExpiry   time.Duration
		technicalExpiry time.Duration
	}{
		{name: "account", accountExpiry: time.Hour, technicalExpiry: 2 * time.Hour},
		{name: "technical", accountExpiry: 2 * time.Hour, technicalExpiry: time.Hour},
	} {
		clock := sidecartest.NewFakeClock(now)
		authorities := testChutesUsdcAuthorities{
			account:          account,
			accountExpires:   now.Add(variant.accountExpiry),
			technical:        account,
			technicalExpires: now.Add(variant.technicalExpiry),
			technicalModel:   "test-model",
			technicalModelId: "test-provider-model",
		}
		gate := authorities.gate(account, clock.Now)
		verifyTechnical := gate.verifyTechnicalGate
		gate.verifyTechnicalGate = func(ctx context.Context, account computeUsdcAccountRef,
			provider *sidecar.ComputePolicyProvider, now time.Time) (computeChutesUsdcEvidence, error) {
			evidence, err := verifyTechnical(ctx, account, provider, now)
			if err != nil {
				t.Fatalf("%s proof must start current: %v", variant.name, err)
			}
			clock.Advance(time.Hour)
			return evidence, nil
		}
		if gate.qualified(ctx, provider) {
			t.Errorf("%s proof remained eligible at its expiry", variant.name)
		}
	}
}

func TestComputeChutesUsdcGateEligibleUntilTakesTheEarliestExpiry(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, time.January, 4, 12, 0, 0, 0, time.UTC)
	clock := sidecartest.NewFakeClock(now)
	account := newTestComputeUsdcAccount(ComputeProviderIdChutes).ref
	authorities := testChutesUsdcAuthorities{
		account:          account,
		technical:        account,
		technicalModel:   "test-model",
		technicalModelId: "test-provider-model",
	}
	gate := authorities.gate(account, clock.Now)
	// another TEE provider's line beside Chutes', which this gate never answers for
	otherLine := testChutesUsdcProviderDefinition()
	otherLine.Id = "teetest"
	policy := &sidecar.ComputePolicy{
		Version:   1,
		Providers: []*sidecar.ComputePolicyProvider{otherLine, testChutesUsdcProviderDefinition()},
	}
	line := policy.Provider(string(ComputeProviderIdChutes))

	// whichever of the two results and the policy's not_after comes first bounds the answer
	for _, c := range []struct {
		accountExpiry   time.Duration
		technicalExpiry time.Duration
		policyExpiry    time.Duration
		want            time.Duration
	}{
		{accountExpiry: time.Hour, technicalExpiry: 2 * time.Hour, policyExpiry: 3 * time.Hour, want: time.Hour},
		{accountExpiry: 2 * time.Hour, technicalExpiry: time.Hour, policyExpiry: 3 * time.Hour, want: time.Hour},
		{accountExpiry: 3 * time.Hour, technicalExpiry: 2 * time.Hour, policyExpiry: 90 * time.Minute, want: 90 * time.Minute},
	} {
		authorities.accountExpires = now.Add(c.accountExpiry)
		authorities.technicalExpires = now.Add(c.technicalExpiry)
		policy.NotAfterMs = now.Add(c.policyExpiry).UnixMilli()
		if until := gate.eligibleUntil(ctx, policy, line); !until.Equal(now.Add(c.want)) {
			t.Errorf("account %s, technical %s, policy %s: until %s, want %s",
				c.accountExpiry, c.technicalExpiry, c.policyExpiry, until, now.Add(c.want))
		}
	}

	authorities.accountExpires = now.Add(time.Hour)
	authorities.technicalExpires = now.Add(time.Hour)
	policy.NotAfterMs = now.Add(2 * time.Hour).UnixMilli()
	if until := gate.eligibleUntil(ctx, policy, line); !until.Equal(now.Add(time.Hour)) {
		t.Fatalf("both current results passed until %s", until)
	}
	authorities.technical = computeUsdcAccountRef{}
	if !gate.eligibleUntil(ctx, policy, line).IsZero() {
		t.Fatal("the verified account alone passed a catalog boundary")
	}
	authorities.technical = account
	authorities.account = computeUsdcAccountRef{}
	if !gate.eligibleUntil(ctx, policy, line).IsZero() {
		t.Fatal("the technical result alone passed a catalog boundary")
	}
	authorities.account = account
	authorities.technicalFail = true
	if !gate.eligibleUntil(ctx, policy, line).IsZero() {
		t.Fatal("a technical failure left the line passing")
	}
	authorities.technicalFail = false

	if !gate.eligibleUntil(ctx, nil, line).IsZero() {
		t.Fatal("a line passed under no policy")
	}
	if !gate.eligibleUntil(ctx, policy, otherLine).IsZero() || !gate.eligibleUntil(ctx, policy, nil).IsZero() {
		t.Fatal("the Chutes gate passed another provider's line")
	}
	copied := *line
	if !gate.eligibleUntil(ctx, policy, &copied).IsZero() {
		t.Fatal("a line the policy does not hold passed")
	}
	withdrawn := &sidecar.ComputePolicy{Version: 2, NotAfterMs: policy.NotAfterMs, Providers: []*sidecar.ComputePolicyProvider{otherLine}}
	if !gate.eligibleUntil(ctx, withdrawn, line).IsZero() {
		t.Fatal("a policy that withdrew Chutes passed its earlier line")
	}
	noClock := gate
	noClock.now = nil
	if !noClock.eligibleUntil(ctx, policy, line).IsZero() {
		t.Fatal("a gate with no clock passed")
	}
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if !gate.eligibleUntil(ended, policy, line).IsZero() {
		t.Fatal("an ended context passed")
	}

	// the answer follows the results as they renew, and never outlasts the policy
	clock.Advance(time.Hour)
	if !gate.eligibleUntil(ctx, policy, line).IsZero() {
		t.Fatal("results at their expiry passed")
	}
	authorities.accountExpires = now.Add(3 * time.Hour)
	authorities.technicalExpires = now.Add(3 * time.Hour)
	if until := gate.eligibleUntil(ctx, policy, line); !until.Equal(now.Add(2 * time.Hour)) {
		t.Fatalf("renewed results passed until %s, want the policy's not_after", until)
	}
	clock.Advance(time.Hour)
	if !gate.eligibleUntil(ctx, policy, line).IsZero() {
		t.Fatal("an expired policy's line passed")
	}
}
