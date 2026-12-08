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
