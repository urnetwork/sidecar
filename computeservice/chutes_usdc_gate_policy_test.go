//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package computeservice

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Makes one ephemeral signer for the policy fixture.
func newTestChutesUsdcPolicySigner(t *testing.T) ssh.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// Signs the existing TEE policy format with test keys under the verifier's namespace.
func testSignedChutesUsdcPolicy(t *testing.T, now time.Time, verifier *sidecar.ComputePolicyVerifier,
	release ssh.Signer, key ssh.Signer, includeChutes bool) ([]byte, []byte) {
	t.Helper()
	fixture, err := os.ReadFile("../testdata/attest/policy/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var policy sidecar.ComputePolicy
	if err := json.Unmarshal(fixture, &policy); err != nil {
		t.Fatal(err)
	}
	policy.NotAfterMs = now.Add(2 * time.Hour).UnixMilli()
	if includeChutes {
		provider := policy.Provider("teetest")
		if provider == nil || len(provider.Profiles) != 1 {
			t.Fatal("missing synthetic TEE provider and profile")
		}
		provider.Id = string(ComputeProviderIdChutes)
		provider.Profiles[0].ExpiresMs = now.Add(time.Hour).UnixMilli()
		policy.Direct.LimitedUse = []string{"directtest-test-model-35b"}
		for _, custody := range policy.Custody {
			if custody.Provider == "teetest" {
				custody.Provider = provider.Id
			}
		}
		for _, disclosure := range policy.Disclosures {
			if disclosure.Id == "inference:teetest" {
				disclosure.Id = "inference:" + provider.Id
			}
		}
	} else {
		policy.Version++
	}
	document, err := json.Marshal(&policy)
	if err != nil {
		t.Fatal(err)
	}
	return document, testSignComputePolicy(t, now, verifier, release, key, document)
}

// document's signature by key, which release certifies for the verifier's namespace.
func testSignComputePolicy(t *testing.T, now time.Time, verifier *sidecar.ComputePolicyVerifier, release ssh.Signer, key ssh.Signer, document []byte) []byte {
	t.Helper()
	certificate := &ssh.Certificate{
		Key:             key.PublicKey(),
		CertType:        ssh.UserCert,
		KeyId:           "test-chutes-usdc-policy",
		ValidPrincipals: []string{verifier.Namespace()},
		ValidAfter:      uint64(now.Add(-time.Hour).Unix()),
		ValidBefore:     uint64(now.Add(24 * time.Hour).Unix()),
	}
	if err := certificate.SignCert(rand.Reader, release); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewCertSigner(certificate, key)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := sidecar.ComputeSshsigSign(rand.Reader, signer, verifier.Namespace(), document)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(document, signature, now); err != nil {
		t.Fatal(err)
	}
	return signature
}

func TestComputeChutesUsdcGateChecksCurrentSignedPolicy(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, time.January, 4, 12, 0, 0, 0, time.UTC)
	clock := sidecartest.NewFakeClock(now)
	account := newTestComputeUsdcAccount(ComputeProviderIdChutes).ref
	authorities := testChutesUsdcAuthorities{
		accountExpires:   now.Add(4 * time.Hour),
		technicalExpires: now.Add(4 * time.Hour),
		technicalModel:   "test-model-27b",
		technicalModelId: "chute-test-0001",
	}
	gate := authorities.gate(account, clock.Now)
	release := newTestChutesUsdcPolicySigner(t)
	policyKey := newTestChutesUsdcPolicySigner(t)
	runtimeRoots := []ssh.PublicKey{release.PublicKey()}
	verifier := sidecar.NewComputePolicyVerifierForTest(sidecar.DefaultAttestSettings(), runtimeRoots, false)
	document, signature := testSignedChutesUsdcPolicy(t, now, verifier, release, policyKey, true)

	if gate.eligible(ctx, verifier, document, signature) {
		t.Fatal("signed model policy substituted for both gate checks")
	}
	authorities.account = account
	if gate.eligible(ctx, verifier, document, signature) {
		t.Fatal("signed model policy substituted for the technical gate")
	}
	authorities.technical = account
	if !gate.eligible(ctx, verifier, document, signature) {
		t.Fatal("current signed production policy with both gate checks was refused")
	}
	if gate.eligible(ctx, verifier, document, nil) ||
		gate.eligible(ctx, verifier, append(bytes.Clone(document), '\n'), signature) {
		t.Fatal("unsigned or changed policy was accepted")
	}
	stagingVerifier := sidecar.NewComputePolicyVerifierForTest(sidecar.DefaultAttestSettings(), runtimeRoots, true)
	stagingDocument, stagingSignature := testSignedChutesUsdcPolicy(t, now, stagingVerifier, release, policyKey, true)
	if gate.eligible(ctx, stagingVerifier, stagingDocument, stagingSignature) ||
		gate.eligible(ctx, verifier, stagingDocument, stagingSignature) {
		t.Fatal("staging policy was accepted for production")
	}
	withdrawnDocument, withdrawnSignature := testSignedChutesUsdcPolicy(t, now, verifier, release, policyKey, false)
	if gate.eligible(ctx, verifier, withdrawnDocument, withdrawnSignature) {
		t.Fatal("signed policy omitting Chutes left Chutes eligible")
	}
	authorities.technicalFail = true
	if gate.eligible(ctx, verifier, document, signature) {
		t.Fatal("technical failure left a previously eligible row eligible")
	}
	authorities.technicalFail = false
	clock.Advance(2 * time.Hour)
	if gate.eligible(ctx, verifier, document, signature) {
		t.Fatal("expired policy was accepted")
	}
}

func TestComputeChutesUsdcGateRefusesSignedPolicyExpiringDuringVerification(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, time.January, 4, 12, 0, 0, 0, time.UTC)
	clock := sidecartest.NewFakeClock(now)
	account := newTestComputeUsdcAccount(ComputeProviderIdChutes).ref
	authorities := testChutesUsdcAuthorities{
		account:          account,
		accountExpires:   now.Add(4 * time.Hour),
		technical:        account,
		technicalExpires: now.Add(4 * time.Hour),
		technicalModel:   "test-model-27b",
		technicalModelId: "chute-test-0001",
	}
	release := newTestChutesUsdcPolicySigner(t)
	policyKey := newTestChutesUsdcPolicySigner(t)
	verifier := sidecar.NewComputePolicyVerifierForTest(sidecar.DefaultAttestSettings(), []ssh.PublicKey{release.PublicKey()}, false)
	document, signature := testSignedChutesUsdcPolicy(t, now, verifier, release, policyKey, true)

	gate := authorities.gate(account, clock.Now)
	if !gate.eligible(ctx, verifier, document, signature) {
		t.Fatal("current controls did not qualify")
	}
	verifyTechnical := gate.verifyTechnicalGate
	gate.verifyTechnicalGate = func(ctx context.Context, account computeUsdcAccountRef,
		provider *sidecar.ComputePolicyProvider, now time.Time) (computeChutesUsdcEvidence, error) {
		evidence, err := verifyTechnical(ctx, account, provider, now)
		clock.Advance(2 * time.Hour)
		return evidence, err
	}
	if gate.eligible(ctx, verifier, document, signature) {
		t.Fatal("a policy expired during technical verification was accepted")
	}

	var samples int
	gate = authorities.gate(account, func() time.Time {
		samples++
		if samples == 1 {
			return now
		}
		return now.Add(2 * time.Hour)
	})
	gate.verifyAccount = func(context.Context, computeUsdcAccountRef, time.Time) (computeChutesUsdcEvidence, error) {
		t.Error("an expired policy reached account verification")
		return computeChutesUsdcEvidence{}, errTestChutesUsdcEvidence
	}
	if gate.eligible(ctx, verifier, document, signature) || samples < 2 {
		t.Fatal("signed policy freshness was not rechecked after signature verification")
	}
}
