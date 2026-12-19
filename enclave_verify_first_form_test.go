//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"testing"
)

// The device inputs and independently encoded report data for a synthetic first-form CPU quote.
type testEnclaveFirstForm struct {
	expected      AttestExpected
	nextBootstrap [sha256.Size]byte
	reportData    [sha512.Size]byte
	keySha256     [sha256.Size]byte
}

// Makes a canonical bootstrap and a distinct canonical bootstrap for the next incarnation.
func newTestEnclaveFirstForm(t *testing.T) *testEnclaveFirstForm {
	t.Helper()
	bootstrap, args := testEnclaveBootstrap(t)
	bootstrapSha256 := sha256.Sum256(bootstrap)
	args.Incarnation += 1
	nextBootstrap, err := NewEnclaveBootstrap(args, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	public, _ := testEnclaveKeys(t)
	keys := &AttestEnclaveKeys{
		Provisioning: public.GetProvisioningPublicKey(),
		SshHost:      public.GetSshHostPublicKey(),
		Identity:     public.GetIdentityPublicKey(),
		Client:       public.GetClientPublicKey(),
		Reader:       public.GetReaderPublicKey(),
	}
	nonce := bytes.Repeat([]byte{0x41}, 32)
	keySha256 := sha256.Sum256(bytes.Join([][]byte{
		keys.Provisioning, keys.SshHost, keys.Identity, keys.Client, keys.Reader,
	}, nil))
	reportData := sha512.Sum512(bytes.Join([][]byte{
		[]byte("urnetwork-sidecar-v1/enclave-attest"), {0}, nonce, bootstrapSha256[:], keySha256[:],
	}, nil))
	return &testEnclaveFirstForm{
		expected:      AttestExpected{Nonce: nonce, BootstrapSha256: bootstrapSha256[:], EnclaveKeys: keys},
		nextBootstrap: sha256.Sum256(nextBootstrap),
		reportData:    reportData,
		keySha256:     keySha256,
	}
}

// A test-root TDX quote uses the image's fixed RTMR3 and no bootstrap event or launch register.
func TestEnclaveFirstFormTdxBindsBootstrapNonceAndKeys(t *testing.T) {
	fixture := newTestEnclaveFirstForm(t)
	world := newTestTdxWorld(t)
	world.body.mrConfigId = [48]byte{}
	copy(world.body.rtmrs[3][:], bytes.Repeat([]byte{0x36}, sha512.Size384))
	world.profile.Rtmr3 = hex.EncodeToString(world.body.rtmrs[3][:])
	world.profile.Replayed = nil
	world.body.reportData = fixture.reportData
	world.serve()
	verifier := newTestAttestVerifier(t, func() *ComputePolicy { return world.policy }, world.client, world.settings, world.clock)
	evidence := &AttestEvidence{Provider: world.provider.Id, Cpu: ComputePolicyCpuTdx, Quote: world.quote(4), InstanceId: "first-form-tdx"}
	checkEnclaveFirstForm(t, fixture, verifier, evidence, world.profile.Id, ComputePolicyChipIntelPpid, hex.EncodeToString(testTdxPpid))
}

// A test-root SNP report uses the image measurement and zero HOST_DATA.
func TestEnclaveFirstFormSnpBindsBootstrapNonceAndKeys(t *testing.T) {
	fixture := newTestEnclaveFirstForm(t)
	world := newTestSnpKeyHoldingWorld(t)
	world.report.HostData = make([]byte, attestHostDataByteCount)
	world.report.ReportData = fixture.reportData[:]
	world.serve()
	verifier := newTestAttestVerifier(t, func() *ComputePolicy { return world.policy }, world.client, world.settings, world.clock)
	evidence := &AttestEvidence{Provider: world.provider.Id, Cpu: ComputePolicyCpuSnp, Quote: world.raw(), InstanceId: "first-form-snp"}
	checkEnclaveFirstForm(t, fixture, verifier, evidence, world.profile.Id, ComputePolicyChipAmdChipId, hex.EncodeToString(world.chipId[:]))
}

// Holds one input at a time against the original signed evidence without re-signing it.
func checkEnclaveFirstForm(t *testing.T, fixture *testEnclaveFirstForm, verifier *AttestVerifier, evidence *AttestEvidence, profileId string, chipKind string, chipId string) {
	t.Helper()
	verify := func(expected *AttestExpected) (*AttestPass, error) {
		return verifier.Verify(context.Background(), evidence, AttestSchemeEnclave, expected)
	}
	pass, err := verify(&fixture.expected)
	if err != nil || pass == nil {
		t.Fatalf("verify first-form evidence: %v", err)
	}
	if pass.Result.GetProvider() != evidence.Provider || pass.Result.GetProfileId() != profileId ||
		pass.Result.GetScheme() != ComputePolicySchemeEnclave || pass.Result.GetCpu() != evidence.Cpu ||
		pass.ChipKind != chipKind || pass.ChipId != chipId || pass.KeySha256 != fixture.keySha256 || !pass.OneUse {
		t.Fatalf("unexpected verified first-form result: %+v", pass)
	}
	if verifier.Pass(evidence.Provider, evidence.InstanceId, fixture.keySha256) == nil || verifier.Passes().Len() != 0 {
		t.Fatal("the positive control left no consumable one-use pass or did not remove it")
	}

	refuse := func(name string, expected *AttestExpected) {
		t.Helper()
		refused, err := verify(expected)
		if refused != nil || verifier.Passes().Len() != 0 {
			t.Errorf("%s returned or cached a pass", name)
		}
		if checks := AttestChecksOf(err); len(checks) != 1 || checks[0] != AttestTeeCheckBinding {
			t.Fatalf("%s got checks %v (%v), want a report-data binding refusal", name, checks, err)
		}
	}
	changed := fixture.expected
	changed.Nonce = bytes.Repeat([]byte{0x42}, 32)
	refuse("nonce from another request", &changed)
	changed = fixture.expected
	changed.BootstrapSha256 = fixture.nextBootstrap[:]
	refuse("bootstrap for the next incarnation", &changed)

	for i, name := range []string{"provisioning key", "SSH host key", "identity key", "client key", "reader key"} {
		keys := *fixture.expected.EnclaveKeys
		parts := []*[]byte{&keys.Provisioning, &keys.SshHost, &keys.Identity, &keys.Client, &keys.Reader}
		replacement := bytes.Clone(*parts[i])
		replacement[0] ^= 1
		*parts[i] = replacement
		changed := fixture.expected
		changed.EnclaveKeys = &keys
		refuse(name, &changed)
	}
}
