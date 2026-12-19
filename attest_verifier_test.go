//go:build !ios_extension && !sidecar_http && !js

// ATTEST-M14-05's front door (DESIGN-COMPUTE §5.3, §5.5, §5.6, §5.8) on the TDX and SEV-SNP worlds of ATTEST-M14-01 and
// ATTEST-M14-02 (attest_tdx_test.go, attest_snp_test.go), whose quotes and reports are made under test roots carrying
// the vendors' names and verified through the collateral client at testAttestNow: each world's REPORTDATA or
// REPORT_DATA is set to the scheme's for a device's inputs, and the front door recomputes it from those inputs alone.
// The worlds are this package's own: an internal test cannot import computetest.FakeTeeEvidence (CTEST-M14-01), which
// imports this package.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"testing"
)

// What a device holds for one enclave incarnation: its nonce, SHA-256(B) and the five keys its evidence binds, each
// from a fixed stream.
type testAttestEnclave struct {
	t               *testing.T
	nonce           []byte
	bootstrapSha256 []byte
	keys            *AttestEnclaveKeys
}

// An incarnation whose B is bootstrap, its nonce and keys from label's stream.
func newTestAttestEnclave(t *testing.T, label string, bootstrap []byte) *testAttestEnclave {
	t.Helper()
	stream := testAttestRandom("enclave " + label)
	read := func(count int) []byte {
		out := make([]byte, count)
		if _, err := io.ReadFull(stream, out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	bootstrapSha256 := sha256.Sum256(bootstrap)
	return &testAttestEnclave{
		t:               t,
		nonce:           read(32),
		bootstrapSha256: bootstrapSha256[:],
		keys:            &AttestEnclaveKeys{Provisioning: read(1216), SshHost: read(51), Identity: read(32), Client: read(32), Reader: read(1216)},
	}
}

// H.
func (self *testAttestEnclave) keysSha256() [sha256.Size]byte {
	self.t.Helper()
	keysSha256, err := AttestEnclaveKeysSha256(self.keys)
	if err != nil {
		self.t.Fatal(err)
	}
	return keysSha256
}

// What the incarnation's measured init writes as report data under ur-enclave-v1.
func (self *testAttestEnclave) reportData(setupSecret []byte) [attestReportDataByteCount]byte {
	self.t.Helper()
	keysSha256 := self.keysSha256()
	reportData, err := AttestReportDataEnclave(self.nonce, self.bootstrapSha256, keysSha256[:], setupSecret)
	if err != nil {
		self.t.Fatal(err)
	}
	return reportData
}

// What the device expects under ur-enclave-v1, EPC-1's third form: RTMR3 replayed with SHA-256(B) after the profile's
// events, as the TDX world's RTMR3 is.
func (self *testAttestEnclave) expected() *AttestExpected {
	return &AttestExpected{Nonce: self.nonce, BootstrapSha256: self.bootstrapSha256, ReplayedBootstrap: true, EnclaveKeys: self.keys}
}

// A verifier over policy (read at each call), collateral, settings and clock.
func newTestAttestVerifier(t *testing.T, policy func() *ComputePolicy, collateral attestCollateralGetter, settings *AttestSettings, clock Clock) *AttestVerifier {
	t.Helper()
	verifier, err := NewAttestVerifier(&AttestVerifierArgs{
		Policy: func() (*ComputePolicy, error) {
			if current := policy(); current != nil {
				return current, nil
			}
			return nil, ErrComputePolicyNotCurrent
		},
		Collateral: collateral,
		Name:       "ur test",
		Settings:   settings,
		Clock:      clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

// A TDX world whose provider uses every enclave scheme, its MRCONFIGID zero and its REPORTDATA the enclave's
// ur-enclave-v1 for the world's B; and a verifier over it.
func newTestAttestTdxEnclave(t *testing.T) (*testTdxWorld, *testAttestEnclave, *AttestVerifier) {
	t.Helper()
	world := newTestTdxWorld(t)
	world.provider.Schemes = []string{ComputePolicySchemeEnclave, ComputePolicySchemeEnclaveSession, ComputePolicySchemeEnclaveSshSetup}
	world.body.mrConfigId = [48]byte{}
	enclave := newTestAttestEnclave(t, "tdx", world.bootstrap)
	world.body.reportData = enclave.reportData(nil)
	world.serve()
	verifier := newTestAttestVerifier(t, func() *ComputePolicy { return world.policy }, world.client, world.settings, world.clock)
	return world, enclave, verifier
}

// Fails unless err refuses with exactly checks, in order.
func requireAttestChecks(t *testing.T, err error, checks ...string) {
	t.Helper()
	if !errors.Is(err, ErrAttestTeeUnverified) {
		t.Fatalf("err %v, want a refusal", err)
	}
	if got := AttestChecksOf(err); !slices.Equal(got, checks) {
		t.Fatalf("checks %v (%v), want %v", got, err, checks)
	}
}

// TDX evidence goes to the TDX verifier and SEV-SNP evidence to the SEV-SNP one, as the provider's entry in the policy
// lists them; a provider the policy does not list, a scheme its entry does not give, a CPU type it does not list and no
// policy at all are each refused before any evidence is read.
func TestVerifierDispatchesByPolicyEntry(t *testing.T) {
	world, enclave, verifier := newTestAttestTdxEnclave(t)
	quote := world.quote(4)
	pass, err := verifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: quote, InstanceId: "vm-1"}, AttestSchemeEnclave, enclave.expected())
	if err != nil {
		t.Fatal(err)
	}
	if pass.Tdx == nil || pass.Snp != nil || pass.Result.GetCpu() != ComputePolicyCpuTdx {
		t.Fatalf("TDX evidence verified as %+v", pass.Result)
	}

	snpWorld := newTestSnpKeyHoldingWorld(t)
	snpEnclave := newTestAttestEnclave(t, "snp", []byte("a test enclave's bootstrap bundle"))
	snpReportData := snpEnclave.reportData(nil)
	snpWorld.report.ReportData = slices.Clone(snpReportData[:])
	snpWorld.report.HostData = make([]byte, attestHostDataByteCount)
	snpWorld.serve()
	snpVerifier := newTestAttestVerifier(t, func() *ComputePolicy { return snpWorld.policy }, snpWorld.client, snpWorld.settings, snpWorld.clock)
	snpExpected := snpEnclave.expected()
	snpExpected.ReplayedBootstrap = false
	pass, err = snpVerifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuSnp, Quote: snpWorld.raw(), InstanceId: "vm-2"}, AttestSchemeEnclave, snpExpected)
	if err != nil {
		t.Fatal(err)
	}
	if pass.Snp == nil || pass.Tdx != nil || pass.Result.GetCpu() != ComputePolicyCpuSnp || pass.Result.GetTcb() != "0x20" {
		t.Fatalf("SEV-SNP evidence verified as %+v", pass.Result)
	}

	evidence := func() *AttestEvidence {
		return &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: quote, InstanceId: "vm-1"}
	}
	wrongCpu := evidence()
	wrongCpu.Cpu = ComputePolicyCpuSnp
	_, err = verifier.Verify(context.Background(), wrongCpu, AttestSchemeEnclave, enclave.expected())
	requireAttestChecks(t, err, AttestTeeCheckPolicy)

	unknown := evidence()
	unknown.Provider = "other"
	_, err = verifier.Verify(context.Background(), unknown, AttestSchemeEnclave, enclave.expected())
	requireAttestChecks(t, err, AttestTeeCheckPolicy)

	world.provider.Schemes = []string{ComputePolicySchemeEnclave}
	_, err = verifier.Verify(context.Background(), evidence(), AttestSchemeEnclaveSession, &AttestExpected{Nonce: enclave.nonce, BootstrapSha256: enclave.bootstrapSha256, ExchangeHash: []byte("an exchange hash")})
	requireAttestChecks(t, err, AttestTeeCheckPolicy)

	noPolicy := newTestAttestVerifier(t, func() *ComputePolicy { return nil }, world.client, world.settings, world.clock)
	_, err = noPolicy.Verify(context.Background(), evidence(), AttestSchemeEnclave, enclave.expected())
	requireAttestChecks(t, err, AttestTeeCheckPolicy)
}

// A pass's result carries what §5.8 lists: the label the policy gives the provider, never the evidence's, the profile
// matched and its review, the TCB, the policy's version, SHA-256 of the evidence as received and of the key bound, the
// instance, the time and the verifier; the pass beside it carries the chip identity §5.8 leaves out.
func TestVerifierResultFields(t *testing.T) {
	world, enclave, verifier := newTestAttestTdxEnclave(t)
	// the policy's label is what the result carries
	world.provider.Label = ComputeLabelAp
	quote := world.quote(4)
	pass, err := verifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: quote, InstanceId: "vm-1"}, AttestSchemeEnclave, enclave.expected())
	if err != nil {
		t.Fatal(err)
	}
	result := pass.Result
	quoteSha256 := sha256.Sum256(quote)
	keysSha256 := enclave.keysSha256()
	if result.GetProvider() != "testtee" || result.GetLabel() != string(ComputeLabelAp) || result.GetScheme() != ComputePolicySchemeEnclave ||
		result.GetCpu() != ComputePolicyCpuTdx || result.GetProfileId() != "tdx-test-1" || result.GetProfileReview() != ComputePolicyReviewReproduced ||
		result.GetTcb() != ComputePolicyTdxUpToDate || len(result.GetGpus()) != 0 || result.GetPolicyVersion() != 3 {
		t.Fatalf("the result's policy fields %+v", result)
	}
	if !slices.Equal(result.GetEvidenceSha256(), quoteSha256[:]) || !slices.Equal(result.GetKeySha256(), keysSha256[:]) ||
		result.GetInstanceId() != "vm-1" || result.GetVerifiedMillis() != testAttestNow.UnixMilli() || result.GetVerifier() != "ur test" ||
		result.GetProviderModelId() != "" {
		t.Fatalf("the result's evidence fields %+v", result)
	}
	if pass.ChipKind != ComputePolicyChipIntelPpid || pass.ChipId != hex.EncodeToString(testTdxPpid) || pass.KeySha256 != keysSha256 ||
		!pass.OneUse || !pass.Expires.Equal(testAttestNow.Add(world.settings.EnclavePassLifetime)) || pass.Scheme != AttestSchemeEnclave {
		t.Fatalf("the pass %+v", pass)
	}
	// a copy a caller changes leaves the pass as it was
	copied := pass.ResultCopy()
	copied.Label = string(ComputeLabelA2)
	if pass.Result.GetLabel() != string(ComputeLabelAp) {
		t.Fatal("the result copy shares the pass's")
	}
}

// A profile the policy revokes refuses whatever the evidence says, and a revocation in a newer policy reaches a pass
// already kept: the cache answers no pass kept under the older one.
func TestVerifierRefusesRevokedProfile(t *testing.T) {
	world, _, verifier := newTestAttestTdxEnclave(t)
	world.provider.Schemes = append(world.provider.Schemes, ComputePolicySchemeEnclaveSession)
	exchangeHash := []byte("a session's exchange hash, 32 b")
	nonce := []byte("a device's nonce for this attach")
	reportData, err := AttestReportDataEnclaveSession(nonce, exchangeHash)
	if err != nil {
		t.Fatal(err)
	}
	world.body.reportData = reportData
	bootstrapSha256 := sha256.Sum256(world.bootstrap)
	expected := &AttestExpected{Nonce: nonce, BootstrapSha256: bootstrapSha256[:], ReplayedBootstrap: true, ExchangeHash: exchangeHash}
	evidence := &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: world.quote(4), InstanceId: "vm-1"}
	if _, err := verifier.Verify(context.Background(), evidence, AttestSchemeEnclaveSession, expected); err != nil {
		t.Fatal(err)
	}

	revoked := *world.policy
	revoked.Version = 4
	revoked.Revoked = ComputePolicyRevoked{Profiles: []string{world.profile.Id}}
	world.policy = &revoked
	if verifier.Pass("testtee", "vm-1", sha256.Sum256(exchangeHash)) != nil {
		t.Fatal("a pass kept before a revocation answered under the policy that revokes its profile")
	}
	_, err = verifier.Verify(context.Background(), evidence, AttestSchemeEnclaveSession, expected)
	requireAttestChecks(t, err, AttestTeeCheckProfileRevoked)

	// a revoked chip, under a policy that revokes no profile
	chipRevoked := revoked
	chipRevoked.Version = 5
	chipRevoked.Revoked = ComputePolicyRevoked{Chips: []*ComputePolicyChip{{Kind: ComputePolicyChipIntelPpid, Id: hex.EncodeToString(testTdxPpid)}}}
	world.policy = &chipRevoked
	_, err = verifier.Verify(context.Background(), evidence, AttestSchemeEnclaveSession, expected)
	requireAttestChecks(t, err, AttestTeeCheckChipRevoked)
}

// An enclave's pass serves its provisioning once: the cache gives it to the one lookup, by the key bound, that takes
// it, and answers no lookup under another key.
func TestEnclavePassOneUse(t *testing.T) {
	world, enclave, verifier := newTestAttestTdxEnclave(t)
	verify := func() *AttestPass {
		pass, err := verifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: world.quote(4), InstanceId: "vm-1"}, AttestSchemeEnclave, enclave.expected())
		if err != nil {
			t.Fatal(err)
		}
		return pass
	}
	pass := verify()
	if !pass.OneUse || pass.KeySha256 != enclave.keysSha256() {
		t.Fatalf("an enclave's pass %+v", pass)
	}
	if verifier.Pass("testtee", "vm-1", sha256.Sum256([]byte("another key"))) != nil {
		t.Fatal("an enclave's pass answered a lookup under another key")
	}
	if verifier.Passes().Len() != 0 {
		t.Fatal("a pass a lookup under another key missed was kept")
	}

	// verified again, it is taken once by the lookup that names its key
	verify()
	if verifier.Pass("testtee", "vm-1", enclave.keysSha256()) == nil {
		t.Fatal("an enclave's pass missed its one use")
	}
	if verifier.Pass("testtee", "vm-1", enclave.keysSha256()) != nil {
		t.Fatal("an enclave's pass answered twice")
	}
}

// A relay that swaps one of the keys the evidence binds, or B, is refused at the binding: the device takes a key only
// from evidence that binds it (D-ATTEST-3).
func TestKeyNotBoundRefused(t *testing.T) {
	world, enclave, verifier := newTestAttestTdxEnclave(t)
	quote := world.quote(4)
	swaps := []func(expected *AttestExpected){
		func(expected *AttestExpected) {
			keys := *expected.EnclaveKeys
			keys.SshHost = slices.Clone(keys.SshHost)
			keys.SshHost[0] ^= 1
			expected.EnclaveKeys = &keys
		},
		func(expected *AttestExpected) {
			keys := *expected.EnclaveKeys
			keys.Identity = slices.Clone(keys.Reader[:32])
			expected.EnclaveKeys = &keys
		},
		func(expected *AttestExpected) {
			keys := *expected.EnclaveKeys
			keys.Provisioning, keys.Reader = keys.Reader, keys.Provisioning
			expected.EnclaveKeys = &keys
		},
		func(expected *AttestExpected) {
			// a setup secret the measured init never had
			expected.SetupSecret = make([]byte, 32)
			expected.SetupSecret[0] = 1
		},
	}
	for _, swap := range swaps {
		expected := enclave.expected()
		swap(expected)
		_, err := verifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: quote, InstanceId: "vm-1"}, AttestSchemeEnclave, expected)
		requireAttestChecks(t, err, AttestTeeCheckBinding)
	}
	// another B changes both REPORTDATA and RTMR3's replay: refused at the replay, which the quote's body is read for first
	expected := enclave.expected()
	otherSha256 := sha256.Sum256([]byte("another bootstrap bundle"))
	expected.BootstrapSha256 = otherSha256[:]
	_, err := verifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: quote, InstanceId: "vm-1"}, AttestSchemeEnclave, expected)
	requireAttestChecks(t, err, AttestTeeCheckReplay)
}

// Evidence made for one nonce, replayed to a device that drew another, is refused; so are a nonce of the wrong size,
// an all-zero nonce, and a nonce given to the one scheme whose freshness is its session.
func TestReplayedNonceRefused(t *testing.T) {
	world, enclave, verifier := newTestAttestTdxEnclave(t)
	quote := world.quote(4)
	evidence := &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: quote, InstanceId: "vm-1"}
	if _, err := verifier.Verify(context.Background(), evidence, AttestSchemeEnclave, enclave.expected()); err != nil {
		t.Fatal(err)
	}
	fresh, err := verifier.Nonce()
	if err != nil {
		t.Fatal(err)
	}
	if len(fresh) != 32 {
		t.Fatalf("a nonce of %d bytes", len(fresh))
	}
	replayed := enclave.expected()
	replayed.Nonce = fresh
	_, err = verifier.Verify(context.Background(), evidence, AttestSchemeEnclave, replayed)
	requireAttestChecks(t, err, AttestTeeCheckBinding)

	for _, nonce := range [][]byte{nil, enclave.nonce[:16], make([]byte, 32), append(slices.Clone(enclave.nonce), 0)} {
		expected := enclave.expected()
		expected.Nonce = nonce
		_, err := verifier.Verify(context.Background(), evidence, AttestSchemeEnclave, expected)
		requireAttestChecks(t, err, AttestCheckNonce)
	}
	_, err = verifier.Verify(context.Background(), evidence, AttestSchemeEnclaveSshSetup, &AttestExpected{Nonce: enclave.nonce, InstalledSshKeys: [][]byte{[]byte("a key")}, EnclaveId: []byte("an enclave id"), ExchangeHash: []byte("an exchange hash")})
	requireAttestChecks(t, err, AttestCheckNonce)
}

// The launch registers as the scheme says: MRCONFIGID or HOST_DATA SHA-256(B) where the provider sets launch data,
// zeros everywhere else, MROWNER and MROWNERCONFIG always zeros.
func TestVerifierLaunchRegisters(t *testing.T) {
	world, enclave, verifier := newTestAttestTdxEnclave(t)
	verify := func(expected *AttestExpected) error {
		_, err := verifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: world.quote(4), InstanceId: "vm-1"}, AttestSchemeEnclave, expected)
		return err
	}
	launched := enclave.expected()
	launched.LaunchData = true
	copy(world.body.mrConfigId[:], enclave.bootstrapSha256)
	if err := verify(launched); err != nil {
		t.Fatal(err)
	}
	// set, where the device expects none
	requireAttestChecks(t, verify(enclave.expected()), AttestTeeCheckBinding)
	// another value
	world.body.mrConfigId[47] = 1
	requireAttestChecks(t, verify(launched), AttestTeeCheckBinding)
	// none, where the device expects SHA-256(B)
	world.body.mrConfigId = [48]byte{}
	requireAttestChecks(t, verify(launched), AttestTeeCheckBinding)
	// MROWNER or MROWNERCONFIG set
	world.body.mrOwner[0] = 1
	requireAttestChecks(t, verify(enclave.expected()), AttestTeeCheckBinding)
	world.body.mrOwner = [48]byte{}
	world.body.mrOwnerConfig[0] = 1
	requireAttestChecks(t, verify(enclave.expected()), AttestTeeCheckBinding)

	// SEV-SNP's HOST_DATA
	snpWorld := newTestSnpKeyHoldingWorld(t)
	snpEnclave := newTestAttestEnclave(t, "snp", []byte("a test enclave's bootstrap bundle"))
	snpReportData := snpEnclave.reportData(nil)
	snpWorld.report.ReportData = slices.Clone(snpReportData[:])
	snpWorld.report.HostData = slices.Clone(snpEnclave.bootstrapSha256)
	snpWorld.serve()
	snpVerifier := newTestAttestVerifier(t, func() *ComputePolicy { return snpWorld.policy }, snpWorld.client, snpWorld.settings, snpWorld.clock)
	snpVerify := func(launchData bool) error {
		expected := snpEnclave.expected()
		expected.ReplayedBootstrap, expected.LaunchData = false, launchData
		_, err := snpVerifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuSnp, Quote: snpWorld.raw(), InstanceId: "vm-2"}, AttestSchemeEnclave, expected)
		return err
	}
	if err := snpVerify(true); err != nil {
		t.Fatal(err)
	}
	requireAttestChecks(t, snpVerify(false), AttestTeeCheckBinding)
	snpWorld.report.HostData = make([]byte, attestHostDataByteCount)
	requireAttestChecks(t, snpVerify(true), AttestTeeCheckBinding)
	// EPC-1's third form on SEV-SNP is a vTPM's PCR, which a report cannot show: refused
	expected := snpEnclave.expected()
	_, err := snpVerifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuSnp, Quote: snpWorld.raw(), InstanceId: "vm-2"}, AttestSchemeEnclave, expected)
	requireAttestChecks(t, err, AttestTeeCheckReplay)
}

// Each attach's evidence binds its session, and setup over SSH's binds the installed keys, the enclave id and the
// session; each pass is one use, keyed by what it binds.
func TestVerifierSessionAndSshSetupSchemes(t *testing.T) {
	world, _, verifier := newTestAttestTdxEnclave(t)
	nonce := []byte("a device's nonce for this attach")
	exchangeHash := []byte("a session's exchange hash, 32 b")
	reportData, err := AttestReportDataEnclaveSession(nonce, exchangeHash)
	if err != nil {
		t.Fatal(err)
	}
	world.body.reportData = reportData
	bootstrapSha256 := sha256.Sum256(world.bootstrap)
	session := &AttestExpected{Nonce: nonce, BootstrapSha256: bootstrapSha256[:], ReplayedBootstrap: true, ExchangeHash: exchangeHash}
	pass, err := verifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: world.quote(4), InstanceId: "vm-1"}, AttestSchemeEnclaveSession, session)
	if err != nil {
		t.Fatal(err)
	}
	if pass.KeySha256 != sha256.Sum256(exchangeHash) || !pass.OneUse || pass.Result.GetScheme() != ComputePolicySchemeEnclaveSession {
		t.Fatalf("the session's pass %+v", pass)
	}
	// another session's exchange hash: the evidence binds this one alone
	other := *session
	other.ExchangeHash = []byte("another session's exchange hash")
	_, err = verifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: world.quote(4), InstanceId: "vm-1"}, AttestSchemeEnclaveSession, &other)
	requireAttestChecks(t, err, AttestTeeCheckBinding)

	// the provider image's report under setup over SSH, before any B: its profile gives RTMR3 as the image leaves it and
	// replays nothing
	world.profile.Rtmr3 = hex.EncodeToString(world.body.rtmrs[3][:])
	world.profile.Replayed = nil
	installed := [][]byte{[]byte("the device's one-use ssh key, in its wire form")}
	enclaveId := []byte("sixteen byte id!")
	installedSha256, err := AttestSshInstalledKeysSha256(installed)
	if err != nil {
		t.Fatal(err)
	}
	reportData, err = AttestReportDataEnclaveSshSetup(installedSha256[:], enclaveId, exchangeHash)
	if err != nil {
		t.Fatal(err)
	}
	world.body.reportData = reportData
	setup := &AttestExpected{InstalledSshKeys: installed, EnclaveId: enclaveId, ExchangeHash: exchangeHash}
	pass, err = verifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: world.quote(4), InstanceId: "vm-1"}, AttestSchemeEnclaveSshSetup, setup)
	if err != nil {
		t.Fatal(err)
	}
	if pass.KeySha256 != installedSha256 || !pass.OneUse {
		t.Fatalf("the setup's pass %+v", pass)
	}
	// a second key installed beside the device's: refused
	extra := *setup
	extra.InstalledSshKeys = append(slices.Clone(installed), []byte("a key the miner added"))
	_, err = verifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: world.quote(4), InstanceId: "vm-1"}, AttestSchemeEnclaveSshSetup, &extra)
	requireAttestChecks(t, err, AttestTeeCheckBinding)
}

// A profile that names GPUs refuses evidence whose GPUs no verifier on this build checks, and evidence that carries
// none; a profile that names none takes no GPU evidence.
func TestVerifierGpuProfileRefusedWithoutGpuVerifier(t *testing.T) {
	world, enclave, verifier := newTestAttestTdxEnclave(t)
	evidence := &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: world.quote(4), InstanceId: "vm-1"}
	world.profile.GpuModel, world.profile.GpuCount = "b200", 1
	_, err := verifier.Verify(context.Background(), evidence, AttestSchemeEnclave, enclave.expected())
	requireAttestChecks(t, err, AttestCheckGpu)
	evidence.Gpus = &AttestGpuEvidence{Items: []*AttestGpuEvidenceItem{{Evidence: "e", Certificate: "c"}}}
	_, err = verifier.Verify(context.Background(), evidence, AttestSchemeEnclave, enclave.expected())
	requireAttestChecks(t, err, AttestCheckGpu)
	world.profile.GpuModel, world.profile.GpuCount = "", 0
	_, err = verifier.Verify(context.Background(), evidence, AttestSchemeEnclave, enclave.expected())
	requireAttestChecks(t, err, AttestCheckGpu)
}

// A caller's missing inputs refuse before any evidence is read.
func TestVerifierInputsRefused(t *testing.T) {
	world, enclave, verifier := newTestAttestTdxEnclave(t)
	quote := world.quote(4)
	_, err := verifier.Verify(context.Background(), nil, AttestSchemeEnclave, enclave.expected())
	requireAttestChecks(t, err, AttestCheckInput)
	_, err = verifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: quote}, AttestSchemeEnclave, enclave.expected())
	requireAttestChecks(t, err, AttestCheckInput)
	noKeys := enclave.expected()
	noKeys.EnclaveKeys = nil
	_, err = verifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: quote, InstanceId: "vm-1"}, AttestSchemeEnclave, noKeys)
	requireAttestChecks(t, err, AttestCheckInput)
	noBootstrap := enclave.expected()
	noBootstrap.BootstrapSha256 = nil
	_, err = verifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: quote, InstanceId: "vm-1"}, AttestSchemeEnclave, noBootstrap)
	requireAttestChecks(t, err, AttestCheckInput)
}

// On a Sidecar the verifier is built over its gate, and in a build from this tree, which pins no release key, no
// evidence passes for want of a policy.
func TestSidecarAttestVerifierRefusesWithNoPolicy(t *testing.T) {
	if computePolicyReleaseKeys != "" {
		t.Skip("this build pins a release key")
	}
	instance, enrollment := newTestEnrolledInstance(t)
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.Attest = DefaultAttestSettings()
	settings.Attest.FetchBaseUrls = []string{}
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	verifier, err := sidecar.AttestVerifier()
	if err != nil {
		t.Fatal(err)
	}
	enclave := newTestAttestEnclave(t, "sidecar", []byte("a bootstrap bundle"))
	_, err = verifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuTdx, Quote: []byte("a quote"), InstanceId: "vm-1"}, AttestSchemeEnclave, enclave.expected())
	requireAttestChecks(t, err, AttestTeeCheckPolicy)
	if verifier.Pass("testtee", "vm-1", sha256.Sum256([]byte("a key"))) != nil {
		t.Fatal("a pass answered with no policy")
	}
}
