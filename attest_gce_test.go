//go:build !ios_extension && !sidecar_http && !js

// Google Cloud's Confidential VM evidence (attest_gce.go; DESIGN-COMPUTE §11.3, FS-145; STORAGE-814 T70) on test
// roots: this file stands in Google's endorsement CA and signer with RSA keys of its own, writes VMLaunchEndorsement
// field by field with protowire by the numbers of Google's own endorsement.proto (testdata/attest/gce/README.md),
// and runs the TDX and SEV-SNP test worlds (attest_tdx_test.go, attest_snp_test.go) as a Google VM's quote and report.
// Nothing here is a live endorsement; a format that differs from the file fails closed.

package sidecar

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sevabi "github.com/google/go-sev-guest/abi"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The field numbers this file writes an endorsement with, copied from proto/endorsement.proto of
// github.com/google/gce-tcb-verifier as read on 2026-12-26 (commit d0864f6603502d33983436707757e11c4d98b412), and never
// from attest_gce.go: a number that is wrong there turns these tests red.
const (
	// message VMLaunchEndorsement
	testGceProtoSerializedUefiGolden protowire.Number = 1
	testGceProtoSignature            protowire.Number = 2
	// message VMGoldenMeasurement
	testGceProtoTimestamp protowire.Number = 1
	testGceProtoClSpec    protowire.Number = 2
	testGceProtoCommit    protowire.Number = 3
	testGceProtoCert      protowire.Number = 4
	testGceProtoDigest    protowire.Number = 5
	testGceProtoCaBundle  protowire.Number = 6
	testGceProtoSevSnp    protowire.Number = 7
	testGceProtoTdx       protowire.Number = 8
	// message google.protobuf.Timestamp
	testGceProtoSeconds protowire.Number = 1
	// message VMSevSnp, whose map<uint32, bytes> holds a key and a value in each entry
	testGceProtoSnpMeasurements protowire.Number = 2
	testGceProtoMapKey          protowire.Number = 1
	testGceProtoMapValue        protowire.Number = 2
	// message VMTdx and its message Measurement
	testGceProtoTdxMeasurements protowire.Number = 2
	testGceProtoRamGib          protowire.Number = 1
	testGceProtoMrtd            protowire.Number = 3
)

// RSA keys for Google's stand-in CAs, signers and AKs, made once for the package's tests.
var testGceRsaKeys = sync.OnceValues(func() ([]*rsa.PrivateKey, error) {
	keys := []*rsa.PrivateKey{}
	for range 6 {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
})

// The test's RSA key of index.
func testGceRsaKey(t *testing.T, index int) *rsa.PrivateKey {
	t.Helper()
	keys, err := testGceRsaKeys()
	if err != nil {
		t.Fatal(err)
	}
	return keys[index]
}

// A certificate of the test's stand-in Google PKI and its key.
type testGcePki struct {
	certificate *x509.Certificate
	key         crypto.Signer
}

// The certificate's SHA-256, as the policy pins a root.
func (self *testGcePki) sha256() string {
	sum := sha256.Sum256(self.certificate.Raw)
	return hex.EncodeToString(sum[:])
}

// A certificate named name for key, issued by parent or self-signed, a CA where isCa, valid from a year before
// testAttestNow until notAfter after it.
func newTestGcePki(t *testing.T, name string, key crypto.Signer, parent *testGcePki, isCa bool, notAfter time.Duration) *testGcePki {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name, Organization: []string{"Test stand-in for Google"}},
		NotBefore:             testAttestNow.Add(-365 * 24 * time.Hour),
		NotAfter:              testAttestNow.Add(notAfter),
		BasicConstraintsValid: true,
		IsCA:                  isCa,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	issuer, issuerKey := template, key
	if parent != nil {
		issuer, issuerKey = parent.certificate, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testGcePki{certificate: certificate, key: key}
}

// A golden measurement as the test writes it.
type testGceGolden struct {
	signer *testGcePki
	bundle []*testGcePki
	// the bundle in PEM, as Google's file says
	pem      bool
	digest   []byte
	seconds  uint64
	tdxMrtds [][]byte
	snp      map[uint32][]byte
	// bytes appended after the known fields, such as a field this build does not read
	extra []byte
}

// VMGoldenMeasurement's bytes as Google's file writes its fields.
func (self *testGceGolden) bytes() []byte {
	message := []byte{}
	appendBytes := func(message []byte, number protowire.Number, value []byte) []byte {
		message = protowire.AppendTag(message, number, protowire.BytesType)
		return protowire.AppendBytes(message, value)
	}
	timestamp := protowire.AppendVarint(protowire.AppendTag(nil, testGceProtoSeconds, protowire.VarintType), self.seconds)
	message = appendBytes(message, testGceProtoTimestamp, timestamp)
	message = protowire.AppendVarint(protowire.AppendTag(message, testGceProtoClSpec, protowire.VarintType), 700000001)
	message = appendBytes(message, testGceProtoCommit, []byte("test commit"))
	if self.signer != nil {
		message = appendBytes(message, testGceProtoCert, self.signer.certificate.Raw)
	}
	message = appendBytes(message, testGceProtoDigest, self.digest)
	bundle := []byte{}
	for _, certificate := range self.bundle {
		if self.pem {
			bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.certificate.Raw})...)
			continue
		}
		bundle = append(bundle, certificate.certificate.Raw...)
	}
	if 0 < len(bundle) {
		message = appendBytes(message, testGceProtoCaBundle, bundle)
	}
	if 0 < len(self.snp) {
		snp := []byte{}
		for _, vcpus := range slices.Sorted(func(yield func(uint32) bool) {
			for vcpus := range self.snp {
				if !yield(vcpus) {
					return
				}
			}
		}) {
			entry := protowire.AppendVarint(protowire.AppendTag(nil, testGceProtoMapKey, protowire.VarintType), uint64(vcpus))
			entry = appendBytes(entry, testGceProtoMapValue, self.snp[vcpus])
			snp = appendBytes(snp, testGceProtoSnpMeasurements, entry)
		}
		message = appendBytes(message, testGceProtoSevSnp, snp)
	}
	if 0 < len(self.tdxMrtds) {
		tdx := []byte{}
		for i, mrtd := range self.tdxMrtds {
			measurement := protowire.AppendVarint(protowire.AppendTag(nil, testGceProtoRamGib, protowire.VarintType), uint64(16*(i+1)))
			measurement = appendBytes(measurement, testGceProtoMrtd, mrtd)
			tdx = appendBytes(tdx, testGceProtoTdxMeasurements, measurement)
		}
		message = appendBytes(message, testGceProtoTdx, tdx)
	}
	return append(message, self.extra...)
}

// VMLaunchEndorsement over golden, signed RSASSA-PSS with SHA-256 by key.
func testGceEndorsement(t *testing.T, golden []byte, key crypto.Signer) []byte {
	t.Helper()
	digest := sha256.Sum256(golden)
	signature, err := key.Sign(rand.Reader, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	envelope := protowire.AppendBytes(protowire.AppendTag(nil, testGceProtoSerializedUefiGolden, protowire.BytesType), golden)
	return protowire.AppendBytes(protowire.AppendTag(envelope, testGceProtoSignature, protowire.BytesType), signature)
}

// Google's stand-in endorsement PKI: a root, an intermediate and a signer under it.
type testGceEndorser struct {
	root         *testGcePki
	intermediate *testGcePki
	signer       *testGcePki
}

func newTestGceEndorser(t *testing.T) *testGceEndorser {
	t.Helper()
	root := newTestGcePki(t, "GCE-cc-tcb-root stand-in", testGceRsaKey(t, 0), nil, true, 10*365*24*time.Hour)
	intermediate := newTestGcePki(t, "GCE-cc-tcb-intermediate stand-in", testGceRsaKey(t, 1), root, true, 5*365*24*time.Hour)
	signer := newTestGcePki(t, "GCE-uefi-signer stand-in", testGceRsaKey(t, 2), intermediate, false, 365*24*time.Hour)
	return &testGceEndorser{root: root, intermediate: intermediate, signer: signer}
}

// A golden measurement the endorser signs, its bundle the intermediate and the root.
func (self *testGceEndorser) golden() *testGceGolden {
	return &testGceGolden{
		signer:  self.signer,
		bundle:  []*testGcePki{self.intermediate, self.root},
		digest:  bytes.Repeat([]byte{0x0f}, sha512.Size384),
		seconds: uint64(testAttestNow.Add(-24 * time.Hour).Unix()),
		snp:     map[uint32][]byte{},
	}
}

// The endorser's endorsement of golden.
func (self *testGceEndorser) endorse(t *testing.T, golden *testGceGolden) []byte {
	t.Helper()
	return testGceEndorsement(t, golden.bytes(), self.signer.key)
}

// A provider for the person's Google Cloud pinning the endorser's root.
func (self *testGceEndorser) provider() *ComputePolicyProvider {
	return &ComputePolicyProvider{
		Id:      "gcp",
		Cpus:    []string{ComputePolicyCpuTdx, ComputePolicyCpuSnp},
		Schemes: []string{ComputePolicySchemeEnclave},
		Label:   ComputeLabelA1,
		Roots:   []*ComputePolicyProviderRoot{{Name: ComputePolicyRootGceEndorsement, Sha256: self.root.sha256()}},
	}
}

// Verifies endorsement under the endorser's provider at testAttestNow.
func (self *testGceEndorser) verify(cpu string, endorsement []byte, roots ...[]byte) (*AttestGceEndorsed, error) {
	return attestVerifyGceEndorsement(&attestGceEndorsementArgs{
		Cpu:         cpu,
		Endorsement: endorsement,
		Provider:    self.provider(),
		Roots:       roots,
		Now:         testAttestNow,
	})
}

// testAttestWantTeeCheck fails unless err is a refusal naming check.
func testGceWantCheck(t *testing.T, label string, err error, check string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: passed, want %s", label, check)
		return
	}
	if got := AttestTeeCheckOf(err); got != check {
		t.Errorf("%s: refused by %q, want %q: %v", label, got, check, err)
	}
}

// An endorsement chained through its bundle to the pinned root verifies and gives every MRTD and SEV-SNP measurement
// it lists; the root may also be one the device holds. Each break refuses by its check: a root the policy does not
// pin, a chain to another root, a changed golden measurement, an expired signer, no signer, a provider without the
// root, and the format's own refusals.
func TestAttestGceEndorsementChain(t *testing.T) {
	endorser := newTestGceEndorser(t)
	golden := endorser.golden()
	mrtd := bytes.Repeat([]byte{0x11}, attestRtmrByteCount)
	golden.tdxMrtds = [][]byte{bytes.Repeat([]byte{0x10}, attestRtmrByteCount), mrtd}
	golden.snp[2] = bytes.Repeat([]byte{0x52}, attestRtmrByteCount)
	golden.snp[4] = bytes.Repeat([]byte{0x54}, attestRtmrByteCount)
	// a field this build does not read is skipped whole
	golden.extra = protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 7)
	endorsement := endorser.endorse(t, golden)

	endorsed, err := endorser.verify(ComputePolicyCpuTdx, endorsement)
	if err != nil {
		t.Fatal(err)
	}
	if len(endorsed.TdxMrtds) != 2 || !bytes.Equal(endorsed.TdxMrtds[1][:], mrtd) || len(endorsed.SnpMeasurements) != 2 ||
		endorsed.SnpMeasurements[4] != [attestRtmrByteCount]byte(golden.snp[4]) {
		t.Fatalf("the endorsed measurements %+v", endorsed)
	}
	if endorsed.EndorsementSha256 != sha256.Sum256(endorsement) || !bytes.Equal(endorsed.FirmwareSha384[:], golden.digest) ||
		!endorsed.SignedAt.Equal(testAttestNow.Add(-24*time.Hour)) {
		t.Fatalf("the endorsement's provenance %+v", endorsed)
	}
	inPem := *golden
	inPem.pem, inPem.bundle = true, []*testGcePki{endorser.root, endorser.intermediate}
	if fromPem, err := endorser.verify(ComputePolicyCpuTdx, endorser.endorse(t, &inPem)); err != nil || len(fromPem.TdxMrtds) != 2 {
		t.Fatalf("a bundle in PEM, the root first, as Google's file says: %v", err)
	}

	// the root held by the device instead of carried in the bundle
	carriedNoRoot := endorser.golden()
	carriedNoRoot.bundle = []*testGcePki{endorser.intermediate}
	carriedNoRoot.tdxMrtds = [][]byte{mrtd}
	if _, err := endorser.verify(ComputePolicyCpuTdx, endorser.endorse(t, carriedNoRoot), endorser.root.certificate.Raw); err != nil {
		t.Fatalf("the device's own copy of the root: %v", err)
	}
	if _, err := endorser.verify(ComputePolicyCpuTdx, endorser.endorse(t, carriedNoRoot)); AttestTeeCheckOf(err) != AttestTeeCheckRoot {
		t.Errorf("no root anywhere: %v", err)
	}

	other := newTestGceEndorser(t)
	other.root = newTestGcePki(t, "another root", testGceRsaKey(t, 3), nil, true, 10*365*24*time.Hour)
	other.intermediate = newTestGcePki(t, "another intermediate", testGceRsaKey(t, 1), other.root, true, 5*365*24*time.Hour)
	other.signer = newTestGcePki(t, "another signer", testGceRsaKey(t, 2), other.intermediate, false, 365*24*time.Hour)
	otherGolden := other.golden()
	otherGolden.tdxMrtds = [][]byte{mrtd}
	// signed under a root the policy does not pin, the policy's root carried beside it
	otherGolden.bundle = append(otherGolden.bundle, endorser.root)
	testGceWantCheck(t, "another root", func() error {
		_, err := endorser.verify(ComputePolicyCpuTdx, other.endorse(t, otherGolden))
		return err
	}(), AttestTeeCheckRoot)

	changed := bytes.Clone(endorsement)
	// a byte inside the golden measurement's digest field, past the envelope's tags
	index := bytes.Index(changed, golden.digest)
	changed[index] ^= 0x01
	testGceWantCheck(t, "a changed golden measurement", func() error { _, err := endorser.verify(ComputePolicyCpuTdx, changed); return err }(), AttestTeeCheckSignature)

	expired := endorser.golden()
	expired.signer = newTestGcePki(t, "an expired signer", testGceRsaKey(t, 2), endorser.intermediate, false, -time.Hour)
	expired.tdxMrtds = [][]byte{mrtd}
	testGceWantCheck(t, "an expired signer", func() error {
		_, err := endorser.verify(ComputePolicyCpuTdx, testGceEndorsement(t, expired.bytes(), expired.signer.key))
		return err
	}(), AttestTeeCheckSignature)

	noProvider := &attestGceEndorsementArgs{Cpu: ComputePolicyCpuTdx, Endorsement: endorsement, Provider: &ComputePolicyProvider{Id: "gcp"}, Now: testAttestNow}
	testGceWantCheck(t, "a provider pinning no gce-endorsement root", func() error { _, err := attestVerifyGceEndorsement(noProvider); return err }(), AttestTeeCheckPolicy)

	unsigned := endorser.golden()
	unsigned.signer = nil
	unsigned.tdxMrtds = [][]byte{mrtd}
	twice := endorser.golden()
	twice.tdxMrtds = [][]byte{mrtd}
	twice.extra = protowire.AppendBytes(protowire.AppendTag(nil, testGceProtoDigest, protowire.BytesType), golden.digest)
	nothing := endorser.golden()
	shortMrtd := endorser.golden()
	shortMrtd.tdxMrtds = [][]byte{mrtd[:47]}
	doubleVcpus := endorser.golden()
	doubleVcpus.snp[2] = mrtd
	doubleVcpus.extra = func() []byte {
		entry := protowire.AppendVarint(protowire.AppendTag(nil, testGceProtoMapKey, protowire.VarintType), 2)
		entry = protowire.AppendBytes(protowire.AppendTag(entry, testGceProtoMapValue, protowire.BytesType), mrtd)
		snp := protowire.AppendBytes(protowire.AppendTag(nil, testGceProtoSnpMeasurements, protowire.BytesType), entry)
		return protowire.AppendBytes(protowire.AppendTag(nil, testGceProtoSevSnp, protowire.BytesType), snp)
	}()
	for label, endorsement := range map[string][]byte{
		"no signing certificate":     endorser.endorse(t, unsigned),
		"a field written twice":      endorser.endorse(t, twice),
		"no measurement":             endorser.endorse(t, nothing),
		"an MRTD of 47 bytes":        endorser.endorse(t, shortMrtd),
		"a second SEV-SNP section":   endorser.endorse(t, doubleVcpus),
		"a truncated endorsement":    endorsement[:len(endorsement)-3],
		"no endorsement":             nil,
		"an endorsement past bounds": bytes.Repeat([]byte{0x0a}, DefaultAttestSettings().GceEndorsementMaxByteCount+1),
	} {
		testGceWantCheck(t, label, func() error { _, err := endorser.verify(ComputePolicyCpuTdx, endorsement); return err }(), AttestTeeCheckFormat)
	}
}

// The TDX world's quote as a Google VM's: its profile takes Google's endorsement, so it passes where the endorsement
// lists its MRTD, and the claims name the policy's profile; an endorsement listing other MRTDs refuses the quote by its
// measurement, the plain TDX verifier matches no endorsed profile, and every other TDX check still holds (RTMR3's
// replay of SHA-256(B)).
func TestAttestGceEndorsementRefusesOtherMrtd(t *testing.T) {
	endorser := newTestGceEndorser(t)
	world := newTestTdxWorld(t)
	world.profile.Endorsement = ComputePolicyEndorsementGce
	world.profile.Mrtd = ""
	world.provider.Id = "gcp"
	world.provider.Roots = endorser.provider().Roots
	world.serve()
	quote := world.quote(4)
	golden := endorser.golden()
	golden.tdxMrtds = [][]byte{bytes.Repeat([]byte{0x10}, attestRtmrByteCount), world.body.mrTd[:]}
	endorsement := endorser.endorse(t, golden)

	claims, endorsed, err := attestVerifyGceTdx(context.Background(), &attestGceTdxArgs{Tdx: world.args(quote), Endorsement: endorsement})
	if err != nil {
		t.Fatal(err)
	}
	if claims.Profile != world.profile || claims.MrTd != world.body.mrTd || endorsed.EndorsementSha256 != sha256.Sum256(endorsement) {
		t.Fatalf("the claims %+v under %+v", claims.Profile, endorsed)
	}
	if world.profile.Mrtd != "" {
		t.Fatal("the policy's profile was changed")
	}

	otherGolden := endorser.golden()
	otherGolden.tdxMrtds = [][]byte{bytes.Repeat([]byte{0x10}, attestRtmrByteCount)}
	_, _, err = attestVerifyGceTdx(context.Background(), &attestGceTdxArgs{Tdx: world.args(quote), Endorsement: endorser.endorse(t, otherGolden)})
	testGceWantCheck(t, "an endorsement of other MRTDs", err, AttestTeeCheckMeasurement)

	snpOnly := endorser.golden()
	snpOnly.snp[2] = world.body.mrTd[:]
	_, _, err = attestVerifyGceTdx(context.Background(), &attestGceTdxArgs{Tdx: world.args(quote), Endorsement: endorser.endorse(t, snpOnly)})
	testGceWantCheck(t, "an endorsement of SEV-SNP measurements alone", err, AttestTeeCheckPolicy)

	_, err = attestVerifyTdx(context.Background(), world.args(quote))
	testGceWantCheck(t, "the plain verifier on an endorsed profile", err, AttestTeeCheckMeasurement)

	args := world.args(quote)
	args.Rtmr3TailEvents = [][]byte{bytes.Repeat([]byte{0x99}, sha256.Size)}
	_, _, err = attestVerifyGceTdx(context.Background(), &attestGceTdxArgs{Tdx: args, Endorsement: endorsement})
	testGceWantCheck(t, "another bootstrap's SHA-256 in RTMR3", err, AttestTeeCheckReplay)
}

// The SEV-SNP world's report as a Google n2d VM's: the endorsement's measurement for the VM's vCPU count stands in for
// the profile's. The guest supplies its report data, the final PCR extension and its vTPM's quote through the real boot
// path, and the answer it writes to the console is what passes.
// The device must derive the same H for both independently, even if a caller's binding check accepts anything.
func TestAttestGceSnpReportAndVtpmQuote(t *testing.T) {
	endorser := newTestGceEndorser(t)
	bootstrap := testEnclaveCloudBootstrap(t, EnclaveProviderGcp, testConfigId("report and vTPM"))
	guest := newTestEnclaveGuestCloudWorld(t, bootstrap, testEnclaveCloudGcpMetadata, EnclaveProviderGcp)
	vtpm := guest.google
	world := newTestSnpWorld(t)
	// The guest holds keys. Disable simultaneous multithreading in both the policy and the platform.
	world.report.Policy &^= 1 << 16
	world.report.PlatformInfo &^= 1 << 0
	measurement := world.report.Measurement
	world.profile.Endorsement = ComputePolicyEndorsementGce
	world.profile.Measurement = ""
	world.profile.Replayed = vtpm.replayed()
	world.provider.Id = "gcp"
	world.provider.Label = ComputeLabelAp
	world.provider.Roots = []*ComputePolicyProviderRoot{
		{Name: ComputePolicyRootGceEndorsement, Sha256: endorser.root.sha256()},
		{Name: ComputePolicyRootGceVtpmAk, Sha256: vtpm.root.sha256()},
	}
	world.serve()
	golden := endorser.golden()
	golden.snp[2] = measurement
	golden.snp[4] = bytes.Repeat([]byte{0x44}, sevabi.MeasurementSize)
	endorsement := endorser.endorse(t, golden)
	quoter := &testEnclaveSnpQuoter{world: world}
	guest.guest.guest.args.Quoter = quoter
	stop := errors.New("stop at enrollment")
	guest.guest.args.Enroll = func(ctx context.Context, credential *SidecarEnrollCredential) error { return stop }
	if err := guest.guest.Boot(context.Background()); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	answer := guest.answer(t, EnclaveProviderGcp)
	asked := quoter.asked()
	extends := guest.vtpm.GuestExtends()
	if len(asked) != 1 || len(extends) != 1 {
		t.Fatalf("report requests %d, PCR extensions %d", len(asked), len(extends))
	}
	extended := extends[0].Digest[:]
	world.reportData = asked[0]
	world.report.ReportData = slices.Clone(world.reportData[:])
	nonce := guest.nonce
	bootstrapSha256 := EnclaveBootstrapSha256(bootstrap)
	// the guest sends its attestation key's certificate alone, the chain being the release's
	googleRoots := [][]byte{vtpm.intermediate.certificate.Raw, vtpm.root.certificate.Raw}
	args := func(vcpus uint32, evidence *AttestGceVtpmEvidence) *attestGceSnpArgs {
		return &attestGceSnpArgs{
			VtpmRoots:       googleRoots,
			Snp:             world.args(answer.GetEvidence(), nil),
			Vcpus:           vcpus,
			Endorsement:     endorsement,
			Vtpm:            evidence,
			Nonce:           nonce,
			Keys:            answer.GetKeys(),
			BootstrapSha256: bootstrapSha256[:],
		}
	}
	evidence, err := attestGceVtpmEvidenceOf(answer.GetVtpmQuote())
	if err != nil {
		t.Fatal(err)
	}

	claims, vtpmClaims, err := attestVerifyGceSnp(context.Background(), args(2, evidence))
	if err != nil {
		t.Fatal(err)
	}
	if claims.SmtAllowed || claims.SmtEnabled {
		t.Fatal("the key-holding guest allowed or enabled SMT")
	}
	if claims.Profile != world.profile || vtpmClaims == nil || len(vtpmClaims.Pcrs) != 16 || vtpmClaims.AttestSha256 != sha256.Sum256(evidence.Attest) {
		t.Fatalf("the claims %+v, %+v", claims.Profile, vtpmClaims)
	}
	if len(world.profile.Replayed) != 3 || world.profile.Measurement != "" {
		t.Fatal("the policy's profile was changed")
	}

	keysSha256, err := EnclavePublicKeysSha256(answer.GetKeys())
	if err != nil {
		t.Fatal(err)
	}
	oldTail := sha256.Sum256(bootstrapSha256[:])
	otherKeys := proto.Clone(answer.GetKeys()).(*protocol.EnclavePublicKeys)
	otherKeys.IdentityPublicKey[0] ^= 1
	otherHash, err := EnclavePublicKeysSha256(otherKeys)
	if err != nil {
		t.Fatal(err)
	}
	otherTail := sha256.Sum256(otherHash[:])
	for label, quote := range map[string]*AttestGceVtpmEvidence{
		"no extension":                 vtpm.quote(t, nonce),
		"raw H":                        vtpm.quote(t, nonce, keysSha256[:]),
		"bootstrap only":               vtpm.quote(t, nonce, oldTail[:]),
		"another key set in the quote": vtpm.quote(t, nonce, otherTail[:]),
		"bootstrap before H":           vtpm.quote(t, nonce, oldTail[:], extended),
		"H twice":                      vtpm.quote(t, nonce, extended, extended),
	} {
		_, _, err := attestVerifyGceSnp(context.Background(), args(2, quote))
		testGceWantCheck(t, label, err, AttestTeeCheckReplay)
	}
	_, _, err = attestVerifyGceSnp(context.Background(), args(2, vtpm.quote(t, bytes.Repeat([]byte{0x71}, len(nonce)), extended)))
	testGceWantCheck(t, "another nonce in the quote", err, AttestTeeCheckBinding)
	badKeys := proto.Clone(answer.GetKeys()).(*protocol.EnclavePublicKeys)
	badKeys.IdentityPublicKey = badKeys.IdentityPublicKey[:31]
	for label, edit := range map[string]func(*attestGceSnpArgs){
		"no keys":                       func(a *attestGceSnpArgs) { a.Keys = nil },
		"a short identity hash":         func(a *attestGceSnpArgs) { a.Keys = badKeys },
		"another key set in the answer": func(a *attestGceSnpArgs) { a.Keys = otherKeys },
		"no B hash":                     func(a *attestGceSnpArgs) { a.BootstrapSha256 = nil },
		"another B":                     func(a *attestGceSnpArgs) { a.BootstrapSha256 = oldTail[:] },
		"no nonce":                      func(a *attestGceSnpArgs) { a.Nonce = nil },
		"another nonce":                 func(a *attestGceSnpArgs) { a.Nonce = bytes.Repeat([]byte{0x71}, len(nonce)) },
		"another signed report": func(a *attestGceSnpArgs) {
			world.report.ReportData[0] ^= 1
			a.Snp.Report = world.raw()
			world.report.ReportData[0] ^= 1
		},
	} {
		candidate := args(2, evidence)
		candidate.Snp.Binding = func(*AttestSnpClaims) error { return nil }
		edit(candidate)
		_, _, err := attestVerifyGceSnp(context.Background(), candidate)
		testGceWantCheck(t, label, err, AttestTeeCheckBinding)
	}

	// The public release gate reaches the same checks but must still refuse a good quote until Google's image
	// measurements ship in the signed release.
	release := newTestCloudRelease(t, testCloudReleaseManifestText(strings.Repeat("55", 48)))
	admission := &CloudEnclaveEvidenceArgs{
		Cloud: CloudReleaseCloudGcp, Cpu: ComputePolicyCpuSnp, MachineType: "n2d-standard-2", Vcpus: 2,
		Policy: world.policy, ReleaseVersion: testCloudReleaseVersion, Release: release.files, ReleaseKeys: release.keys,
		Endorsement: endorsement, GoogleRoots: googleRoots, Vtpm: evidence, Answer: answer, Nonce: nonce, BootstrapSha256: bootstrapSha256[:],
		SnpBinding: world.args(nil, nil).Binding, Collateral: testCloudEgressCollateral{AttestCollateralClient: world.client},
		Now: world.clock.Now(), Settings: world.settings,
	}
	if verified, err := VerifyCloudEnclaveEvidence(context.Background(), admission); verified != nil || !errors.Is(err, errCloudReleaseUnlisted) {
		t.Fatalf("a matched Google quote before image measurements ship: %+v, %v", verified, err)
	}
	// Either bit alone must stop an otherwise matching signed report at the public gate.
	for _, field := range []struct {
		name  string
		value *uint64
		bit   uint64
	}{
		{name: "policy allows SMT", value: &world.report.Policy, bit: 1 << 16},
		{name: "platform enables SMT", value: &world.report.PlatformInfo, bit: 1 << 0},
	} {
		*field.value |= field.bit
		candidate := *admission
		candidate.Answer = proto.Clone(answer).(*protocol.EnclaveEvidenceAnswer)
		candidate.Answer.Evidence = world.raw()
		*field.value &^= field.bit
		_, err := VerifyCloudEnclaveEvidence(context.Background(), &candidate)
		testGceWantCheck(t, field.name, err, AttestTeeCheckPlatformInfo)
	}
	admission.Vtpm = vtpm.quote(t, nonce, oldTail[:])
	_, err = VerifyCloudEnclaveEvidence(context.Background(), admission)
	testGceWantCheck(t, "the old release path with only a bootstrap in the PCR", err, AttestTeeCheckReplay)
	admission.Vtpm = evidence
	admission.Answer = nil
	admission.Report = answer.GetEvidence()
	_, err = VerifyCloudEnclaveEvidence(context.Background(), admission)
	testGceWantCheck(t, "a report without the answer's keys", err, AttestTeeCheckBinding)

	_, _, err = attestVerifyGceSnp(context.Background(), args(8, evidence))
	testGceWantCheck(t, "8 vCPUs, which the endorsement does not list", err, AttestTeeCheckMeasurement)
	_, _, err = attestVerifyGceSnp(context.Background(), args(4, evidence))
	testGceWantCheck(t, "4 vCPUs, whose endorsed measurement is not the report's", err, AttestTeeCheckMeasurement)
	_, _, err = attestVerifyGceSnp(context.Background(), args(2, nil))
	testGceWantCheck(t, "a VM offering no vTPM evidence", err, AttestTeeCheckFormat)

	replayed := world.profile.Replayed
	world.profile.Replayed = nil
	_, _, err = attestVerifyGceSnp(context.Background(), args(2, evidence))
	testGceWantCheck(t, "a profile replaying no PCR", err, AttestTeeCheckReplay)
	world.profile.Replayed = replayed

	world.profile.Endorsement = ""
	world.profile.Measurement = hex.EncodeToString(measurement)
	_, err = attestVerifySnp(context.Background(), world.args(world.raw(), nil))
	testGceWantCheck(t, "the plain verifier on a profile replaying vTPM PCRs", err, AttestTeeCheckReplay)
}

// The policy's format for Google's endorsement (QD-1538): an endorsed profile parses where its provider pins the
// gce-endorsement root, and, on SEV-SNP replaying vTPM PCRs, the gce-vtpm-ak root; it may not also pin its MRTD or
// MEASUREMENT, nor name an endorsement this build does not know. A policy without one keeps its canonical bytes.
func TestAttestGcePolicyEndorsementFormat(t *testing.T) {
	root := hex.EncodeToString(bytes.Repeat([]byte{0xa1}, 32))
	vtpmRoot := hex.EncodeToString(bytes.Repeat([]byte{0xa2}, 32))
	register := hex.EncodeToString(bytes.Repeat([]byte{0x21}, attestRtmrByteCount))
	policy := func(edit func(provider *ComputePolicyProvider, tdx *ComputePolicyProfile, snp *ComputePolicyProfile)) *ComputePolicy {
		tdx := &ComputePolicyProfile{
			Id: "gcp-tdx-1", GuestVersion: "1.0.0", Cpu: ComputePolicyCpuTdx, Endorsement: ComputePolicyEndorsementGce,
			Rtmr0: register, Rtmr1: register, Rtmr2: register, Rtmr3: register,
			ExpiresMs: testAttestNow.Add(30 * 24 * time.Hour).UnixMilli(), Review: ComputePolicyReviewReproduced,
		}
		snp := &ComputePolicyProfile{
			Id: "gcp-snp-1", GuestVersion: "1.0.0", Cpu: ComputePolicyCpuSnp, Endorsement: ComputePolicyEndorsementGce,
			Replayed:  []*ComputePolicyReplayed{{Register: "pcr4", Events: []string{hex.EncodeToString(bytes.Repeat([]byte{0x04}, 32))}}},
			ExpiresMs: testAttestNow.Add(30 * 24 * time.Hour).UnixMilli(), Review: ComputePolicyReviewReproduced,
		}
		provider := &ComputePolicyProvider{
			Id: "gcp", Cpus: []string{ComputePolicyCpuTdx, ComputePolicyCpuSnp}, Schemes: []string{ComputePolicySchemeEnclave},
			Label: ComputeLabelA1,
			Roots: []*ComputePolicyProviderRoot{
				{Name: ComputePolicyRootGceEndorsement, Sha256: root},
				{Name: ComputePolicyRootGceVtpmAk, Sha256: vtpmRoot},
			},
			Profiles: []*ComputePolicyProfile{tdx, snp},
		}
		if edit != nil {
			edit(provider, tdx, snp)
		}
		return &ComputePolicy{Version: 1, NotAfterMs: testAttestNow.Add(60 * 24 * time.Hour).UnixMilli(), Providers: []*ComputePolicyProvider{provider}}
	}
	parse := func(policy *ComputePolicy) (*ComputePolicy, []byte, error) {
		document, err := computePolicyCanonical(policy)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parseComputePolicy(document, DefaultAttestSettings())
		return parsed, document, err
	}
	parsed, document, err := parse(policy(nil))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Provider("gcp").Profile("gcp-snp-1").Endorsement != ComputePolicyEndorsementGce || !bytes.Contains(document, []byte(`"endorsement": "gce"`)) {
		t.Fatalf("the endorsement did not survive the round trip: %s", document)
	}
	_, plain, err := parse(policy(func(provider *ComputePolicyProvider, tdx *ComputePolicyProfile, snp *ComputePolicyProfile) {
		tdx.Endorsement, tdx.Mrtd = "", register
		provider.Profiles = []*ComputePolicyProfile{tdx}
	}))
	if err != nil || bytes.Contains(plain, []byte(`"endorsement":`)) {
		t.Fatalf("a policy without an endorsement wrote one: %v", err)
	}
	bindingAlone := &ComputePolicyReplayed{Register: "pcr15", Events: []string{}}
	parsed, _, err = parse(policy(func(provider *ComputePolicyProvider, tdx *ComputePolicyProfile, snp *ComputePolicyProfile) {
		snp.Replayed = append(snp.Replayed, bindingAlone)
	}))
	if err != nil {
		t.Fatalf("a binding register that nothing else is measured into: %v", err)
	}
	if replayed := parsed.Provider("gcp").Profile("gcp-snp-1").Replayed; len(replayed) != 2 || len(replayed[1].Events) != 0 {
		t.Fatalf("the binding register came back with other events: %+v", replayed)
	}
	for label, edit := range map[string]func(provider *ComputePolicyProvider, tdx *ComputePolicyProfile, snp *ComputePolicyProfile){
		"the binding register with nothing that shows what was booted": func(provider *ComputePolicyProvider, tdx *ComputePolicyProfile, snp *ComputePolicyProfile) {
			snp.Replayed = []*ComputePolicyReplayed{bindingAlone}
		},
		"another register without an event": func(provider *ComputePolicyProvider, tdx *ComputePolicyProfile, snp *ComputePolicyProfile) {
			snp.Replayed = append(snp.Replayed, &ComputePolicyReplayed{Register: "pcr9", Events: []string{}})
		},
		"a binding register without an event on TDX": func(provider *ComputePolicyProvider, tdx *ComputePolicyProfile, snp *ComputePolicyProfile) {
			tdx.Replayed = []*ComputePolicyReplayed{{Register: "pcr4", Events: []string{register}}, bindingAlone}
		},
		"no gce-endorsement root": func(provider *ComputePolicyProvider, tdx *ComputePolicyProfile, snp *ComputePolicyProfile) {
			provider.Roots = provider.Roots[1:]
		},
		"vTPM PCRs and no gce-vtpm-ak root": func(provider *ComputePolicyProvider, tdx *ComputePolicyProfile, snp *ComputePolicyProfile) {
			provider.Roots = provider.Roots[:1]
		},
		"an endorsed MRTD pinned too": func(provider *ComputePolicyProvider, tdx *ComputePolicyProfile, snp *ComputePolicyProfile) {
			tdx.Mrtd = register
		},
		"an endorsed MEASUREMENT pinned too": func(provider *ComputePolicyProvider, tdx *ComputePolicyProfile, snp *ComputePolicyProfile) {
			snp.Measurement = register
		},
		"an endorsement this build does not know": func(provider *ComputePolicyProvider, tdx *ComputePolicyProfile, snp *ComputePolicyProfile) {
			tdx.Endorsement = "aws"
		},
		"no MRTD and no endorsement": func(provider *ComputePolicyProvider, tdx *ComputePolicyProfile, snp *ComputePolicyProfile) {
			tdx.Endorsement = ""
		},
	} {
		if _, _, err := parse(policy(edit)); err == nil || !errors.Is(err, ErrComputePolicyRefused) {
			t.Errorf("%s: parsed, %v", label, err)
		}
	}
}

// Where Google publishes the endorsement of a measurement, by CPU type, under the settings' location.
func TestAttestGceEndorsementUrl(t *testing.T) {
	settings := DefaultAttestSettings()
	settings.GceEndorsementUrl = "https://endorsements.example/gce_tcb_integrity"
	measurement := bytes.Repeat([]byte{0xab}, attestRtmrByteCount)
	tdx, err := AttestGceEndorsementUrl(ComputePolicyCpuTdx, measurement, settings)
	if err != nil || tdx != settings.GceEndorsementUrl+"/ovmf_x64_csm/tdx/"+hex.EncodeToString(measurement)+".binarypb" {
		t.Fatalf("%s, %v", tdx, err)
	}
	snp, err := AttestGceEndorsementUrl(ComputePolicyCpuSnp, measurement, settings)
	if err != nil || snp != settings.GceEndorsementUrl+"/ovmf_x64_csm/sevsnp/"+hex.EncodeToString(measurement)+".binarypb" {
		t.Fatalf("%s, %v", snp, err)
	}
	if _, err := AttestGceEndorsementUrl(ComputePolicyCpuTdx, measurement[:32], settings); err == nil {
		t.Error("a 32-byte measurement has a url")
	}
	if _, err := AttestGceEndorsementUrl("sgx", measurement, settings); err == nil {
		t.Error("an unknown CPU type has a url")
	}
}

// QD-1538's profile marker is signed only on proof: Build and CheckSignable refuse a policy whose profile takes Google's
// endorsement, naming the profile and its provider, where the builder was given no endorsement, one under another root,
// one of another CPU alone, or may sign none. With one that a device reads under the policy's own root the policy builds
// and is signable, on both pipelines' settings; a policy without such a profile needs none.
func TestPolicyBuilderSignsCloudEndorsementOnProof(t *testing.T) {
	endorser, other := newTestGceEndorser(t), newTestGceEndorser(t)
	register := testAttestMeasured("register", attestRtmrByteCount)
	changes := func(endorsed bool) *ComputePolicyChangeSet {
		profile := &ComputePolicyProfile{
			Id: "gcp-tdx-1", GuestVersion: "1.0.0", Cpu: ComputePolicyCpuTdx,
			Mrtd: register, Rtmr0: register, Rtmr1: register, Rtmr2: register, Rtmr3: register,
			ExpiresMs: testAttestNow.Add(30 * 24 * time.Hour).UnixMilli(), Review: ComputePolicyReviewReproduced,
		}
		if endorsed {
			profile.Mrtd, profile.Endorsement = "", ComputePolicyEndorsementGce
		}
		first := testAttestFirstChanges()
		return &ComputePolicyChangeSet{Roots: first.Roots, Tcb: first.Tcb, Providers: []*ComputePolicyProvider{{
			Id: "gcp", Cpus: []string{ComputePolicyCpuTdx}, Schemes: []string{ComputePolicySchemeEnclave}, Label: ComputeLabelA1,
			Roots:    endorser.provider().Roots,
			Profiles: []*ComputePolicyProfile{profile},
		}}}
	}
	mrtd := bytes.Repeat([]byte{7}, attestRtmrByteCount)
	tdxOf := func(endorser *testGceEndorser) []byte {
		golden := endorser.golden()
		golden.tdxMrtds = [][]byte{mrtd}
		return endorser.endorse(t, golden)
	}
	snpGolden := endorser.golden()
	snpGolden.snp[2] = mrtd
	snpAlone := endorser.endorse(t, snpGolden)
	builder := func(signable bool, endorsements ...[]byte) *ComputePolicyBuilder {
		settings := DefaultComputePolicyBuildSettings()
		settings.CloudEndorsementSignable = signable
		return NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Settings: settings, Staging: true,
			Clock: newTestAttestClock(testAttestNow), CloudEndorsements: endorsements})
	}
	if !DefaultComputePolicyBuildSettings().CloudEndorsementSignable {
		t.Fatal("the default settings sign no cloud endorsement")
	}
	proven := builder(true, tdxOf(other), tdxOf(endorser))
	built, err := proven.Build(&ComputePolicyBuildArgs{Changes: changes(true)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proven.CheckSignable(built.Document); err != nil {
		t.Fatal(err)
	}
	for label, refusing := range map[string]*ComputePolicyBuilder{
		"no endorsement": builder(true), "another root's": builder(true, tdxOf(other)), "another CPU's": builder(true, snpAlone),
		"none signable": builder(false, tdxOf(endorser)),
	} {
		refused, err := refusing.Build(&ComputePolicyBuildArgs{Changes: changes(true)})
		testAttestWantBuildRefused(t, label, err, errComputePolicyBuildCloudEndorsement)
		if refused != nil || err == nil || !strings.Contains(err.Error(), "profile gcp-tdx-1 of gcp") {
			t.Fatalf("%s: the refusal %v names no profile, or a policy came back", label, err)
		}
		_, err = refusing.CheckSignable(built.Document)
		testAttestWantBuildRefused(t, label+", check signable", err, errComputePolicyBuildCloudEndorsement)
	}
	if _, err := builder(true).Build(&ComputePolicyBuildArgs{Changes: changes(false)}); err != nil {
		t.Fatalf("a policy without an endorsement: %v", err)
	}
}

// The generic verifier used by the cloud wizard only receives an enclave answer. Even a valid report under a
// profile pinning the image measurement cannot replace the nonce-bound Shielded VM quote and the signed release.
func TestEnclaveVerifyGcpSnpNeedsShieldedVmQuote(t *testing.T) {
	bootstrap := testEnclaveCloudBootstrap(t, EnclaveProviderGcp, testConfigId("no vTPM quote"))
	world := newTestEnclaveVerifyWorldOf(t, ComputePolicyCpuSnp, bootstrap)
	world.provider.Id = EnclaveProviderGcp
	report := world.evidence(world.nonce, world.bootstrap, world.keys, nil)
	verified, err := world.verifier.Verify(context.Background(), world.args(report))
	if verified != nil || EnclaveVerifyCheckOf(err) != EnclaveVerifyCheckAttest ||
		!slices.Equal(AttestChecksOf(err), []string{AttestTeeCheckFormat}) {
		t.Fatalf("Google SEV-SNP report alone: admitted %t, err %v", verified != nil, err)
	}
	if world.attest.Passes().Len() != 0 {
		t.Fatal("a report without the vTPM quote left a cached pass")
	}

	// The answer does not name its CPU. Listing SNP before TDX must still allow an actual TDX quote to be tried.
	tdx := newTestEnclaveVerifyWorldOf(t, ComputePolicyCpuTdx, bootstrap)
	tdx.provider.Id = EnclaveProviderGcp
	tdx.provider.Cpus = []string{ComputePolicyCpuSnp, ComputePolicyCpuTdx}
	tdx.provider.Profiles = []*ComputePolicyProfile{world.profile, tdx.profile}
	release := newTestCloudEnclaveRelease(t, tdx)
	quote := tdx.evidence(tdx.nonce, bootstrap, tdx.keys, nil)
	args := tdx.args(quote)
	verified, err = tdx.verifier.Verify(context.Background(), args)
	if verified != nil || !slices.Equal(AttestChecksOf(err), []string{AttestCheckRelease}) || tdx.attest.Passes().Len() != 0 {
		t.Fatalf("Google TDX with no release beside it: admitted %t, err %v", verified != nil, err)
	}
	args.cloud = release.beside(t, args, "c3-standard-4")
	verified, err = tdx.verifier.Verify(context.Background(), args)
	if err != nil || verified == nil || verified.Result.GetCpu() != ComputePolicyCpuTdx {
		t.Fatalf("Google TDX with SNP listed first: %v", err)
	}
}
