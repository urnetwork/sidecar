//go:build !ios_extension && !sidecar_http && !js

// ATTEST-M14-02's SEV-SNP verifier (DESIGN-COMPUTE §5.3) on test-root reports: this file builds a chain shaped as
// AMD's KDS writes it (an ARK, an ASK, an ASVK, a VCEK of one chip at one TCB and a VLEK, under AMD's names, which the
// library holds a chain to, and the test-only keys go-sev-guest publishes for its own tests), each report is encoded by
// the library's encoder and signed by those keys, and a test cache serves the chain and the ARK's revocation lists to
// the collateral client at a set clock; and
// go-sev-guest's sample report, a genuine Milan VM's of 2022. The fixture is this file's own: an internal test cannot
// import computetest.FakeTeeEvidence (CTEST-M14-01), which imports this package. Each §18 negative vector refuses in its
// own test, naming its check.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	sevabi "github.com/google/go-sev-guest/abi"
	sevkds "github.com/google/go-sev-guest/kds"
	sevpb "github.com/google/go-sev-guest/proto/sevsnp"
	sevtestkeys "github.com/google/go-sev-guest/testing/data"
	sevtestdata "github.com/google/go-sev-guest/verify/testdata"
)

// Each family's product name with a stepping, as KDS names a chip's, and its CPUID: Milan, family 19h model 01h;
// Genoa, 19h model 11h; Turin, 1Ah model 02h.
var (
	testSnpProductNames = map[string]string{
		ComputePolicyAmdMilan: "Milan-B0",
		ComputePolicyAmdGenoa: "Genoa-B1",
		ComputePolicyAmdTurin: "Turin-B0",
	}
	testSnpFms = map[string]uint32{
		ComputePolicyAmdMilan: sevabi.FmsToCpuid1Eax(0x19, 0x01, 0x00),
		ComputePolicyAmdGenoa: sevabi.FmsToCpuid1Eax(0x19, 0x11, 0x01),
		ComputePolicyAmdTurin: sevabi.FmsToCpuid1Eax(0x1a, 0x02, 0x00),
	}
)

// The test VLEK's cloud provider, as its CSP_ID extension names it.
const testSnpCspId = "urnetwork-sidecar-test-csp"

// A test AMD chain for one family, as KDS writes one, and the ASVK's key, which a test may replace.
type testSnpSigner struct {
	ark     *x509.Certificate
	ask     *x509.Certificate
	asvk    *x509.Certificate
	vcek    *x509.Certificate
	vlek    *x509.Certificate
	asvkKey *rsa.PrivateKey
}

// AMD's name for a KDS certificate's role, its location and common name, which the library holds a chain to.
func testSnpAmdName(commonName string) pkix.Name {
	return pkix.Name{
		Country:            []string{"US"},
		Province:           []string{"CA"},
		Locality:           []string{"Santa Clara"},
		Organization:       []string{"Advanced Micro Devices"},
		OrganizationalUnit: []string{"Engineering"},
		CommonName:         commonName,
	}
}

// A VCEK's (hwid) or a VLEK's (cspId) extensions as KDS writes them, certifying tcb (AMD's VCEK specification).
func testSnpKdsExtensions(t *testing.T, tcb sevkds.TCBVersionV0, productName string, hwid []byte, cspId string) []pkix.Extension {
	t.Helper()
	marshal := func(oid asn1.ObjectIdentifier, value any, params string) pkix.Extension {
		der, err := asn1.MarshalWithParams(value, params)
		if err != nil {
			t.Fatal(err)
		}
		return pkix.Extension{Id: oid, Value: der}
	}
	extensions := []pkix.Extension{
		marshal(sevkds.OidStructVersion, 0, ""),
		marshal(sevkds.OidProductName1, productName, "ia5"),
		marshal(sevkds.OidBlSpl, int(tcb.BlSpl), ""),
		marshal(sevkds.OidTeeSpl, int(tcb.TeeSpl), ""),
		marshal(sevkds.OidSnpSpl, int(tcb.SnpSpl), ""),
		marshal(sevkds.OidSpl4, 0, ""),
		marshal(sevkds.OidSpl5, 0, ""),
		marshal(sevkds.OidSpl6, 0, ""),
		marshal(sevkds.OidSpl7, 0, ""),
		marshal(sevkds.OidUcodeSpl, int(tcb.UcodeSpl), ""),
	}
	if hwid != nil {
		return append(extensions, marshal(sevkds.OidHwid, hwid, ""))
	}
	return append(extensions, marshal(sevkds.OidCspID, cspId, "ia5"))
}

// The family's chain: the ARK, the ASK and the ASVK under it, the chip's VCEK and a VLEK certifying tcb, each signed
// with RSASSA-PSS over SHA-384 as KDS signs; asvkKey nil takes upstream's test ASVK key.
func newTestSnpSigner(t *testing.T, family string, tcb sevkds.TCBVersionV0, chipId []byte, asvkKey *rsa.PrivateKey) *testSnpSigner {
	t.Helper()
	if asvkKey == nil {
		asvkKey = sevtestkeys.ASVKPrivateKey
	}
	line := attestAmdProducts[family]
	created := testAttestNow.Add(-30 * 24 * time.Hour)
	serial := int64(0x5e00)
	create := func(template *x509.Certificate, parent *x509.Certificate, publicKey any, signerKey any) *x509.Certificate {
		serial += 1
		template.SerialNumber = big.NewInt(serial)
		template.NotBefore = created
		template.NotAfter = created.Add(7 * 365 * 24 * time.Hour)
		template.SignatureAlgorithm = x509.SHA384WithRSAPSS
		if parent == nil {
			parent = template
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, signerKey)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	authority := func(commonName string) *x509.Certificate {
		return &x509.Certificate{
			Subject:               testSnpAmdName(commonName),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
	}
	arkKey := sevtestkeys.ARKPrivateKey
	signer := &testSnpSigner{asvkKey: asvkKey}
	signer.ark = create(authority("ARK-"+line), nil, &arkKey.PublicKey, arkKey)
	signer.ask = create(authority("SEV-"+line), signer.ark, &sevtestkeys.ASKPrivateKey.PublicKey, arkKey)
	signer.asvk = create(authority("SEV-VLEK-"+line), signer.ark, &asvkKey.PublicKey, arkKey)
	// an endorsement key's certificate carries KDS's extensions alone, beside its authority's key id
	signer.vcek = create(&x509.Certificate{
		Subject:         testSnpAmdName("SEV-VCEK"),
		ExtraExtensions: testSnpKdsExtensions(t, tcb, testSnpProductNames[family], chipId, ""),
	}, signer.ask, &sevtestkeys.VCEKPrivateKey.PublicKey, sevtestkeys.ASKPrivateKey)
	signer.vlek = create(&x509.Certificate{
		Subject:         testSnpAmdName("SEV-VLEK"),
		ExtraExtensions: testSnpKdsExtensions(t, tcb, line, nil, testSnpCspId),
	}, signer.asvk, &sevtestkeys.VLEKPrivateKey.PublicKey, asvkKey)
	return signer
}

// The extended report's certificate table a host gives: the ARK, the ASK, the VCEK, and vlekSlot under the VLEK's GUID.
func testSnpTable(signer *testSnpSigner, vlekSlot *x509.Certificate) []byte {
	return sevabi.CertsFromProto(&sevpb.CertificateChain{
		ArkCert:  signer.ark.Raw,
		AskCert:  signer.ask.Raw,
		VcekCert: signer.vcek.Raw,
		VlekCert: vlekSlot.Raw,
	}).Marshal()
}

// A test AMD platform and the device that verifies it: the signer's chain for one family, one chip at one TCB, the
// cache that serves the chain and the ARK's lists, the collateral client over it, a policy pinning the ARK with one
// provider of one profile, and the report a test edits before raw(). Judged at testAttestNow.
type testSnpWorld struct {
	t        *testing.T
	clock    *testAttestClock
	settings *AttestSettings
	family   string
	signer   *testSnpSigner
	chipId   [sevabi.ChipIDSize]byte
	// the TCB the VCEK and VLEK certify
	tcb      sevkds.TCBVersionV0
	cache    *testCollateralServer
	client   *AttestCollateralClient
	policy   *ComputePolicy
	provider *ComputePolicyProvider
	profile  *ComputePolicyProfile
	report   *sevpb.Report
	// certificates the ARK's lists revoke
	revoked []*x509.Certificate
	// the HOST_DATA and REPORT_DATA the scheme's check expects
	hostData   [sevabi.HostDataSize]byte
	reportData [sevabi.ReportDataSize]byte
}

// A world of family whose VCEK and VLEK certify tcb; asvkKey nil takes upstream's test ASVK key.
func newTestSnpWorldOf(t *testing.T, family string, tcb sevkds.TCBVersionV0, asvkKey *rsa.PrivateKey) *testSnpWorld {
	t.Helper()
	world := &testSnpWorld{
		t:        t,
		clock:    newTestAttestClock(testAttestNow),
		settings: DefaultAttestSettings(),
		family:   family,
		tcb:      tcb,
		cache:    newTestCollateralServer(t, nil),
	}
	for i := range world.chipId {
		world.chipId[i] = byte(0xc0 + i%16)
	}
	for i := range world.hostData {
		world.hostData[i] = 0x66
	}
	for i := range world.reportData {
		world.reportData[i] = 0x44
	}
	signer := newTestSnpSigner(t, family, tcb, world.chipId[:], asvkKey)
	world.signer = signer
	client, err := NewAttestCollateralClient(&AttestCollateralClientArgs{
		Settings:        world.settings,
		CacheUrl:        world.cache.server.URL,
		CacheHttpClient: world.cache.server.Client(),
		Clock:           world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	world.client = client

	measurement := bytes.Repeat([]byte{0x55}, sevabi.MeasurementSize)
	world.report = &sevpb.Report{
		Version:         sevabi.ReportVersion3,
		GuestSvn:        1,
		Policy:          sevabi.SnpPolicyToBytes(sevabi.SnpPolicy{ABIMajor: 1, ABIMinor: 55, SMT: true, PageSwapDisable: true}),
		FamilyId:        make([]byte, sevabi.FamilyIDSize),
		ImageId:         make([]byte, sevabi.ImageIDSize),
		SignatureAlgo:   sevabi.SignEcdsaP384Sha384,
		CurrentTcb:      tcb.Uint64(),
		PlatformInfo:    1<<0 | 1<<5,
		SignerInfo:      sevabi.ComposeSignerInfo(sevabi.SignerInfo{SigningKey: sevabi.VcekReportSigner}),
		ReportData:      slices.Clone(world.reportData[:]),
		Measurement:     measurement,
		HostData:        slices.Clone(world.hostData[:]),
		IdKeyDigest:     make([]byte, sevabi.IDKeyDigestSize),
		AuthorKeyDigest: make([]byte, sevabi.AuthorKeyDigestSize),
		ReportId:        make([]byte, sevabi.ReportIDSize),
		ReportIdMa:      make([]byte, sevabi.ReportIDMASize),
		ReportedTcb:     tcb.Uint64(),
		Cpuid1EaxFms:    testSnpFms[family],
		ChipId:          slices.Clone(world.chipId[:]),
		CommittedTcb:    tcb.Uint64(),
		CurrentBuild:    7,
		CurrentMinor:    55,
		CurrentMajor:    1,
		CommittedBuild:  7,
		CommittedMinor:  55,
		CommittedMajor:  1,
		LaunchTcb:       tcb.Uint64(),
		Signature:       make([]byte, sevabi.SignatureSize),
	}
	world.report.CurrentMitVector = attestSnpRequiredMitigations(family)
	world.report.LaunchMitVector = world.report.CurrentMitVector
	world.profile = &ComputePolicyProfile{
		Id:           "snp-test-1",
		GuestVersion: "1.0.0",
		Cpu:          ComputePolicyCpuSnp,
		Measurement:  hex.EncodeToString(measurement),
		ExpiresMs:    testAttestNow.Add(30 * 24 * time.Hour).UnixMilli(),
		Review:       ComputePolicyReviewListed,
		// a listed profile names its list's hash (§5.4's Review)
		ReviewListSha256: hex.EncodeToString(bytes.Repeat([]byte{0x9d}, 32)),
	}
	world.provider = &ComputePolicyProvider{
		Id:       "testtee",
		Cpus:     []string{ComputePolicyCpuSnp},
		Schemes:  []string{ComputePolicySchemeEnclave},
		Label:    ComputeLabelA1,
		Profiles: []*ComputePolicyProfile{world.profile},
	}
	arkSha256 := sha256.Sum256(signer.ark.Raw)
	world.policy = &ComputePolicy{
		Version:    4,
		NotAfterMs: testAttestNow.Add(60 * 24 * time.Hour).UnixMilli(),
		Roots:      ComputePolicyRoots{AmdArks: []*ComputePolicyAmdArk{{Family: family, Sha256: hex.EncodeToString(arkSha256[:])}}},
		Tcb: ComputePolicyTcb{
			Snp: ComputePolicySnpTcb{MinFirmware: []*ComputePolicySnpFirmware{
				{Family: ComputePolicyAmdMilan, Microcode: 1, Build: 0x1f},
				{Family: ComputePolicyAmdGenoa, Microcode: 1, Build: 0x1e},
				{Family: ComputePolicyAmdTurin, Microcode: 1, Build: 0x08},
			}},
			MaxAges: []*ComputePolicyMaxAge{{Vendor: ComputePolicyVendorAmd, CollateralDays: 7, RevocationDays: 7}},
		},
		Providers: []*ComputePolicyProvider{world.provider},
	}
	return world
}

// A Milan world at a TCB whose SNP level, 0x20, is over Milan's minimum.
func newTestSnpWorld(t *testing.T) *testSnpWorld {
	return newTestSnpWorldOf(t, ComputePolicyAmdMilan, sevkds.TCBVersionV0{BlSpl: 3, TeeSpl: 0, SnpSpl: 0x20, UcodeSpl: 0xd5}, nil)
}

// The certificates in PEM.
func testSnpPem(certificates ...*x509.Certificate) []byte {
	out := []byte{}
	for _, certificate := range certificates {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})...)
	}
	return out
}

// The VCEK's item for tcb, the reported TCB a report names, laid out as its family lays it out.
func (self *testSnpWorld) vcekRef(reportedTcb uint64) *AttestCollateralRef {
	self.t.Helper()
	tcb := attestSnpTcbOf(self.family, reportedTcb)
	params := map[string]string{
		AttestCollateralParamProduct:  self.family,
		AttestCollateralParamHwid:     hex.EncodeToString(self.chipId[:]),
		AttestCollateralParamBlSpl:    strconv.Itoa(int(tcb.BlSpl)),
		AttestCollateralParamTeeSpl:   strconv.Itoa(int(tcb.TeeSpl)),
		AttestCollateralParamSnpSpl:   strconv.Itoa(int(tcb.SnpSpl)),
		AttestCollateralParamUcodeSpl: strconv.Itoa(int(tcb.UcodeSpl)),
	}
	if self.family == ComputePolicyAmdTurin {
		params[AttestCollateralParamFmcSpl] = strconv.Itoa(int(sevkds.DecomposeTCBVersionV1(reportedTcb).FmcSpl))
	}
	ref, err := NewAttestCollateralRef(ComputePolicyVendorAmd, AttestCollateralAmdVcek, params, self.settings)
	if err != nil {
		self.t.Fatal(err)
	}
	return ref
}

// Scripts the cache: both chains, the VCEK at the report's reported TCB, and the ARK's two lists with the world's
// revocations.
func (self *testSnpWorld) serve() {
	self.t.Helper()
	product := "?product=" + self.family
	self.cache.answer("/v1/collateral/amd/vcek-cert-chain"+product, &testCollateralAnswer{status: http.StatusOK, body: testSnpPem(self.signer.ask, self.signer.ark)})
	self.cache.answer("/v1/collateral/amd/vlek-cert-chain"+product, &testCollateralAnswer{status: http.StatusOK, body: testSnpPem(self.signer.asvk, self.signer.ark)})
	ref := self.vcekRef(self.report.ReportedTcb)
	self.cache.answer(ref.Path()+"?"+ref.RawQuery(), &testCollateralAnswer{status: http.StatusOK, body: self.signer.vcek.Raw})
	entries := []x509.RevocationListEntry{}
	for _, certificate := range self.revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: certificate.SerialNumber, RevocationTime: testAttestNow.Add(-time.Hour)})
	}
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                testAttestNow.Add(-time.Hour),
		NextUpdate:                testAttestNow.Add(6 * 24 * time.Hour),
		RevokedCertificateEntries: entries,
	}, self.signer.ark, sevtestkeys.ARKPrivateKey)
	if err != nil {
		self.t.Fatal(err)
	}
	self.cache.answer("/v1/collateral/amd/vcek-crl"+product, &testCollateralAnswer{status: http.StatusOK, body: crl})
	self.cache.answer("/v1/collateral/amd/vlek-crl"+product, &testCollateralAnswer{status: http.StatusOK, body: crl})
}

// The report encoded by the library and signed, ECDSA P-384 over SHA-384, by the key its signer info names.
func (self *testSnpWorld) raw() []byte {
	self.t.Helper()
	raw, err := testSnpSigned(self.report)
	if err != nil {
		self.t.Fatal(err)
	}
	return raw
}

// raw's encoding and signature of report, an error returned rather than failing the test, for a caller off the test's
// goroutine (a guest's quoter).
func testSnpSigned(report *sevpb.Report) ([]byte, error) {
	raw, err := sevabi.ReportToAbiBytes(report)
	if err != nil {
		return nil, err
	}
	key := sevtestkeys.VCEKPrivateKey
	if info, err := sevabi.ParseSignerInfo(report.SignerInfo); err == nil && info.SigningKey == sevabi.VlekReportSigner {
		key = sevtestkeys.VLEKPrivateKey
	}
	digest := sha512.Sum384(sevabi.SignedComponent(raw))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	if err := sevabi.SetSignature(r, s, raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// The arguments the world's device verifies report under, with table as the certificate table: its binding check
// holding HOST_DATA and REPORT_DATA to the world's.
func (self *testSnpWorld) args(report []byte, table []byte) *attestSnpArgs {
	hostData, reportData := self.hostData, self.reportData
	return &attestSnpArgs{
		Report:           report,
		CertificateTable: table,
		Policy:           self.policy,
		Provider:         self.provider,
		Binding: func(claims *AttestSnpClaims) error {
			if claims.HostData != hostData {
				return errors.New("HOST_DATA is not the launch's")
			}
			if claims.ReportData != reportData {
				return errors.New("REPORT_DATA binds another key or nonce")
			}
			return nil
		},
		Collateral: self.client,
		Now:        self.clock.Now(),
		Settings:   self.settings,
	}
}

// Serves the collateral, signs the report and verifies it, with the signer's certificate table where the report is
// VLEK-signed.
func (self *testSnpWorld) verify() (*AttestSnpClaims, error) {
	self.t.Helper()
	self.serve()
	var table []byte
	if info, err := sevabi.ParseSignerInfo(self.report.SignerInfo); err == nil && info.SigningKey == sevabi.VlekReportSigner {
		table = self.table()
	}
	return attestVerifySnp(context.Background(), self.args(self.raw(), table))
}

// The extended report's certificate table the signer's host gives, its VLEK where a VLEK belongs.
func (self *testSnpWorld) table() []byte {
	return testSnpTable(self.signer, self.signer.vlek)
}

// Signs the world's reports with the VLEK.
func (self *testSnpWorld) signWithVlek() {
	self.report.SignerInfo = sevabi.ComposeSignerInfo(sevabi.SignerInfo{SigningKey: sevabi.VlekReportSigner})
}

// A Milan report signed by its chip's VCEK, the VCEK from KDS through the collateral client, passes every check, and
// its claims carry what the report and the policy say.
func TestSnpReportVerifies(t *testing.T) {
	world := newTestSnpWorld(t)
	world.serve()
	raw := world.raw()
	claims, err := attestVerifySnp(context.Background(), world.args(raw, nil))
	if err != nil {
		t.Fatal(err)
	}
	if claims.Provider != "testtee" || claims.PolicyVersion != 4 || claims.EvidenceSha256 != sha256.Sum256(raw) || claims.ReportVersion != 3 {
		t.Fatalf("the claims' provenance %+v", claims)
	}
	if claims.Family != ComputePolicyAmdMilan || claims.Signer != AttestSnpSignerVcek || claims.ChipId != world.chipId {
		t.Fatalf("the claims' chip %+v", claims)
	}
	if claims.Tcb != (AttestSnpTcb{BlSpl: 3, TeeSpl: 0, SnpSpl: 0x20, UcodeSpl: 0xd5}) || claims.ReportedTcb != world.tcb.Uint64() {
		t.Fatalf("the claims' TCB %+v", claims.Tcb)
	}
	if claims.Vmpl != 0 || !claims.SmtAllowed || !claims.SmtEnabled || claims.SingleSocket || claims.HostData != world.hostData ||
		claims.ReportData != world.reportData || claims.Profile != world.profile || !claims.VerifiedAt.Equal(testAttestNow) {
		t.Fatalf("the claims' body %+v", claims)
	}
}

// A Genoa report signed by a VLEK, which comes only in the report's certificate table, passes under the ASVK and ARK
// KDS serves, held to every check a VCEK is.
func TestSnpVlekReportVerifies(t *testing.T) {
	world := newTestSnpWorldOf(t, ComputePolicyAmdGenoa, sevkds.TCBVersionV0{BlSpl: 4, TeeSpl: 0, SnpSpl: 0x1e, UcodeSpl: 0x54}, nil)
	world.signWithVlek()
	claims, err := world.verify()
	if err != nil {
		t.Fatal(err)
	}
	if claims.Family != ComputePolicyAmdGenoa || claims.Signer != AttestSnpSignerVlek || claims.Tcb.SnpSpl != 0x1e {
		t.Fatalf("the claims %+v", claims)
	}
}

// A VLEK-signed report with no VLEK in its table, with a VCEK where the VLEK belongs, or with a VLEK some other
// signing key issued under the ASVK's name: refused.
func TestSnpVlekCheckedAsStrictlyAsAVcek(t *testing.T) {
	world := newTestSnpWorld(t)
	world.signWithVlek()
	world.serve()
	raw := world.raw()
	_, err := attestVerifySnp(context.Background(), world.args(raw, nil))
	requireTeeCheck(t, err, AttestTeeCheckFormat)

	_, err = attestVerifySnp(context.Background(), world.args(raw, testSnpTable(world.signer, world.signer.vcek)))
	requireTeeCheck(t, err, AttestTeeCheckSignature)

	asvkKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other := newTestSnpSigner(t, ComputePolicyAmdMilan, world.tcb, world.chipId[:], asvkKey)
	_, err = attestVerifySnp(context.Background(), world.args(raw, testSnpTable(other, other.vlek)))
	requireTeeCheck(t, err, AttestTeeCheckSignature)
}

// The guest policy's DEBUG set: refused.
func TestSnpDebugPolicyRefused(t *testing.T) {
	world := newTestSnpWorld(t)
	world.report.Policy |= 1 << 19
	_, err := world.verify()
	requireTeeCheck(t, err, AttestTeeCheckDebug)
}

// MIGRATE_MA set: refused.
func TestSnpMigrateMaRefused(t *testing.T) {
	world := newTestSnpWorld(t)
	world.report.Policy |= 1 << 18
	_, err := world.verify()
	requireTeeCheck(t, err, AttestTeeCheckGuestPolicy)
}

// PAGE_SWAP_DISABLE unset (Heracles): refused.
func TestSnpPageSwapDisableUnsetRefused(t *testing.T) {
	world := newTestSnpWorld(t)
	world.report.Policy &^= 1 << 25
	_, err := world.verify()
	requireTeeCheck(t, err, AttestTeeCheckGuestPolicy)
}

// A bit the policy requires set left unset, or a bit it requires clear set: refused.
func TestSnpPolicyBitsRefused(t *testing.T) {
	world := newTestSnpWorld(t)
	world.policy.Tcb.Snp.PolicyBitsSet = 1 << 24
	_, err := world.verify()
	requireTeeCheck(t, err, AttestTeeCheckGuestPolicy)

	world = newTestSnpWorld(t)
	world.policy.Tcb.Snp.PolicyBitsClear = 1 << 21
	world.report.Policy |= 1 << 21
	_, err = world.verify()
	requireTeeCheck(t, err, AttestTeeCheckGuestPolicy)
}

// ALIAS_CHECK_COMPLETE unset (BadRAM): refused.
func TestSnpAliasCheckIncompleteRefused(t *testing.T) {
	world := newTestSnpWorld(t)
	world.report.PlatformInfo &^= 1 << 5
	_, err := world.verify()
	requireTeeCheck(t, err, AttestTeeCheckPlatformInfo)
}

// A VMPL other than 0: refused.
func TestSnpVmplNotZeroRefused(t *testing.T) {
	world := newTestSnpWorld(t)
	world.report.Vmpl = 1
	_, err := world.verify()
	requireTeeCheck(t, err, AttestTeeCheckVmpl)
}

// A MEASUREMENT outside every profile: refused.
func TestSnpMeasurementOutsideProfilesRefused(t *testing.T) {
	world := newTestSnpWorld(t)
	world.report.Measurement[0] ^= 0xff
	_, err := world.verify()
	requireTeeCheck(t, err, AttestTeeCheckMeasurement)
}

// A profile that asks SINGLE_SOCKET of a guest policy that leaves it unset: refused; set, passed.
func TestSnpSingleSocketAsTheProfileSays(t *testing.T) {
	world := newTestSnpWorld(t)
	world.profile.SingleSocket = true
	_, err := world.verify()
	requireTeeCheck(t, err, AttestTeeCheckGuestPolicy)

	world = newTestSnpWorld(t)
	world.profile.SingleSocket = true
	world.report.Policy |= 1 << 20
	claims, err := world.verify()
	if err != nil || !claims.SingleSocket {
		t.Fatalf("single socket %+v: %v", claims, err)
	}
}

// Firmware under the family's minimum, TCB[SNP] 0x1E on Milan whose minimum is 0x1F, with a VCEK genuinely at that
// TCB: refused.
func TestSnpFirmwareUnderFamilyMinimumRefused(t *testing.T) {
	world := newTestSnpWorldOf(t, ComputePolicyAmdMilan, sevkds.TCBVersionV0{BlSpl: 3, TeeSpl: 0, SnpSpl: 0x1e, UcodeSpl: 0xd5}, nil)
	_, err := world.verify()
	requireTeeCheck(t, err, AttestTeeCheckFirmware)

	world = newTestSnpWorldOf(t, ComputePolicyAmdMilan, sevkds.TCBVersionV0{BlSpl: 3, TeeSpl: 0, SnpSpl: 0x1f, UcodeSpl: 0xd5}, nil)
	if _, err := world.verify(); err != nil {
		t.Fatalf("at the minimum: %v", err)
	}

	world = newTestSnpWorld(t)
	world.policy.Tcb.Snp.MinFirmware = world.policy.Tcb.Snp.MinFirmware[1:]
	_, err = world.verify()
	requireTeeCheck(t, err, AttestTeeCheckPolicy)
}

// A reported TCB above the one the certificate certifies is refused, never taken on the report's word: for a VCEK,
// fetched at the reported TCB, a cache that answers with the chip's lower VCEK is refused as another item; for a VLEK,
// which the report's own table brings, the TCB check refuses it.
func TestSnpReportedTcbAboveVcekRefused(t *testing.T) {
	higher := sevkds.TCBVersionV0{BlSpl: 3, TeeSpl: 0, SnpSpl: 0x21, UcodeSpl: 0xd5}
	world := newTestSnpWorld(t)
	world.report.ReportedTcb = higher.Uint64()
	world.report.CurrentTcb = higher.Uint64()
	world.report.CommittedTcb = higher.Uint64()
	_, err := world.verify()
	requireTeeCollateralCheck(t, err, AttestCollateralCheckBinding)

	world = newTestSnpWorld(t)
	world.signWithVlek()
	world.report.ReportedTcb = higher.Uint64()
	world.report.CurrentTcb = higher.Uint64()
	world.report.CommittedTcb = higher.Uint64()
	_, err = world.verify()
	requireTeeCheck(t, err, AttestTeeCheckTcb)
}

// A chain under an ARK other than the one the policy pins for the family: refused at the chain.
func TestSnpArkOtherThanPinnedRefused(t *testing.T) {
	world := newTestSnpWorld(t)
	world.policy.Roots.AmdArks = []*ComputePolicyAmdArk{{Family: ComputePolicyAmdMilan, Sha256: hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32))}}
	_, err := world.verify()
	requireTeeCollateralCheck(t, err, AttestCollateralCheckRoot)

	world = newTestSnpWorld(t)
	world.policy.Roots.AmdArks[0].Family = ComputePolicyAmdGenoa
	_, err = world.verify()
	requireTeeCollateralCheck(t, err, AttestCollateralCheckRoot)
}

// A chip the policy revokes: refused.
func TestSnpRevokedChipIdRefused(t *testing.T) {
	world := newTestSnpWorld(t)
	world.policy.Revoked.Chips = []*ComputePolicyChip{{Kind: ComputePolicyChipAmdChipId, Id: hex.EncodeToString(world.chipId[:])}}
	_, err := world.verify()
	requireTeeCheck(t, err, AttestTeeCheckChipRevoked)
}

// A masked CHIP_ID, through MASK_CHIP_KEY or all zeros, leaves nothing a revocation could name: refused.
func TestSnpMaskedChipIdRefused(t *testing.T) {
	world := newTestSnpWorld(t)
	world.report.SignerInfo = sevabi.ComposeSignerInfo(sevabi.SignerInfo{SigningKey: sevabi.VcekReportSigner, MaskChipKey: true})
	_, err := world.verify()
	requireTeeCheck(t, err, AttestTeeCheckChipId)

	world = newTestSnpWorld(t)
	world.signWithVlek()
	world.report.ChipId = make([]byte, sevabi.ChipIDSize)
	_, err = world.verify()
	requireTeeCheck(t, err, AttestTeeCheckChipId)
}

// A VCEK, or the ASK, on the ARK's list: refused.
func TestSnpRevokedCertificateRefused(t *testing.T) {
	world := newTestSnpWorld(t)
	world.revoked = []*x509.Certificate{world.signer.vcek}
	_, err := world.verify()
	requireTeeCheck(t, err, AttestTeeCheckRevocation)

	world = newTestSnpWorld(t)
	world.revoked = []*x509.Certificate{world.signer.ask}
	_, err = world.verify()
	requireTeeCheck(t, err, AttestTeeCheckRevocation)
}

// HOST_DATA or REPORT_DATA other than the scheme binds: refused; and with no scheme's check at all, every report is.
func TestSnpHostDataOrReportDataWrongRefused(t *testing.T) {
	world := newTestSnpWorld(t)
	world.report.HostData[0] ^= 0x01
	_, err := world.verify()
	requireTeeCheck(t, err, AttestTeeCheckBinding)

	world = newTestSnpWorld(t)
	world.report.ReportData[63] ^= 0x01
	_, err = world.verify()
	requireTeeCheck(t, err, AttestTeeCheckBinding)

	world = newTestSnpWorld(t)
	world.serve()
	args := world.args(world.raw(), nil)
	args.Binding = nil
	_, err = attestVerifySnp(context.Background(), args)
	requireTeeCheck(t, err, AttestTeeCheckBinding)
}

// SMT is reported in the claims and never refused (StackWarp, disclosed): with SMT on and the guest allowing it, and
// with it off and the guest refusing it, both pass, each saying which.
func TestSnpSmtReportedNotRefused(t *testing.T) {
	world := newTestSnpWorld(t)
	claims, err := world.verify()
	if err != nil || !claims.SmtEnabled || !claims.SmtAllowed {
		t.Fatalf("SMT on %+v: %v", claims, err)
	}

	world = newTestSnpWorld(t)
	world.report.PlatformInfo &^= 1 << 0
	world.report.Policy &^= 1 << 16
	claims, err = world.verify()
	if err != nil || claims.SmtEnabled || claims.SmtAllowed {
		t.Fatalf("SMT off %+v: %v", claims, err)
	}
}

// A profile past its expiry, one the policy revokes, and one that replays a register a report cannot show: refused.
func TestSnpProfileRulesRefused(t *testing.T) {
	world := newTestSnpWorld(t)
	world.profile.ExpiresMs = testAttestNow.Add(-time.Millisecond).UnixMilli()
	_, err := world.verify()
	requireTeeCheck(t, err, AttestTeeCheckProfileExpired)

	world = newTestSnpWorld(t)
	world.policy.Revoked.Profiles = []string{world.profile.Id}
	_, err = world.verify()
	requireTeeCheck(t, err, AttestTeeCheckProfileRevoked)

	world = newTestSnpWorld(t)
	world.profile.Replayed = []*ComputePolicyReplayed{{Register: "pcr4", Events: []string{hex.EncodeToString(bytes.Repeat([]byte{0x01}, 32))}}}
	_, err = world.verify()
	requireTeeCheck(t, err, AttestTeeCheckReplay)
}

// A signature over other bytes, a report of another size, one before version 3 or past the library's newest, one of a
// CPU of no family the policy names, and a provider without snp: each refused; a version 5 report passes.
func TestSnpReportFormatRefused(t *testing.T) {
	world := newTestSnpWorld(t)
	world.serve()
	raw := world.raw()
	tampered := slices.Clone(raw)
	// MEASUREMENT's first byte, under the signature
	tampered[0x90] ^= 0x01
	_, err := attestVerifySnp(context.Background(), world.args(tampered, nil))
	requireTeeCheck(t, err, AttestTeeCheckSignature)
	_, err = attestVerifySnp(context.Background(), world.args(append(slices.Clone(raw), 0), nil))
	requireTeeCheck(t, err, AttestTeeCheckFormat)

	world = newTestSnpWorld(t)
	world.report.Version = 2
	world.report.Cpuid1EaxFms = 0
	_, err = world.verify()
	requireTeeCheck(t, err, AttestTeeCheckFormat)

	world = newTestSnpWorld(t)
	world.report.Version = sevabi.MaxSupportedReportVersion + 1
	_, err = world.verify()
	requireTeeCheck(t, err, AttestTeeCheckFormat)

	world = newTestSnpWorld(t)
	world.report.Version = sevabi.ReportVersion5
	if _, err := world.verify(); err != nil {
		t.Fatalf("a version 5 report: %v", err)
	}

	world = newTestSnpWorld(t)
	world.report.Cpuid1EaxFms = sevabi.FmsToCpuid1Eax(0x17, 0x31, 0x00)
	_, err = world.verify()
	requireTeeCheck(t, err, AttestTeeCheckFormat)

	world = newTestSnpWorld(t)
	world.provider.Cpus = []string{ComputePolicyCpuTdx}
	_, err = world.verify()
	requireTeeCheck(t, err, AttestTeeCheckPolicy)
}

// A Turin report is refused at its TCB: the library at its pin reads no Turin TCB from a certificate, and nothing
// passes on a TCB this build cannot read.
func TestSnpTurinRefusedUntilItsTcbIsRead(t *testing.T) {
	world := newTestSnpWorldOf(t, ComputePolicyAmdTurin, sevkds.TCBVersionV0{BlSpl: 1, TeeSpl: 0, SnpSpl: 0x09, UcodeSpl: 0x44}, nil)
	// Turin lays its TCB out with its FMC's level first
	turin := sevkds.TCBVersionV1{FmcSpl: 0, BlSpl: 1, TeeSpl: 0, SnpSpl: 0x09, UcodeSpl: 0x44}
	world.report.ReportedTcb = turin.Uint64()
	world.report.CurrentTcb = turin.Uint64()
	world.report.CommittedTcb = turin.Uint64()
	world.report.LaunchTcb = turin.Uint64()
	_, err := world.verify()
	requireTeeCheck(t, err, AttestTeeCheckTcb)
}

// go-sev-guest's sample report, a genuine Milan VM's of 2022: a version 2 report, which names no CPU family, and a
// debug guest besides: refused at its format, before anything is fetched.
func TestSnpSampleReportRefused(t *testing.T) {
	world := newTestSnpWorld(t)
	_, err := attestVerifySnp(context.Background(), world.args(sevtestdata.AttestationBytes, nil))
	requireTeeCheck(t, err, AttestTeeCheckFormat)
	if world.cache.requestCount() != 0 {
		t.Fatalf("%d collateral requests for a version 2 report", world.cache.requestCount())
	}
}

// A non-Milan guest with SMT disallowed, for a key-holding enclave.
// Direct report tests keep Milan and its own positive and negative cases.
func newTestSnpKeyHoldingWorld(t *testing.T) *testSnpWorld {
	t.Helper()
	world := newTestSnpWorldOf(t, ComputePolicyAmdGenoa, sevkds.TCBVersionV0{BlSpl: 3, SnpSpl: 0x20, UcodeSpl: 0xd5}, nil)
	world.report.PlatformInfo &^= 1
	world.report.Policy = sevabi.SnpPolicyToBytes(sevabi.SnpPolicy{ABIMajor: 1, ABIMinor: 58, PageSwapDisable: true})
	return world
}

// Check certified firmware, current and launch mitigations on actual
// signed report fixtures. Zero means the policy predates this floor.
func TestSnpMeasuredFloors(t *testing.T) {
	for _, change := range []func(*testSnpWorld){
		func(w *testSnpWorld) { w.policy.Tcb.Snp.MinFirmware[0].Microcode = 0 },
		func(w *testSnpWorld) { w.policy.Tcb.Snp.MinFirmware[0].Microcode = 0xd6 },
		func(w *testSnpWorld) { w.report.CurrentMitVector = 0 },
		func(w *testSnpWorld) { w.policy.Tcb.Snp.MinFirmware[0].Mitigations = 1 << 15 },
	} {
		world := newTestSnpWorld(t)
		change(world)
		_, err := world.verify()
		requireTeeCheck(t, err, AttestTeeCheckFirmware)
	}
	world := newTestSnpWorld(t)
	world.report.ReportIdMa[1] = 1
	_, err := world.verify()
	requireTeeCheck(t, err, AttestTeeCheckGuestPolicy)
	snp := newTestSnpKeyHoldingWorld(t)
	snp.report.LaunchMitVector = 0
	guest := newTestVerifierSnpWorld(t, snp)
	_, err = guest.verify(guest.expected())
	requireAttestChecks(t, err, AttestTeeCheckFirmware)
	snp = newTestSnpKeyHoldingWorld(t)
	snp.report.PlatformInfo |= 1
	guest = newTestVerifierSnpWorld(t, snp)
	_, err = guest.verify(guest.expected())
	requireAttestChecks(t, err, AttestTeeCheckPlatformInfo)
}

// The same verified Milan chip is refused anonymously and admitted only
// with an independent current proof for that exact chip and policy.
func TestSnpMilanNeedsCustody(t *testing.T) {
	makeGuest := func() *testVerifierSnpWorld {
		snp := newTestSnpWorld(t)
		snp.report.PlatformInfo &^= 1
		snp.report.Policy = sevabi.SnpPolicyToBytes(sevabi.SnpPolicy{ABIMajor: 1, ABIMinor: 58, PageSwapDisable: true})
		return newTestVerifierSnpWorld(t, snp)
	}
	guest := makeGuest()
	_, err := guest.verify(guest.expected())
	requireAttestChecks(t, err, AttestTeeCheckPolicy)
	guest = makeGuest()
	guest.verifier.custody = func(pass *AttestPass, policy *ComputePolicy) *inferTeeCustody {
		return &inferTeeCustody{chipKind: pass.ChipKind, chipId: pass.ChipId, policy: policy, name: "Synthetic cloud", place: "Lisbon", country: "PT", expires: testAttestNow.Add(time.Minute)}
	}
	pass, err := guest.verify(guest.expected())
	if err != nil || pass.Result.GetHolder() != inferTeeCustodian {
		t.Fatalf("verified custodian %v", err)
	}
}

// §4.3.1. A verified machine whose custody evidence is there but not valid is refused at the custody check, by what the
// evidence says or that it doesn't read, and leaves no pass. The same machine without any evidence passes as an
// anonymous holder's, and with evidence that reads as its custodian's.
func TestSnpCustodyThatDoesNotRead(t *testing.T) {
	read := func(pass *AttestPass, policy *ComputePolicy) *inferTeeCustody {
		return &inferTeeCustody{chipKind: pass.ChipKind, chipId: pass.ChipId, policy: policy, name: "Synthetic cloud", place: "Lisbon", country: "PT", expires: testAttestNow.Add(time.Minute)}
	}
	changed := func(change func(proof *inferTeeCustody)) func(*AttestPass, *ComputePolicy) *inferTeeCustody {
		return func(pass *AttestPass, policy *ComputePolicy) *inferTeeCustody {
			proof := read(pass, policy)
			change(proof)
			return proof
		}
	}
	for _, c := range []struct {
		name    string
		custody func(*AttestPass, *ComputePolicy) *inferTeeCustody
		holder  string
		reason  string
	}{
		{name: "none", custody: func(*AttestPass, *ComputePolicy) *inferTeeCustody { return nil }, holder: inferTeeAnonymous},
		{name: "one that reads", custody: read, holder: inferTeeCustodian},
		{name: "Crimea without a country", custody: changed(func(proof *inferTeeCustody) { proof.country, proof.place = "", "Crimea" }), reason: "sanctions"},
		{name: "an excluded entity without a country", custody: changed(func(proof *inferTeeCustody) { proof.country, proof.prohibitedEntity = "", true }), reason: "entity"},
		{name: "cn", custody: changed(func(proof *inferTeeCustody) { proof.country = "cn" }), reason: "the host's evidence doesn't read"},
		{name: "an empty record", custody: func(*AttestPass, *ComputePolicy) *inferTeeCustody { return &inferTeeCustody{} }, reason: "the host's evidence doesn't read"},
		{name: "another chip's", custody: changed(func(proof *inferTeeCustody) { proof.chipId = "other" }), reason: "the host's evidence doesn't read"},
		{name: "one that ended", custody: changed(func(proof *inferTeeCustody) { proof.expires = testAttestNow }), reason: "the host's evidence doesn't read"},
	} {
		guest := newTestVerifierSnpWorld(t, newTestSnpKeyHoldingWorld(t))
		guest.verifier.custody = c.custody
		pass, err := guest.verify(guest.expected())
		if c.reason == "" {
			if err != nil || pass.Result.GetHolder() != c.holder || (pass.custody == nil) != (c.holder == inferTeeAnonymous) {
				t.Errorf("%s: %v, held by %q", c.name, err, pass.Result.GetHolder())
			}
			continue
		}
		if err == nil || !slices.Equal(AttestChecksOf(err), []string{AttestTeeCheckCustody}) || !strings.Contains(err.Error(), c.reason) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
