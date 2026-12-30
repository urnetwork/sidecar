//go:build !ios_extension && !sidecar_http && !js

// ATTEST-M14-01's TDX verifier (DESIGN-COMPUTE §5.3) on test-root quotes this file builds with go-tdx-guest's own
// encoders, under a test root carrying Intel's names, its collateral served by a test cache and checked by the
// collateral client at a set clock; and on go-tdx-guest's sample quote, Intel's genuine bytes, with the collateral its
// tests recorded. The fixture is this file's own: an internal test cannot import computetest.FakeTeeEvidence
// (CTEST-M14-01), which imports this package. Each §18 negative vector refuses in its own test, naming its check.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tdxabi "github.com/google/go-tdx-guest/abi"
	tdxpcs "github.com/google/go-tdx-guest/pcs"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	tdxtestcases "github.com/google/go-tdx-guest/testing"
	tdxtestdata "github.com/google/go-tdx-guest/testing/testdata"
	tdxverify "github.com/google/go-tdx-guest/verify"
)

// The test platform's FMSPC and PCE id, and the root CRL's distribution point, a name that resolves nowhere, so a
// verification that passes fetched nothing from it.
const (
	testTdxFmspc        = "00906ed50000"
	testTdxPceId        = "0000"
	testTdxRootCrlPoint = "https://crl.vendor.example/IntelSGXRootCA.der"
)

// Fails unless err is a refusal by check.
func requireTeeCheck(t *testing.T, err error, check string) {
	t.Helper()
	if !errors.Is(err, ErrAttestTeeUnverified) || AttestTeeCheckOf(err) != check {
		t.Fatalf("err %v, want the %s check", err, check)
	}
}

// Fails unless err is a refusal of an item of collateral by the client's collateralCheck.
func requireTeeCollateralCheck(t *testing.T, err error, collateralCheck string) {
	t.Helper()
	requireTeeCheck(t, err, AttestTeeCheckCollateral)
	if AttestCollateralCheckOf(err) != collateralCheck {
		t.Fatalf("err %v, want the collateral client's %s check", err, collateralCheck)
	}
}

// What a test quote's TD body holds; a test edits it before quote().
type testTdxBody struct {
	teeTcbSvn     [tdxabi.TeeTcbSvnSize]byte
	tdAttributes  uint64
	xfam          [tdxabi.XfamSize]byte
	mrTd          [tdxabi.MrTdSize]byte
	mrConfigId    [tdxabi.MrConfigIDSize]byte
	mrOwner       [tdxabi.MrOwnerSize]byte
	mrOwnerConfig [tdxabi.MrOwnerConfigSize]byte
	rtmrs         [4][tdxabi.RtmrSize]byte
	reportData    [tdxabi.ReportDataSize]byte
}

// What the test collateral says; a test edits it before serve().
type testTdxCollateral struct {
	issued     time.Time
	nextUpdate time.Time
	evaluation int
	// the platform's TCB level
	status     string
	advisories []string
	// the level of the TDX module TDX_01
	moduleStatus string
	// whether the PCK CA's CRL lists the PCK certificate, and the root's lists the PCK CA
	revokedPck bool
	revokedCa  bool
}

// A test TDX platform and the device that verifies it: a root under Intel's names, its PCK CA and TCB signer, one PCK
// certificate with its SGX extensions, an attestation key, the cache that serves the collateral, the collateral client
// over it, and a policy pinning the root with one provider of one profile. Judged at testAttestNow.
type testTdxWorld struct {
	t              *testing.T
	clock          *testAttestClock
	settings       *AttestSettings
	root           *testCollateralPki
	platformCa     *testCollateralPki
	tcbSigner      *testCollateralPki
	pck            *testCollateralPki
	attestationKey *ecdsa.PrivateKey
	cache          *testCollateralServer
	client         *AttestCollateralClient
	policy         *ComputePolicy
	provider       *ComputePolicyProvider
	profile        *ComputePolicyProfile
	body           testTdxBody
	collateral     testTdxCollateral
	// the enclave's bootstrap bundle B (§11.7), whose SHA-256 ends RTMR3's replay
	bootstrap []byte
	// the event the profile lists before B's, a digest
	rtmr3Event []byte
}

// A certificate under Intel's name for its role, marked a test's, ECDSA P-256 as the library holds Intel's to.
func testTdxPki(t *testing.T, name string, parent *testCollateralPki, isCa bool, edit func(template *x509.Certificate)) *testCollateralPki {
	return newTestCollateralPki(t, name, parent, isCa, func(template *x509.Certificate) {
		template.Subject = pkix.Name{CommonName: name, Organization: []string{"urnetwork sidecar test, not Intel"}}
		if edit != nil {
			edit(template)
		}
	})
}

// The SGX extensions a PCK certificate carries (Intel's PCK certificate profile): the PPID, the TCB (sixteen SGX
// component SVNs, the PCESVN and the CPUSVN), the PCE id and the FMSPC.
func testTdxSgxExtension(t *testing.T, ppid []byte, componentSvn byte, pceSvn int, pceId []byte, fmspc []byte) pkix.Extension {
	t.Helper()
	sgxOid := func(suffix ...int) asn1.ObjectIdentifier {
		return append(asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1}, suffix...)
	}
	raw := func(value any) asn1.RawValue {
		der, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return asn1.RawValue{FullBytes: der}
	}
	type octets struct {
		Id    asn1.ObjectIdentifier
		Value []byte
	}
	type integer struct {
		Id    asn1.ObjectIdentifier
		Value int
	}
	tcbEntries := []asn1.RawValue{}
	for component := 1; component <= 16; component += 1 {
		tcbEntries = append(tcbEntries, raw(integer{Id: sgxOid(2, component), Value: int(componentSvn)}))
	}
	tcbEntries = append(tcbEntries, raw(integer{Id: sgxOid(2, 17), Value: pceSvn}))
	tcbEntries = append(tcbEntries, raw(octets{Id: sgxOid(2, 18), Value: bytes.Repeat([]byte{componentSvn}, 16)}))
	tcb := raw(struct {
		Id      asn1.ObjectIdentifier
		Entries []asn1.RawValue
	}{Id: sgxOid(2), Entries: tcbEntries})
	value, err := asn1.Marshal([]asn1.RawValue{
		raw(octets{Id: sgxOid(1), Value: ppid}),
		tcb,
		raw(octets{Id: sgxOid(3), Value: pceId}),
		raw(octets{Id: sgxOid(4), Value: fmspc}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: sgxOid(), Value: value}
}

// The PPID of the world's PCK certificate.
var testTdxPpid = bytes.Repeat([]byte{0x5a}, 16)

// The PCK certificate of the chip that ppid names, under the PCK CA.
func newTestTdxPck(t *testing.T, platformCa *testCollateralPki, ppid []byte) *testCollateralPki {
	t.Helper()
	fmspc, err := hex.DecodeString(testTdxFmspc)
	if err != nil {
		t.Fatal(err)
	}
	pceId, err := hex.DecodeString(testTdxPceId)
	if err != nil {
		t.Fatal(err)
	}
	return testTdxPki(t, "Intel SGX PCK Certificate", platformCa, false, func(template *x509.Certificate) {
		// Intel's PCK certificates carry six extensions, which the library counts
		template.SubjectKeyId = bytes.Repeat([]byte{0x7c}, 20)
		template.BasicConstraintsValid = true
		template.CRLDistributionPoints = []string{"https://pcs.vendor.example/sgx/certification/v4/pckcrl?ca=platform"}
		template.ExtraExtensions = []pkix.Extension{testTdxSgxExtension(t, ppid, 5, 13, pceId, fmspc)}
	})
}

// A world whose quotes, collateral and policy pass every check until a test changes one.
func newTestTdxWorld(t *testing.T) *testTdxWorld {
	t.Helper()
	root := testTdxPki(t, "Intel SGX Root CA", nil, true, func(template *x509.Certificate) {
		template.CRLDistributionPoints = []string{testTdxRootCrlPoint}
	})
	platformCa := testTdxPki(t, "Intel SGX PCK Platform CA", root, true, nil)
	tcbSigner := testTdxPki(t, "Intel SGX TCB Signing", root, false, nil)
	pck := newTestTdxPck(t, platformCa, testTdxPpid)
	attestationKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	world := &testTdxWorld{
		t:              t,
		clock:          newTestAttestClock(testAttestNow),
		settings:       DefaultAttestSettings(),
		root:           root,
		platformCa:     platformCa,
		tcbSigner:      tcbSigner,
		pck:            pck,
		attestationKey: attestationKey,
		cache:          newTestCollateralServer(t, nil),
		bootstrap:      []byte("a test enclave's bootstrap bundle"),
		rtmr3Event:     bytes.Repeat([]byte{0x31}, sha512.Size384),
		collateral: testTdxCollateral{
			issued:       testAttestNow.Add(-time.Hour),
			nextUpdate:   testAttestNow.Add(29 * 24 * time.Hour),
			evaluation:   17,
			status:       ComputePolicyTdxUpToDate,
			moduleStatus: ComputePolicyTdxUpToDate,
		},
	}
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

	body := &world.body
	body.teeTcbSvn = [tdxabi.TeeTcbSvnSize]byte{3, 0, 2}
	body.tdAttributes = attestTdxAttributeSeptVeDisable
	body.xfam = [tdxabi.XfamSize]byte{0xe7, 0x1a, 0x06}
	fill := func(out []byte, value byte) {
		for i := range out {
			out[i] = value
		}
	}
	fill(body.mrTd[:], 0x11)
	fill(body.mrConfigId[:], 0x12)
	fill(body.rtmrs[0][:], 0x21)
	fill(body.rtmrs[1][:], 0x22)
	fill(body.rtmrs[2][:], 0x23)
	fill(body.reportData[:], 0x44)
	// RTMR3 as the guest extends it: the image's event, then SHA-256(B) as an event's data, each by its SHA-384
	bootstrapSha256 := sha256.Sum256(world.bootstrap)
	register := make([]byte, sha512.Size384)
	for _, digest := range [][]byte{world.rtmr3Event, attestRtmrEventDigest(bootstrapSha256[:])} {
		extended := sha512.Sum384(append(register, digest...))
		register = extended[:]
	}
	copy(body.rtmrs[3][:], register)

	world.profile = &ComputePolicyProfile{
		Id:           "tdx-test-1",
		GuestVersion: "1.0.0",
		Cpu:          ComputePolicyCpuTdx,
		Mrtd:         hex.EncodeToString(body.mrTd[:]),
		Rtmr0:        hex.EncodeToString(body.rtmrs[0][:]),
		Rtmr1:        hex.EncodeToString(body.rtmrs[1][:]),
		Rtmr2:        hex.EncodeToString(body.rtmrs[2][:]),
		Xfam:         hex.EncodeToString(body.xfam[:]),
		ExpiresMs:    testAttestNow.Add(30 * 24 * time.Hour).UnixMilli(),
		Replayed:     []*ComputePolicyReplayed{{Register: "rtmr3", Events: []string{hex.EncodeToString(world.rtmr3Event)}}},
		Review:       ComputePolicyReviewReproduced,
	}
	world.provider = &ComputePolicyProvider{
		Id:       "testtee",
		Cpus:     []string{ComputePolicyCpuTdx},
		Schemes:  []string{ComputePolicySchemeEnclave},
		Label:    ComputeLabelA1,
		Profiles: []*ComputePolicyProfile{world.profile},
	}
	world.policy = &ComputePolicy{
		Version:    3,
		NotAfterMs: testAttestNow.Add(60 * 24 * time.Hour).UnixMilli(),
		Roots:      ComputePolicyRoots{IntelSgx: []string{root.sha256()}},
		Tcb: ComputePolicyTcb{
			Tdx:     ComputePolicyTdxTcb{Statuses: []string{ComputePolicyTdxUpToDate}, MinTcbEvaluationDataNumber: 17},
			MaxAges: []*ComputePolicyMaxAge{{Vendor: ComputePolicyVendorIntel, CollateralDays: 7, RevocationDays: 7}},
		},
		Providers: []*ComputePolicyProvider{world.provider},
	}
	return world
}

// Intel's signed JSON: member's bytes and their ECDSA P-256 signature, r and s, in hex.
func (self *testTdxWorld) intelSigned(name string, member string) []byte {
	self.t.Helper()
	digest := sha256.Sum256([]byte(member))
	return []byte(`{"` + name + `":` + member + `,"signature":"` + hex.EncodeToString(testTdxRawSignature(self.t, self.tcbSigner.key, digest[:])) + `"}`)
}

// An ECDSA P-256 signature over digest as Intel's formats write one: r then s, 32 bytes each.
func testTdxRawSignature(t *testing.T, key *ecdsa.PrivateKey, digest []byte) []byte {
	t.Helper()
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return signature
}

// A CRL by issuer from the world's issue time, listing revoked.
func (self *testTdxWorld) crl(issuer *testCollateralPki, revoked ...*x509.Certificate) []byte {
	self.t.Helper()
	entries := []x509.RevocationListEntry{}
	for _, certificate := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: certificate.SerialNumber, RevocationTime: self.collateral.issued})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                self.collateral.issued,
		NextUpdate:                self.collateral.issued.Add(6 * 24 * time.Hour),
		RevokedCertificateEntries: entries,
	}, issuer.certificate, issuer.key)
	if err != nil {
		self.t.Fatal(err)
	}
	return der
}

// Scripts the cache's four items from the world's collateral.
func (self *testTdxWorld) serve() {
	self.t.Helper()
	collateral := self.collateral
	component := func(svns []byte) string {
		entries := []string{}
		for _, svn := range svns {
			entries = append(entries, fmt.Sprintf(`{"svn":%d}`, svn))
		}
		return "[" + strings.Join(entries, ",") + "]"
	}
	advisories := ""
	if 0 < len(collateral.advisories) {
		advisories = `,"advisoryIDs":["` + strings.Join(collateral.advisories, `","`) + `"]`
	}
	mrSignerSeam := hex.EncodeToString(make([]byte, tdxabi.MrSeamSize))
	tdxSvns := slices.Clone(self.body.teeTcbSvn[:])
	level := fmt.Sprintf(`{"tcb":{"sgxtcbcomponents":%s,"pcesvn":11,"tdxtcbcomponents":%s},"tcbDate":"2026-01-01T00:00:00Z","tcbStatus":"%s"%s}`,
		component(bytes.Repeat([]byte{2}, 16)), component(tdxSvns), collateral.status, advisories)
	module := fmt.Sprintf(`{"id":"TDX_01","mrsigner":"%s","attributes":"0000000000000000","attributesMask":"FFFFFFFFFFFFFFFF","tcbLevels":[{"tcb":{"isvsvn":2},"tcbDate":"2026-01-01T00:00:00Z","tcbStatus":"%s"}]}`,
		mrSignerSeam, collateral.moduleStatus)
	tcbInfo := fmt.Sprintf(`{"id":"TDX","version":3,"issueDate":"%s","nextUpdate":"%s","fmspc":"%s","pceId":"%s","tcbType":0,"tcbEvaluationDataNumber":%d,`+
		`"tdxModule":{"mrsigner":"%s","attributes":"0000000000000000","attributesMask":"FFFFFFFFFFFFFFFF"},"tdxModuleIdentities":[%s],"tcbLevels":[%s]}`,
		collateral.issued.Format(time.RFC3339), collateral.nextUpdate.Format(time.RFC3339), testTdxFmspc, testTdxPceId, collateral.evaluation,
		mrSignerSeam, module, level)
	identity := fmt.Sprintf(`{"id":"TD_QE","version":2,"issueDate":"%s","nextUpdate":"%s","tcbEvaluationDataNumber":%d,"miscselect":"00000000",`+
		`"miscselectMask":"FFFFFFFF","attributes":"11000000000000000000000000000000","attributesMask":"FBFFFFFFFFFFFFFF0000000000000000",`+
		`"mrsigner":"%s","isvprodid":2,"tcbLevels":[{"tcb":{"isvsvn":4},"tcbDate":"2026-01-01T00:00:00Z","tcbStatus":"UpToDate"}]}`,
		collateral.issued.Format(time.RFC3339), collateral.nextUpdate.Format(time.RFC3339), collateral.evaluation, hex.EncodeToString(testTdxQeMrSigner))
	signerChain := url.QueryEscape(self.tcbSigner.pem() + self.root.pem())
	self.cache.answer("/v1/collateral/intel/tdx-tcb-info?fmspc="+testTdxFmspc, &testCollateralAnswer{
		status: http.StatusOK, body: self.intelSigned("tcbInfo", tcbInfo), header: map[string]string{"TCB-Info-Issuer-Chain": signerChain},
	})
	self.cache.answer("/v1/collateral/intel/tdx-qe-identity?", &testCollateralAnswer{
		status: http.StatusOK, body: self.intelSigned("enclaveIdentity", identity), header: map[string]string{"SGX-Enclave-Identity-Issuer-Chain": signerChain},
	})
	revokedPcks := []*x509.Certificate{}
	if collateral.revokedPck {
		revokedPcks = append(revokedPcks, self.pck.certificate)
	}
	self.cache.answer("/v1/collateral/intel/pck-crl?ca=platform", &testCollateralAnswer{
		status: http.StatusOK, body: self.crl(self.platformCa, revokedPcks...),
		header: map[string]string{"SGX-PCK-CRL-Issuer-Chain": url.QueryEscape(self.platformCa.pem() + self.root.pem())},
	})
	revokedCas := []*x509.Certificate{}
	if collateral.revokedCa {
		revokedCas = append(revokedCas, self.platformCa.certificate)
	}
	self.cache.answer("/v1/collateral/intel/root-ca-crl?", &testCollateralAnswer{status: http.StatusOK, body: self.crl(self.root, revokedCas...)})
}

// The QE's MRSIGNER the test QE identity names.
var testTdxQeMrSigner = bytes.Repeat([]byte{0x6b}, 32)

// A quote of version 4, or 5 with a TDX 1.5 body, of the world's body, signed through the world's PCK chain, encoded by
// go-tdx-guest's own encoder.
func (self *testTdxWorld) quote(version uint32) []byte {
	self.t.Helper()
	body := &self.body
	tdAttributes := make([]byte, tdxabi.TdAttributesSize)
	binary.LittleEndian.PutUint64(tdAttributes, body.tdAttributes)
	rtmrs := [][]byte{}
	for i := range body.rtmrs {
		rtmrs = append(rtmrs, slices.Clone(body.rtmrs[i][:]))
	}
	header := &tdxpb.Header{
		Version:            version,
		AttestationKeyType: tdxabi.AttestationKeyType,
		TeeType:            tdxabi.TeeTDX,
		PceSvn:             []byte{13, 0},
		QeSvn:              []byte{4, 0},
		QeVendorId:         bytes.Repeat([]byte{0x93}, tdxabi.QeVendorIDSize),
		UserData:           make([]byte, 20),
	}
	attestationKey := make([]byte, 64)
	self.attestationKey.X.FillBytes(attestationKey[:32])
	self.attestationKey.Y.FillBytes(attestationKey[32:])
	authData := bytes.Repeat([]byte{0x5e}, 32)
	reportDataDigest := sha256.Sum256(append(slices.Clone(attestationKey), authData...))
	qeReport := &tdxpb.EnclaveReport{
		CpuSvn:     make([]byte, 16),
		MiscSelect: 0,
		Reserved1:  make([]byte, 28),
		Attributes: append([]byte{0x11}, make([]byte, 15)...),
		MrEnclave:  bytes.Repeat([]byte{0x6a}, 32),
		Reserved2:  make([]byte, 32),
		MrSigner:   slices.Clone(testTdxQeMrSigner),
		Reserved3:  make([]byte, 96),
		IsvProdId:  2,
		IsvSvn:     4,
		Reserved4:  make([]byte, 60),
		ReportData: append(reportDataDigest[:], make([]byte, 32)...),
	}
	qeReportRaw, err := tdxabi.EnclaveReportToAbiBytes(qeReport)
	if err != nil {
		self.t.Fatal(err)
	}
	qeReportDigest := sha256.Sum256(qeReportRaw)
	chain := []byte(self.pck.pem() + self.platformCa.pem() + self.root.pem())
	certificationData := &tdxpb.CertificationData{
		CertificateDataType: 6,
		Size:                uint32(384 + 64 + 2 + len(authData) + 6 + len(chain)),
		QeReportCertificationData: &tdxpb.QEReportCertificationData{
			QeReport:                qeReport,
			QeReportSignature:       testTdxRawSignature(self.t, self.pck.key, qeReportDigest[:]),
			QeAuthData:              &tdxpb.QeAuthData{ParsedDataSize: uint32(len(authData)), Data: authData},
			PckCertificateChainData: &tdxpb.PCKCertificateChainData{CertificateDataType: 5, Size: uint32(len(chain)), PckCertChain: chain},
		},
	}
	signedData := &tdxpb.Ecdsa256BitQuoteV4AuthData{EcdsaAttestationKey: attestationKey, CertificationData: certificationData}
	signedDataSize := 0x80 + 6 + certificationData.GetSize()
	headerRaw, err := tdxabi.HeaderToAbiBytes(header)
	if err != nil {
		self.t.Fatal(err)
	}
	var quote any
	var bodyRaw []byte
	switch version {
	case 4:
		tdBody := &tdxpb.TDQuoteBody{
			TeeTcbSvn: slices.Clone(body.teeTcbSvn[:]), MrSeam: bytes.Repeat([]byte{0x4d}, tdxabi.MrSeamSize),
			MrSignerSeam: make([]byte, tdxabi.MrSeamSize), SeamAttributes: make([]byte, 8), TdAttributes: tdAttributes,
			Xfam: slices.Clone(body.xfam[:]), MrTd: slices.Clone(body.mrTd[:]), MrConfigId: slices.Clone(body.mrConfigId[:]),
			MrOwner: slices.Clone(body.mrOwner[:]), MrOwnerConfig: slices.Clone(body.mrOwnerConfig[:]), Rtmrs: rtmrs,
			ReportData: slices.Clone(body.reportData[:]),
		}
		bodyRaw, err = tdxabi.TdQuoteBodyToAbiBytes(tdBody)
		quote = &tdxpb.QuoteV4{Header: header, TdQuoteBody: tdBody, SignedDataSize: signedDataSize, SignedData: signedData}
	case 5:
		descriptor := &tdxpb.TDQuoteBodyDescriptor{
			TdQuoteBodyType: 3,
			TdQuoteBodySize: 648,
			TdQuoteBodyV5: &tdxpb.TDQuoteBodyV5{
				TeeTcbSvn: slices.Clone(body.teeTcbSvn[:]), MrSeam: bytes.Repeat([]byte{0x4d}, tdxabi.MrSeamSize),
				MrSignerSeam: make([]byte, tdxabi.MrSeamSize), SeamAttributes: make([]byte, 8), TdAttributes: tdAttributes,
				Xfam: slices.Clone(body.xfam[:]), MrTd: slices.Clone(body.mrTd[:]), MrConfigId: slices.Clone(body.mrConfigId[:]),
				MrOwner: slices.Clone(body.mrOwner[:]), MrOwnerConfig: slices.Clone(body.mrOwnerConfig[:]), Rtmrs: rtmrs,
				ReportData: slices.Clone(body.reportData[:]), TeeTcbSvn2: slices.Clone(body.teeTcbSvn[:]),
				MrServiceTd: make([]byte, tdxabi.MrServiceTdSizeV5),
			},
		}
		bodyRaw, err = tdxabi.TdQuoteBodyDescriptorToAbiBytes(descriptor)
		quote = &tdxpb.QuoteV5{Header: header, TdQuoteBodyDescriptor: descriptor, SignedDataSize: int32(signedDataSize), SignedData: signedData}
	default:
		self.t.Fatalf("no quote of version %d", version)
	}
	if err != nil {
		self.t.Fatal(err)
	}
	quoteDigest := sha256.Sum256(append(headerRaw, bodyRaw...))
	signedData.Signature = testTdxRawSignature(self.t, self.attestationKey, quoteDigest[:])
	raw, err := tdxabi.QuoteToAbiBytes(quote)
	if err != nil {
		self.t.Fatal(err)
	}
	return raw
}

// The arguments the world's device verifies quote under: its binding check holding REPORTDATA to the body's, and B's
// SHA-256 as RTMR3's tail event.
func (self *testTdxWorld) args(quote []byte) *attestTdxArgs {
	bootstrapSha256 := sha256.Sum256(self.bootstrap)
	reportData := self.body.reportData
	return &attestTdxArgs{
		Quote:    quote,
		Policy:   self.policy,
		Provider: self.provider,
		Binding: func(claims *AttestTdxClaims) error {
			if claims.ReportData != reportData {
				return errors.New("REPORTDATA binds another key or nonce")
			}
			return nil
		},
		Rtmr3TailEvents: [][]byte{bootstrapSha256[:]},
		Collateral:      self.client,
		Now:             self.clock.Now(),
		Settings:        self.settings,
	}
}

// Serves the collateral, builds a quote of version and verifies it.
func (self *testTdxWorld) verify(version uint32) (*AttestTdxClaims, error) {
	self.t.Helper()
	self.serve()
	return attestVerifyTdx(context.Background(), self.args(self.quote(version)))
}

// A version 4 quote under the test root passes every check, and its claims carry what the quote and the policy say.
func TestTdxQuoteVerifies(t *testing.T) {
	world := newTestTdxWorld(t)
	world.serve()
	quote := world.quote(4)
	claims, err := attestVerifyTdx(context.Background(), world.args(quote))
	if err != nil {
		t.Fatal(err)
	}
	if claims.Provider != "testtee" || claims.PolicyVersion != 3 || claims.QuoteVersion != 4 || claims.EvidenceSha256 != sha256.Sum256(quote) {
		t.Fatalf("the claims' provenance %+v", claims)
	}
	if claims.Fmspc != testTdxFmspc || claims.PceId != testTdxPceId || claims.Ppid != hex.EncodeToString(testTdxPpid) || claims.PckCa != AttestCollateralIntelCaPlatform {
		t.Fatalf("the claims' platform %+v", claims)
	}
	if claims.TcbStatus != ComputePolicyTdxUpToDate || len(claims.TcbAdvisories) != 0 || claims.TcbEvaluationDataNumber != 17 {
		t.Fatalf("the claims' TCB %+v", claims)
	}
	if claims.MrTd != world.body.mrTd || claims.Rtmrs != world.body.rtmrs || claims.ReportData != world.body.reportData ||
		claims.Xfam != world.body.xfam || claims.MrConfigId != world.body.mrConfigId || claims.Profile != world.profile {
		t.Fatalf("the claims' body %+v", claims)
	}
	if !claims.VerifiedAt.Equal(testAttestNow) {
		t.Fatalf("verified at %s", claims.VerifiedAt)
	}
}

// A byte changed in the TD body, in the QE report or in the QE report's signature after signing: refused at the
// signature, before any rule reads the body.
func TestTdxQuoteSignatureTamperedRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.serve()
	quote := world.quote(4)
	// MRTD's first byte, in the body at 0x88; the QE report's MRSIGNER, in the signed data's certification data
	for _, offset := range []int{0x30 + 0x88, 0x27c + 0x80 + 6 + 0x80} {
		tampered := slices.Clone(quote)
		tampered[offset] ^= 0x01
		_, err := attestVerifyTdx(context.Background(), world.args(tampered))
		requireTeeCheck(t, err, AttestTeeCheckSignature)
	}
}

// A version 5 quote with a TDX 1.5 body passes, its TDX module's level read from the TCB info's module identity.
func TestTdxQuoteV5Verifies(t *testing.T) {
	world := newTestTdxWorld(t)
	world.body.teeTcbSvn[1] = 1
	claims, err := world.verify(5)
	if err != nil {
		t.Fatal(err)
	}
	if claims.QuoteVersion != 5 || claims.TcbStatus != ComputePolicyTdxUpToDate || claims.TeeTcbSvn != world.body.teeTcbSvn {
		t.Fatalf("the claims %+v", claims)
	}
}

// A version 5 quote whose TDX module's level is OutOfDate is refused, though the platform's is UpToDate: the library
// reads that level only for relaunch advice.
func TestTdxModuleOutOfDateRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.body.teeTcbSvn[1] = 1
	world.collateral.moduleStatus = "OutOfDate"
	_, err := world.verify(5)
	requireTeeCheck(t, err, AttestTeeCheckTcb)
}

// TD_ATTRIBUTES' DEBUG bit set: refused, whatever else passes.
func TestTdxDebugRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.body.tdAttributes |= attestTdxAttributeDebug
	_, err := world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckDebug)
}

// SEPT_VE_DISABLE unset: refused.
func TestTdxSeptVeDisableUnsetRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.body.tdAttributes = 0
	_, err := world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckTdAttributes)
}

// An MRTD outside every profile: refused.
func TestTdxMrtdOutsideEveryProfileRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.body.mrTd[0] ^= 0xff
	_, err := world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckMeasurement)
}

// RTMR0, RTMR1 or RTMR2 changed: each refused.
func TestTdxRtmrChangedRefused(t *testing.T) {
	for register := 0; register < 3; register += 1 {
		world := newTestTdxWorld(t)
		world.body.rtmrs[register][7] ^= 0x01
		_, err := world.verify(4)
		requireTeeCheck(t, err, AttestTeeCheckMeasurement)
	}
}

// RTMR3 that is not the profile's events followed by this enclave's SHA-256(B): refused, whether the quote's RTMR3
// changed or the device expects another B.
func TestTdxRtmr3ReplayMismatchRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.body.rtmrs[3][0] ^= 0x01
	_, err := world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckReplay)

	world = newTestTdxWorld(t)
	world.serve()
	quote := world.quote(4)
	world.bootstrap = []byte("another enclave's bootstrap bundle")
	_, err = attestVerifyTdx(context.Background(), world.args(quote))
	requireTeeCheck(t, err, AttestTeeCheckReplay)
}

// A scheme that binds events into RTMR3 under a profile that gives RTMR3 itself and replays nothing: refused, since
// nothing would check the events.
func TestTdxRtmr3TailWithoutReplayRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.profile.Rtmr3 = hex.EncodeToString(world.body.rtmrs[3][:])
	world.profile.Replayed = nil
	_, err := world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckReplay)

	world = newTestTdxWorld(t)
	world.profile.Rtmr3 = hex.EncodeToString(world.body.rtmrs[3][:])
	world.profile.Replayed = nil
	world.serve()
	args := world.args(world.quote(4))
	args.Rtmr3TailEvents = nil
	if _, err := attestVerifyTdx(context.Background(), args); err != nil {
		t.Fatalf("RTMR3 equal to the profile's, no tail: %v", err)
	}
}

// A profile that neither gives RTMR3 nor replays it, which the policy's parser refuses, is refused here too, whatever
// RTMR3 holds: the verifier does not rest on the parser to check a register.
func TestTdxProfileWithoutRtmr3Refused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.profile.Rtmr3 = ""
	world.profile.Replayed = nil
	world.serve()
	args := world.args(world.quote(4))
	args.Rtmr3TailEvents = nil
	_, err := attestVerifyTdx(context.Background(), args)
	requireTeeCheck(t, err, AttestTeeCheckReplay)
}

// A profile that replays a vTPM PCR, which no TDX quote shows: refused.
func TestTdxPcrReplayRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.profile.Replayed = append(world.profile.Replayed, &ComputePolicyReplayed{Register: "pcr4", Events: []string{strings.Repeat("ab", 32)}})
	_, err := world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckReplay)
}

// XFAM other than the profile's: refused.
func TestTdxXfamOutsideProfileRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.profile.Xfam = "e71a060000000001"
	_, err := world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckXfam)
}

// TCB info past its own next update, as a cache serving last month's would: refused.
func TestTdxStaleTcbInfoRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.collateral.issued = testAttestNow.Add(-31 * 24 * time.Hour)
	world.collateral.nextUpdate = testAttestNow.Add(-time.Hour)
	_, err := world.verify(4)
	requireTeeCollateralCheck(t, err, AttestCollateralCheckValidity)
}

// Collateral within its own next update but older than the policy's maximum age for Intel: refused.
func TestTdxCollateralOlderThanMaxAgeRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.collateral.issued = testAttestNow.Add(-8 * 24 * time.Hour)
	world.collateral.nextUpdate = testAttestNow.Add(22 * 24 * time.Hour)
	_, err := world.verify(4)
	requireTeeCollateralCheck(t, err, AttestCollateralCheckAge)
}

// TCB info under the policy's minimum TCB evaluation data number: refused.
func TestTdxTcbEvaluationNumberUnderMinimumRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.collateral.evaluation = 16
	_, err := world.verify(4)
	requireTeeCollateralCheck(t, err, AttestCollateralCheckTcbEvaluation)
}

// A platform whose TCB level is Revoked: refused.
func TestTdxRevokedTcbRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.collateral.status = "Revoked"
	_, err := world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckTcb)
}

// OutOfDate and ConfigurationNeeded refused even where a policy lists SWHardeningNeeded.
func TestTdxOutOfDateAndConfigurationNeededRefused(t *testing.T) {
	for _, status := range []string{"OutOfDate", "ConfigurationNeeded", "ConfigurationAndSWHardeningNeeded", "OutOfDateConfigurationNeeded"} {
		world := newTestTdxWorld(t)
		world.policy.Tcb.Tdx.Statuses = []string{ComputePolicyTdxUpToDate, ComputePolicyTdxSwHardeningNeeded}
		world.policy.Tcb.Tdx.Advisories = []string{"INTEL-SA-00837"}
		world.collateral.status = status
		world.collateral.advisories = []string{"INTEL-SA-00837"}
		_, err := world.verify(4)
		requireTeeCheck(t, err, AttestTeeCheckTcb)
	}
}

// SWHardeningNeeded for an advisory the policy does not name: refused; for one it names, passed and reported.
func TestTdxSwHardeningNeededWithoutNamedAdvisoryRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.policy.Tcb.Tdx.Statuses = []string{ComputePolicyTdxUpToDate, ComputePolicyTdxSwHardeningNeeded}
	world.policy.Tcb.Tdx.Advisories = []string{"INTEL-SA-00615"}
	world.collateral.status = ComputePolicyTdxSwHardeningNeeded
	world.collateral.advisories = []string{"INTEL-SA-00837"}
	_, err := world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckTcb)

	world = newTestTdxWorld(t)
	world.policy.Tcb.Tdx.Statuses = []string{ComputePolicyTdxUpToDate}
	world.policy.Tcb.Tdx.Advisories = nil
	world.collateral.status = ComputePolicyTdxSwHardeningNeeded
	world.collateral.advisories = []string{"INTEL-SA-00837"}
	_, err = world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckTcb)

	world = newTestTdxWorld(t)
	world.policy.Tcb.Tdx.Statuses = []string{ComputePolicyTdxUpToDate, ComputePolicyTdxSwHardeningNeeded}
	world.policy.Tcb.Tdx.Advisories = []string{"INTEL-SA-00615", "INTEL-SA-00837"}
	world.collateral.status = ComputePolicyTdxSwHardeningNeeded
	world.collateral.advisories = []string{"INTEL-SA-00837"}
	claims, err := world.verify(4)
	if err != nil {
		t.Fatal(err)
	}
	if claims.TcbStatus != ComputePolicyTdxSwHardeningNeeded || !slices.Equal(claims.TcbAdvisories, []string{"INTEL-SA-00837"}) {
		t.Fatalf("the claims' TCB %s %v", claims.TcbStatus, claims.TcbAdvisories)
	}
}

// A PCK certificate on its CA's CRL, or a PCK CA on the root's: refused.
func TestTdxPckOnCrlRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.collateral.revokedPck = true
	_, err := world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckRevocation)

	world = newTestTdxWorld(t)
	world.collateral.revokedCa = true
	_, err = world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckRevocation)
}

// REPORTDATA the scheme does not bind: refused, and with no scheme's check at all, every quote is.
func TestTdxWrongReportDataRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.serve()
	world.body.reportData[0] ^= 0x01
	quote := world.quote(4)
	world.body.reportData[0] ^= 0x01
	_, err := attestVerifyTdx(context.Background(), world.args(quote))
	requireTeeCheck(t, err, AttestTeeCheckBinding)

	args := world.args(world.quote(4))
	args.Binding = nil
	_, err = attestVerifyTdx(context.Background(), args)
	requireTeeCheck(t, err, AttestTeeCheckBinding)
}

// A profile the policy revokes: refused, though every register matches it.
func TestTdxRevokedProfileRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.policy.Revoked.Profiles = []string{world.profile.Id}
	_, err := world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckProfileRevoked)
}

// A profile past its expiry: refused.
func TestTdxExpiredProfileRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.profile.ExpiresMs = testAttestNow.UnixMilli()
	_, err := world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckProfileExpired)
}

// A PCK chain under a root the policy does not pin: refused before any collateral is asked for.
func TestTdxRootNotPinnedRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.policy.Roots.IntelSgx = []string{strings.Repeat("ab", 32)}
	_, err := world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckRoot)
	if world.cache.requestCount() != 0 {
		t.Fatalf("%d collateral requests for a quote under no pinned root", world.cache.requestCount())
	}
}

// A platform whose PPID the policy revokes: refused.
func TestTdxRevokedPpidRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.policy.Revoked.Chips = []*ComputePolicyChip{{Kind: ComputePolicyChipIntelPpid, Id: hex.EncodeToString(testTdxPpid)}}
	_, err := world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckChipRevoked)
}

// A provider without tdx, or without tdx profiles: refused before the quote is read.
func TestTdxProviderWithoutTdxRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.provider.Cpus = []string{ComputePolicyCpuSnp}
	_, err := world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckPolicy)

	world = newTestTdxWorld(t)
	world.profile.Cpu = ComputePolicyCpuSnp
	_, err = world.verify(4)
	requireTeeCheck(t, err, AttestTeeCheckPolicy)
}

// Bytes after the signed data: zeros, a buffer's padding, pass; anything else is refused, as is a quote past the bound
// and bytes that are no quote.
func TestTdxQuoteFormatRefused(t *testing.T) {
	world := newTestTdxWorld(t)
	world.serve()
	quote := world.quote(4)
	if _, err := attestVerifyTdx(context.Background(), world.args(append(slices.Clone(quote), make([]byte, 64)...))); err != nil {
		t.Fatalf("zero padding: %v", err)
	}
	_, err := attestVerifyTdx(context.Background(), world.args(append(slices.Clone(quote), 1)))
	requireTeeCheck(t, err, AttestTeeCheckFormat)

	args := world.args(quote)
	args.Settings = DefaultAttestSettings()
	args.Settings.TdxQuoteMaxByteCount = len(quote) - 1
	_, err = attestVerifyTdx(context.Background(), args)
	requireTeeCheck(t, err, AttestTeeCheckFormat)

	_, err = attestVerifyTdx(context.Background(), world.args(quote[:len(quote)/2]))
	requireTeeCheck(t, err, AttestTeeCheckFormat)
}

// The library asks its getter only for the four items the collateral client verified, each answered from those bytes,
// the root CRL at a distribution point that resolves nowhere; the cache sees exactly the four items asked; nothing
// else is fetched. A URL no item answers is refused without a dial.
func TestTdxNoNetworkOutsideCollateralClient(t *testing.T) {
	world := newTestTdxWorld(t)
	world.serve()
	stateLock := sync.Mutex{}
	asked := map[string]bool{}
	args := world.args(world.quote(4))
	args.libraryAsked = func(url string, answered bool) {
		stateLock.Lock()
		defer stateLock.Unlock()
		asked[url] = answered
	}
	if _, err := attestVerifyTdx(context.Background(), args); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		tdxpcs.TcbInfoURL(testTdxFmspc):                   true,
		tdxpcs.QeIdentityURL():                            true,
		tdxpcs.PckCrlURL(AttestCollateralIntelCaPlatform): true,
		testTdxRootCrlPoint:                               true,
	}
	stateLock.Lock()
	if fmt.Sprint(asked) != fmt.Sprint(want) {
		t.Fatalf("the library asked %v, want %v", asked, want)
	}
	stateLock.Unlock()
	paths := []string{}
	for _, request := range world.cache.seen() {
		paths = append(paths, request.URL.Path+"?"+request.URL.RawQuery)
	}
	slices.Sort(paths)
	wantPaths := []string{
		"/v1/collateral/intel/pck-crl?ca=platform",
		"/v1/collateral/intel/root-ca-crl?",
		"/v1/collateral/intel/tdx-qe-identity?",
		"/v1/collateral/intel/tdx-tcb-info?fmspc=" + testTdxFmspc,
	}
	if !slices.Equal(paths, wantPaths) {
		t.Fatalf("the cache saw %v, want %v", paths, wantPaths)
	}

	getter := &attestTdxLibraryGetter{answers: map[string]*attestTdxLibraryAnswer{}}
	if _, _, err := getter.Get(tdxpcs.TcbInfoURL(testTdxFmspc)); err == nil {
		t.Fatal("a getter with no item answered")
	}
}

// go-tdx-guest's sample version 4 quote, a production platform's under Intel's genuine root, with the collateral the
// library's tests recorded on 2023-06-08 to 2023-06-18, judged on 2023-06-20 under a policy pinning Intel's root: the
// collateral client takes each of Intel's signed items, the library verifies the PCK chain, the QE report and the
// quote's signature over Intel's bytes, and the quote is refused only at its TCB level, which Intel's recorded TCB
// info no longer matches (as the library's own tests find). The sample as the library stores it carries a line of
// text after its signed data, which upstream appended to test its parser; that copy is refused at its format, since
// nothing signs those bytes, and the quote is judged without them.
func TestTdxSampleQuoteRefusedOnlyAtItsTcbLevel(t *testing.T) {
	sampleNow := time.Date(2023, time.June, 20, 0, 0, 0, 0, time.UTC)
	parsed, err := tdxabi.QuoteToProto(tdxtestdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.(*tdxpb.QuoteV4).GetExtraBytes()) == 0 {
		t.Fatal("the sample carries no bytes after its signed data")
	}
	// the header and body, the signed data's size and the signed data
	signedQuote := tdxtestdata.RawQuote[:0x27c+parsed.(*tdxpb.QuoteV4).GetSignedDataSize()]
	chain, err := tdxverify.ExtractChainFromQuote(parsed)
	if err != nil {
		t.Fatal(err)
	}
	extensions, err := tdxpcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}
	cache := newTestCollateralServer(t, nil)
	header := func(values map[string][]string, phrase string) map[string]string {
		return map[string]string{phrase: values[phrase][0]}
	}
	cache.answer("/v1/collateral/intel/tdx-tcb-info?fmspc="+extensions.FMSPC, &testCollateralAnswer{
		status: http.StatusOK, body: tdxtestdata.TcbInfoBody, header: header(tdxtestcases.TcbInfoHeader, tdxpcs.TcbInfoIssuerChainPhrase),
	})
	cache.answer("/v1/collateral/intel/tdx-qe-identity?", &testCollateralAnswer{
		status: http.StatusOK, body: tdxtestdata.QeIdentityBody, header: header(tdxtestcases.QeIdentityHeader, tdxpcs.SgxQeIdentityIssuerChainPhrase),
	})
	cache.answer("/v1/collateral/intel/pck-crl?ca=platform", &testCollateralAnswer{
		status: http.StatusOK, body: tdxtestdata.PckCrlBody, header: header(tdxtestcases.PckCrlHeader, tdxpcs.SgxPckCrlIssuerChainPhrase),
	})
	cache.answer("/v1/collateral/intel/root-ca-crl?", &testCollateralAnswer{status: http.StatusOK, body: tdxtestdata.RootCrlBody})
	client, err := NewAttestCollateralClient(&AttestCollateralClientArgs{
		CacheUrl:        cache.server.URL,
		CacheHttpClient: cache.server.Client(),
		Clock:           newTestAttestClock(sampleNow),
	})
	if err != nil {
		t.Fatal(err)
	}
	rootSha256 := sha256.Sum256(chain.RootCertificate.Raw)
	quote := parsed.(*tdxpb.QuoteV4)
	rtmrs := quote.GetTdQuoteBody().GetRtmrs()
	provider := &ComputePolicyProvider{
		Id:      "testtee",
		Cpus:    []string{ComputePolicyCpuTdx},
		Schemes: []string{ComputePolicySchemeEnclave},
		Label:   ComputeLabelA1,
		Profiles: []*ComputePolicyProfile{{
			Id: "tdx-sample", GuestVersion: "sample", Cpu: ComputePolicyCpuTdx,
			Mrtd:  hex.EncodeToString(quote.GetTdQuoteBody().GetMrTd()),
			Rtmr0: hex.EncodeToString(rtmrs[0]), Rtmr1: hex.EncodeToString(rtmrs[1]), Rtmr2: hex.EncodeToString(rtmrs[2]), Rtmr3: hex.EncodeToString(rtmrs[3]),
			ExpiresMs: sampleNow.Add(time.Hour).UnixMilli(), Review: ComputePolicyReviewReproduced,
		}},
	}
	policy := &ComputePolicy{
		Version: 1,
		Roots:   ComputePolicyRoots{IntelSgx: []string{hex.EncodeToString(rootSha256[:])}},
		Tcb: ComputePolicyTcb{
			Tdx:     ComputePolicyTdxTcb{Statuses: []string{ComputePolicyTdxUpToDate}, MinTcbEvaluationDataNumber: 15},
			MaxAges: []*ComputePolicyMaxAge{{Vendor: ComputePolicyVendorIntel, CollateralDays: 30, RevocationDays: 90}},
		},
		Providers: []*ComputePolicyProvider{provider},
	}
	args := &attestTdxArgs{
		Quote:      tdxtestdata.RawQuote,
		Policy:     policy,
		Provider:   provider,
		Binding:    func(claims *AttestTdxClaims) error { return nil },
		Collateral: client,
		Now:        sampleNow,
	}
	_, err = attestVerifyTdx(context.Background(), args)
	requireTeeCheck(t, err, AttestTeeCheckFormat)
	args.Quote = signedQuote
	_, err = attestVerifyTdx(context.Background(), args)
	requireTeeCheck(t, err, AttestTeeCheckTcb)
	if !strings.Contains(err.Error(), "no TCB level matches") {
		t.Fatalf("refused at the TCB for another reason: %v", err)
	}
}

// Reject profiling, migration and a pinned service TD absent from the
// quote after the same genuine synthetic signing and collateral checks.
func TestTdxPlacementAttributes(t *testing.T) {
	for _, bit := range []uint{1, 8, 29, 63} {
		world := newTestTdxWorld(t)
		world.body.tdAttributes |= uint64(1) << bit
		_, err := world.verify(5)
		requireTeeCheck(t, err, AttestTeeCheckTdAttributes)
	}
	world := newTestTdxWorld(t)
	world.profile.ServiceTd = strings.Repeat("ab", 48)
	for _, version := range []uint32{4, 5} {
		_, err := world.verify(version)
		requireTeeCheck(t, err, AttestTeeCheckMeasurement)
	}
}
