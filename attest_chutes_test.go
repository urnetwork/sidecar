//go:build !ios_extension && !sidecar_http && !js

// ATTEST-M15-01's Chutes wrapper (DESIGN-COMPUTE §5.3, §5.5) on test vectors in Chutes' documented shape: a TDX world's
// quote (attest_tdx_test.go) under a provider named chutes, its REPORTDATA chutes-e2e-v1's for a device's nonce, an
// instance's E2E key and a per-VM certificate under a test VM root CA standing in for sek8s-vm-root-ca, the attested body
// signed by that certificate's RSA key. The world is this package's own: an internal test cannot import
// computetest.FakeTeeEvidence (CTEST-M14-01), which imports this package. Each refusal §18 names is its own test, naming
// its check; none of this has met Chutes' live API.

package sidecar

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The chute the test policy binds to its one model, and the model.
const (
	testChutesChuteId = "chute-0001-test"
	testChutesModel   = "qwen3-27b"
)

// A certificate signed by parent's key, or self-signed with parent nil.
type testChutesPki struct {
	certificate *x509.Certificate
	key         crypto.Signer
}

func newTestChutesPki(t *testing.T, name string, key crypto.Signer, parent *testChutesPki, isCa bool) *testChutesPki {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name, Organization: []string{"urnetwork sidecar test, not chutes"}},
		NotBefore:             testAttestNow.Add(-24 * time.Hour),
		NotAfter:              testAttestNow.Add(365 * 24 * time.Hour),
		IsCA:                  isCa,
		BasicConstraintsValid: true,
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
	return &testChutesPki{certificate: certificate, key: key}
}

func (self *testChutesPki) sha256() string {
	digest := sha256.Sum256(self.certificate.Raw)
	return hex.EncodeToString(digest[:])
}

func (self *testChutesPki) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: self.certificate.Raw}))
}

// One RSA key for every test's per-VM certificate: generating one costs a test a good part of a second.
var testChutesRsaKey = sync.OnceValue(func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
})

// A Chutes deployment and the device that reads it: the TDX world's platform under a provider named chutes, a VM root
// CA the policy pins, one instance's per-VM certificate and E2E key, and the device's nonce. A test edits a field
// before answer().
type testChutesWorld struct {
	t      *testing.T
	tdx    *testTdxWorld
	root   *testChutesPki
	leaf   *testChutesPki
	nonce  []byte
	e2eKey []byte
	// what one entry says, before answer() writes it
	instanceId string
	bodyNonce  string
	// the certificate whose SPKI REPORTDATA[32:64] binds, and the key REPORTDATA[0:32] binds
	reportSpki   []byte
	reportE2eKey []byte
	// the GPUs' evidence the body carries, or an empty list where emptyGpus
	gpus      []*AttestGpuEvidenceItem
	emptyGpus bool
	// tamper with the entry after signing: its signature, its quote outside the body
	breakSignature bool
	answerQuote    []byte
}

func newTestChutesWorld(t *testing.T) *testChutesWorld {
	t.Helper()
	tdx := newTestTdxWorld(t)
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := newTestChutesPki(t, "sek8s-vm-root-ca", rootKey, nil, true)
	leaf := newTestChutesPki(t, "attestation-service", testChutesRsaKey(), root, false)
	stream := testAttestRandom("chutes")
	read := func(count int) []byte {
		out := make([]byte, count)
		if _, err := io.ReadFull(stream, out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	world := &testChutesWorld{t: t, tdx: tdx, root: root, leaf: leaf, nonce: read(32), e2eKey: read(1184), instanceId: "instance-0001"}
	world.bodyNonce = hex.EncodeToString(world.nonce)
	world.reportSpki = leaf.certificate.RawSubjectPublicKeyInfo
	world.reportE2eKey = world.e2eKey

	// Chutes' image: its RTMR3 pinned, no launch data, no B
	tdx.body.mrConfigId = [48]byte{}
	tdx.profile.Replayed = nil
	tdx.profile.Rtmr3 = hex.EncodeToString(tdx.body.rtmrs[3][:])
	tdx.provider.Id = "chutes"
	tdx.provider.Schemes = []string{ComputePolicySchemeChutesE2e}
	tdx.provider.Label = ComputeLabelAp
	tdx.provider.Roots = []*ComputePolicyProviderRoot{{Name: "sek8s-vm-root-ca", Sha256: root.sha256()}}
	tdx.provider.Models = []*ComputePolicyModel{{Model: testChutesModel, ProviderModelId: testChutesChuteId}}
	return world
}

// The entry's JSON for the world as it stands: the quote made now, its body signed.
func (self *testChutesWorld) entry() map[string]any {
	self.t.Helper()
	spkiSha256 := sha256.Sum256(self.reportSpki)
	reportData, err := AttestReportDataChutesE2e(self.nonce, self.reportE2eKey, spkiSha256[:])
	if err != nil {
		self.t.Fatal(err)
	}
	self.tdx.body.reportData = reportData
	quote := self.tdx.quote(4)
	evidence := map[string]any{"tdx_quote": base64.StdEncoding.EncodeToString(quote)}
	if self.gpus != nil || self.emptyGpus {
		gpus := []map[string]string{}
		for _, gpu := range self.gpus {
			gpus = append(gpus, map[string]string{"evidence": gpu.Evidence, "certificate": gpu.Certificate, "arch": "BLACKWELL"})
		}
		evidence["nvtrust_evidence"] = gpus
	}
	body, err := json.Marshal(map[string]any{"evidence": evidence, "nonce": self.bodyNonce})
	if err != nil {
		self.t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	signature, err := rsa.SignPKCS1v15(rand.Reader, testChutesRsaKey(), crypto.SHA256, digest[:])
	if err != nil {
		self.t.Fatal(err)
	}
	if self.breakSignature {
		signature[0] ^= 1
	}
	answerQuote := quote
	if self.answerQuote != nil {
		answerQuote = self.answerQuote
	}
	return map[string]any{
		"instance_id":   self.instanceId,
		"tee_type":      "tdx",
		"quote":         base64.StdEncoding.EncodeToString(answerQuote),
		"gpu_evidence":  []any{},
		"certificate":   self.leaf.pem() + self.root.pem(),
		"signature":     base64.StdEncoding.EncodeToString(signature),
		"attested_body": base64.StdEncoding.EncodeToString(body),
		"chutes_field":  "a member the device does not read",
	}
}

// Chutes' answer holding entries.
func (self *testChutesWorld) answerOf(entries ...map[string]any) []byte {
	self.t.Helper()
	answer, err := json.Marshal(map[string]any{"evidence": entries, "failed_instance_ids": []string{"instance-down"}, "excluded_instance_ids": []string{}})
	if err != nil {
		self.t.Fatal(err)
	}
	return answer
}

// The world's answer, parsed as the device's own read of its chute.
func (self *testChutesWorld) evidence() *AttestChutesEvidence {
	self.t.Helper()
	self.tdx.serve()
	evidence, err := ParseAttestChutesEvidence(self.answerOf(self.entry()), testChutesChuteId, self.tdx.settings)
	if err != nil {
		self.t.Fatal(err)
	}
	return evidence
}

// A verifier over the world's policy, collateral client and clock.
func (self *testChutesWorld) verifier(gpus attestGpuVerifier) *AttestVerifier {
	self.t.Helper()
	verifier, err := NewAttestVerifier(&AttestVerifierArgs{
		Policy:     func() (*ComputePolicy, error) { return self.tdx.policy, nil },
		Collateral: self.tdx.client,
		Gpus:       gpus,
		Name:       "ur test",
		Settings:   self.tdx.settings,
		Clock:      self.tdx.clock,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return verifier
}

// What the device expects of the instance: its nonce, the E2E key prepare gave and the model.
func (self *testChutesWorld) expected() *AttestExpected {
	return &AttestExpected{Nonce: self.nonce, E2ePublicKey: self.e2eKey, Model: testChutesModel}
}

// Verifies the world's instance as the device would.
func (self *testChutesWorld) verify() (*AttestPass, error) {
	self.t.Helper()
	evidence := self.evidence()
	return self.verifier(nil).Verify(context.Background(), &AttestEvidence{Provider: "chutes", InstanceId: self.instanceId, Chutes: evidence}, AttestSchemeChutesE2e, self.expected())
}

// An instance in Chutes' answer passes: its certificate under the pinned VM root, its body signed and carrying the
// device's nonce, its quote binding the E2E key and the certificate; the result names the chute the policy pins, the
// pass is kept ten minutes for the key it binds.
func TestChutesInstanceVerifies(t *testing.T) {
	world := newTestChutesWorld(t)
	evidence := world.evidence()
	if evidence.ChuteId != testChutesChuteId || !slices.Equal(evidence.InstanceIds(), []string{"instance-0001"}) || !slices.Equal(evidence.FailedInstanceIds, []string{"instance-down"}) {
		t.Fatalf("the answer %+v", evidence)
	}
	verifier := world.verifier(nil)
	pass, err := verifier.Verify(context.Background(), &AttestEvidence{Provider: "chutes", InstanceId: "instance-0001", Chutes: evidence}, AttestSchemeChutesE2e, world.expected())
	if err != nil {
		t.Fatal(err)
	}
	result := pass.Result
	keySha256 := sha256.Sum256(world.e2eKey)
	bodySha256 := sha256.Sum256(evidence.Instance("instance-0001").AttestedBody)
	if result.GetProvider() != "chutes" || result.GetLabel() != string(ComputeLabelAp) || result.GetScheme() != ComputePolicySchemeChutesE2e ||
		result.GetProviderModelId() != testChutesChuteId || result.GetInstanceId() != "instance-0001" || result.GetCpu() != ComputePolicyCpuTdx ||
		!slices.Equal(result.GetKeySha256(), keySha256[:]) || !slices.Equal(result.GetEvidenceSha256(), bodySha256[:]) {
		t.Fatalf("the result %+v", result)
	}
	if pass.OneUse || !pass.Expires.Equal(testAttestNow.Add(world.tdx.settings.PassLifetime)) {
		t.Fatalf("the pass %+v", pass)
	}
	// a conversation's next turn takes the pass, for this key alone
	if verifier.Pass("chutes", "instance-0001", keySha256) == nil || verifier.Pass("chutes", "instance-0001", keySha256) == nil {
		t.Fatal("an inference pass missed within its ten minutes")
	}
}

// A CPU instance whose body lists no GPU evidence, an empty list included, passes under a profile that names no GPU.
func TestChutesCpuInstanceWithEmptyGpuListVerifies(t *testing.T) {
	world := newTestChutesWorld(t)
	world.emptyGpus = true
	pass, err := world.verify()
	if err != nil {
		t.Fatal(err)
	}
	if len(pass.Result.GetGpus()) != 0 || pass.Result.GetVerifier() != "ur test" {
		t.Fatalf("the pass %+v", pass.Result)
	}
}

// An instance the device's own read of the chute does not list is refused, whatever the broker said of it.
func TestChutesInstanceNotInEvidenceRefused(t *testing.T) {
	world := newTestChutesWorld(t)
	evidence := world.evidence()
	_, err := world.verifier(nil).Verify(context.Background(), &AttestEvidence{Provider: "chutes", InstanceId: "instance-of-the-brokers", Chutes: evidence}, AttestSchemeChutesE2e, world.expected())
	requireAttestChecks(t, err, AttestCheckInstance)
}

// A per-VM certificate off the pinned VM root CA is refused: a chain to another CA, and a chain to the right CA when
// the policy pins another.
func TestChutesCertificateOffPinnedCaRefused(t *testing.T) {
	world := newTestChutesWorld(t)
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherRoot := newTestChutesPki(t, "sek8s-vm-root-ca", otherKey, nil, true)
	world.leaf = newTestChutesPki(t, "attestation-service", testChutesRsaKey(), otherRoot, false)
	world.reportSpki = world.leaf.certificate.RawSubjectPublicKeyInfo
	_, err = world.verify()
	requireAttestChecks(t, err, AttestCheckCertificate)

	world = newTestChutesWorld(t)
	world.tdx.provider.Roots[0].Sha256 = strings.Repeat("ab", 32)
	_, err = world.verify()
	requireAttestChecks(t, err, AttestCheckCertificate)
}

// REPORTDATA[32:64] for another certificate than the entry's is refused at the binding.
func TestChutesSpkiHashMismatchRefused(t *testing.T) {
	world := newTestChutesWorld(t)
	world.reportSpki = world.root.certificate.RawSubjectPublicKeyInfo
	_, err := world.verify()
	requireAttestChecks(t, err, AttestTeeCheckBinding)
}

// A signature over the attested body that does not verify under the certificate is refused.
func TestChutesBadSignatureRefused(t *testing.T) {
	world := newTestChutesWorld(t)
	world.breakSignature = true
	_, err := world.verify()
	requireAttestChecks(t, err, AttestCheckBodySignature)
}

// A body that carries another nonce than the device's is refused, as is an answer whose quote is not its body's.
func TestChutesBodyWithoutNonceRefused(t *testing.T) {
	world := newTestChutesWorld(t)
	world.bodyNonce = strings.Repeat("00", 32)
	_, err := world.verify()
	requireAttestChecks(t, err, AttestCheckBody)

	world = newTestChutesWorld(t)
	world.answerQuote = []byte("another quote outside the body")
	_, err = world.verify()
	requireAttestChecks(t, err, AttestCheckBody)
}

// REPORTDATA[0:32] for another E2E key than the one the broker's prepare gave is refused: a relay that swaps the key
// gets no pass (D-ATTEST-3).
func TestChutesReportDataForAnotherKeyRefused(t *testing.T) {
	world := newTestChutesWorld(t)
	world.reportE2eKey = append(slices.Clone(world.e2eKey[:1183]), world.e2eKey[1183]^1)
	_, err := world.verify()
	requireAttestChecks(t, err, AttestTeeCheckBinding)

	// and the device asked with another nonce than the evidence answers
	world = newTestChutesWorld(t)
	evidence := world.evidence()
	expected := world.expected()
	expected.Nonce = slices.Clone(expected.Nonce)
	expected.Nonce[0] ^= 1
	_, err = world.verifier(nil).Verify(context.Background(), &AttestEvidence{Provider: "chutes", InstanceId: world.instanceId, Chutes: evidence}, AttestSchemeChutesE2e, expected)
	requireAttestChecks(t, err, AttestCheckBody, AttestTeeCheckBinding)
}

// A refusal names every check that failed: the certificate's, the signature's and the body's, all at once, then the
// quote's binding.
func TestChutesRefusalNamesEveryCheck(t *testing.T) {
	world := newTestChutesWorld(t)
	world.tdx.provider.Roots[0].Sha256 = strings.Repeat("cd", 32)
	world.breakSignature = true
	world.bodyNonce = strings.Repeat("11", 32)
	world.reportE2eKey = []byte("another key")
	_, err := world.verify()
	requireAttestChecks(t, err, AttestCheckCertificate, AttestCheckBodySignature, AttestCheckBody, AttestTeeCheckBinding)
}

// Evidence read for another chute than the one the policy pins for the model, and a model the policy pins none for,
// are refused.
func TestChutesModelPinsTheChute(t *testing.T) {
	world := newTestChutesWorld(t)
	evidence := world.evidence()
	evidence.ChuteId = "chute-of-the-brokers"
	_, err := world.verifier(nil).Verify(context.Background(), &AttestEvidence{Provider: "chutes", InstanceId: world.instanceId, Chutes: evidence}, AttestSchemeChutesE2e, world.expected())
	requireAttestChecks(t, err, AttestCheckModel)

	evidence = world.evidence()
	expected := world.expected()
	expected.Model = "a-model-the-policy-pins-no-chute-for"
	_, err = world.verifier(nil).Verify(context.Background(), &AttestEvidence{Provider: "chutes", InstanceId: world.instanceId, Chutes: evidence}, AttestSchemeChutesE2e, expected)
	requireAttestChecks(t, err, AttestCheckModel)
}

// The answer's shape is held: past its bounds, a member missing, a tee_type this build does not read, an instance
// twice, a certificate that is not PEM, each refused whole.
func TestChutesAnswerShapeRefused(t *testing.T) {
	world := newTestChutesWorld(t)
	settings := world.tdx.settings
	good := world.entry()
	without := func(name string) map[string]any {
		entry := map[string]any{}
		for key, value := range good {
			if key != name {
				entry[key] = value
			}
		}
		return entry
	}
	with := func(name string, value any) map[string]any {
		entry := without(name)
		entry[name] = value
		return entry
	}
	answers := [][]byte{
		[]byte(`{"failed_instance_ids":[]}`),
		[]byte(`{"evidence":[]} {"evidence":[]}`),
		world.answerOf(without("instance_id")),
		world.answerOf(without("attested_body")),
		world.answerOf(with("tee_type", "snp")),
		world.answerOf(with("certificate", "not a certificate")),
		world.answerOf(with("signature", "not base64!")),
		world.answerOf(good, good),
	}
	for i, answer := range answers {
		if _, err := ParseAttestChutesEvidence(answer, testChutesChuteId, settings); !errors.Is(err, ErrAttestChutesEvidence) {
			t.Errorf("answer %d: %v", i, err)
		}
	}
	small := *settings
	small.ChutesEvidenceMaxByteCount = 16
	if _, err := ParseAttestChutesEvidence(world.answerOf(good), testChutesChuteId, &small); !errors.Is(err, ErrAttestChutesEvidence) {
		t.Errorf("an answer past its bound: %v", err)
	}
	few := *settings
	few.ChutesEvidenceInstanceMaxCount = 1
	second := with("instance_id", "instance-0002")
	if _, err := ParseAttestChutesEvidence(world.answerOf(good, second), testChutesChuteId, &few); !errors.Is(err, ErrAttestChutesEvidence) {
		t.Errorf("more instances than read: %v", err)
	}
	// one instance's evidence, as the broker's beacon fetch relays it, entry alone or in an answer of one
	entry, err := json.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	for _, document := range [][]byte{entry, world.answerOf(good)} {
		single, err := ParseAttestChutesInstanceEvidence(document, settings)
		if err != nil || single.ChuteId != "" || len(single.Instances) != 1 {
			t.Errorf("one instance's evidence: %+v %v", single, err)
		}
	}
	if _, err := ParseAttestChutesInstanceEvidence(world.answerOf(good, second), settings); !errors.Is(err, ErrAttestChutesEvidence) {
		t.Errorf("two instances as one's evidence: %v", err)
	}
}

// What a test's dialer reaches: server, whatever address it is asked for, which it records, trusting server's
// certificate as the device's own TLS trusts the evidence host's.
type testAttestDialer struct {
	server *httptest.Server

	stateLock sync.Mutex
	addresses []string
}

func newTestAttestDialer(t *testing.T, handler http.Handler) *testAttestDialer {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	return &testAttestDialer{server: server}
}

func (self *testAttestDialer) DialTls(ctx context.Context, address string) (*tls.Conn, error) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.addresses = append(self.addresses, address)
	}()
	roots := x509.NewCertPool()
	roots.AddCert(self.server.Certificate())
	dialer := &tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: "example.com", NextProtos: []string{"http/1.1"}}}
	conn, err := dialer.DialContext(ctx, "tcp", self.server.Listener.Addr().String())
	if err != nil {
		return nil, err
	}
	return conn.(*tls.Conn), nil
}

func (self *testAttestDialer) asked() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.addresses)
}

// The device reads the chute the policy pins for the model, with its own nonce, over its own TLS to the evidence host
// the settings name, and parses what it read.
func TestReadChutesEvidenceOverOwnTls(t *testing.T) {
	world := newTestChutesWorld(t)
	world.tdx.serve()
	answer := world.answerOf(world.entry())
	var requested []string
	dialer := newTestAttestDialer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requested = append(requested, request.Method+" "+request.URL.RequestURI())
		if request.Header.Get("Origin") != "" {
			t.Error("an Origin header")
		}
		writer.Write(answer)
	}))
	world.tdx.settings.ChutesEvidenceUrl = "https://api.chutes.example"
	verifier, err := NewAttestVerifier(&AttestVerifierArgs{
		Policy:     func() (*ComputePolicy, error) { return world.tdx.policy, nil },
		Collateral: world.tdx.client,
		Dialer:     dialer,
		Settings:   world.tdx.settings,
		Clock:      world.tdx.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := verifier.ReadChutesEvidence(context.Background(), "chutes", testChutesModel, world.nonce)
	if err != nil {
		t.Fatal(err)
	}
	if evidence.ChuteId != testChutesChuteId || evidence.Instance(world.instanceId) == nil {
		t.Fatalf("the answer read %+v", evidence)
	}
	if want := []string{"GET /chutes/" + testChutesChuteId + "/evidence?nonce=" + hex.EncodeToString(world.nonce)}; !slices.Equal(requested, want) {
		t.Fatalf("requested %v", requested)
	}
	if asked := dialer.asked(); !slices.Equal(asked, []string{"api.chutes.example:443"}) {
		t.Fatalf("the tunnel was asked for %v", asked)
	}
	if _, err := verifier.Verify(context.Background(), &AttestEvidence{Provider: "chutes", InstanceId: world.instanceId, Chutes: evidence}, AttestSchemeChutesE2e, world.expected()); err != nil {
		t.Fatal(err)
	}

	// a model the policy pins no chute for, or a nonce not the device's size, reads nothing
	if _, err := verifier.ReadChutesEvidence(context.Background(), "chutes", "another-model", world.nonce); !errors.Is(err, ErrAttestChutesEvidence) {
		t.Fatalf("a model with no chute: %v", err)
	}
	if _, err := verifier.ReadChutesEvidence(context.Background(), "chutes", testChutesModel, world.nonce[:16]); !errors.Is(err, ErrAttestChutesEvidence) {
		t.Fatalf("a short nonce: %v", err)
	}
	if len(requested) != 1 {
		t.Fatalf("a refused read reached the host: %v", requested)
	}
}
