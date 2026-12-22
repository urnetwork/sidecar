//go:build !ios_extension && !sidecar_http && !js

// The device's collateral client (ATTEST-M14-04; DESIGN-COMPUTE §5.7, D-ATTEST-10) on a set clock: a cache over TLS
// that serves whatever the test scripts, the vendor's own host under a test authority, reached through a fake auto
// egress, and test roots the policy pins. Each case scripts the items a breached cache or a stale one would serve and
// checks what the device keeps: never an item older than the policy allows, under its TCB evaluation floor, forged, or
// not the one asked for, and the newer of the cache's and the vendor's own when the cache's is a day old.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

// The test's FMSPC, and the vendor host its settings name for Intel PCS.
const (
	testCollateralFmspc      = "00806f050000"
	testCollateralVendorHost = "pcs.vendor.example"
)

// A test certificate and its key, P-256.
type testCollateralPki struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
}

// A certificate for name under parent, self-signed where parent is nil; edit changes the template first.
func newTestCollateralPki(t *testing.T, name string, parent *testCollateralPki, isCa bool, edit func(template *x509.Certificate)) *testCollateralPki {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if isCa {
		template.IsCA = true
		template.BasicConstraintsValid = true
		template.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	if edit != nil {
		edit(template)
	}
	signerCertificate, signerKey := template, key
	if parent != nil {
		signerCertificate, signerKey = parent.certificate, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signerCertificate, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCollateralPki{certificate: certificate, key: key}
}

// The certificate in PEM.
func (self *testCollateralPki) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: self.certificate.Raw}))
}

// The certificate's SHA-256 in lowercase hex, as the policy pins a root.
func (self *testCollateralPki) sha256() string {
	sum := sha256.Sum256(self.certificate.Raw)
	return hex.EncodeToString(sum[:])
}

// A CRL by issuer, this update to next update.
func (self *testCollateralPki) crl(t *testing.T, thisUpdate time.Time, nextUpdate time.Time) []byte {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: thisUpdate,
		NextUpdate: nextUpdate,
	}, self.certificate, self.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// One scripted answer.
type testCollateralAnswer struct {
	status int
	body   []byte
	header map[string]string
}

// An HTTPS server answering each path and query as scripted, 404 to the rest, recording each request.
type testCollateralServer struct {
	server *httptest.Server

	stateLock sync.Mutex
	answers   map[string]*testCollateralAnswer
	requests  []*http.Request
}

func newTestCollateralServer(t *testing.T, certificate *tls.Certificate) *testCollateralServer {
	self := &testCollateralServer{answers: map[string]*testCollateralAnswer{}}
	self.server = httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		self.stateLock.Lock()
		self.requests = append(self.requests, request.Clone(context.Background()))
		answer := self.answers[request.URL.Path+"?"+request.URL.RawQuery]
		self.stateLock.Unlock()
		if answer == nil {
			http.NotFound(writer, request)
			return
		}
		for name, value := range answer.header {
			writer.Header().Set(name, value)
		}
		writer.WriteHeader(answer.status)
		writer.Write(answer.body)
	}))
	if certificate != nil {
		self.server.TLS = &tls.Config{Certificates: []tls.Certificate{*certificate}}
	}
	self.server.StartTLS()
	t.Cleanup(self.server.Close)
	return self
}

// Scripts the answer to path?query.
func (self *testCollateralServer) answer(pathQuery string, answer *testCollateralAnswer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answers[pathQuery] = answer
}

func (self *testCollateralServer) requestCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.requests)
}

func (self *testCollateralServer) seen() []*http.Request {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*http.Request{}, self.requests...)
}

// FETCH's auto egress in a test: the vendor's name resolves to a documentation address, every dial reaches the vendor's
// server, each session recorded.
type testCollateralEgress struct {
	vendor *testCollateralServer

	stateLock sync.Mutex
	sessions  []*ServiceEgressDialArgs
}

func (self *testCollateralEgress) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *args
	self.sessions = append(self.sessions, &copied)
	return &testCollateralEgressSession{egress: self}, nil
}

func (self *testCollateralEgress) sessionCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.sessions)
}

type testCollateralEgressSession struct {
	egress *testCollateralEgress
}

func (self *testCollateralEgressSession) Exit() (Id, string) {
	return Id{}, ""
}

func (self *testCollateralEgressSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if host != testCollateralVendorHost {
		return nil, fmt.Errorf("no such host")
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
}

func (self *testCollateralEgressSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	dialer := &net.Dialer{}
	return dialer.DialContext(ctx, "tcp", self.egress.vendor.server.Listener.Addr().String())
}

func (self *testCollateralEgressSession) Close() error {
	return nil
}

// The client's world: Intel's test root and TCB signer the policy pins, the cache, the vendor's host and the egress
// that reaches it, all judged at testAttestNow.
type testCollateralWorld struct {
	t        *testing.T
	clock    *testAttestClock
	root     *testCollateralPki
	signer   *testCollateralPki
	policy   *ComputePolicy
	settings *AttestSettings
	cache    *testCollateralServer
	vendor   *testCollateralServer
	egress   *testCollateralEgress
	client   *AttestCollateralClient
}

func newTestCollateralWorld(t *testing.T, withEgress bool) *testCollateralWorld {
	t.Helper()
	root := newTestCollateralPki(t, "Test SGX Root CA", nil, true, nil)
	signer := newTestCollateralPki(t, "Test SGX TCB Signing", root, false, nil)
	vendorAuthority := newTestCollateralPki(t, "Test vendor web root", nil, true, nil)
	vendorLeaf := newTestCollateralPki(t, testCollateralVendorHost, vendorAuthority, false, func(template *x509.Certificate) {
		template.DNSNames = []string{testCollateralVendorHost}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	vendorPool := x509.NewCertPool()
	vendorPool.AddCert(vendorAuthority.certificate)
	world := &testCollateralWorld{
		t:        t,
		clock:    newTestAttestClock(testAttestNow),
		root:     root,
		signer:   signer,
		settings: DefaultAttestSettings(),
		cache:    newTestCollateralServer(t, nil),
		vendor:   newTestCollateralServer(t, &tls.Certificate{Certificate: [][]byte{vendorLeaf.certificate.Raw}, PrivateKey: vendorLeaf.key}),
	}
	world.settings.CollateralIntelPcsUrl = "https://" + testCollateralVendorHost
	world.settings.CollateralAmdKdsUrl = "https://" + testCollateralVendorHost
	world.settings.CollateralNvidiaRimUrl = "https://" + testCollateralVendorHost
	world.settings.CollateralNvidiaOcspUrl = "https://" + testCollateralVendorHost
	world.policy = &ComputePolicy{
		Version: 1,
		Roots:   ComputePolicyRoots{IntelSgx: []string{root.sha256()}},
		Tcb: ComputePolicyTcb{
			Tdx: ComputePolicyTdxTcb{MinTcbEvaluationDataNumber: 17},
			MaxAges: []*ComputePolicyMaxAge{
				{Vendor: ComputePolicyVendorIntel, CollateralDays: 7, RevocationDays: 7},
				{Vendor: ComputePolicyVendorAmd, CollateralDays: 7, RevocationDays: 7},
				{Vendor: ComputePolicyVendorNvidia, CollateralDays: 7, RevocationDays: 7},
			},
		},
	}
	args := &AttestCollateralClientArgs{
		Settings:        world.settings,
		CacheUrl:        world.cache.server.URL,
		CacheHttpClient: world.cache.server.Client(),
		VendorRootCAs:   vendorPool,
		Clock:           world.clock,
	}
	if withEgress {
		world.egress = &testCollateralEgress{vendor: world.vendor}
		args.Egress = world.egress
	}
	client, err := NewAttestCollateralClient(args)
	if err != nil {
		t.Fatal(err)
	}
	world.client = client
	return world
}

// A TCB info for fmspc, issued at issued, next updating at nextUpdate, at evaluation, signed by signer, and its issuer
// chain header with root.
func (self *testCollateralWorld) tcbInfo(issued time.Time, nextUpdate time.Time, evaluation int, fmspc string, signer *testCollateralPki, root *testCollateralPki) *testCollateralAnswer {
	self.t.Helper()
	member := fmt.Sprintf(`{"id":"TDX","version":3,"issueDate":"%s","nextUpdate":"%s","fmspc":"%s","pceId":"0000","tcbType":0,"tcbEvaluationDataNumber":%d,"tcbLevels":[]}`,
		issued.Format(time.RFC3339), nextUpdate.Format(time.RFC3339), fmspc, evaluation)
	digest := sha256.Sum256([]byte(member))
	r, s, err := ecdsa.Sign(rand.Reader, signer.key, digest[:])
	if err != nil {
		self.t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return &testCollateralAnswer{
		status: http.StatusOK,
		body:   []byte(`{"tcbInfo":` + member + `,"signature":"` + hex.EncodeToString(signature) + `"}`),
		header: map[string]string{"TCB-Info-Issuer-Chain": url.QueryEscape(signer.pem() + root.pem())},
	}
}

// The cache's and the vendor's path and query of the TCB info for testCollateralFmspc.
const (
	testCollateralCacheTcbInfo  = "/v1/collateral/intel/tdx-tcb-info?fmspc=" + testCollateralFmspc
	testCollateralVendorTcbInfo = "/tdx/certification/v4/tcb?fmspc=" + testCollateralFmspc + "&update=early"
)

// The TCB info's ref.
func (self *testCollateralWorld) tcbInfoRef() *AttestCollateralRef {
	self.t.Helper()
	ref, err := NewAttestCollateralRef(ComputePolicyVendorIntel, AttestCollateralIntelTdxTcbInfo, map[string]string{AttestCollateralParamFmspc: testCollateralFmspc}, self.settings)
	if err != nil {
		self.t.Fatal(err)
	}
	return ref
}

// Fails unless err is a refusal by check.
func requireCollateralCheck(t *testing.T, err error, check string) {
	t.Helper()
	if !errors.Is(err, ErrAttestCollateralRefused) || AttestCollateralCheckOf(err) != check {
		t.Fatalf("err %v, want the %s check", err, check)
	}
}

// An item issued more than the policy's maximum age for its vendor ago is refused, the cache's copy and the vendor's
// own alike, the device having fetched its own as the cache's was past a day; with no egress, the same.
func TestCollateralItemTooOldRefused(t *testing.T) {
	world := newTestCollateralWorld(t, true)
	old := world.tcbInfo(testAttestNow.Add(-8*24*time.Hour), testAttestNow.Add(22*24*time.Hour), 17, testCollateralFmspc, world.signer, world.root)
	world.cache.answer(testCollateralCacheTcbInfo, old)
	world.vendor.answer(testCollateralVendorTcbInfo, old)
	_, err := world.client.Get(context.Background(), world.tcbInfoRef(), world.policy)
	requireCollateralCheck(t, err, AttestCollateralCheckAge)
	if world.egress.sessionCount() != 1 || world.vendor.requestCount() != 1 {
		t.Fatalf("%d egress sessions, %d vendor requests", world.egress.sessionCount(), world.vendor.requestCount())
	}

	world = newTestCollateralWorld(t, false)
	world.cache.answer(testCollateralCacheTcbInfo, world.tcbInfo(testAttestNow.Add(-8*24*time.Hour), testAttestNow.Add(22*24*time.Hour), 17, testCollateralFmspc, world.signer, world.root))
	_, err = world.client.Get(context.Background(), world.tcbInfoRef(), world.policy)
	requireCollateralCheck(t, err, AttestCollateralCheckAge)

	// past its own next update, however young
	world = newTestCollateralWorld(t, false)
	world.cache.answer(testCollateralCacheTcbInfo, world.tcbInfo(testAttestNow.Add(-2*time.Hour), testAttestNow.Add(-time.Hour), 17, testCollateralFmspc, world.signer, world.root))
	_, err = world.client.Get(context.Background(), world.tcbInfoRef(), world.policy)
	requireCollateralCheck(t, err, AttestCollateralCheckValidity)

	// and a policy that names no maximum age for the vendor refuses its items
	world = newTestCollateralWorld(t, false)
	world.cache.answer(testCollateralCacheTcbInfo, world.tcbInfo(testAttestNow.Add(-time.Hour), testAttestNow.Add(time.Hour), 17, testCollateralFmspc, world.signer, world.root))
	world.policy.Tcb.MaxAges = world.policy.Tcb.MaxAges[1:]
	_, err = world.client.Get(context.Background(), world.tcbInfoRef(), world.policy)
	requireCollateralCheck(t, err, AttestCollateralCheckPolicy)
}

// A TCB info under the policy's minimum TCB evaluation data number is refused, from the cache and from the vendor;
// the same item passes under a policy whose minimum it meets, so the policy decides, not a constant.
func TestCollateralTcbEvaluationNumberUnderMinimumRefused(t *testing.T) {
	world := newTestCollateralWorld(t, true)
	low := world.tcbInfo(testAttestNow.Add(-time.Hour), testAttestNow.Add(29*24*time.Hour), 16, testCollateralFmspc, world.signer, world.root)
	world.cache.answer(testCollateralCacheTcbInfo, low)
	world.vendor.answer(testCollateralVendorTcbInfo, low)
	_, err := world.client.Get(context.Background(), world.tcbInfoRef(), world.policy)
	requireCollateralCheck(t, err, AttestCollateralCheckTcbEvaluation)
	world.policy.Tcb.Tdx.MinTcbEvaluationDataNumber = 16
	item, err := world.client.Get(context.Background(), world.tcbInfoRef(), world.policy)
	if err != nil || item.TcbEvaluationDataNumber != 16 {
		t.Fatalf("item %+v: %v", item, err)
	}
}

// The cache's copy two days old sends the device to the vendor itself through its auto egress, with no Origin, and the
// newer copy is the one it keeps and serves again with no fetch; a vendor's copy older than the cache's leaves the
// cache's; a cache copy under a day old sends the device nowhere.
func TestCollateralStaleCacheTriggersOwnFetch(t *testing.T) {
	world := newTestCollateralWorld(t, true)
	cached := world.tcbInfo(testAttestNow.Add(-2*24*time.Hour), testAttestNow.Add(28*24*time.Hour), 17, testCollateralFmspc, world.signer, world.root)
	fresh := world.tcbInfo(testAttestNow.Add(-time.Hour), testAttestNow.Add(29*24*time.Hour), 18, testCollateralFmspc, world.signer, world.root)
	world.cache.answer(testCollateralCacheTcbInfo, cached)
	world.vendor.answer(testCollateralVendorTcbInfo, fresh)
	item, err := world.client.Get(context.Background(), world.tcbInfoRef(), world.policy)
	if err != nil {
		t.Fatal(err)
	}
	if item.FromCache || !item.IssuedAt.Equal(testAttestNow.Add(-time.Hour)) || item.TcbEvaluationDataNumber != 18 || !bytes.Equal(item.Body, fresh.body) {
		t.Fatalf("kept %+v", item)
	}
	seen := world.vendor.seen()
	if len(seen) != 1 || seen[0].Header.Get("Origin") != "" || world.egress.sessions[0].Egress != AclComputeEgressAuto {
		t.Fatalf("the vendor saw %d requests, the egress %+v", len(seen), world.egress.sessions)
	}
	// the cache's request carried no credential
	if authorization := world.cache.seen()[0].Header.Get("Authorization"); authorization != "" {
		t.Fatalf("the cache saw %q", authorization)
	}
	again, err := world.client.Get(context.Background(), world.tcbInfoRef(), world.policy)
	if err != nil || !again.IssuedAt.Equal(item.IssuedAt) || world.cache.requestCount() != 1 || world.vendor.requestCount() != 1 {
		t.Fatalf("again %+v, %d cache and %d vendor requests: %v", again, world.cache.requestCount(), world.vendor.requestCount(), err)
	}

	world = newTestCollateralWorld(t, true)
	world.cache.answer(testCollateralCacheTcbInfo, world.tcbInfo(testAttestNow.Add(-2*24*time.Hour), testAttestNow.Add(28*24*time.Hour), 17, testCollateralFmspc, world.signer, world.root))
	world.vendor.answer(testCollateralVendorTcbInfo, world.tcbInfo(testAttestNow.Add(-3*24*time.Hour), testAttestNow.Add(27*24*time.Hour), 17, testCollateralFmspc, world.signer, world.root))
	item, err = world.client.Get(context.Background(), world.tcbInfoRef(), world.policy)
	if err != nil || !item.FromCache || !item.IssuedAt.Equal(testAttestNow.Add(-2*24*time.Hour)) {
		t.Fatalf("kept %+v: %v", item, err)
	}

	world = newTestCollateralWorld(t, true)
	world.cache.answer(testCollateralCacheTcbInfo, world.tcbInfo(testAttestNow.Add(-time.Hour), testAttestNow.Add(29*24*time.Hour), 17, testCollateralFmspc, world.signer, world.root))
	item, err = world.client.Get(context.Background(), world.tcbInfoRef(), world.policy)
	if err != nil || !item.FromCache || world.egress.sessionCount() != 0 {
		t.Fatalf("kept %+v with %d egress sessions: %v", item, world.egress.sessionCount(), err)
	}
}

// What a breached cache can serve is refused: an item changed after its vendor signed it, one signed under a root the
// policy does not pin, and a genuine item for another platform; with the egress, the vendor's genuine copy is what the
// device keeps, and none of the forged one.
func TestCollateralForgedItemRefused(t *testing.T) {
	world := newTestCollateralWorld(t, false)
	genuine := world.tcbInfo(testAttestNow.Add(-time.Hour), testAttestNow.Add(29*24*time.Hour), 17, testCollateralFmspc, world.signer, world.root)
	forged := &testCollateralAnswer{
		status: http.StatusOK,
		body:   bytes.Replace(genuine.body, []byte(`"tcbEvaluationDataNumber":17`), []byte(`"tcbEvaluationDataNumber":99`), 1),
		header: genuine.header,
	}
	world.cache.answer(testCollateralCacheTcbInfo, forged)
	_, err := world.client.Get(context.Background(), world.tcbInfoRef(), world.policy)
	requireCollateralCheck(t, err, AttestCollateralCheckSignature)

	otherRoot := newTestCollateralPki(t, "Another SGX Root CA", nil, true, nil)
	otherSigner := newTestCollateralPki(t, "Another TCB Signing", otherRoot, false, nil)
	world.cache.answer(testCollateralCacheTcbInfo, world.tcbInfo(testAttestNow.Add(-time.Hour), testAttestNow.Add(29*24*time.Hour), 17, testCollateralFmspc, otherSigner, otherRoot))
	_, err = world.client.Get(context.Background(), world.tcbInfoRef(), world.policy)
	requireCollateralCheck(t, err, AttestCollateralCheckRoot)

	// a signer the pinned root did not sign, carried beside it
	world.cache.answer(testCollateralCacheTcbInfo, world.tcbInfo(testAttestNow.Add(-time.Hour), testAttestNow.Add(29*24*time.Hour), 17, testCollateralFmspc, otherSigner, world.root))
	_, err = world.client.Get(context.Background(), world.tcbInfoRef(), world.policy)
	requireCollateralCheck(t, err, AttestCollateralCheckChain)

	world.cache.answer(testCollateralCacheTcbInfo, world.tcbInfo(testAttestNow.Add(-time.Hour), testAttestNow.Add(29*24*time.Hour), 17, "00906ed50000", world.signer, world.root))
	_, err = world.client.Get(context.Background(), world.tcbInfoRef(), world.policy)
	requireCollateralCheck(t, err, AttestCollateralCheckBinding)

	world = newTestCollateralWorld(t, true)
	genuine = world.tcbInfo(testAttestNow.Add(-time.Hour), testAttestNow.Add(29*24*time.Hour), 17, testCollateralFmspc, world.signer, world.root)
	forged.body = bytes.Replace(genuine.body, []byte(`"tcbEvaluationDataNumber":17`), []byte(`"tcbEvaluationDataNumber":99`), 1)
	forged.header = genuine.header
	world.cache.answer(testCollateralCacheTcbInfo, forged)
	world.vendor.answer(testCollateralVendorTcbInfo, genuine)
	item, err := world.client.Get(context.Background(), world.tcbInfoRef(), world.policy)
	if err != nil || item.FromCache || item.TcbEvaluationDataNumber != 17 || !bytes.Equal(item.Body, genuine.body) {
		t.Fatalf("kept %+v: %v", item, err)
	}
}

// A test AMD product's ARK, ASK and a VCEK of one chip at one TCB, its extensions as KDS writes them.
type testCollateralAmd struct {
	ark  *testCollateralPki
	ask  *testCollateralPki
	vcek *testCollateralPki
	hwid []byte
}

func newTestCollateralAmd(t *testing.T) *testCollateralAmd {
	ark := newTestCollateralPki(t, "ARK-Milan", nil, true, nil)
	ask := newTestCollateralPki(t, "SEV-Milan", ark, true, nil)
	hwid := bytes.Repeat([]byte{0xab}, 64)
	extension := func(oid asn1.ObjectIdentifier, level int) pkix.Extension {
		value, err := asn1.Marshal(level)
		if err != nil {
			t.Fatal(err)
		}
		return pkix.Extension{Id: oid, Value: value}
	}
	vcek := newTestCollateralPki(t, "SEV-VCEK", ask, false, func(template *x509.Certificate) {
		template.ExtraExtensions = []pkix.Extension{
			extension(attestAmdBlSplOid, 3),
			extension(attestAmdTeeSplOid, 0),
			extension(attestAmdSnpSplOid, 8),
			extension(attestAmdUcodeSplOid, 115),
			{Id: attestAmdHwidOid, Value: hwid},
		}
	})
	return &testCollateralAmd{ark: ark, ask: ask, vcek: vcek, hwid: hwid}
}

// The VCEK's params at its TCB, ucodeSPL as given.
func (self *testCollateralAmd) vcekParams(ucodeSpl string) map[string]string {
	return map[string]string{
		AttestCollateralParamProduct:  ComputePolicyAmdMilan,
		AttestCollateralParamHwid:     hex.EncodeToString(self.hwid),
		AttestCollateralParamBlSpl:    "3",
		AttestCollateralParamTeeSpl:   "0",
		AttestCollateralParamSnpSpl:   "8",
		AttestCollateralParamUcodeSpl: ucodeSpl,
	}
}

// An AMD chain under the ARK the policy pins for its family, a VCEK under its ASK for the asked chip and TCB, and the
// ARK's CRL verify; a VCEK at another TCB is refused as another item, and a chain under an ARK the policy does not pin
// refuses every item checked under it.
func TestCollateralAmdChainVcekAndCrlVerify(t *testing.T) {
	world := newTestCollateralWorld(t, false)
	amd := newTestCollateralAmd(t)
	world.policy.Roots.AmdArks = []*ComputePolicyAmdArk{{Family: ComputePolicyAmdMilan, Sha256: amd.ark.sha256()}}
	chain := &testCollateralAnswer{status: http.StatusOK, body: []byte(amd.ask.pem() + amd.ark.pem())}
	world.cache.answer("/v1/collateral/amd/vcek-cert-chain?product=milan", chain)
	ref, err := NewAttestCollateralRef(ComputePolicyVendorAmd, AttestCollateralAmdVcek, amd.vcekParams("115"), world.settings)
	if err != nil {
		t.Fatal(err)
	}
	world.cache.answer(ref.Path()+"?"+ref.RawQuery(), &testCollateralAnswer{status: http.StatusOK, body: amd.vcek.certificate.Raw})
	item, err := world.client.Get(context.Background(), ref, world.policy)
	if err != nil {
		t.Fatal(err)
	}
	if len(item.Chain) != 3 || !item.Chain[0].Equal(amd.vcek.certificate) || !item.Chain[2].Equal(amd.ark.certificate) {
		t.Fatalf("the chain %v", item.Chain)
	}

	other, err := NewAttestCollateralRef(ComputePolicyVendorAmd, AttestCollateralAmdVcek, amd.vcekParams("116"), world.settings)
	if err != nil {
		t.Fatal(err)
	}
	world.cache.answer(other.Path()+"?"+other.RawQuery(), &testCollateralAnswer{status: http.StatusOK, body: amd.vcek.certificate.Raw})
	_, err = world.client.Get(context.Background(), other, world.policy)
	requireCollateralCheck(t, err, AttestCollateralCheckBinding)

	crlRef, err := NewAttestCollateralRef(ComputePolicyVendorAmd, AttestCollateralAmdVcekCrl, map[string]string{AttestCollateralParamProduct: ComputePolicyAmdMilan}, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	world.cache.answer("/v1/collateral/amd/vcek-crl?product=milan", &testCollateralAnswer{status: http.StatusOK, body: amd.ark.crl(t, testAttestNow.Add(-time.Hour), testAttestNow.Add(7*24*time.Hour))})
	crl, err := world.client.Get(context.Background(), crlRef, world.policy)
	if err != nil || crl.Crl == nil || !crl.NextUpdate.Equal(testAttestNow.Add(7*24*time.Hour)) {
		t.Fatalf("the CRL %+v: %v", crl, err)
	}

	world = newTestCollateralWorld(t, false)
	world.policy.Roots.AmdArks = []*ComputePolicyAmdArk{{Family: ComputePolicyAmdGenoa, Sha256: amd.ark.sha256()}}
	world.cache.answer("/v1/collateral/amd/vcek-cert-chain?product=milan", chain)
	world.cache.answer(ref.Path()+"?"+ref.RawQuery(), &testCollateralAnswer{status: http.StatusOK, body: amd.vcek.certificate.Raw})
	_, err = world.client.Get(context.Background(), ref, world.policy)
	requireCollateralCheck(t, err, AttestCollateralCheckRoot)
}

// An OCSP answer verifies under the issuer its caller gives, signed by that issuer or by a responder it certified for
// OCSP signing, for the asked serial; a responder without OCSP signing, an answer for another certificate and a request
// read against another issuer are refused.
func TestCollateralOcspAnswerVerifies(t *testing.T) {
	world := newTestCollateralWorld(t, false)
	issuer := newTestCollateralPki(t, "Test NVIDIA device CA", nil, true, nil)
	device := newTestCollateralPki(t, "Test GPU", issuer, false, nil)
	responder := newTestCollateralPki(t, "Test OCSP responder", issuer, false, func(template *x509.Certificate) {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
	})
	unauthorized := newTestCollateralPki(t, "Test web server", issuer, false, func(template *x509.Certificate) {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	ref, err := NewAttestCollateralOcspRef(device.certificate, issuer.certificate, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	answer := func(signer *testCollateralPki, serial *big.Int) *testCollateralAnswer {
		template := ocsp.Response{
			Status:       ocsp.Good,
			SerialNumber: serial,
			ThisUpdate:   testAttestNow.Add(-time.Hour),
			NextUpdate:   testAttestNow.Add(24 * time.Hour),
		}
		if signer != issuer {
			// a delegated responder's answer carries its certificate
			template.Certificate = signer.certificate
		}
		der, err := ocsp.CreateResponse(issuer.certificate, signer.certificate, template, signer.key)
		if err != nil {
			t.Fatal(err)
		}
		return &testCollateralAnswer{status: http.StatusOK, body: der}
	}
	pathQuery := ref.Path() + "?" + ref.RawQuery()
	for _, signer := range []*testCollateralPki{issuer, responder} {
		world.client = testCollateralFreshClient(t, world)
		world.cache.answer(pathQuery, answer(signer, device.certificate.SerialNumber))
		item, err := world.client.Get(context.Background(), ref, world.policy)
		if err != nil || item.Ocsp == nil || item.Ocsp.Status != ocsp.Good {
			t.Fatalf("signed by %s: %+v %v", signer.certificate.Subject.CommonName, item, err)
		}
	}
	world.client = testCollateralFreshClient(t, world)
	world.cache.answer(pathQuery, answer(unauthorized, device.certificate.SerialNumber))
	_, err = world.client.Get(context.Background(), ref, world.policy)
	requireCollateralCheck(t, err, AttestCollateralCheckChain)
	world.cache.answer(pathQuery, answer(issuer, big.NewInt(42)))
	_, err = world.client.Get(context.Background(), ref, world.policy)
	requireCollateralCheck(t, err, AttestCollateralCheckBinding)
	swapped := *ref
	swapped.issuer = responder.certificate
	world.cache.answer(pathQuery, answer(issuer, device.certificate.SerialNumber))
	_, err = world.client.Get(context.Background(), &swapped, world.policy)
	requireCollateralCheck(t, err, AttestCollateralCheckBinding)
}

// A client of the world's cache with nothing kept.
func testCollateralFreshClient(t *testing.T, world *testCollateralWorld) *AttestCollateralClient {
	client, err := NewAttestCollateralClient(&AttestCollateralClientArgs{
		Settings:        world.settings,
		CacheUrl:        world.cache.server.URL,
		CacheHttpClient: world.cache.server.Client(),
		Clock:           world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// A RIM is refused unverifiable until ATTEST-M15-02's XML signature check registers, closed whatever it holds.
func TestCollateralRimRefusedUnverifiable(t *testing.T) {
	world := newTestCollateralWorld(t, false)
	ref, err := NewAttestCollateralRef(ComputePolicyVendorNvidia, AttestCollateralNvidiaRim, map[string]string{AttestCollateralParamId: "NV_GPU_DRIVER_GH100_550.90.07"}, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	world.cache.answer(ref.Path()+"?"+ref.RawQuery(), &testCollateralAnswer{status: http.StatusOK, body: []byte(`{"id":"x","rim":"` + base64.StdEncoding.EncodeToString([]byte("<SoftwareIdentity/>")) + `"}`)})
	_, err = world.client.Get(context.Background(), ref, world.policy)
	requireCollateralCheck(t, err, AttestCollateralCheckUnverifiable)
}

// Every item's ref holds to its kind: each parameter once, of its form, none missing and none more, fmcSPL on turin
// alone, an OCSP request with no nonce; the cache's path and query are canonical and its key their SHA-256; each
// vendor request goes to the settings' url, GET or the OCSP POST, with no Origin.
func TestCollateralRefsAreCanonical(t *testing.T) {
	settings := DefaultAttestSettings()
	settings.CollateralIntelPcsUrl = "https://pcs.intel.example"
	settings.CollateralIntelCertificatesUrl = "https://certificates.intel.example"
	settings.CollateralAmdKdsUrl = "https://kds.amd.example"
	settings.CollateralNvidiaRimUrl = "https://rim.nvidia.example"
	settings.CollateralNvidiaOcspUrl = "https://ocsp.nvidia.example"
	ref, err := NewAttestCollateralRef(ComputePolicyVendorAmd, AttestCollateralAmdVcek, map[string]string{
		AttestCollateralParamProduct: ComputePolicyAmdMilan, AttestCollateralParamHwid: strings.Repeat("0a", 64),
		AttestCollateralParamUcodeSpl: "255", AttestCollateralParamSnpSpl: "8", AttestCollateralParamTeeSpl: "0", AttestCollateralParamBlSpl: "127",
	}, settings)
	if err != nil {
		t.Fatal(err)
	}
	wantQuery := "blSPL=127&hwid=" + strings.Repeat("0a", 64) + "&product=milan&snpSPL=8&teeSPL=0&ucodeSPL=255"
	if ref.Path() != "/v1/collateral/amd/vcek" || ref.RawQuery() != wantQuery || ref.Sha256() != sha256.Sum256([]byte("amd/vcek?"+wantQuery)) {
		t.Fatalf("%s?%s", ref.Path(), ref.RawQuery())
	}
	request, err := ref.VendorRequest(settings)
	if err != nil || request.Method != http.MethodGet || request.Header.Get("Origin") != "" ||
		request.URL.String() != "https://kds.amd.example/vcek/v1/Milan/"+strings.Repeat("0a", 64)+"?blSPL=127&snpSPL=8&teeSPL=0&ucodeSPL=255" {
		t.Fatalf("the vendor request %v: %v", request, err)
	}
	for _, params := range []map[string]string{
		{AttestCollateralParamProduct: ComputePolicyAmdMilan},
		{AttestCollateralParamProduct: ComputePolicyAmdTurin, AttestCollateralParamHwid: strings.Repeat("0a", 64), AttestCollateralParamUcodeSpl: "1", AttestCollateralParamSnpSpl: "1", AttestCollateralParamTeeSpl: "1", AttestCollateralParamBlSpl: "1"},
		{AttestCollateralParamProduct: ComputePolicyAmdMilan, AttestCollateralParamHwid: strings.Repeat("0a", 64), AttestCollateralParamUcodeSpl: "256", AttestCollateralParamSnpSpl: "1", AttestCollateralParamTeeSpl: "1", AttestCollateralParamBlSpl: "1"},
		{AttestCollateralParamProduct: ComputePolicyAmdMilan, AttestCollateralParamHwid: strings.Repeat("0a", 64), AttestCollateralParamUcodeSpl: "01", AttestCollateralParamSnpSpl: "1", AttestCollateralParamTeeSpl: "1", AttestCollateralParamBlSpl: "1"},
		{AttestCollateralParamProduct: ComputePolicyAmdMilan, AttestCollateralParamHwid: strings.Repeat("0a", 64), AttestCollateralParamUcodeSpl: "1", AttestCollateralParamSnpSpl: "1", AttestCollateralParamTeeSpl: "128", AttestCollateralParamBlSpl: "1"},
	} {
		if _, err := NewAttestCollateralRef(ComputePolicyVendorAmd, AttestCollateralAmdVcek, params, settings); AttestCollateralCheckOf(err) != AttestCollateralCheckFormat {
			t.Errorf("%v: %v", params, err)
		}
	}
	turin, err := NewAttestCollateralRef(ComputePolicyVendorAmd, AttestCollateralAmdVcek, map[string]string{
		AttestCollateralParamProduct: ComputePolicyAmdTurin, AttestCollateralParamHwid: strings.Repeat("0a", 64), AttestCollateralParamFmcSpl: "2",
		AttestCollateralParamUcodeSpl: "1", AttestCollateralParamSnpSpl: "1", AttestCollateralParamTeeSpl: "1", AttestCollateralParamBlSpl: "1",
	}, settings)
	if err != nil || !strings.Contains(turin.RawQuery(), "fmcSPL=2") {
		t.Fatalf("turin %v: %v", turin, err)
	}
	if _, err := ParseAttestCollateralRef(ComputePolicyVendorIntel, AttestCollateralIntelTdxTcbInfo, url.Values{AttestCollateralParamFmspc: []string{testCollateralFmspc, testCollateralFmspc}}, settings); AttestCollateralCheckOf(err) != AttestCollateralCheckFormat {
		t.Errorf("a parameter twice: %v", err)
	}
	if AttestCollateralItemKnown(ComputePolicyVendorIntel, "pck-cert") {
		t.Error("PCK certificates are no item")
	}
	for _, item := range []struct {
		vendor string
		name   string
		params map[string]string
		method string
		url    string
	}{
		{vendor: ComputePolicyVendorIntel, name: AttestCollateralIntelTdxQeIdentity, params: nil, method: http.MethodGet, url: "https://pcs.intel.example/tdx/certification/v4/qe/identity?update=early"},
		{vendor: ComputePolicyVendorIntel, name: AttestCollateralIntelPckCrl, params: map[string]string{AttestCollateralParamCa: AttestCollateralIntelCaProcessor}, method: http.MethodGet, url: "https://pcs.intel.example/sgx/certification/v4/pckcrl?ca=processor&encoding=der"},
		{vendor: ComputePolicyVendorIntel, name: AttestCollateralIntelRootCaCrl, params: nil, method: http.MethodGet, url: "https://certificates.intel.example/IntelSGXRootCA.der"},
		{vendor: ComputePolicyVendorAmd, name: AttestCollateralAmdVlekCrl, params: map[string]string{AttestCollateralParamProduct: ComputePolicyAmdGenoa}, method: http.MethodGet, url: "https://kds.amd.example/vlek/v1/Genoa/crl"},
		{vendor: ComputePolicyVendorNvidia, name: AttestCollateralNvidiaRim, params: map[string]string{AttestCollateralParamId: "NV_GPU_VBIOS_1010_0200_882_96005E0001"}, method: http.MethodGet, url: "https://rim.nvidia.example/v1/rim/NV_GPU_VBIOS_1010_0200_882_96005E0001"},
	} {
		ref, err := NewAttestCollateralRef(item.vendor, item.name, item.params, settings)
		if err != nil {
			t.Fatalf("%s/%s: %v", item.vendor, item.name, err)
		}
		request, err := ref.VendorRequest(settings)
		if err != nil || request.Method != item.method || request.URL.String() != item.url {
			t.Errorf("%s/%s: %v %v", item.vendor, item.name, request, err)
		}
	}

	issuer := newTestCollateralPki(t, "Test NVIDIA device CA", nil, true, nil)
	device := newTestCollateralPki(t, "Test GPU", issuer, false, nil)
	ocspRef, err := NewAttestCollateralOcspRef(device.certificate, issuer.certificate, settings)
	if err != nil {
		t.Fatal(err)
	}
	request, err = ocspRef.VendorRequest(settings)
	if err != nil || request.Method != http.MethodPost || request.Header.Get("Content-Type") != attestOcspRequestContentType ||
		request.URL.String() != "https://ocsp.nvidia.example/" {
		t.Fatalf("the OCSP request %v: %v", request, err)
	}
	// a request with a nonce, which one certificate's many askers would each make anew, is no item
	der, _ := base64.RawURLEncoding.DecodeString(ocspRef.Param(AttestCollateralParamRequest))
	withNonce := append(bytes.Clone(der), 0)
	if _, err := NewAttestCollateralRef(ComputePolicyVendorNvidia, AttestCollateralNvidiaOcsp, map[string]string{AttestCollateralParamRequest: base64.RawURLEncoding.EncodeToString(withNonce)}, settings); AttestCollateralCheckOf(err) != AttestCollateralCheckFormat {
		t.Errorf("a request with more than one certificate's id: %v", err)
	}
}

// A kept copy is served again only under the policy version it verified under: a newer policy that no longer pins its
// root has every item checked again from a fresh copy, and refused there.
func TestCollateralKeptCopyCheckedAgainUnderANewPolicy(t *testing.T) {
	world := newTestCollateralWorld(t, false)
	world.cache.answer(testCollateralCacheTcbInfo, world.tcbInfo(testAttestNow.Add(-time.Hour), testAttestNow.Add(29*24*time.Hour), 17, testCollateralFmspc, world.signer, world.root))
	if _, err := world.client.Get(context.Background(), world.tcbInfoRef(), world.policy); err != nil {
		t.Fatal(err)
	}
	if _, err := world.client.Get(context.Background(), world.tcbInfoRef(), world.policy); err != nil || world.cache.requestCount() != 1 {
		t.Fatalf("the kept copy was not served: %d cache requests, %v", world.cache.requestCount(), err)
	}
	newer := *world.policy
	newer.Version = 2
	newer.Roots = ComputePolicyRoots{IntelSgx: []string{newTestCollateralPki(t, "The next SGX Root CA", nil, true, nil).sha256()}}
	_, err := world.client.Get(context.Background(), world.tcbInfoRef(), &newer)
	requireCollateralCheck(t, err, AttestCollateralCheckRoot)
	if world.cache.requestCount() != 2 {
		t.Fatalf("%d cache requests", world.cache.requestCount())
	}
}
