package computeservice

// The collateral cache (ATTEST-M14-04; DESIGN-COMPUTE §5.7, compute-9) on T2's FakeRedis against a fake vendor: an item
// fetched from its vendor once and served unchanged until its own next update, no requester kept anywhere, no Origin
// ever sent to the vendor, and the CORS headers the vendors omit on every answer. The cache checks no signature, the
// device does (sidecar's attest_collateral_test.go), so the vendor's items here need only their kind's shape.

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The test's TDX FMSPC.
const testCollateralFmspc = "00806f050000"

// One request a fake vendor took.
type testCollateralVendorRequest struct {
	method string
	path   string
	query  string
	header http.Header
	remote string
}

// A vendor serving Intel's TCB info for one FMSPC, its next update the test's to set, answering an empty body to any
// request that carries an Origin, as Intel's service does (§5.7).
type testCollateralVendor struct {
	server *httptest.Server

	stateLock  sync.Mutex
	issueDate  time.Time
	nextUpdate time.Time
	requests   []*testCollateralVendorRequest
	// answers 404 to everything
	missing bool
}

func newTestCollateralVendor(t *testing.T, issueDate time.Time, nextUpdate time.Time) *testCollateralVendor {
	vendor := &testCollateralVendor{issueDate: issueDate, nextUpdate: nextUpdate}
	vendor.server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		vendor.stateLock.Lock()
		vendor.requests = append(vendor.requests, &testCollateralVendorRequest{
			method: request.Method,
			path:   request.URL.Path,
			query:  request.URL.RawQuery,
			header: request.Header.Clone(),
			remote: request.RemoteAddr,
		})
		missing := vendor.missing
		vendor.stateLock.Unlock()
		if missing || request.URL.Path != "/tdx/certification/v4/tcb" {
			http.NotFound(writer, request)
			return
		}
		if request.Header.Get("Origin") != "" {
			// Intel's answer to a request with an Origin: 200 and nothing
			writer.WriteHeader(http.StatusOK)
			return
		}
		writer.Header().Set("TCB-Info-Issuer-Chain", vendor.chain())
		writer.Header().Set("Content-Type", "application/json")
		io.WriteString(writer, vendor.body())
	}))
	t.Cleanup(vendor.server.Close)
	return vendor
}

// The TCB info the vendor serves now: its shape alone, its signature 64 bytes of zeros.
func (self *testCollateralVendor) body() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return fmt.Sprintf(`{"tcbInfo":{"id":"TDX","version":3,"issueDate":"%s","nextUpdate":"%s","fmspc":"%s","tcbEvaluationDataNumber":17},"signature":"%s"}`,
		self.issueDate.Format(time.RFC3339), self.nextUpdate.Format(time.RFC3339), testCollateralFmspc, strings.Repeat("00", 64))
}

// The issuer chain header the vendor sends, as the cache must keep it, byte for byte.
func (self *testCollateralVendor) chain() string {
	return url.QueryEscape("-----BEGIN CERTIFICATE-----\nnot parsed by the cache\n-----END CERTIFICATE-----\n")
}

func (self *testCollateralVendor) setNextUpdate(nextUpdate time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nextUpdate = nextUpdate
}

func (self *testCollateralVendor) seen() []*testCollateralVendorRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*testCollateralVendorRequest{}, self.requests...)
}

// One engine whose collateral cache reaches vendor, serving the cache's route.
func newTestCollateralFixture(t *testing.T, vendor *testCollateralVendor, options *computeFixtureOptions) *computeFixture {
	if options == nil {
		options = &computeFixtureOptions{}
	}
	if options.settings == nil {
		options.settings = DefaultComputeEngineSettings()
	}
	attest := sidecar.DefaultAttestSettings()
	attest.CollateralIntelPcsUrl = vendor.server.URL
	options.settings.Collateral.Attest = attest
	options.handlers = map[string]ComputeHandler{ComputeRouteCollateral: serveComputeCollateral}
	editDeps := options.editDeps
	options.editDeps = func(deps *ComputeEngineDeps) {
		deps.CollateralHttpClient = vendor.server.Client()
		if editDeps != nil {
			editDeps(deps)
		}
	}
	return newComputeFixture(t, options)
}

// The TCB info's path at the cache.
const testCollateralTcbInfoPath = "/v1/collateral/intel/tdx-tcb-info?fmspc=" + testCollateralFmspc

// An item is fetched from its vendor once, served with its bytes and issuer chain unchanged under {cmpc_<sha256>} of
// its canonical name, from the store until its own next update, and fetched again once that passes.
func TestCollateralCachedUntilNextUpdate(t *testing.T) {
	start := sidecartest.DefaultClockStart()
	vendor := newTestCollateralVendor(t, start.Add(-time.Hour), start.Add(2*time.Hour))
	fixture := newTestCollateralFixture(t, vendor, nil)
	first := fixture.serve(http.MethodGet, testCollateralTcbInfoPath, "", "", nil)
	if first.Code != http.StatusOK || first.Body.String() != vendor.body() || first.Header().Get("TCB-Info-Issuer-Chain") != vendor.chain() {
		t.Fatalf("first: %d %q %q", first.Code, first.Body.String(), first.Header().Get("TCB-Info-Issuer-Chain"))
	}
	// Only the vendor request selects Intel's early collateral (§5.3), including on refresh.
	checkVendorFetch := func(want int) {
		t.Helper()
		seen := vendor.seen()
		if len(seen) != want {
			t.Fatalf("%d vendor fetches, want %d", len(seen), want)
		}
		request := seen[want-1]
		if request.method != http.MethodGet || request.query != "fmspc="+testCollateralFmspc+"&update=early" {
			t.Fatalf("vendor fetch %d used %s with query %q", want, request.method, request.query)
		}
	}
	checkVendorFetch(1)
	ref, err := sidecar.NewAttestCollateralRef(sidecar.ComputePolicyVendorIntel, sidecar.AttestCollateralIntelTdxTcbInfo,
		map[string]string{sidecar.AttestCollateralParamFmspc: testCollateralFmspc}, nil)
	if err != nil {
		t.Fatal(err)
	}
	key := ComputeCollateralRedisKey(ref.Sha256())
	dump := fixture.redis.Dump()
	if _, ok := dump[key]; !ok || len(dump) != 1 {
		t.Fatalf("the store holds %v, want %s alone", dump, key)
	}

	// served from the store until the item's own next update, whatever the vendor serves meanwhile
	vendor.setNextUpdate(start.Add(5 * time.Hour))
	fixture.clock.Advance(time.Hour)
	second := fixture.serve(http.MethodGet, testCollateralTcbInfoPath, "", "", nil)
	if second.Code != http.StatusOK || second.Body.String() != first.Body.String() || len(vendor.seen()) != 1 {
		t.Fatalf("second: %d, %d vendor fetches", second.Code, len(vendor.seen()))
	}
	if hits := fixture.metrics.Value("urnetwork_compute_collateral_requests_total", sidecar.ComputePolicyVendorIntel, computeCollateralOutcomeHit); hits != 1 {
		t.Errorf("hits %v", hits)
	}

	// its next update passes: the store drops it, and the vendor is asked again
	fixture.clock.Advance(time.Hour)
	if _, found, err := fixture.redis.Get(fixture.ctx, key); found || err != nil {
		t.Fatalf("the item outlived its next update: %v", err)
	}
	third := fixture.serve(http.MethodGet, testCollateralTcbInfoPath, "", "", nil)
	if third.Code != http.StatusOK || third.Body.String() != vendor.body() {
		t.Fatalf("third: %d %q", third.Code, third.Body.String())
	}
	checkVendorFetch(2)
}

// No requester reaches the store, the vendor, a log line or a metric: a requester's token, cookie, forwarded addresses
// and user agent are canaries the privacy scan finds nowhere, and the vendor sees the broker's own request alone.
func TestCollateralNoRequesterKept(t *testing.T) {
	start := sidecartest.DefaultClockStart()
	vendor := newTestCollateralVendor(t, start.Add(-time.Hour), start.Add(2*time.Hour))
	capture := sidecartest.NewPrivacyCapture()
	fixture := newTestCollateralFixture(t, vendor, &computeFixtureOptions{
		log:        capture.Logger("compute"),
		serviceLog: NewLoggerComputeServiceLog(capture.Logger("compute service log")),
	})
	token := capture.CanaryText("requester token")
	cookie := capture.CanaryText("requester cookie")
	agent := capture.CanaryText("requester agent")
	forwarded := "198.51.100.77"
	capture.Forbid("requester address", []byte(forwarded))
	for range 2 {
		recorder := fixture.serve(http.MethodGet, testCollateralTcbInfoPath, token, "", map[string]string{
			"Cookie":          "session=" + cookie,
			"User-Agent":      agent,
			"X-Forwarded-For": forwarded,
			"X-Real-Ip":       forwarded,
		})
		if recorder.Code != http.StatusOK {
			t.Fatalf("answered %d", recorder.Code)
		}
	}
	for key, value := range fixture.redis.Dump() {
		capture.Add(sidecartest.PrivacyClassRedis, "redis "+key, append([]byte(key+" "), value...))
	}
	for _, request := range vendor.seen() {
		capture.Add(sidecartest.PrivacyClassHandler, "the vendor's request", []byte(fmt.Sprintf("%s %s?%s %v", request.method, request.path, request.query, request.header)))
		for _, name := range []string{"Authorization", "Cookie", "X-Forwarded-For", "X-Real-Ip", "Origin"} {
			if request.header.Get(name) != "" {
				t.Errorf("the vendor saw %s", name)
			}
		}
	}
	for _, series := range fixture.metrics.Dump() {
		capture.Add(sidecartest.PrivacyClassMetric, "compute metrics", []byte(series))
	}
	for _, finding := range capture.Scan() {
		t.Error(finding)
	}
	if len(vendor.seen()) != 1 {
		t.Errorf("%d vendor fetches", len(vendor.seen()))
	}
}

// A requester's Origin, a browser's, never reaches the vendor, which would answer it an empty body: the cache's fetch
// is its own request, the answer is the whole item, and it carries the CORS headers the vendors omit, its issuer chain
// exposed to the page.
func TestCollateralOriginHeaderNeverSent(t *testing.T) {
	start := sidecartest.DefaultClockStart()
	vendor := newTestCollateralVendor(t, start.Add(-time.Hour), start.Add(2*time.Hour))
	fixture := newTestCollateralFixture(t, vendor, nil)
	recorder := fixture.serve(http.MethodGet, testCollateralTcbInfoPath, "", "", map[string]string{"Origin": "https://page.example"})
	if recorder.Code != http.StatusOK || recorder.Body.String() != vendor.body() {
		t.Fatalf("answered %d %q", recorder.Code, recorder.Body.String())
	}
	for _, request := range vendor.seen() {
		if values := request.header.Values("Origin"); len(values) != 0 {
			t.Fatalf("the vendor saw an Origin %v", values)
		}
	}
	if recorder.Header().Get(computeCorsAllowOriginHeader) != computeCorsAnyOrigin ||
		recorder.Header().Get(computeCorsExposeHeadersHeader) != http.CanonicalHeaderKey("TCB-Info-Issuer-Chain") {
		t.Fatalf("the CORS headers %v", recorder.Header())
	}
	if recorder.Header().Get("Content-Type") != computeContentTypeOctetStream {
		t.Errorf("content type %q", recorder.Header().Get("Content-Type"))
	}
}

// A vendor or item the format has not answers 404 and a parameter it does not take 400, each before any vendor fetch
// and with the CORS headers; a vendor's 404 answers 404, kept nowhere.
func TestCollateralRefusesWhatTheFormatDoesNotTake(t *testing.T) {
	start := sidecartest.DefaultClockStart()
	vendor := newTestCollateralVendor(t, start.Add(-time.Hour), start.Add(2*time.Hour))
	fixture := newTestCollateralFixture(t, vendor, nil)
	for path, code := range map[string]ComputeRefusalCode{
		"/v1/collateral/intel/tcb-info":                                       ComputeRefusalNotFound,
		"/v1/collateral/arm/tdx-tcb-info?fmspc=" + testCollateralFmspc:        ComputeRefusalNotFound,
		"/v1/collateral/intel/tdx-tcb-info":                                   ComputeRefusalInvalid,
		"/v1/collateral/intel/tdx-tcb-info?fmspc=00806F050000":                ComputeRefusalInvalid,
		"/v1/collateral/intel/tdx-tcb-info?fmspc=00806f050000&fmspc=00":       ComputeRefusalInvalid,
		"/v1/collateral/intel/tdx-tcb-info?fmspc=00806f050000&extra=1":        ComputeRefusalInvalid,
		testCollateralTcbInfoPath + "&update=standard":                        ComputeRefusalInvalid,
		testCollateralTcbInfoPath + "&update=early":                           ComputeRefusalInvalid,
		"/v1/collateral/amd/vcek?product=milan":                               ComputeRefusalInvalid,
		"/v1/collateral/nvidia/ocsp?request=not-a-request":                    ComputeRefusalInvalid,
		"/v1/collateral/intel/pck-crl?ca=elsewhere":                           ComputeRefusalInvalid,
		"/v1/collateral/nvidia/rim?id=" + url.QueryEscape("../../etc/passwd"): ComputeRefusalInvalid,
	} {
		recorder := fixture.serve(http.MethodGet, path, "", "", nil)
		status, _ := ComputeRefusalStatus(code)
		requireComputeRefusal(t, recorder, status, code)
		if recorder.Header().Get(computeCorsAllowOriginHeader) != computeCorsAnyOrigin {
			t.Errorf("%s: no CORS header", path)
		}
	}
	if len(vendor.seen()) != 0 {
		t.Fatalf("%d vendor fetches", len(vendor.seen()))
	}
	vendor.stateLock.Lock()
	vendor.missing = true
	vendor.stateLock.Unlock()
	requireComputeRefusal(t, fixture.serve(http.MethodGet, testCollateralTcbInfoPath, "", "", nil), http.StatusNotFound, ComputeRefusalNotFound)
	if dump := fixture.redis.Dump(); len(dump) != 0 {
		t.Fatalf("the store holds %v", dump)
	}
}

// An item whose own next update has passed is answered once and kept not at all; a flood of misses is held to the
// vendor's fetch bound, answered 503 with the time until its window frees.
func TestCollateralPastItsEndKeptNotAndVendorFetchesBounded(t *testing.T) {
	start := sidecartest.DefaultClockStart()
	vendor := newTestCollateralVendor(t, start.Add(-2*time.Hour), start.Add(-time.Hour))
	settings := DefaultComputeEngineSettings()
	settings.Collateral.VendorFetchMaxCount = 2
	fixture := newTestCollateralFixture(t, vendor, &computeFixtureOptions{settings: settings})
	for range 2 {
		if recorder := fixture.serve(http.MethodGet, testCollateralTcbInfoPath, "", "", nil); recorder.Code != http.StatusOK {
			t.Fatalf("answered %d", recorder.Code)
		}
	}
	if dump := fixture.redis.Dump(); len(dump) != 0 {
		t.Fatalf("a stale item was kept: %v", dump)
	}
	recorder := fixture.serve(http.MethodGet, testCollateralTcbInfoPath, "", "", nil)
	requireComputeRefusal(t, recorder, http.StatusServiceUnavailable, ComputeRefusalUnavailable)
	if recorder.Header().Get("Retry-After") != "60" || len(vendor.seen()) != 2 {
		t.Fatalf("Retry-After %q after %d fetches", recorder.Header().Get("Retry-After"), len(vendor.seen()))
	}
	fixture.clock.Advance(settings.Collateral.VendorFetchWindow)
	if recorder := fixture.serve(http.MethodGet, testCollateralTcbInfoPath, "", "", nil); recorder.Code != http.StatusOK {
		t.Fatalf("past the window: %d", recorder.Code)
	}
}
