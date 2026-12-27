package dnsservice_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/dnsservice"
)

const testDnsBrowserOrigin = "https://sidecar.page.example"

// The CORS headers of an answer, by which a browser lets a page read it.
func testDnsCorsHeaders(recorder *httptest.ResponseRecorder) []string {
	names := []string{}
	for name := range recorder.Header() {
		if strings.HasPrefix(name, "Access-Control-") {
			names = append(names, name)
		}
	}
	return names
}

// The listed origin reads GET /dns/zone and POST /dns/key-record and their refusals. Another origin, the page's own site
// among them, any other write from the listed one and any other route name no origin, so a browser hands the page nothing; and no origin stands for a token.
func TestDnsZoneRouteAnswersTheListedOriginAlone(t *testing.T) {
	zone := &sidecar.DnsZone{Root: edgeTestRoot, Label: "label0001", Version: 7}
	api := newTestRecordsApi(t, &fakeRecordStore{zone: zone}, nil)
	verifier, err := dnsservice.NewDnsInternalVerifier([]byte(apiTestVerifyFile()))
	if err != nil {
		t.Fatal(err)
	}
	api.settings.Api.BrowserOrigins = []string{testDnsBrowserOrigin}
	block, err := dnsservice.NewDnsApi(t.Context(), api.host.ServiceHost(), api.settings, api.testApi.store, &dnsservice.DnsApiDeps{Auth: verifier, Records: api.store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(block.Close)
	serve := func(request *http.Request) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		block.Handler().ServeHTTP(recorder, request)
		return recorder
	}
	ask := func(method string, path string, origin string, token string) *httptest.ResponseRecorder {
		request := api.recordsRequest(method, path, token, "")
		if origin != "" {
			request.Header.Set("Origin", origin)
		}
		return serve(request)
	}
	for _, token := range []string{api.token, "", "no-token-of-the-host"} {
		recorder := ask(http.MethodGet, sidecar.DnsZonePath, testDnsBrowserOrigin, token)
		status := http.StatusUnauthorized
		if token == api.token {
			status = http.StatusOK
		}
		if recorder.Code != status || recorder.Header().Get("Access-Control-Allow-Origin") != testDnsBrowserOrigin ||
			!strings.Contains(recorder.Header().Get("Access-Control-Expose-Headers"), "Sidecar-Tls-Group") ||
			recorder.Header().Get("Vary") != "Origin" || recorder.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("the listed origin with token %q: %d %v", token, recorder.Code, recorder.Header())
		}
	}
	for _, origin := range []string{"", "null", "https://page.example", "https://sidecar.page.example.test", "https://a.sidecar.page.example", "http://sidecar.page.example", "https://SIDECAR.page.example", "https://sidecar.page.example:443", "https://sidecar.page.example:8443", "https://sidecar.page.example."} {
		if recorder := ask(http.MethodGet, sidecar.DnsZonePath, origin, api.token); len(testDnsCorsHeaders(recorder)) != 0 {
			t.Errorf("origin %q reads the zone: %v", origin, recorder.Header())
		}
		if recorder := ask(http.MethodOptions, sidecar.DnsZonePath, origin, ""); recorder.Code != http.StatusForbidden || len(testDnsCorsHeaders(recorder)) != 0 {
			t.Errorf("origin %q's preflight: %d %v", origin, recorder.Code, recorder.Header())
		}
	}
	preflight := ask(http.MethodOptions, sidecar.DnsZonePath, testDnsBrowserOrigin, "")
	if preflight.Code != http.StatusNoContent || preflight.Header().Get("Access-Control-Allow-Origin") != testDnsBrowserOrigin ||
		preflight.Header().Get("Access-Control-Allow-Methods") != http.MethodGet ||
		preflight.Header().Get("Access-Control-Allow-Headers") != "Authorization, Cache-Control" ||
		preflight.Header().Get("Access-Control-Allow-Credentials") != "" || preflight.Body.Len() != 0 {
		t.Errorf("the listed origin's preflight: %d %v", preflight.Code, preflight.Header())
	}
	// a page that receives mail publishes its key, under the same token, grant and attestation as an app
	write := ask(http.MethodPost, sidecar.DnsKeyRecordPath, testDnsBrowserOrigin, "")
	if write.Code != http.StatusUnauthorized || write.Header().Get("Access-Control-Allow-Origin") != testDnsBrowserOrigin {
		t.Errorf("a key with no token: %d %v", write.Code, write.Header())
	}
	preflight = ask(http.MethodOptions, sidecar.DnsKeyRecordPath, testDnsBrowserOrigin, "")
	if preflight.Code != http.StatusNoContent || preflight.Header().Get("Access-Control-Allow-Methods") != http.MethodPost ||
		preflight.Header().Get("Access-Control-Allow-Headers") != "Authorization, Content-Type" ||
		preflight.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Errorf("a key's preflight: %d %v", preflight.Code, preflight.Header())
	}
	for _, origin := range []string{"https://page.example", "http://sidecar.page.example", "https://sidecar.page.example:443", "https://sidecar.page.example."} {
		for _, method := range []string{http.MethodPost, http.MethodOptions} {
			if recorder := ask(method, sidecar.DnsKeyRecordPath, origin, api.token); len(testDnsCorsHeaders(recorder)) != 0 {
				t.Errorf("%s of a key from %s: %d %v", method, origin, recorder.Code, recorder.Header())
			}
		}
	}
	for _, other := range []struct{ method, path string }{
		{http.MethodPost, sidecar.DnsRecordsPath},
		{http.MethodOptions, sidecar.DnsRecordsPath},
		{http.MethodGet, dnsservice.DnsJournalPath},
		{http.MethodOptions, dnsservice.DnsJournalPath},
	} {
		if recorder := ask(other.method, other.path, testDnsBrowserOrigin, api.token); len(testDnsCorsHeaders(recorder)) != 0 || recorder.Code/100 == 2 {
			t.Errorf("%s %s opens to a page: %d %v", other.method, other.path, recorder.Code, recorder.Header())
		}
	}
}

// With no list the block answers as before it had one: no CORS header, and no answer to a preflight.
func TestDnsZoneRouteWithNoListOpensToNoPage(t *testing.T) {
	api := newTestRecordsApi(t, &fakeRecordStore{zone: &sidecar.DnsZone{Root: edgeTestRoot, Label: "label0001"}}, nil)
	for _, method := range []string{http.MethodGet, http.MethodOptions} {
		request := api.recordsRequest(method, sidecar.DnsZonePath, api.token, "")
		request.Header.Set("Origin", testDnsBrowserOrigin)
		recorder := api.serve(request)
		if len(testDnsCorsHeaders(recorder)) != 0 || recorder.Header().Get("Vary") != "" || method == http.MethodOptions && recorder.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d %v", method, recorder.Code, recorder.Header())
		}
	}
}

// Only an exact https origin of a public name can be listed (package pageorigin); a dns.yml with another never serves.
func TestDnsBrowserOriginsAreExact(t *testing.T) {
	for origin, valid := range map[string]bool{testDnsBrowserOrigin: true, "https://*.page.example": false, "*": false, "https://sidecar.page.example.": false} {
		settings := edgeTestSettings(t)
		settings.Api.BrowserOrigins = []string{origin}
		if err := settings.Validate(); (err == nil) != valid || err != nil && !strings.Contains(err.Error(), "api.browser_origins") {
			t.Errorf("%q: %v", origin, err)
		}
	}
}
