package socketsservice_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/socketsservice"
)

const testSocketsBrowserOrigin = "https://sidecar.page.example"

// The five routes, and which of them a page may call.
var testSocketsBrowserRoutes = []struct {
	method string
	path   string
	page   bool
}{
	{method: http.MethodPost, path: "/socket/registrations", page: true},
	{method: http.MethodPost, path: "/socket/listeners", page: true},
	{method: http.MethodPost, path: "/socket/find", page: true},
	{method: http.MethodGet, path: "/socket/list"},
	{method: http.MethodGet, path: "/socket/keys"},
}

func testSocketsBrowserAsk(t *testing.T, origins []string) func(method string, path string, origin string) *httptest.ResponseRecorder {
	t.Helper()
	host := sidecartest.NewFakeHost(t.Context(), sidecartest.NewFakeClock(sidecartest.DefaultClockStart()), nil, nil, nil)
	settings := socketsservice.DefaultSocketsSettings()
	settings.BrowserOrigins = origins
	service, err := socketsservice.NewSocketsService(t.Context(), host.ServiceHost(), nil, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Close)
	return func(method string, path string, origin string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, nil)
		request.Header.Set("Origin", origin)
		recorder := httptest.NewRecorder()
		service.Handler().ServeHTTP(recorder, request)
		return recorder
	}
}

// Whether an answer says anything to a browser about its page.
func testSocketsSaysCors(recorder *httptest.ResponseRecorder) bool {
	for name := range recorder.Header() {
		if strings.HasPrefix(name, "Access-Control-") {
			return true
		}
	}
	return false
}

// A page of the listed origin may call three routes, and stands there as every caller does: with no token it is refused.
// Of the other two, and from any other origin, a browser hands a page nothing and sends no page's call.
func TestSocketsAnswersAListedPageOnItsThreeRoutes(t *testing.T) {
	ask := testSocketsBrowserAsk(t, []string{testSocketsBrowserOrigin})
	for _, route := range testSocketsBrowserRoutes {
		answer, preflight := ask(route.method, route.path, testSocketsBrowserOrigin), ask(http.MethodOptions, route.path, testSocketsBrowserOrigin)
		if !route.page {
			if testSocketsSaysCors(answer) || testSocketsSaysCors(preflight) || preflight.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s opens to a page: %v, its preflight %d %v", route.path, answer.Header(), preflight.Code, preflight.Header())
			}
			continue
		}
		if answer.Code != http.StatusUnauthorized || answer.Header().Get("Access-Control-Allow-Origin") != testSocketsBrowserOrigin ||
			answer.Header().Get("Vary") != "Origin" || answer.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s with no token: %d %v", route.path, answer.Code, answer.Header())
		}
		if preflight.Code != http.StatusNoContent || preflight.Header().Get("Access-Control-Allow-Methods") != route.method ||
			preflight.Header().Get("Access-Control-Allow-Headers") != "Authorization, Content-Type" ||
			preflight.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s's preflight: %d %v", route.path, preflight.Code, preflight.Header())
		}
		for _, origin := range []string{"https://page.example", "null", "http://sidecar.page.example", "https://sidecar.page.example.test", "https://sidecar.page.example:443", "https://sidecar.page.example:8443", "https://sidecar.page.example."} {
			if answer := ask(route.method, route.path, origin); testSocketsSaysCors(answer) || answer.Code != http.StatusUnauthorized {
				t.Errorf("%s from %s: %d %v", route.path, origin, answer.Code, answer.Header())
			}
			if preflight := ask(http.MethodOptions, route.path, origin); testSocketsSaysCors(preflight) || preflight.Code != http.StatusForbidden {
				t.Errorf("%s's preflight from %s: %d %v", route.path, origin, preflight.Code, preflight.Header())
			}
		}
	}
}

// Until an environment names an origin, the service answers as it did before it could.
func TestSocketsWithNoListOpensToNoPage(t *testing.T) {
	ask := testSocketsBrowserAsk(t, nil)
	for _, route := range testSocketsBrowserRoutes {
		for _, method := range []string{route.method, http.MethodOptions} {
			answer := ask(method, route.path, testSocketsBrowserOrigin)
			if testSocketsSaysCors(answer) || answer.Header().Get("Vary") != "" || method == http.MethodOptions && answer.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: %d %v", method, route.path, answer.Code, answer.Header())
			}
		}
	}
}

func TestSocketsTakesExactOriginsAlone(t *testing.T) {
	for origin, valid := range map[string]bool{testSocketsBrowserOrigin: true, "*": false, "https://*.page.example": false, "https://sidecar.page.example/": false} {
		settings := socketsservice.DefaultSocketsSettings()
		settings.BrowserOrigins = []string{origin}
		if err := settings.Validate(); (err == nil) != valid {
			t.Errorf("%q: %v", origin, err)
		}
	}
}
