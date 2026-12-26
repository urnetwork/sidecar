package pageorigin

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

const testOrigin = "https://sidecar.page.example"

func TestAnOriginIsExact(t *testing.T) {
	for _, origin := range []string{testOrigin, "https://sidecar.page.example:8443"} {
		if err := Check(origin); err != nil {
			t.Errorf("%q: %v", origin, err)
		}
	}
	for _, origin := range []string{"", "*", "null", "https://*.page.example", "http://sidecar.page.example", "https://sidecar.page.example/", "https://sidecar.page.example:443", "https://sidecar.page.example.", "https://Sidecar.page.example",
		"https://localhost", "https://a.localhost", "https://127.0.0.1", "https://[::1]", "https://a@sidecar.page.example", "https://sidecar.page.example?x", "sidecar.page.example"} {
		if err := Check(origin); err == nil {
			t.Errorf("%q can be listed", origin)
		}
	}
}

// The listed origin alone is written back, whole and once, never with credentials; with no list nothing is said at all.
func TestAnAnswerNamesTheListedOriginAlone(t *testing.T) {
	ask := func(origins []string, asked ...string) (bool, http.Header) {
		request := httptest.NewRequest(http.MethodPost, "/", nil)
		request.Header["Origin"] = asked
		recorder := httptest.NewRecorder()
		return Allow(origins, recorder, request), recorder.Header()
	}
	if allowed, header := ask([]string{"https://other.example", testOrigin}, testOrigin); !allowed || header.Get("Access-Control-Allow-Origin") != testOrigin ||
		header.Get("Vary") != "Origin" || header.Get("Access-Control-Allow-Credentials") != "" {
		t.Errorf("the listed origin: %t %v", allowed, header)
	}
	for _, asked := range [][]string{nil, {""}, {"null"}, {"https://page.example"}, {"https://sidecar.page.example.test"}, {"https://a.sidecar.page.example"}, {"http://sidecar.page.example"},
		{"https://SIDECAR.page.example"}, {"https://sidecar.page.example:443"}, {"https://sidecar.page.example:8443"}, {"https://sidecar.page.example."}, {"https://sidecar.page.example/"}, {testOrigin, testOrigin}, {testOrigin + ", https://page.example"}} {
		if allowed, header := ask([]string{testOrigin}, asked...); allowed || header.Get("Access-Control-Allow-Origin") != "" || header.Get("Vary") != "Origin" {
			t.Errorf("%q: %t %v", asked, allowed, header)
		}
	}
	if allowed, header := ask(nil, testOrigin); allowed || len(header) != 0 {
		t.Errorf("with no list: %t %v", allowed, header)
	}
}

func TestAPreflightAnswersItsRouteAlone(t *testing.T) {
	ask := func(method string, origin string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodOptions, "/", nil)
		request.Header.Set("Origin", origin)
		request.Header.Set("Access-Control-Request-Method", http.MethodDelete)
		recorder := httptest.NewRecorder()
		Preflight([]string{testOrigin}, method)(recorder, request)
		return recorder
	}
	for method, headers := range map[string]string{http.MethodGet: "Authorization, Cache-Control", http.MethodPost: "Authorization, Content-Type"} {
		answer := ask(method, testOrigin)
		if answer.Code != http.StatusNoContent || answer.Body.Len() != 0 || answer.Header().Get("Access-Control-Allow-Methods") != method ||
			answer.Header().Get("Access-Control-Allow-Headers") != headers || answer.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s: %d %v", method, answer.Code, answer.Header())
		}
		if answer := ask(method, "https://page.example"); answer.Code != http.StatusForbidden || answer.Header().Get("Access-Control-Allow-Methods") != "" {
			t.Errorf("%s from another origin: %d %v", method, answer.Code, answer.Header())
		}
	}
}
