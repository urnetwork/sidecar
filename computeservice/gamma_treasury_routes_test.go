// IC-10 restricts treasury status and key management to the operator command.
package computeservice

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Inspect the routes actually installed on the compute engine and probe the operator paths against its mux.
// A route requiring credentials would still expose an operator capability on the wrong host.
func TestNoRouteAnswersTreasuryState(t *testing.T) {
	fixture := newComputeFixture(t, nil)
	for _, route := range fixture.engine.Routes() {
		if route.Owner == "GAMMA" {
			t.Fatalf("treasury owns a compute route %s", route.Name)
		}
		for _, segment := range strings.Split(route.Pattern, "/") {
			switch segment {
			case "gamma", "treasury", "payout", "coldkey", "deposits", "withdrawals":
				t.Fatalf("operator state exposed by %s", route.Name)
			}
		}
	}
	for _, path := range []string{"/v1/treasury", "/v1/treasury/status", "/v1/treasury/topup", "/v1/chains/status", "/v1/gamma/balance", "/v1/payout/status"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			request := httptest.NewRequestWithContext(t.Context(), method, path, nil)
			response := httptest.NewRecorder()
			fixture.engine.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusNotFound {
				t.Fatalf("%s %s returned %d", method, path, response.Code)
			}
		}
	}
}
