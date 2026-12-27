package computeservice

// §14.3's compute routes as api/sidecar.yml documents them (CSRV-M12-04): connect/api/check-routes.sh runs this beside
// the other services' spec tests, with URNETWORK_SIDECAR_OPENAPI_SPEC naming the document it checks.

import (
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/specroutes"
)

// computeRouteDesign and the spec's operations on compute's host (§14.2) match both ways, and the engine serves each
// one, its handler built or not; the model gateway's, under the same /v1/, are not compute's.
func TestComputeRoutesMatchOpenApi(t *testing.T) {
	fixture := newComputeFixture(t, nil)
	patterns := []string{}
	for _, route := range fixture.engine.Routes() {
		patterns = append(patterns, route.Method+" "+route.Pattern)
	}
	if len(patterns) != len(computeRouteDesign()) {
		t.Fatalf("the engine serves %d routes, the design %d", len(patterns), len(computeRouteDesign()))
	}
	specroutes.CheckHost(t, "https://compute.bringyour.com", fixture.engine.Handler().(*http.ServeMux), patterns)
}
