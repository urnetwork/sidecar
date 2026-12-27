package dnsservice_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/dnsservice"
	"github.com/urnetwork/sidecar/sidecartest/specroutes"
)

// §12.8's record routes for sidecars, as api/sidecar.yml documents them on dns's host, match the block's both ways. The
// routes under /dns/internal/, which dns's own edges, monitors, certs and lbmap call and the lb refuses to everybody
// else, are not in the spec.
func TestDnsRoutesMatchOpenApi(t *testing.T) {
	api := newTestApi(t, nil)
	patterns := []string{}
	internal := 0
	for _, pattern := range api.api.RoutePatterns() {
		if _, path, _ := strings.Cut(pattern, " "); strings.HasPrefix(path, dnsservice.DnsInternalPathPrefix) {
			internal += 1
			continue
		}
		patterns = append(patterns, pattern)
	}
	if internal == 0 {
		t.Error("no internal route is served, so the block's table was not read whole")
	}
	specroutes.CheckHost(t, "https://dns.bringyour.com", api.api.Handler().(*http.ServeMux), patterns)
}
