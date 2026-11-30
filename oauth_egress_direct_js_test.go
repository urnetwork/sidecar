//go:build js && !ios_extension && !sidecar_http

// The direct route on the js leg (oauth_egress_direct_js.go; QD-1466): absent, so every direct session is refused as
// unavailable before anything is looked up or dialed.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

// On js the Sidecar's direct route refuses every session, the Sidecar's dialer with it, and a connection's call under
// direct answers unreachable for want of an egress.
func TestServiceEgressDirectAbsentOnJs(t *testing.T) {
	direct, err := newSidecarServiceEgressDirect(nil, DefaultServiceEgressSettings())
	if err != nil {
		t.Fatal(err)
	}
	args := &ServiceEgressDialArgs{Egress: AclComputeEgressDirect}
	if _, err := direct.Session(context.Background(), args); !errors.Is(err, ErrServiceEgressUnavailable) {
		t.Errorf("the direct route: %v, want unavailable", err)
	}
	dialer := &sidecarServiceEgressDialer{direct: direct}
	if _, err := dialer.Session(context.Background(), args); !errors.Is(err, ErrServiceEgressUnavailable) {
		t.Errorf("the Sidecar's dialer under direct: %v, want unavailable", err)
	}
	egress, err := NewServiceEgress(&ServiceEgressArgs{Dialer: dialer})
	if err != nil {
		t.Fatal(err)
	}
	session, err := egress.Session(&ServiceEgressSessionArgs{
		Policy: &ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressDirect},
		Hosts:  []*ServiceEgressHost{{Name: "api.service.example", Port: 443}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.service.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.Do(request); ServiceErrorCodeOf(err) != ServiceCodeUnreachable || !errors.Is(err, ErrServiceEgressUnavailable) {
		t.Errorf("a call under direct: %v, want unreachable", err)
	}
}
