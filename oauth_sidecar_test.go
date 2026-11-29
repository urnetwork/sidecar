//go:build !ios_extension && !sidecar_http

// Connected services' component on a Sidecar (oauth_sidecar.go): until FETCH-M13-01's egress lands, the Sidecar's
// egress opens no window, so no public host is reached in any mode.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

// The stand-in for FETCH-M13-01's dialer refuses every session, in every mode, before a byte leaves.
func TestServiceEgressUnlandedRefusesEveryHost(t *testing.T) {
	egress, err := NewServiceEgress(&ServiceEgressArgs{Dialer: serviceEgressUnlandedDialer{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, policy := range []*ComputeRoutePolicy{
		{Enabled: true, Egress: AclComputeEgressAuto},
		{Enabled: true, Egress: AclComputeEgressDirect},
		{Enabled: true, Egress: AclComputeEgressExits, Exit: "tag:exit"},
	} {
		session, err := egress.Session(&ServiceEgressSessionArgs{Policy: policy, Hosts: []*ServiceEgressHost{{Name: "api.service.example", Port: 443}}})
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.service.example/", nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = session.Do(request)
		if ServiceErrorCodeOf(err) != ServiceCodeUnreachable || !errors.Is(err, ErrServiceEgressUnavailable) {
			t.Errorf("%s: %v, want unreachable for want of an egress", policy.Egress, err)
		}
		session.Close()
	}
}
