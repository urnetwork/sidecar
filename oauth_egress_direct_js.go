//go:build js && !ios_extension && !sidecar_http

// The direct route on the js leg (DESIGN-COMPUTE §25.8's and §23.7's Path rows, Q-CONN-16; QD-1466): absent. ur.io's
// page Worker has no stack of its own to dial from, reaching the internet only through its connect client, so no
// session leaves directly here: the Sidecar's ServiceEgressDialer (fetch_egress_sidecar.go) takes this stand-in for
// direct, which refuses every session as unavailable, and a connection or calendar link whose route is direct answers
// unreachable on this leg, closed. auto and exits stay the Sidecar's SidecarEgress, as on every leg.

package sidecar

import (
	"context"
	"fmt"
)

// The Sidecar's direct route on this leg: the stand-in, whatever the Sidecar and settings.
func newSidecarServiceEgressDirect(sidecar *Sidecar, settings *ServiceEgressSettings) (ServiceEgressDialer, error) {
	return serviceEgressDirectAbsent{}, nil
}

// A direct route that opens no session.
type serviceEgressDirectAbsent struct{}

var _ ServiceEgressDialer = serviceEgressDirectAbsent{}

// See ServiceEgressDialer: refused, before anything is looked up or dialed.
func (self serviceEgressDirectAbsent) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	return nil, fmt.Errorf("%w: direct leaves from the device's own stack, which this leg has none of", ErrServiceEgressUnavailable)
}
