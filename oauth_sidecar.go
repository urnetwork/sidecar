//go:build !ios_extension && !sidecar_http

// Connected services' component on a Sidecar (DESIGN-COMPUTE §25, §3.3; CONN's registerComputeComponent): the parts
// CONN's later tasks and MAILCAL's links build on, each reached through the Sidecar and each reading the network at
// use, never at construction:
//
//	egress  Sidecar.ServiceEgress, the route every connection's and calendar link's calls take (oauth_egress.go), over
//	        FETCH-M13-01's dialer, which has not landed: until it does the stand-in here opens no window, so every
//	        public host is refused before a byte leaves, in every mode; and no host has given the egress its overlay
//	        seam, so every private name is refused too
//
// The forwarding leg and the page Worker's sidecar_http leg build none of it (their compute stand-ins).

package sidecar

import (
	"context"
	"fmt"
)

// The name connected services register their component under.
const oauthComponentName = "oauth"

// Registers connected services' component, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(oauthComponentName, newOauthComponent, nil)
}

// Connected services' parts on one Sidecar.
type oauthComponent struct {
	egress *ServiceEgress
}

// The parts over sidecar's settings, clock and log.
func newOauthComponent(sidecar *Sidecar) (*oauthComponent, error) {
	settings := sidecar.settings.Oauth
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	egress, err := NewServiceEgress(&ServiceEgressArgs{
		Settings: settings.Egress,
		Dialer:   serviceEgressUnlandedDialer{},
		Clock:    sidecar.clock,
		Log:      sidecar.log,
	})
	if err != nil {
		return nil, err
	}
	return &oauthComponent{egress: egress}, nil
}

// This Sidecar's service egress, or an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) ServiceEgress() (*ServiceEgress, error) {
	component, err := sidecarComputeComponent[oauthComponent](self, oauthComponentName)
	if err != nil {
		return nil, err
	}
	return component.egress, nil
}

// FETCH-M13-01's egress, which has not landed: no window opens, so no public host is reached, checked or not.
type serviceEgressUnlandedDialer struct{}

// See ServiceEgressDialer.
func (self serviceEgressUnlandedDialer) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	return nil, fmt.Errorf("%w: FETCH-M13-01's egress has not landed", ErrServiceEgressUnavailable)
}
