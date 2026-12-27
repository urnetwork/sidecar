//go:build !ios_extension && !sidecar_http

// Connected services' component on a Sidecar (DESIGN-COMPUTE §25, §3.3; CONN's registerComputeComponent): the parts
// CONN's later tasks and MAILCAL's links build on, each reached through the Sidecar and each reading the network at
// use, never at construction:
//
//	egress       Sidecar.ServiceEgress, the route every connection's and calendar link's calls take (oauth_egress.go),
//	             over FETCH-M13-01's dialer, the Sidecar's SidecarEgress (fetch_egress_sidecar.go), which takes auto and
//	             exits; direct, from the device's own address, is no part of that egress, so beside it the dialer takes
//	             CONN's own direct route (oauth_egress_direct.go, QD-1466), which on js, with no stack of its own to dial
//	             from, refuses every public host under direct before a byte leaves
//	overlay      the host's way to the network's private names (the daemon's, cli/bridge_service_overlay.go; an app's),
//	             which the root cannot build since it may import no device/ (D-SDK-20): the host installs it with
//	             Sidecar.InstallServiceEgressOverlay; until one does, no name is private, so every private name a
//	             connection or link lists is refused
//	definitions  Sidecar.ServiceDefinitions, the services a connection may be made to: the newest verified compute
//	             policy's services line, read from attestation's store at each call (oauth_definition.go); no policy
//	             verified, or one with no services line, lists none, so nothing is connectable (Q-CONN-1), as in every
//	             build until a gate's definition enters the signed policy
//
// The forwarding leg and the page Worker's sidecar_http leg build none of it (their compute stand-ins).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
)

// The name connected services register their component under.
const oauthComponentName = "oauth"

// What the overlay holder answers while no host has installed an overlay.
var errServiceEgressNoOverlay = errors.New("service egress: no overlay installed on this device")

// Registers connected services' component, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(oauthComponentName, newOauthComponent, nil)
}

// Connected services' parts on one Sidecar.
type oauthComponent struct {
	page        atomic.Pointer[servicePageRegistration]
	egress      *ServiceEgress
	overlay     *serviceEgressOverlayHolder
	definitions *ServicePolicyDefinitionSource
}

// The parts over sidecar's settings, clock and log.
func newOauthComponent(sidecar *Sidecar) (*oauthComponent, error) {
	settings := sidecar.settings.Oauth
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	overlay := &serviceEgressOverlayHolder{}
	direct, err := newSidecarServiceEgressDirect(sidecar, settings.Egress)
	if err != nil {
		return nil, err
	}
	egress, err := NewServiceEgress(&ServiceEgressArgs{
		Settings: settings.Egress,
		Dialer:   &sidecarServiceEgressDialer{sidecar: sidecar, direct: direct},
		Overlay:  overlay,
		Clock:    sidecar.clock,
		Log:      sidecar.log,
	})
	if err != nil {
		return nil, err
	}
	// attestation's store, reached at each call: it may construct after this component, and a Sidecar without it
	// lists no service
	definitions := NewServicePolicyDefinitionSource(func() (*ComputePolicy, error) {
		store, err := sidecar.ComputePolicyStore()
		if err != nil {
			return nil, err
		}
		return store.Newest(), nil
	}, settings)
	return &oauthComponent{egress: egress, overlay: overlay, definitions: definitions}, nil
}

// This Sidecar's service egress, or an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) ServiceEgress() (*ServiceEgress, error) {
	component, err := sidecarComputeComponent[oauthComponent](self, oauthComponentName)
	if err != nil {
		return nil, err
	}
	return component.egress, nil
}

// Installs overlay as this Sidecar's way to its network's private names (see the file header), replacing any before;
// the answer removes it, if it is still the installed one. The daemon's bridge host installs it, and an app's host; a
// test installs a fake.
func (self *Sidecar) InstallServiceEgressOverlay(overlay ServiceEgressOverlay) (func(), error) {
	component, err := sidecarComputeComponent[oauthComponent](self, oauthComponentName)
	if err != nil {
		return nil, err
	}
	return component.overlay.install(overlay), nil
}

// The services this Sidecar may connect (see the file header), or an error wrapping ErrComputeComponentUnavailable
// that says why there is no source.
func (self *Sidecar) ServiceDefinitions() (ServiceDefinitionSource, error) {
	component, err := sidecarComputeComponent[oauthComponent](self, oauthComponentName)
	if err != nil {
		return nil, err
	}
	return component.definitions, nil
}

// A dialer that opens no window, so no public host is reached, checked or not: what a test of a route with no egress
// builds on.
type serviceEgressUnlandedDialer struct{}

// See ServiceEgressDialer.
func (self serviceEgressUnlandedDialer) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	return nil, fmt.Errorf("%w: no egress on this route", ErrServiceEgressUnavailable)
}

// The overlay the host installed, read at each use: with none, no name is private and nothing resolves or dials.
// Safe for concurrent use.
type serviceEgressOverlayHolder struct {
	stateLock sync.Mutex
	overlay   ServiceEgressOverlay
}

// Installs overlay, replacing any before; the answer removes it, if it is still the installed one.
func (self *serviceEgressOverlayHolder) install(overlay ServiceEgressOverlay) func() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.overlay = overlay
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.overlay == overlay {
				self.overlay = nil
			}
		})
	}
}

// The installed overlay, nil for none.
func (self *serviceEgressOverlayHolder) installed() ServiceEgressOverlay {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.overlay
}

// Whether this device has a way to its network's private names now: an overlay, installed by a host where it is held.
func (self *ServiceEgress) hasOverlay() bool {
	if holder, ok := self.overlay.(*serviceEgressOverlayHolder); ok {
		return holder.installed() != nil
	}
	return self.overlay != nil
}

// See ServiceEgressOverlay.
func (self *serviceEgressOverlayHolder) PrivateName(host string) bool {
	overlay := self.installed()
	return overlay != nil && overlay.PrivateName(host)
}

// See ServiceEgressOverlay.
func (self *serviceEgressOverlayHolder) Resolve(ctx context.Context, host string) (netip.Addr, bool, error) {
	overlay := self.installed()
	if overlay == nil {
		return netip.Addr{}, false, errServiceEgressNoOverlay
	}
	return overlay.Resolve(ctx, host)
}

// See ServiceEgressOverlay.
func (self *serviceEgressOverlayHolder) Dial(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	overlay := self.installed()
	if overlay == nil {
		return nil, errServiceEgressNoOverlay
	}
	return overlay.Dial(ctx, address)
}
