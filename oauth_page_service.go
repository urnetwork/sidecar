//go:build !ios_extension && !sidecar_http

// A service connection on the enrolled Worker (QD-2038). Only a verified
// active device can use an existing per-client credential. A disconnect
// can revoke every platform's copy under the same sealed reader key.
package sidecar

import (
	"strings"
)

// One registration for the lifetime of the member Worker's compute host.
type servicePageRegistration struct {
	sidecar *Sidecar
}

// Install the page's connection service without supplying credentials,
// an alternate route, a browser callback or an identity.
func (self *Sidecar) InstallPageServices() (func(), error) {
	if self == nil || !sidecarEnrolledPageLeg {
		return nil, ErrDeviceSealRefused
	}
	component, err := sidecarComputeComponent[oauthComponent](self, oauthComponentName)
	if err != nil {
		return nil, err
	}
	registration := &servicePageRegistration{sidecar: self}
	if !component.page.CompareAndSwap(nil, registration) {
		return nil, ErrDeviceSealRefused
	}
	if keeper, err := self.DeviceSealKeeper(); err == nil {
		keeper.Poke()
	}
	return func() {
		component.page.CompareAndSwap(registration, nil)
	}, nil
}

// This sealer applies exclusively to connections, never to another
// service's record or the plan store.
type servicePageSealHost struct {
	*deviceSealSidecarHost
}

// A current admission, standing and explicit consent are required on
// every use, including a read of a token held in memory.
func (self *servicePageSealHost) self() (*deviceSealSelf, error) {
	local := self.sidecar
	if !sidecarEnrolledPageLeg || local == nil || !local.Admitted() || local.ctx.Err() != nil {
		return nil, ErrDeviceSealRefused
	}
	component, err := sidecarComputeComponent[oauthComponent](local, oauthComponentName)
	if err != nil {
		return nil, err
	}
	registered := component.page.Load()
	if registered == nil || registered.sidecar != local {
		return nil, ErrDeviceSealRefused
	}
	me, err := self.deviceSealSidecarHost.self()
	if err != nil || me.ReadOnly || me.MemberId == nil {
		return nil, ErrDeviceSealRefused
	}
	state, err := local.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	identity := local.currentIdentity()
	own := PageDeviceAdmission(state, identity, false)
	if own == nil || own.MemberId != *me.MemberId || own.Row.GetCapabilities() != 0 || identity.SidecarId != me.SidecarId {
		return nil, ErrDeviceSealRefused
	}
	now := max(state.TimeMs(), clockOrReal(local.clock).Now().UnixMilli())
	if _, standing := state.standingSidecar(me.SidecarId, now); !standing || component.page.Load() != registered {
		return nil, ErrDeviceSealRefused
	}
	me.Platform = DeviceSealPlatformPage
	return me, nil
}

// Each named client has its own credential. The store checks the client
// against the current definition and the record before opening it.
func servicePagePurpose(secret *DeviceSealedSecret) bool {
	if secret == nil || secret.Platform != DeviceSealPlatformAny {
		return false
	}
	for _, prefix := range []string{connectionRefreshTokenPurposePrefix, connectionClientSecretPurposePrefix} {
		if id, ok := strings.CutPrefix(secret.Purpose, prefix); ok && id != "" && serviceClientPattern.MatchString(id) {
			return true
		}
	}
	return false
}

// Keep all other hosts, including every generic JavaScript build, unchanged.
func servicePageSealer(base *DeviceSealer) *DeviceSealer {
	if !sidecarEnrolledPageLeg || base == nil {
		return base
	}
	host, ok := base.host.(*deviceSealSidecarHost)
	if !ok {
		return base
	}
	return &DeviceSealer{
		host: &servicePageSealHost{deviceSealSidecarHost: host}, settings: base.settings,
		clock: base.clock, pagePurpose: servicePagePurpose,
	}
}

// The shared constructor is also used by the separate personal plan
// store. Only the ordinary connection component takes this view.
func newSidecarServiceStore(local *Sidecar) (*ConnectionStore, error) {
	store, err := newSidecarConnectionStore(local)
	if err != nil {
		return nil, err
	}
	store.sealer = servicePageSealer(store.sealer)
	return store, nil
}

// One standing token of the same per-client definition. A narrowed
// definition, changed client or platform-specific entry refuses use.
func (self *Connection) pageServiceClient(definition *ServiceDefinition) bool {
	if self == nil || self.Kind != ConnectionKindService || self.Plan != nil || definition == nil ||
		definition.Binding != ServiceBindingPerClient || len(self.Tokens) != 1 || self.checkSealed() != nil {
		return false
	}
	entry := self.Tokens[0]
	if entry.Platform != DeviceSealPlatformAny || !servicePagePurpose(entry.RefreshToken) ||
		self.ClientSecret != nil && self.ClientSecret.Purpose != ConnectionClientSecretPurpose(entry.ClientId) {
		return false
	}
	for _, client := range definition.Clients {
		if client != nil && client.ClientId == entry.ClientId {
			return true
		}
	}
	return false
}
