//go:build !ios_extension && !sidecar_http

// Which devices may hold a person's own provider key (DESIGN-THIRD-PASS §56.4): their own consented devices, as every
// credential of theirs, less every enclave. An enclave's copy is a switch of its own, off at first, which this build
// doesn't have. ur.io's page Worker is one of them only by a host of its own (provider_key_page.go). The one scope serves
// the store, the keeper that answers other devices' asks (DeviceSealRecordKind.Scope)
// and the question of who wrote a file, so no path has a wider rule than another.

package sidecar

// A seal's host that counts no enclave among a member's devices.
type providerKeySealHost struct {
	deviceSealHost
}

// See deviceSealHost: on ur.io's page Worker its own device, and refused there unless it stands as one that may hold keys.
func (self *providerKeySealHost) self() (*deviceSealSelf, error) {
	me, err := self.deviceSealHost.self()
	if err != nil || !sidecarEnrolledPageLeg {
		return me, err
	}
	host, ok := self.deviceSealHost.(*deviceSealSidecarHost)
	if !ok || !host.sidecar.providerKeyPageMember(me) {
		return nil, ErrDeviceSealRefused
	}
	me.Platform = DeviceSealPlatformPage
	return me, nil
}

// See deviceSealHost: an enclave is refused whatever else its admission says.
func (self *providerKeySealHost) consented(device Id, memberId Id) (bool, error) {
	enclave, err := self.deviceSealHost.enclave(device)
	if err != nil || enclave {
		return false, err
	}
	return self.deviceSealHost.consented(device, memberId)
}

// base for provider keys alone, leaving base as it is.
func providerKeySealer(base *DeviceSealer) *DeviceSealer {
	if _, scoped := base.host.(*providerKeySealHost); scoped {
		return base
	}
	sealer := &DeviceSealer{host: &providerKeySealHost{deviceSealHost: base.host}, settings: base.settings, clock: base.clock}
	if sidecarEnrolledPageLeg {
		sealer.pagePurpose = providerKeyPagePurpose
	}
	return sealer
}
