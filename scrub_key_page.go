//go:build !ios_extension && !sidecar_http

// The person's redaction key in ur.io's page Worker (DESIGN-COMPUTE §37.6, §37.11; QD-2038). A browser that the person let
// in is one of their consented devices, and the key is sealed to it as to each: with it the browser's list takes what the
// person redacted elsewhere, draws every open run again and confirms, and what they redact in the browser reaches their
// other devices.
//
// Every page's build has the key by a host of its own, which looks at each use, and not at the first alone, whether the
// device is the member's own by the network's signed rows: admitted, consented, in good standing, with no capability but a
// browser's own mark (pageMemberStands). A burner, a page that only reads, a share's page and every other JavaScript build
// hold no key and are sealed none, and it ends with the browser's admission. The host opens and seals the redaction key
// and nothing else (redactionKeyPagePurpose). The key stays in the Worker: no reply to the page has a field for it.
//
// Functions here are safe for concurrent use.

package sidecar

import (
	"strconv"
	"strings"
)

// A seal's host that counts ur.io's page among a person's devices for their redaction key.
type redactionKeySealHost struct {
	deviceSealHost
}

// See deviceSealHost: on ur.io's page its own device, and refused there unless it stands as the member's own.
func (self *redactionKeySealHost) self() (*deviceSealSelf, error) {
	me, err := self.deviceSealHost.self()
	if err != nil || !sidecarEnrolledPageLeg {
		return me, err
	}
	host, ok := self.deviceSealHost.(*deviceSealSidecarHost)
	if !ok || !host.sidecar.redactionKeyPageMember(me) {
		return nil, ErrDeviceSealRefused
	}
	me.Platform = DeviceSealPlatformPage
	return me, nil
}

// Whether this Worker may hold its person's redaction key now: see the file header.
func (self *Sidecar) redactionKeyPageMember(me *deviceSealSelf) bool {
	return sidecarEnrolledPageLeg && self.Admitted() && self.ctx.Err() == nil && self.pageMemberStands(me)
}

// Whether secret is an epoch of a redaction key: the only value this host opens or seals for a page.
func redactionKeyPagePurpose(secret *DeviceSealedSecret) bool {
	if secret == nil || secret.Platform != DeviceSealPlatformAny {
		return false
	}
	number, found := strings.CutPrefix(secret.Purpose, redactionKeyPurposePrefix)
	if !found {
		return false
	}
	epoch, err := strconv.ParseInt(number, 10, 64)
	return err == nil && 0 < epoch && secret.Purpose == redactionKeyPurpose(epoch)
}

// Whether a page may ask for record's seals: every value of it is an epoch of the key.
func (self *redactionKeyRecord) pageCanAsk() bool {
	if self == nil || len(self.Epochs) == 0 {
		return false
	}
	for _, epoch := range self.Epochs {
		if epoch == nil || !redactionKeyPagePurpose(&epoch.Value) {
			return false
		}
	}
	return true
}

// base for the redaction key alone, leaving base as it is. Only the page's own build has a page purpose, and every other
// has the key by the seal's own rule.
func redactionKeySealer(base *DeviceSealer) *DeviceSealer {
	host := base.host
	switch scoped := host.(type) {
	case *redactionKeySealHost:
		return base
	case *servicePageSealHost:
		// the connected services' own registration says nothing of the key
		host = scoped.deviceSealSidecarHost
	}
	sealer := &DeviceSealer{host: &redactionKeySealHost{deviceSealHost: host}, settings: base.settings, clock: base.clock}
	if sidecarEnrolledPageLeg {
		sealer.pagePurpose = redactionKeyPagePurpose
	}
	return sealer
}
