//go:build js && wasm && sidecar_page && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
)

// The page's build opens and seals the redaction key on its own enrolled Sidecar alone: a device that every other build
// takes as the person's own is refused here, before anything is written or sent. The other key tests give their devices
// the host of the other builds (testRedactionKeyDeviceHost); this one leaves the page's own.
func TestRedactionKeyOnlyOnThePagesOwnSidecar(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	for name, platform := range map[string]DeviceSealPlatform{"a computer": DeviceSealPlatformDesktop, "a page": DeviceSealPlatformPage} {
		device := newTestRedactionKeyDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, platform: platform}, 1)
		if _, err := device.keys.sync(t.Context(), false); err != nil {
			t.Fatalf("%s under the other builds' host: %v", name, err)
		}
		device.keys.sealer = redactionKeySealer(device.store.sealer)
		if _, err := device.keys.sync(t.Context(), true); !errors.Is(err, ErrDeviceSealRefused) || len(device.repos.created) != 0 {
			t.Errorf("%s shares the key: %v, %d repos", name, err, len(device.repos.created))
		}
	}
}
