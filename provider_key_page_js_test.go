//go:build js && wasm && sidecar_page && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
)

// The page's build keeps and opens a provider's key on its own enrolled Sidecar alone: a device that every other build
// takes as the person's own is refused here, before anything is written or sent. The other key tests give their devices
// the host of the other builds (testProviderKeyDeviceHost); this one leaves the page's own.
func TestProviderKeyOnlyOnThePagesOwnSidecar(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	for name, page := range map[string]bool{"a computer": false, "a page": true} {
		args := &testDeviceSealDeviceArgs{member: &member, consented: true}
		if page {
			args.platform = DeviceSealPlatformPage
		}
		device := newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{device: args, page: page})
		if _, err := device.keys.List(t.Context()); err != nil {
			t.Fatalf("%s under the other builds' host: %v", name, err)
		}
		device.keys.sealer = providerKeySealer(device.sealer)
		before := len(world.everything())
		if _, err := device.keys.Save(t.Context(), testProviderKeySave(testProviderKeyCanary)); !errors.Is(err, ErrDeviceSealRefused) {
			t.Errorf("%s saves a key: %v", name, err)
		}
		if _, err := device.keys.List(t.Context()); !errors.Is(err, ErrDeviceSealRefused) {
			t.Errorf("%s lists its keys: %v", name, err)
		}
		if after := len(world.everything()); after != before {
			t.Errorf("%s: a refused save left %d files", name, after-before)
		}
	}
}
