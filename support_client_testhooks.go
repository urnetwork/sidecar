//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"errors"
	"slices"
)

// Puts client in the place of the test device's own support client, whose release switch, host and transport no
// setting opens. The app's Support, its wake and its notifications then run on client as they run on the release's.
// The device closes client with its other components.
func InstallSupportClientForTest(device *Sidecar, client *SupportClient) error {
	if device == nil || client == nil {
		return errors.New("a test device and its support client are required")
	}
	current, ok := device.compute.Load().(*sidecarComputeComponents)
	if !ok {
		return ErrComputeComponentUnavailable
	}
	replaced, err := device.Support()
	if err != nil {
		return err
	}
	entries := slices.Clone(current.entries)
	index := slices.IndexFunc(entries, func(entry *sidecarComputeEntry) bool { return entry.registration.name == supportComponentName })
	if index < 0 {
		return ErrComputeComponentUnavailable
	}
	entries[index] = &sidecarComputeEntry{registration: entries[index].registration, component: client}
	if !device.compute.CompareAndSwap(current, &sidecarComputeComponents{entries: entries}) {
		return ErrComputeComponentUnavailable
	}
	// as the device closes its own: the notices of what support did are written off the client's updates, and stop with it
	replaced.Close()
	if replaced.stopNotices != nil {
		replaced.stopNotices()
	}
	return nil
}
