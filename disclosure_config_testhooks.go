//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// A cloud test device uses a private member config while keeping the ordinary
// signed policy, disclosure registry, acknowledgment and coverage checks.

package sidecar

import (
	"errors"
	"slices"
)

// Bind the fixture before any disclosure is read. Only this device gets the
// new component. Existing readers keep their original immutable entries.
func InstallDisclosureConfigForTest(device *Sidecar, config *MemberHarnessConfig) error {
	if device == nil || config == nil {
		return errors.New("a test device and member config are required")
	}
	current, ok := device.compute.Load().(*sidecarComputeComponents)
	if !ok {
		return ErrComputeComponentUnavailable
	}
	if _, err := current.component(computeDisclosureComponentName); err != nil {
		return err
	}
	disclosures, err := newComputeDisclosureComponent(device)
	if err != nil {
		return err
	}
	disclosures.acks.store = func() (*MemberHarnessConfig, error) {
		return config, nil
	}
	entries := slices.Clone(current.entries)
	for index, entry := range entries {
		if entry.registration.name == computeDisclosureComponentName {
			entries[index] = &sidecarComputeEntry{registration: entry.registration, component: disclosures}
			if !device.compute.CompareAndSwap(current, &sidecarComputeComponents{entries: entries}) {
				return ErrComputeComponentUnavailable
			}
			return nil
		}
	}
	return ErrComputeComponentUnavailable
}
