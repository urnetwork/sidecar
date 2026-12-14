//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"slices"
)

// InstallComputePolicyForTest changes only the policy roots, store and gate
// on this test-owned device. The router, its checks and registered paths, and
// the compute protocol client are the ordinary Sidecar components.
func InstallComputePolicyForTest(device *Sidecar, store *ComputePolicyStore, gate *ComputePolicyGate) error {
	if device == nil || store == nil || gate == nil || gate.store != store {
		return errors.New("a test device, policy store and its gate are required")
	}
	current, ok := device.compute.Load().(*sidecarComputeComponents)
	if !ok {
		return ErrComputeComponentUnavailable
	}
	if _, err := current.component(computeAttestComponentName); err != nil {
		return err
	}
	entries := slices.Clone(current.entries)
	for index, entry := range entries {
		if entry.registration.name == computeAttestComponentName {
			entries[index] = &sidecarComputeEntry{
				registration: entry.registration,
				component:    &ComputeAttest{store: store, gate: gate},
			}
			if !device.compute.CompareAndSwap(current, &sidecarComputeComponents{entries: entries}) {
				return ErrComputeComponentUnavailable
			}
			return nil
		}
	}
	return ErrComputeComponentUnavailable
}
