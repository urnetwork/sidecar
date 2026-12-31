//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"slices"
)

// Replaces the policy roots, store and gate on the test device, which holds what store holds and fetches nothing. A device
// that is to fetch its policy by itself takes InstallComputePolicySourcesForTest.
// The router, its checks and registered paths, and the compute protocol client stay in place.
func InstallComputePolicyForTest(device *Sidecar, store *ComputePolicyStore, gate *ComputePolicyGate) error {
	if device == nil || store == nil || gate == nil || gate.store != store {
		return errors.New("a test device, policy store and its gate are required")
	}
	return installComputeAttestForTest(device, func() (*ComputeAttest, error) { return &ComputeAttest{store: store, gate: gate}, nil })
}

// Replaces the test device's policy roots, store, gate and fetcher by the product's own over verifier and sources, as the
// device builds them from its serving paths: its attest directory, its clock, its events and its schedule, under
// its own AttestSettings. The device holds document and signature as its release's copy, nil and nil for a release that
// carries none, and fetches the rest by itself once something on it wants the policy.
func InstallComputePolicySourcesForTest(device *Sidecar, verifier *ComputePolicyVerifier, document []byte, signature []byte, sources ...ComputePolicySource) error {
	if device == nil || verifier == nil || device.settings.Attest == nil || len(sources) == 0 {
		return errors.New("a test device with attest settings, a verifier and a source are required")
	}
	return installComputeAttestForTest(device, func() (*ComputeAttest, error) {
		storeArgs := &ComputePolicyStoreArgs{Verifier: verifier}
		storeArgs.SetReleaseCopyForTest(document, signature)
		return newComputeAttestOver(device, device.settings.Attest, storeArgs, sources)
	})
}

// Puts what construct builds in the place of the test device's attest component.
func installComputeAttestForTest(device *Sidecar, construct func() (*ComputeAttest, error)) error {
	current, ok := device.compute.Load().(*sidecarComputeComponents)
	if !ok {
		return ErrComputeComponentUnavailable
	}
	if _, err := current.component(computeAttestComponentName); err != nil {
		return err
	}
	attest, err := construct()
	if err != nil {
		return err
	}
	entries := slices.Clone(current.entries)
	for index, entry := range entries {
		if entry.registration.name == computeAttestComponentName {
			entries[index] = &sidecarComputeEntry{registration: entry.registration, component: attest}
			if !device.compute.CompareAndSwap(current, &sidecarComputeComponents{entries: entries}) {
				return ErrComputeComponentUnavailable
			}
			return nil
		}
	}
	return ErrComputeComponentUnavailable
}
