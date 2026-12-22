//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/x509"
	"errors"
	"slices"
)

// Puts a stand-in web outside the test device: its fetches leave through open and trust roots, for what the public
// resolvers, exits and certificate authorities are to a person's own. The tool, the policy, the rates, robots.txt, the
// extractor, the run cache and the taint stay the device's.
func InstallWebFetchOutsideForTest(device *Sidecar, roots *x509.CertPool, open FetchSessionOpener) error {
	if device == nil || roots == nil || open == nil {
		return errors.New("a test device, its roots and its way out are required")
	}
	current, ok := device.compute.Load().(*sidecarComputeComponents)
	if !ok {
		return ErrComputeComponentUnavailable
	}
	fetcher, err := sidecarComputeComponent[fetchClientComponent](device, fetchClientComponentName)
	if err != nil {
		return err
	}
	route, err := sidecarComputeComponent[fetchEnclaveComponent](device, fetchEnclaveComponentName)
	if err != nil {
		return err
	}
	client, err := NewFetchClient(&FetchClientArgs{
		Settings: fetcher.client.settings, Version: Version, RootCAs: roots, Clock: device.clock, Log: device.log,
	})
	if err != nil {
		return err
	}
	outside := *fetcher
	outside.client = client
	replacements := map[string]any{
		fetchClientComponentName: &outside,
		fetchEnclaveComponentName: &fetchEnclaveComponent{
			sidecarEgress: route.sidecarEgress, newDirect: route.newDirect, enclaveRow: route.enclaveRow, outside: open,
		},
	}
	entries := slices.Clone(current.entries)
	for index, entry := range entries {
		if component, ok := replacements[entry.registration.name]; ok {
			entries[index] = &sidecarComputeEntry{registration: entry.registration, component: component}
		}
	}
	if !device.compute.CompareAndSwap(current, &sidecarComputeComponents{entries: entries}) {
		return ErrComputeComponentUnavailable
	}
	return nil
}
