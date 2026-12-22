//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
)

// The label sources' registration of the member's enclaves.
const enclaveLabelsComponentName = "enclave-labels"

// Registers the member's enclave settings as a source of compute labels.
func init() {
	registerComputeLabelSources(enclaveLabelsComponentName, func(sidecar *Sidecar, sources *ComputeLabelSources) error {
		sources.Enclaves = func(ctx context.Context) (map[Id]string, error) {
			store, err := sidecar.EnclaveSettingsStore()
			if err != nil {
				return nil, err
			}
			return store.computeEnclaveNames(ctx)
		}
		return nil
	})
}

// The name of each enclave in the member's signed settings, a stopped one's too, since its past charges still name it.
// Another member's enclave is in no settings this device reads, so it stays unknown.
func (self *EnclaveSettingsStore) computeEnclaveNames(ctx context.Context) (map[Id]string, error) {
	names := map[Id]string{}
	if err := self.walk(ctx, func(file *EnclaveSettingsFile) error {
		names[file.EnclaveId] = file.Name
		return nil
	}); err != nil {
		return nil, err
	}
	return names, nil
}
