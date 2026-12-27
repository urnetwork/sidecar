//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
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
		sources.RemovedEnclaves = func(ctx context.Context, enclaveIds []Id) (map[Id]string, error) {
			store, err := sidecar.EnclaveSettingsStore()
			if err != nil {
				return nil, err
			}
			return store.computeRemovedEnclaveNames(ctx, enclaveIds)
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

// The last name of each of enclaveIds a removal took from the member's settings (§11.11), since its past charges still
// name it: the newest version under the removal that a member's device wrote, by the rule a read of a kept one follows.
// One whose versions the vault holds none of, as another member's, has no name here. A read that fails leaves out its
// own enclave alone, and the error says so beside the others' names.
func (self *EnclaveSettingsStore) computeRemovedEnclaveNames(ctx context.Context, enclaveIds []Id) (map[Id]string, error) {
	names := map[Id]string{}
	place, err := self.place()
	if err != nil {
		return names, err
	}
	if !place.authority.ConfigWriter(place.sidecarId, place.memberId) {
		return names, ErrEnclaveSettingsWriter
	}
	failures := []error{}
	for _, enclaveId := range enclaveIds[:min(len(enclaveIds), max(self.settings.SettingsRemovedNameMaxCount, 0))] {
		name, err := self.lastName(ctx, place, enclaveId)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", enclaveId, err))
			continue
		}
		if name != "" {
			names[enclaveId] = name
		}
	}
	return names, errors.Join(failures...)
}

// The name in the newest version of the enclave's file that holds one, empty where the vault holds none.
func (self *EnclaveSettingsStore) lastName(ctx context.Context, place *enclaveSettingsPlace, enclaveId Id) (string, error) {
	history, err := place.vault.History(ctx, &EvsReadArgs{Path: EnclaveSettingsPath(enclaveId)})
	if errors.Is(err, ErrEvsPathAbsent) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	for _, version := range history.Versions[:min(len(history.Versions), self.settings.SettingsReadVersionMaxCount)] {
		if version.Removed || version.Ignored || !place.authority.ConfigWriter(version.SignerSidecarId, place.memberId) {
			continue
		}
		file, err := self.readVersion(ctx, place, enclaveId, version.Version)
		if err != nil {
			return "", err
		}
		return file.Name, nil
	}
	return "", nil
}
