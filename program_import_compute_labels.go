//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"context"
)

// The label sources' registration of the person's imports.
const programImportLabelsComponentName = "import-labels"

// Registers the person's imports as a source of compute labels.
func init() {
	registerComputeLabelSources(programImportLabelsComponentName, func(sidecar *Sidecar, sources *ComputeLabelSources) error {
		sources.Imports = func(ctx context.Context) (map[Id]string, error) {
			store, err := sidecar.ProgramStore()
			if err != nil {
				return nil, err
			}
			return store.importEnclaveNames(ctx)
		}
		return nil
	})
}

// The import's name for each enclave it has run in (DESIGN-COMPUTE §43.7), those an update replaced or a removal deleted
// too, since their past charges still name them. The enclave's own settings hold a name made of its id (programImportSpec).
func (self *ProgramStore) importEnclaveNames(ctx context.Context) (map[Id]string, error) {
	scope, history, err := self.syncedProgramHistory(ctx, nil)
	if err != nil {
		return nil, err
	}
	names := map[Id]string{}
	for _, entry := range programVersionLineage(history) {
		reference := entry.version.Program.Import
		if reference == nil || reference.Enclave == "" {
			continue
		}
		enclaveId, err := ParseId(reference.Enclave)
		if err != nil {
			continue
		}
		names[enclaveId] = reference.Name
	}
	if err := self.checkReadVault(ctx, scope.vaultId); err != nil {
		return nil, err
	}
	return names, nil
}
