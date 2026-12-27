//go:build !ios_extension && !sidecar_http

// An import's enclave carries an opaque name, so the broker never learns what the person got. Their own harness list
// and the names they type use the import's (DESIGN-COMPUTE 43.11).
package sidecar

import (
	"context"
	"strings"
)

// Each installed import's name by its enclave, from the person's signed vault. A device that cannot read that has none.
func (self *Sidecar) importEnclaveNames(ctx context.Context) map[string]string {
	settings, err := self.ProgramPacks()
	if err != nil || settings.ImportHost == nil {
		return nil
	}
	imports, err := settings.ImportHost.ListImports(ctx)
	if err != nil {
		return nil
	}
	return programImportEnclaveNames(imports)
}

// See ApprovalImportNames.
func (self *Sidecar) ApprovalImportName(ctx context.Context, enclaveId Id) string {
	return self.importEnclaveNames(ctx)[enclaveId.String()]
}

// An enclave that two entries claim keeps its own name.
func programImportEnclaveNames(imports []*ProgramImportProgress) map[string]string {
	names := map[string]string{}
	for _, item := range imports {
		if item == nil || item.Reference == nil || item.Reference.Removed || item.Reference.Name == "" || item.Reference.Enclave == "" {
			continue
		}
		if _, claimed := names[item.Reference.Enclave]; claimed {
			names[item.Reference.Enclave] = ""
			continue
		}
		names[item.Reference.Enclave] = item.Reference.Name
	}
	return names
}

// Shows each import's enclave by the import's name. Its id in the list stays the enclave's own, which its admission names.
func nameImportHarnesses(list *RemoteHarnessList, targets map[string]RemoteHarnessTarget, names map[string]string) {
	for _, row := range list.Harnesses {
		if target := targets[row.Id]; row.Kind == "enclave" && target.EnclaveId != (Id{}) {
			if name := names[target.EnclaveId.String()]; name != "" {
				row.Name = name
			}
		}
	}
}

// The list's id for an enclave the person typed, by the name typedEnclaveName finds.
func (self *Sidecar) namedRemoteHarness(ctx context.Context, id string) string {
	name, enclave := strings.CutPrefix(id, "enclave:")
	if !enclave {
		return id
	}
	return "enclave:" + self.typedEnclaveName(ctx, name)
}

// The own name of the enclave the person typed: one that has that name itself, else the enclave of the import that does.
// What neither has is answered as typed, for the caller to refuse.
func (self *Sidecar) typedEnclaveName(ctx context.Context, typed string) string {
	if typed == "" {
		return typed
	}
	store, err := self.EnclaveSettingsStore()
	if err != nil || store == nil {
		return typed
	}
	own := map[string]string{}
	if err := store.walk(ctx, func(file *EnclaveSettingsFile) error {
		if file.Role == "agents" {
			own[file.EnclaveId.String()] = file.Name
		}
		return nil
	}); err != nil {
		return typed
	}
	if name := importEnclaveName(typed, own, self.importEnclaveNames(ctx)); name != "" {
		return name
	}
	return typed
}

// The own name of the one enclave a typed name means, from the enclaves' and the imports' names by enclave, or none.
func importEnclaveName(typed string, own, imports map[string]string) string {
	found := ""
	for enclaveId, name := range own {
		if name == typed {
			return name
		}
		if imports[enclaveId] != typed {
			continue
		}
		if found != "" {
			return ""
		}
		found = name
	}
	return found
}
