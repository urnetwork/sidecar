//go:build !ios_extension && !sidecar_http && !js

// The lifecycle tests exercise kind 19 and kind 22 separately. The vault
// tests generate sealed versions directly, including deliberately stale ones.
package sidecar

import (
	"context"
	"strings"
	"testing"
)

// AdvanceImportFixture attempts a replacement against a particular prior
// version, without creating an additional program or editing a previous one.
func AdvanceImportFixture(t *testing.T, store *ProgramStore, before *ProgramVersion, remove bool) error {
	t.Helper()
	ref := before.Program.Import.clone()
	if remove {
		ref.Removed = true
		ref.Enclave = ""
		ref.Snapshot = ""
	} else {
		ref.Fields.UpdateOf = ref.Fields.Commit
		ref.Fields.Commit = strings.Repeat("c", 40)
		ref.Enclave = NewId().String()
		ref.Snapshot = strings.Repeat("d", 64)
	}
	return store.replaceImport(t.Context(), before, &ProgramImportProgress{Phase: "ready", Reference: ref, Seal: ProgramSha256{1}})
}

// ImportLabelsFixture is a labeler over the store's imports beside the names the enclaves' own settings hold.
func ImportLabelsFixture(ctx context.Context, store *ProgramStore, settings map[Id]string) *ComputeLabeler {
	return NewComputeLabeler(ctx, &ComputeLabelSources{
		Enclaves: func(context.Context) (map[Id]string, error) { return settings, nil }, Imports: store.importEnclaveNames,
	}, nil, nil, nil)
}

// No alias, changed source, reused incarnation or removal with edits may
// take the place of a displayed snapshot.
func TestProgramImportTransition(t *testing.T) {
	program, _ := testProgramImportDefinition(t)
	before := program.Import
	next := before.clone()
	next.Fields.UpdateOf = before.Fields.Commit
	next.Fields.Commit = strings.Repeat("c", 40)
	next.Enclave = NewId().String()
	if !validImportTransition(before, next) {
		t.Fatal("blocked fresh pin")
	}
	for name, edit := range map[string]func(*ProgramImportReference){
		"incarnation": func(ref *ProgramImportReference) { ref.Enclave = before.Enclave },
		"previous":    func(ref *ProgramImportReference) { ref.Fields.UpdateOf = strings.Repeat("a", 40) },
		"same commit, another budget": func(ref *ProgramImportReference) {
			ref.Fields.Commit = before.Fields.Commit
			ref.Fields.BudgetMonth++
		},
		"source": func(ref *ProgramImportReference) {
			ref.Fields.Source = testProgramImportOtherSource(t, ref.Fields.Source, "another/repo")
		},
		"name":    func(ref *ProgramImportReference) { ref.Name = "other" },
		"removed": func(ref *ProgramImportReference) { ref.Removed = true; ref.Enclave = ""; ref.Snapshot = "" },
	} {
		ref := next.clone()
		edit(ref)
		if validImportTransition(before, ref) {
			t.Errorf("accepted %s", name)
		}
	}
	// Set up again: the same commit with every choice the same, in another enclave
	again := before.clone()
	again.Fields.UpdateOf, again.Enclave = before.Fields.Commit, NewId().String()
	if !validImportTransition(before, again) {
		t.Error("refused the same commit set up again")
	}
	twice := again.clone()
	twice.Enclave = NewId().String()
	if !validImportTransition(again, twice) {
		t.Error("refused a second set up again")
	}
	again.Enclave = before.Enclave
	if validImportTransition(before, again) {
		t.Error("set up again in the enclave it replaces")
	}
}

// A device installs the imports' names among its label sources.
func TestProgramImportLabelsAreInstalled(t *testing.T) {
	if sources := newComputeLabelSources(&Sidecar{}, computeLabelSourcesRegistrations); sources.Imports == nil {
		t.Fatal("no owner installs the imports' names")
	}
}
