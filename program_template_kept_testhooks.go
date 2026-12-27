//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// What the test worlds outside this package read of a runner's sealed reports (DESIGN-COMPUTE §41.19). The whole report
// on a hosted repository's rule stays on the runner that measured it, where no shipped surface shows it. Only the
// sidecar_testhooks build has this.

package sidecar

import (
	"crypto/sha256"
	"io"
)

// The report that ref names, as device keeps it, read as a member's device reads one it can reach: held to the record's
// digest, with each verdict computed again from the runs. ErrSidecarStoreAbsent where device keeps no such report.
func ProgramTemplateKeptReportForTest(device *Sidecar, program Id, ref *ProgramTemplateEvalRef) (*ProgramTemplateReportView, error) {
	store, err := device.LocalStore().Directory("template-branches", "template-branches")
	if err != nil {
		return nil, err
	}
	entries, err := store.List("")
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		raw, err := programTemplateKeptText(store, entry.Name)
		if err != nil {
			return nil, err
		}
		if ProgramSha256(sha256.Sum256(raw)) != ref.Sha256 {
			continue
		}
		scope := ProgramTemplateReadScope{ProgramId: program, EntryId: NewId()}
		evidence, err := ref.evidence(raw, scope, DefaultProgramSettings())
		if err != nil {
			return nil, err
		}
		snapshot, err := evidence.snapshot(scope)
		if err != nil {
			return nil, err
		}
		return snapshot.view(&ProgramVersion{EntryId: scope.EntryId, Program: &Program{Id: program, Kind: ProgramKindTemplate, Template: &ProgramTemplate{Id: "evals"}}})
	}
	return nil, ErrSidecarStoreAbsent
}

// The kept file, whole.
func programTemplateKeptText(store SidecarStore, name string) ([]byte, error) {
	reader, err := store.Open(name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}
