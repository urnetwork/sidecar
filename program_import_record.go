//go:build !ios_extension && !sidecar_http

// A kind 58 import carries a sealed reference. Nothing from its repository
// becomes an instruction, a local tool or a trusted program definition.
package sidecar

import (
	"context"
	"encoding/json"
	"reflect"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Clone the exact approved settings, including the nested host and folder
// lists. A modified preview must never alias a held version.
func (self *ProgramImportReference) clone() *ProgramImportReference {
	if self == nil {
		return nil
	}
	result := *self
	if self.Fields != nil {
		result.Fields = proto.Clone(self.Fields).(*protocol.ImportFields)
	}
	return &result
}

// Validate the installed coordinates. Remove retains a sealed reference and
// the old history but may no longer name a live enclave or snapshot.
func (self *ProgramImportReference) installed() bool {
	if self == nil || self.Task != "build" || CheckCanonicalActionDetail5(nil, self.detail()) != nil {
		return false
	}
	if self.Removed {
		return self.Enclave == "" && self.Snapshot == ""
	}
	device, err := ParseId(self.Enclave)
	if err != nil || device == (Id{}) || device.String() != self.Enclave {
		return false
	}
	snapshot, ok := agentxSha256(self.Snapshot)
	return ok && snapshot != (ProgramSha256{}) && ProgramSha256(snapshot).String() == self.Snapshot
}

// The body and the standing manifest cover the same bytes. Rebuilding the
// typed detail catches integer rounding, dropped unknown fields and changes
// to ordered repeated fields.
func (self *Program) importBytes() ([]byte, error) {
	if self == nil {
		return nil, ErrProgramInvalid
	}
	if self.Kind != ProgramKindImport {
		if self.Import != nil {
			return nil, ErrProgramInvalid
		}
		return nil, nil
	}
	ref := self.Import
	if !ref.installed() || self.Name != ref.Name || self.Source != ref.Fields.Source || self.Trusted || self.Template != nil ||
		self.Parent != nil || self.DeclaredWork != nil || len(self.Agents) != 1 || len(self.Inputs) != 0 || len(self.Edges) != 0 {
		return nil, ErrProgramInvalid
	}
	agent := self.Agents[0]
	spec := agent.Spec
	// Match the approved import runner exactly. The other program
	// features cannot smuggle in a tool, reviewer or different model.
	if len(spec.Tools) == 0 {
		spec.Tools = nil
	}
	expected := HarnessAgentSpec{Name: ref.Fields.Harness, Model: ref.Fields.Model, Profile: HarnessProfileEnclave}
	if self.Entry != ref.Fields.Harness || agent.planModelPicked || agent.Role != "" || !reflect.DeepEqual(spec, expected) {
		return nil, ErrProgramInvalid
	}
	data, err := json.Marshal(ref)
	if err != nil {
		return nil, ErrProgramInvalid
	}
	canonical, err := CanonicalJson(data)
	if err != nil {
		return nil, ErrProgramInvalid
	}
	var check ProgramImportReference
	if json.Unmarshal(canonical, &check) != nil || check.Name != ref.Name || check.Task != ref.Task || check.Enclave != ref.Enclave ||
		check.Snapshot != ref.Snapshot || check.Removed != ref.Removed || !proto.Equal(check.Fields, ref.Fields) {
		return nil, ErrProgramInvalid
	}
	return canonical, nil
}

// This is a separate path from kind 2's import of an ordinary agent graph.
// Set up a program only after the new enclave has produced a bound snapshot.
func (self *ProgramImportProgress) definition(id Id, settings *ProgramSettings) (*Program, error) {
	if self == nil || self.Phase != "ready" || self.Seal == (ProgramSha256{}) || !self.Reference.installed() || self.Reference.Removed {
		return nil, ErrProgramImportChanged
	}
	ref := self.Reference.clone()
	program := &Program{
		Id: id, Kind: ProgramKindImport, Name: ref.Name, Source: ref.Fields.Source, Import: ref, Entry: ref.Fields.Harness,
		Agents: []ProgramAgent{{Spec: HarnessAgentSpec{Name: ref.Fields.Harness, Model: ref.Fields.Model, Profile: HarnessProfileEnclave}}},
	}
	if err := program.Validate(settings); err != nil {
		return nil, err
	}
	return program, nil
}

// The personal host calls this for a newly confirmed Get only. Refuse an
// update here, since it must replace the specific version the person read.
func (self *ProgramStore) saveNewImport(ctx context.Context, state *ProgramImportProgress) error {
	if state == nil || state.programId == (Id{}) {
		return ErrProgramImportChanged
	}
	program, err := state.definition(state.programId, &self.settings)
	if err != nil {
		return err
	}
	if program.Import.Fields.UpdateOf != "" {
		return ErrProgramImportChanged
	}
	// Check the complete member vault, the write journal and absence of
	// a predecessor. Its receipt is local until the stream is pushed.
	_, err = self.putProgramVersion(ctx, &ProgramPutArgs{Program: program, Source: RecordSourceApprover, Confirmed: true, NoPending: true})
	return err
}

// Bind a copy of the host's settings to the same enrolled member's vault.
// Detection and Get never select a different device on lookup failure.
func (self *Sidecar) ProgramPacks() (*ProgramSettings, error) {
	if self == nil || self.settings == nil || self.settings.Program == nil || self.settings.Program.ImportHost == nil {
		return nil, ErrProgramImportUnavailable
	}
	store, err := self.ProgramStore()
	if err != nil {
		return nil, err
	}
	settings := *self.settings.Program
	settings.importStore = store
	return &settings, nil
}
