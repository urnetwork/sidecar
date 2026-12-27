//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// One confirmed sponsor entry over an admitted management session (§29.12,
// QD-2044). Neither an agent specification nor an origin can be supplied
// in the request. Only a verified enclave link may use this operation.
package sidecar

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
)

// The version id and manifest bind the person's reviewed definition.
// The key is fresh per confirmation, including identical repeat runs.
type programEnclaveEntry struct {
	program  Id
	version  Id
	manifest ProgramSha256
	effect   ProgramSha256
	inputs   map[string]string
}

// Mark the transport's five fields explicitly. The existing optional
// program member uses the undashed 32-digit spelling (§7.10).
func (self *programEnclaveEntry) command(id string) (*HarnessRpcCommand, error) {
	cmd := NewHarnessRpcCommand(id, HarnessRpcLaunchAgent)
	if self.program == (Id{}) || self.version == (Id{}) || self.manifest == (ProgramSha256{}) || self.effect == (ProgramSha256{}) {
		return nil, ErrHarnessRpcRefused
	}
	inputs := self.inputs
	if inputs == nil {
		inputs = map[string]string{}
	}
	for _, field := range []struct {
		name  string
		value any
	}{
		{name: "program", value: hex.EncodeToString(self.program[:])},
		{name: "version", value: self.version},
		{name: "manifest_sha256", value: self.manifest},
		{name: "effect_key", value: self.effect},
		{name: "inputs", value: inputs},
	} {
		if err := cmd.SetField(field.name, field.value); err != nil {
			return nil, ErrHarnessRpcRefused
		}
	}
	return cmd, nil
}

// Accept no caller-selected spec, parent, schedule, executor or trust.
func parseProgramEnclaveEntry(cmd *HarnessRpcCommand) (*programEnclaveEntry, error) {
	if cmd == nil || cmd.Type != HarnessRpcLaunchAgent || cmd.Id == "" || len(cmd.fields) != 5 ||
		harnessOriginCheck(cmd.Origin) != nil || cmd.Origin.Kind != HarnessOriginPerson {
		return nil, ErrHarnessRpcRefused
	}
	text := cmd.fields.str("program")
	id, err := ParseId(text)
	entry := &programEnclaveEntry{program: id}
	if err != nil || id == (Id{}) || hex.EncodeToString(id[:]) != text ||
		!cmd.Decode("version", &entry.version) || entry.version == (Id{}) ||
		!cmd.Decode("manifest_sha256", &entry.manifest) || entry.manifest == (ProgramSha256{}) ||
		!cmd.Decode("effect_key", &entry.effect) || entry.effect == (ProgramSha256{}) ||
		!cmd.Decode("inputs", &entry.inputs) || entry.inputs == nil {
		return nil, ErrHarnessRpcRefused
	}
	return entry, nil
}

// Read the sponsor's newest definition again at every authority boundary.
func (self *programEnclaveEntry) matches(version *ProgramVersion) bool {
	if version == nil || version.Program == nil || version.Program.Id != self.program || version.EntryId != self.version {
		return false
	}
	digest, err := ProgramManifestSha256(version.Program)
	return err == nil && ProgramSha256(digest) == self.manifest
}

// Bind the invocation to a live, attested management link. A lost
// response always ends this attempt, with no local or remote retry.
func (self *Sidecar) runProgramInEnclave(ctx context.Context, version *ProgramVersion, args *ProgramRunArgs) (*ProgramRunResult, error) {
	if !args.enclaveAuthorized(ctx) || args.enclaveHost != nil && args.enclaveHost != self {
		return nil, ErrProgramConfirmationRequired
	}
	if err := self.enclaveWorkAllowed(ctx, args.Enclave); err != nil {
		return nil, err
	}
	if err := self.programPlaceIsFree(ctx, args.Enclave); err != nil {
		return nil, err
	}
	digest, err := ProgramManifestSha256(version.Program)
	if err != nil {
		return nil, err
	}
	entry := &programEnclaveEntry{program: args.Program, version: version.EntryId, manifest: ProgramSha256(digest), inputs: args.Inputs}
	rand.Read(entry.effect[:])
	lease, err := self.OpenHarnessManagement(ctx, "enclave:"+args.Enclave)
	if err != nil {
		return nil, err
	}
	defer lease.Close()
	var response *HarnessRpcResponse
	err = lease.ask(ctx, lease.startTimeout(), func(ctx context.Context, session *HarnessRemoteSession) error {
		if !session.enclaveEntry || session.runList || session.runLaunch || !harnessSponsorPerson(session.codec.link) {
			return ErrHarnessRpcRefused
		}
		current, err := self.ProgramStore()
		if err != nil {
			return err
		}
		latest, err := current.Get(ctx, args.Program)
		if err != nil || !entry.matches(latest) {
			return ErrProgramVersionConflict
		}
		cmd, err := entry.command(session.codec.newId())
		if err != nil {
			return err
		}
		if !args.enclaveAuthorized(ctx) {
			return ErrProgramConfirmationRequired
		}
		response, err = session.call(ctx, cmd, HarnessRpcLaunchAgent)
		return err
	})
	if err != nil {
		return nil, err
	}
	result := &ProgramRunResult{}
	if !args.enclaveAuthorized(ctx) || response == nil || !response.Success || json.Unmarshal(response.Data, result) != nil || result.Program != entry.program ||
		result.Agent == (Id{}) || result.Run == (Id{}) || result.Name == "" || result.Model == "" ||
		(!version.Program.Trusted && !result.Tainted) {
		return nil, ErrHarnessRpcRefused
	}
	return result, nil
}
