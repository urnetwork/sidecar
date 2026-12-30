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
	"errors"
	"fmt"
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
	life, end := context.WithCancel(ctx)
	defer end()
	lease, err := self.openProgramEnclave(life, args)
	if err != nil {
		return nil, err
	}
	defer lease.Close()
	var response *HarnessRpcResponse
	err = lease.ask(ctx, lease.startTimeout(), func(ctx context.Context, session *HarnessRemoteSession) error {
		if !session.enclaveEntry || session.runList || session.runLaunch || !harnessSponsorPerson(session.codec.link) ||
			args.enclaveRunner != (Id{}) && session.target != args.enclaveRunner {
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
		!result.startedOf(version.Program) || (!version.Program.Trusted && !result.Tainted) {
		return nil, ErrHarnessRpcRefused
	}
	return result, nil
}

// The link to the enclave that args names, for one start and no longer than life. ur daemon, which has no member replica,
// checked the person's control session (programDaemonEnclavePermit): there the link is made for this start alone, to the
// member's own enclave (owner decision 1682).
func (self *Sidecar) openProgramEnclave(life context.Context, args *ProgramRunArgs) (*HarnessManagement, error) {
	var permit *harnessLinkPermit
	if args.enclaveHost != nil {
		permit = self.ownEnclavePermit(life)
	}
	return self.openHarnessManagementAs(life, permit, "enclave:"+args.Enclave)
}

// Whether an enclave's answer names what it started: an entry agent and its run, or the claim of a template's run under
// the schedule that installed it, which names no agent.
func (self *ProgramRunResult) startedOf(program *Program) bool {
	if self.Run == (Id{}) || self.Name == "" {
		return false
	}
	if template := program.Template; template != nil {
		return template.Selection != nil && self.Schedule != nil && *self.Schedule == template.Selection.ScheduleId && self.Agent == (Id{})
	}
	return self.Schedule == nil && self.Agent != (Id{}) && self.Model != ""
}

// Runs an installed template now, the person's own act (§41.7, QD-2149): in the enclave its schedule names and nowhere
// else, over the same attested link and with the same bound version as any program run there. What this device can read
// of the schedule says first why it cannot run. The enclave decides again from its own copy.
func (self *Sidecar) runTemplateInEnclave(ctx context.Context, version *ProgramVersion, args *ProgramRunArgs) (*ProgramRunResult, error) {
	if _, agent := HarnessCallFromContext(ctx); agent || !args.Confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	standing, err := self.ProgramStanding()
	if err != nil {
		return nil, err
	}
	runner, err := standing.templateRunner(ctx, version, self.settings.programScheduleClock().Now())
	if err != nil {
		return nil, err
	}
	name, err := self.templateRunnerName(ctx, runner)
	if err != nil {
		return nil, err
	}
	if args.Enclave != "" && args.Enclave != name {
		return nil, fmt.Errorf("%w: an installed template runs in enclave %s, which its schedule names", ErrProgramInvalid, name)
	}
	bound := *args
	bound.Enclave, bound.enclaveRunner = name, runner
	if !bound.enclaveAuthorized(ctx) {
		return nil, ErrProgramConfirmationRequired
	}
	result, err := self.runProgramInEnclave(ctx, version, &bound)
	switch {
	case errors.Is(err, ErrRemoteHarnessUnavailable), errors.Is(err, ErrHarnessRpcClosed):
		return nil, fmt.Errorf("%w: %w", ErrProgramTemplateRunnerUnreachable, err)
	case errors.Is(err, ErrHarnessRpcRefused):
		return nil, fmt.Errorf("%w: %w", ErrProgramTemplateRunRefused, err)
	case err != nil:
		return nil, err
	}
	result.Enclave = name
	return result, nil
}

// The enclave whose admitted incarnation is runner, by the name the person gave it. One that is stopped, or has been
// created again since, has no such incarnation.
func (self *Sidecar) templateRunnerName(ctx context.Context, runner Id) (string, error) {
	identity := self.currentIdentity()
	state, err := self.verifiedConfigState()
	if err != nil || identity == nil || state.NetworkId() != identity.NetworkId {
		return "", ErrProgramVaultUnavailable
	}
	member, ok := configRowMember(state.SidecarRow(identity.SidecarId))
	if !ok {
		return "", ErrProgramVaultUnavailable
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](self, remoteHarnessComponentName)
	if err != nil {
		return "", err
	}
	host := component.current()
	if host == nil || host.Enclaves == nil {
		return "", ErrProgramTemplateRunnerUnreachable
	}
	enclaves, err := host.Enclaves(ctx, member)
	if errors.Is(err, errRemoteHarnessUnread) {
		return "", ErrProgramTemplateRunnerUnreachable
	}
	if err != nil {
		return "", err
	}
	for _, enclave := range enclaves {
		if runner != (Id{}) && enclave.SidecarId == runner && ValidProgramEnclaveTarget(enclave.Name) {
			return enclave.Name, nil
		}
	}
	return "", ErrProgramTemplateRunnerUnreachable
}
