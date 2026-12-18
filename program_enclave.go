//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page && !ios_extension

// The agents' daemon runs schedules and serves the sponsor's shares
// outside the container (§29.12). This binding can read one vault, never
// edit that vault's programs or act as the sponsor.

package sidecar

import (
	"context"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The one admitted incarnation and vault. Losing either invalidates
// both services even during an existing share request.
type programEnclaveBinding struct {
	ctx       context.Context
	local     *Sidecar
	identity  SidecarIdentity
	enclaveId Id
	scope     programVaultScope
}

// Check live consent, the particular enclave's tag, the real vault
// rights and the Community reader rule including the island signer.
func programEnclaveScope(state *ConfigState, at time.Time, enclaveId Id, runner Id, ref StorageStoreRef) (programVaultScope, error) {
	if state == nil || enclaveId == (Id{}) || runner == (Id{}) {
		return programVaultScope{}, ErrProgramVaultUnavailable
	}
	row := state.SidecarRow(runner)
	admission, ok := ConfigRowEnclaveAdmission(row)
	if !ok || !admission.Agents || admission.EnclaveTagId != EnclaveIdTagAtom(enclaveId) {
		return programVaultScope{}, ErrProgramVaultUnavailable
	}
	at = time.UnixMilli(max(at.UnixMilli(), state.TimeMs()))
	member, vault, ok := recordProgramRunnerVault(newConfigRecordAuth(state, at), runner)
	if !ok || member != admission.MemberId {
		return programVaultScope{}, ErrProgramVaultUnavailable
	}
	devices := &ProgramCommunityDevices{
		Ref: ref, MemberId: member, Rows: []*bridge.SidecarRow{row},
		EnclaveVault: func(id Id, sponsor Id) bool {
			return id == runner && sponsor == member
		},
	}
	if err := ProgramCommunityMayRun(devices, runner); err != nil {
		return programVaultScope{}, err
	}
	return programVaultScope{memberId: member, vaultId: vault}, nil
}

// Check the original session and a fresh verified head on each use.
func (self *programEnclaveBinding) current() (programVaultScope, error) {
	if self == nil || self.ctx == nil || self.ctx.Err() != nil || self.local == nil {
		return programVaultScope{}, ErrProgramVaultUnavailable
	}
	identity := self.local.Identity()
	if identity == nil || identity.SidecarId != self.identity.SidecarId || identity.NetworkId != self.identity.NetworkId ||
		identity.ClientId != self.identity.ClientId || identity.Generation != self.identity.Generation {
		return programVaultScope{}, ErrProgramVaultUnavailable
	}
	state, err := self.local.enclaveDaemonState()
	if err != nil || state.NetworkId() != identity.NetworkId {
		return programVaultScope{}, ErrProgramVaultUnavailable
	}
	return programEnclaveScope(state, self.local.settings.ClockOrReal().Now(), self.enclaveId, identity.SidecarId, self.local.headCheckStoreRef())
}

// Resolve a fresh, private read-only view. The daemon never installs
// this view as the general-purpose program store.
func (self *programEnclaveBinding) store() (*ProgramStore, error) {
	scope, err := self.current()
	if err != nil || scope != self.scope {
		return nil, ErrProgramVaultUnavailable
	}
	store, err := self.local.ProgramStore()
	if err != nil || store.record.writer.sidecarId != self.identity.SidecarId {
		return nil, ErrProgramVaultUnavailable
	}
	store.scheduleReader = self.identity.SidecarId
	if actual, err := store.readableVaultScope(); err != nil || actual != scope {
		return nil, ErrProgramVaultUnavailable
	}
	return store, nil
}

// The serving Harness must already be installed in the agents' role.
// Neither service exposes a program method to the container. The daemon
// cancels the binding as soon as this Harness ends.
func (self *Sidecar) HostEnclavePrograms(ctx context.Context, enclaveId Id) (func(), error) {
	if self == nil || ctx.Err() != nil || self.ConfigFollower() == nil {
		return nil, ErrProgramVaultUnavailable
	}
	identity := self.Identity()
	harness, err := self.Harness()
	if err != nil || harness == nil || harness.profile() != HarnessProfileEnclave || identity == nil {
		return nil, ErrProgramVaultUnavailable
	}
	binding := &programEnclaveBinding{ctx: ctx, local: self, identity: *identity, enclaveId: enclaveId}
	binding.scope, err = binding.current()
	if err != nil {
		return nil, err
	}
	if _, err := binding.store(); err != nil {
		return nil, err
	}
	scheduler := &programScheduleComponent{
		lifetime: ctx, network: identity.NetworkId, local: self, host: *self.localProgramScheduleHost(),
		hosted: func() bool {
			current, err := self.Harness()
			if err != nil || current != harness {
				return false
			}
			scope, err := binding.current()
			return err == nil && binding.scope == scope
		},
	}
	remove, err := self.AddComponent(scheduler)
	if err != nil {
		return nil, err
	}
	server, err := self.serveProgramShares(ctx, binding)
	if err != nil {
		remove()
		return nil, err
	}
	return func() {
		remove()
		self.removeComponent(server)
	}, nil
}
