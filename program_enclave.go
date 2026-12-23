//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page && !ios_extension

// The agents' daemon runs schedules and serves the sponsor's shares
// outside the container (§29.12). This binding can read one vault, never
// edit that vault's programs or act as the sponsor.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The one admitted incarnation and vault. Losing either invalidates
// both services even during an existing share request.
type programEnclaveBinding struct {
	// Claims a person's Run of an installed template on this binding's own runner.
	personal  func(context.Context, Id, func(context.Context) error) (*programPersonalStart, error)
	ending    atomic.Bool
	entryLock sync.Mutex
	harness   *Harness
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
	if self == nil || self.ending.Load() || self.ctx == nil || self.ctx.Err() != nil || self.local == nil {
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
	return self.hostEnclavePrograms(ctx, enclaveId, nil)
}

// report, if any, also gets each notice of the hosted schedules.
func (self *Sidecar) hostEnclavePrograms(ctx context.Context, enclaveId Id, report func(ProgramScheduleNotice)) (func(), error) {
	if self == nil || ctx.Err() != nil || self.ConfigFollower() == nil {
		return nil, ErrProgramVaultUnavailable
	}
	identity := self.Identity()
	harness, err := self.Harness()
	if err != nil || harness == nil || harness.profile() != HarnessProfileEnclave || identity == nil {
		return nil, ErrProgramVaultUnavailable
	}
	binding := &programEnclaveBinding{ctx: ctx, harness: harness, local: self, identity: *identity, enclaveId: enclaveId}
	binding.scope, err = binding.current()
	if err != nil {
		return nil, err
	}
	if _, err := binding.store(); err != nil {
		return nil, err
	}
	host := self.localProgramScheduleHost()
	if report != nil {
		shown := host.Report
		host.Report = func(notice ProgramScheduleNotice) {
			shown(notice)
			report(notice)
		}
	}
	scheduler := &programScheduleComponent{
		lifetime: ctx, network: identity.NetworkId, local: self, host: *host,
		hosted: func() bool {
			current, err := self.Harness()
			if err != nil || current != harness {
				return false
			}
			scope, err := binding.current()
			return err == nil && binding.scope == scope
		},
	}
	binding.personal = scheduler.startPersonal
	remove, err := self.AddComponent(scheduler)
	if err != nil {
		return nil, err
	}
	server, err := self.serveProgramShares(ctx, binding)
	if err != nil {
		remove()
		return nil, err
	}
	harness.stateLock.Lock()
	if harness.closed || harness.programEntry != nil {
		harness.stateLock.Unlock()
		remove()
		self.removeComponent(server)
		return nil, ErrProgramVaultUnavailable
	}
	harness.programEntry = binding.acceptEntry
	harness.stateLock.Unlock()
	return func() {
		if !binding.ending.CompareAndSwap(false, true) {
			return
		}
		harness.stateLock.Lock()
		harness.programEntry = nil
		harness.stateLock.Unlock()
		remove()
		self.removeComponent(server)
	}, nil
}

// An attended launch is the sponsor's own untagged person device.
// Neither a container, another sponsor nor a sibling enclave qualifies.
func (self programVaultScope) permitsEntry(auth RecordAuthView, peer Id) bool {
	if auth == nil || peer == (Id{}) || self.memberId == (Id{}) || self.vaultId == (Id{}) {
		return false
	}
	member, ok := auth.Member(peer)
	if !ok || member != self.memberId {
		return false
	}
	vault, ok := auth.Vault(member)
	return ok && vault == self.vaultId && auth.Consented(vault, peer) && auth.Reads(vault, peer)
}

// Claim before starting. Losing a reply or crashing during a launch
// must never permit a second run under the same key. The sealed local
// file contains only the key, never inputs or the program definition.
func (self *programEnclaveBinding) claimEntry(store SidecarStore, key ProgramSha256) error {
	if store == nil || key == (ProgramSha256{}) {
		return ErrHarnessRpcRefused
	}
	self.entryLock.Lock()
	defer self.entryLock.Unlock()
	if self.ending.Load() {
		return ErrHarnessRpcRefused
	}
	name := key.String()
	reader, err := store.Open(name)
	if reader != nil {
		reader.Close()
		return ErrHarnessRpcRefused
	}
	if !errors.Is(err, ErrSidecarStoreAbsent) {
		return ErrHarnessRpcRefused
	}
	writer, err := store.Create(name)
	if err != nil {
		return ErrHarnessRpcRefused
	}
	defer writer.Close()
	if n, err := writer.Write(key[:]); err != nil || n != len(key) || writer.Commit() != nil {
		return ErrHarnessRpcRefused
	}
	return nil
}

// The management transport fixes the verified caller and current
// attested grant. Resolve the sponsor and exact version locally even
// if a prior call on this link succeeded.
func (self *programEnclaveBinding) acceptEntry(ctx context.Context, peer Id, cmd *HarnessRpcCommand, authorize func(context.Context) error) (*HarnessRpcResponse, error) {
	entry, err := parseProgramEnclaveEntry(cmd)
	if err != nil || authorize == nil || self.harness == nil || self.harness.profile() != HarnessProfileEnclave {
		return nil, ErrHarnessRpcRefused
	}
	read := func(ctx context.Context, id Id) (*ProgramVersion, error) {
		if id != entry.program || ctx.Err() != nil || authorize(ctx) != nil {
			return nil, ErrHarnessRpcRefused
		}
		host, err := self.local.Harness()
		if err != nil || host != self.harness {
			return nil, ErrHarnessRpcRefused
		}
		store, err := self.store()
		if err != nil || !self.scope.permitsEntry(store.record.writer.auth(), peer) {
			return nil, ErrHarnessRpcRefused
		}
		version, err := store.Get(ctx, id)
		if err != nil || !entry.matches(version) || !self.scope.permitsEntry(store.record.writer.auth(), peer) ||
			authorize(ctx) != nil || ctx.Err() != nil || self.ending.Load() {
			return nil, ErrHarnessRpcRefused
		}
		return version, nil
	}
	version, err := read(ctx, entry.program)
	if err != nil {
		return nil, err
	}
	claims, err := self.local.LocalStore().Directory("program-entry", "record")
	if err != nil || self.claimEntry(claims, entry.effect) != nil {
		return nil, ErrHarnessRpcRefused
	}
	if version.Program.Kind == ProgramKindTemplate || version.Program.Template != nil {
		result, err := self.startTemplate(ctx, entry, version, func(ctx context.Context) error {
			_, err := read(ctx, entry.program)
			return err
		})
		if err != nil {
			return nil, ErrHarnessRpcRefused
		}
		return NewHarnessRpcSuccess(cmd.Id, cmd.Type, result)
	}
	run, err := NewProgramRun(&ProgramRunSources{
		Program:    read,
		Harness:    func() (*Harness, error) { return self.harness, nil },
		Ceilings:   self.local.programCeilingsSource(),
		SupportLog: self.local.settings.SupportLog,
	}, self.local.settings.Program)
	if err != nil {
		return nil, ErrHarnessRpcRefused
	}
	result, err := run.Start(ctx, &ProgramRunArgs{
		Program: entry.program, Inputs: entry.inputs, Confirmed: true,
		recheck: func(ctx context.Context) error {
			_, err := read(ctx, entry.program)
			return err
		},
	})
	if err != nil || authorize(ctx) != nil {
		return nil, ErrHarnessRpcRefused
	}
	return NewHarnessRpcSuccess(cmd.Id, cmd.Type, result)
}

// The sponsor's own Run of a template they installed (§41.7, QD-2149). Its instructions never reach an ordinary
// prompt: this enclave's runner claims the run in the schedule's signed history and does what the schedule's own
// occurrence would. The reply names the claim, and how it ends stands in that history.
func (self *programEnclaveBinding) startTemplate(ctx context.Context, entry *programEnclaveEntry, version *ProgramVersion, control func(context.Context) error) (*ProgramRunResult, error) {
	if self.personal == nil || len(entry.inputs) != 0 || version.Program.Kind != ProgramKindTemplate || version.Program.Template == nil || !version.Program.Trusted {
		return nil, ErrProgramScheduleRefused
	}
	claim, err := self.personal(ctx, entry.program, control)
	if err != nil {
		return nil, err
	}
	return &ProgramRunResult{Program: entry.program, Name: version.Program.Name, Run: claim.run, Schedule: &claim.schedule}, nil
}
