//go:build !ios_extension && !sidecar_http && !js

// The member's signed vault is the index of personal imports. One service
// resolves the current device, provider and writer for every personal call.
package sidecar

import (
	"context"
	"errors"
)

// Retains one enrollment. A service reference must not follow a device
// into a new network, a new member's vault or another provider instance.
type programImportOwner struct {
	member    *Sidecar
	store     *ProgramStore
	scope     programVaultScope
	networkId Id
	deviceId  Id
	settings  *ProgramSettings
	provider  *programImportProvider
	live      *programImportLiveRegistry
}

// Personal calls start from a member device with its own readable vault.
// A runtime copy deliberately lacks every personal capability.
func (self *Sidecar) ProgramPacks() (*ProgramSettings, error) {
	if self == nil || self.instance == nil || self.settings == nil || self.settings.Program == nil ||
		self.settings.Program.importWrites != nil || self.ProgramImportWrites() != nil {
		return nil, ErrProgramImportUnavailable
	}
	network := self.knownNetworkId()
	if network == nil || *network == (Id{}) {
		return nil, ErrProgramImportUnavailable
	}
	store, err := self.ProgramStore()
	if err != nil {
		return nil, err
	}
	scope, err := store.readableVaultScope()
	if err != nil {
		return nil, err
	}
	// Enrollment alone permits signed reference reads. A machine's
	// signed-off or absent provider cannot supply any live authority.
	provider, providerErr := self.programImportServices()
	live, liveErr := self.programImportLive()
	if providerErr != nil || liveErr != nil {
		provider = nil
		live = nil
	}
	settings := *self.settings.Program
	owner := &programImportOwner{member: self, store: store, scope: scope, networkId: *network, deviceId: store.record.writer.sidecarId, settings: &settings, provider: provider, live: live}
	settings.ImportHost = owner
	settings.importStore = owner
	settings.importReread = func(err error) {
		if self.log != nil {
			self.log.Infof("[import] an import's page is read again: %v", err)
		}
	}
	if err := owner.readable(context.Background()); err != nil {
		return nil, err
	}
	return &settings, nil
}

// Recheck the exact enrollment on entry and before releasing any result.
// The daemon may be closing a previous network on the same process.
func (self *programImportOwner) readable(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if self == nil || self.member == nil || self.store == nil ||
		self.store.record == nil || self.store.record.writer == nil || self.settings == nil || self.settings.ImportHost != self ||
		self.settings.importStore != self || self.settings.importWrites != nil || self.store.scheduleReader != (Id{}) ||
		self.deviceId == (Id{}) || self.networkId == (Id{}) || self.scope.memberId == (Id{}) || self.scope.vaultId == (Id{}) ||
		self.store.record.writer.sidecarId != self.deviceId {
		return ErrProgramImportUnavailable
	}
	network := self.member.knownNetworkId()
	if network == nil || *network != self.networkId {
		return ErrProgramImportChanged
	}
	record, err := self.member.Record()
	if err != nil || record != self.store.record {
		return ErrProgramImportChanged
	}
	scope, err := self.store.readableVaultScope()
	if err != nil || scope != self.scope {
		return ErrProgramImportChanged
	}
	return ctx.Err()
}

// Provider-dependent work also requires the active host registration
// and the same live registry. Neither is inferred from the vault.
func (self *programImportOwner) current(ctx context.Context) error {
	if err := self.readable(ctx); err != nil {
		return err
	}
	if self.provider == nil || self.live == nil {
		return ErrProgramImportUnavailable
	}
	if err := self.provider.current(self.member); err != nil {
		return err
	}
	active, err := self.member.programImportLive()
	if err != nil || active != self.live {
		return ErrProgramImportChanged
	}
	return ctx.Err()
}

// A review reads a public source and this member's own settings, and asks nothing of an enclave, so a device with no
// import provider shows what a link holds too. Where a provider is enrolled its registration still binds the review,
// and everything past the review, Get and each control, calls current.
func (self *programImportOwner) reviewing(ctx context.Context) error {
	if self != nil && self.provider != nil && self.live != nil {
		return self.current(ctx)
	}
	return self.readable(ctx)
}

// The person's programs as their record stands. A read that another sync crossed found nothing wrong with them, so it is
// made again, as often as an import's page is: its own sync waits that one out.
func (self *programImportOwner) definitions(ctx context.Context) (*ProgramDefinitionSnapshot, error) {
	for try := 1; ; try++ {
		view, err := self.store.DefinitionSnapshot(ctx)
		if err == nil || !errors.As(err, new(*programReadCrossed)) || self.settings.ImportReadTryMaxCount <= try {
			return view, err
		}
	}
}

// All definition reads keep the member, vault and exact enrollment fixed.
// The journal's own lock and predecessor checks remain mandatory for edits.
func (self *programImportOwner) DefinitionSnapshot(ctx context.Context) (*ProgramDefinitionSnapshot, error) {
	if err := self.readable(ctx); err != nil {
		return nil, err
	}
	view, err := self.definitions(ctx)
	if err != nil {
		return nil, err
	}
	if view == nil || view.Cursor.scope != self.scope {
		return nil, ErrProgramImportChanged
	}
	if err := self.readable(ctx); err != nil {
		return nil, err
	}
	return view, nil
}

// Resolve the current enrollment's model price again at the approval gate.
func (self *programImportOwner) ImportModelPrice(ctx context.Context, model string) (ProgramImportModelPrice, error) {
	if err := self.reviewing(ctx); err != nil {
		return ProgramImportModelPrice{}, err
	}
	price, err := self.member.ImportModelPrice(ctx, model)
	if err != nil {
		return ProgramImportModelPrice{}, err
	}
	if err := self.reviewing(ctx); err != nil {
		return ProgramImportModelPrice{}, err
	}
	return price, nil
}

// A warning is scoped to this device and the exact verified installation.
// Keep always requires this member's current approval-capable device.
func (self *programImportOwner) ImportNoticeScope(ctx context.Context, installed *ProgramImportReference) (*ProgramImportNoticeScope, error) {
	if err := self.readable(ctx); err != nil {
		return nil, err
	}
	version, err := self.settings.importVersion(ctx, installed)
	if err != nil {
		return nil, err
	}
	if version == nil || version.EntryId == (Id{}) {
		return nil, ErrProgramImportChanged
	}
	result := &ProgramImportNoticeScope{MemberId: self.scope.memberId, DeviceId: self.deviceId, EntryId: version.EntryId, Store: self.member.LocalStore(), CanApprove: self.store.templatePersonalWrite(self.scope)}
	if err := self.readable(ctx); err != nil {
		return nil, err
	}
	return result, nil
}
