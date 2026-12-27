//go:build !ios_extension && !sidecar_http

// Template work uses the existing provisioner's verified agents' enclave.
// Neither repository input nor a public request can register an executor.
package sidecar

import (
	"bytes"
	"context"
	"io"
)

// The authenticated endpoints of a read. A member device may preview or
// install. Only the selected agents' incarnation may run a scheduled check.
type ProgramTemplateOwner struct {
	NetworkId Id
	MemberId  Id
	VaultId   Id
	DeviceId  Id
}

// The verified provider resolves one repository at one immutable base. Its
// revision also changes on any policy, model, price, release or runner change.
// Only a verified release inventory supplies pins. Repository locks cannot.
type ProgramTemplateOffer struct {
	Owner              ProgramTemplateOwner
	Revision           Id
	Repository         string
	Task               string
	RunnerId           Id
	Runner             string
	Base               string
	Files              map[string]string
	Model              string
	Zone               string
	CreatePriceNanoUsd uint64
	Hosted             bool
	Actions            bool
	ToolPins           map[string]ProgramSha256
	// How Model is served to this owner, as the bench names a measured pair,
	// with no template or manifest. Zero is unmeasured.
	Cell ProgramTemplateCell
	// The person's connection to the repository's git host, which reads it and carries a delivered branch (§41.12).
	// Zero where Hosted is false, and a run's work then stays in the member's EVS repository.
	Connection Id
}

// A first installation names the approved schedule entry. A later check
// names a distinct run and its exact signed program version.
type ProgramTemplateCheckout struct {
	Owner          ProgramTemplateOwner
	Revision       Id
	Scope          ProgramTemplateRunScope
	Template       string
	ReleaseSha256  string
	InstallEntryId Id
}

// An optional native capability on the verified EnclaveProvisionSource.
// The provisioner independently verifies the exact owner and revision on
// every call. A missing attestation or release lock never enables execution.
type ProgramTemplateProvider interface {
	TemplateOffer(context.Context, ProgramTemplateOwner, string, string) (*ProgramTemplateOffer, error)
	TemplateInstalled(context.Context, ProgramTemplateOwner, Id, string, Id, Id, string) (*ProgramTemplateResult, error)
	OpenTemplateInstall(context.Context, ProgramTemplateCheckout) (ProgramTemplateInstaller, error)
	OpenTemplateRun(context.Context, ProgramTemplateCheckout) (ProgramTemplateChecker, error)
}

// The draft recipient is independently priced by the enrolled model picker.
type programTemplateDraftProvider interface {
	TemplateQuote(context.Context, ProgramTemplateOwner, Id, string, string) (ProgramTemplateDraftQuote, error)
}

// One handle to the measured guest. Current verifies the exact checkout,
// enrollment and revision even after a restart or loss of transport.
type ProgramTemplateGuest interface {
	Current(context.Context, ProgramTemplateCheckout) error
	Tool(context.Context, string, string) (io.ReadCloser, ProgramSha256, error)
	Close() error
}

// Only an installation can write its reviewed branch and record the first
// delivery. Commit must compare the checkout and atomically store the
// exact delivery and receipt under the immutable installation entry.
type ProgramTemplateInstaller interface {
	ProgramTemplateGuest
	Receipt(context.Context) (*ProgramTemplateResult, error)
	Prepare(context.Context, map[string]string) error
	Check(context.Context, ProgramTemplateCheck, ProgramSha256, map[string]string) ([]byte, int, error)
	Changes(context.Context) (map[string]string, error)
	Commit(context.Context, ProgramTemplateCheckout, *ProgramTemplateDelivery) error
}

// An isolated check workspace has no publication or installation method.
// Evidence and the private candidate are stored under the exact run.
type ProgramTemplateChecker interface {
	ProgramTemplateGuest
	ProgramTemplateRunChecks
	Base(context.Context) (*ProgramTemplateRunBase, error)
	Meter(context.Context) (uint64, int, error)
	Retain(context.Context, ProgramTemplateCheckout, *ProgramTemplateRunReview) error
}

// The standing component owns no connection, credentials or cached grant.
type programTemplateHost struct {
	device   *Sidecar
	standing *ProgramStanding
	// The product's own provider, which serves wherever no verified source of the provisioner's brings one.
	native *programTemplateNative
}

// Keep the original enrollment pointer and actual provisioner. Neither
// rejoining the same network nor replacing the source revives a handle.
type programTemplateSession struct {
	host       *programTemplateHost
	enrollment *Id
	// Nil where the product's own provider serves.
	provisioner *EnclaveProvisioner
	record      *SidecarRecord
	owner       ProgramTemplateOwner
	// The device's. Each repository is served by at's (program_template_host_place.go).
	provider ProgramTemplateProvider
}

// The host factory performs no provider operation. On a missing or held
// enrollment the local gallery and ordinary programs remain available.
func (self *programTemplateHost) session(ctx context.Context) (*programTemplateSession, error) {
	if self == nil || self.device == nil || self.standing == nil || ctx.Err() != nil || self.device.ProgramImportWrites() != nil {
		return nil, ErrProgramTemplateUnavailable
	}
	enrollment := self.device.recordEnrollment()
	if enrollment == nil || *enrollment == (Id{}) {
		return nil, ErrProgramTemplateUnavailable
	}
	provider, p, err := self.source()
	if err != nil {
		return nil, err
	}
	record, store, err := self.standing.open()
	if err != nil || record == nil || record.writer == nil || store == nil {
		return nil, ErrProgramVaultUnavailable
	}
	local := record.writer.sidecarId
	store.scheduleReader = local
	vault, err := store.readableVaultScope()
	if err != nil || local == (Id{}) || vault.memberId == (Id{}) || vault.vaultId == (Id{}) || self.device.recordEnrollment() != enrollment || ctx.Err() != nil {
		return nil, ErrProgramVaultUnavailable
	}
	owner := ProgramTemplateOwner{NetworkId: *enrollment, MemberId: vault.memberId, VaultId: vault.vaultId, DeviceId: local}
	return &programTemplateSession{host: self, enrollment: enrollment, provisioner: p, provider: provider, record: record, owner: owner}, nil
}

// The verified source of this device's provisioner where it is a provider of its own, as on every device that makes cloud
// computers and in the enclave itself, else the product's. A registration that is not this device's own serves nothing.
func (self *programTemplateHost) source() (ProgramTemplateProvider, *EnclaveProvisioner, error) {
	launch, err := self.device.EnclaveLauncher()
	if err == nil && launch != nil && launch.device == self.device {
		if p, ok := launch.host.(*EnclaveProvisioner); ok && p != nil && p.device == self.device && p.store != nil && p.store == launch.store {
			if provider, ok := enclaveProvisionSourceAs[ProgramTemplateProvider](p.EnclaveProvisionSource); ok {
				return provider, p, nil
			}
		}
	}
	if !self.native.available() {
		return nil, nil, ErrProgramTemplateUnavailable
	}
	return self.native, nil, nil
}

// The local member's device and an active agents' runner have different
// authority. A tag, a sponsor or historical possession alone is insufficient.
func (self *programTemplateSession) current(ctx context.Context, runner Id) error {
	fresh, err := self.host.session(ctx)
	if err != nil || fresh.enrollment != self.enrollment || fresh.provisioner != self.provisioner || fresh.record != self.record || fresh.owner != self.owner {
		return ErrProgramTemplateUnavailable
	}
	auth := fresh.record.writer.auth()
	if runner != (Id{}) {
		member, vault, ok := recordProgramRunnerVault(auth, runner)
		if !ok || member != self.owner.MemberId || vault != self.owner.VaultId {
			return ErrProgramStandingNotCovered
		}
	}
	if self.owner.DeviceId != runner {
		member, ok := auth.Member(self.owner.DeviceId)
		if !ok || member != self.owner.MemberId {
			return ErrProgramStandingNotCovered
		}
	}
	return ctx.Err()
}

// Bind the runner's signed approval to the corresponding verified entry.
// A draft update can reference the original activation under a later head.
func (self *programTemplateHost) TemplateDecision(ctx context.Context, runner, entry, approval Id) ([]byte, error) {
	if runner == (Id{}) || entry == (Id{}) || approval == (Id{}) {
		return nil, ErrProgramStandingNotCovered
	}
	s, err := self.session(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.current(ctx, runner); err != nil {
		return nil, err
	}
	action, err := self.device.programScheduleDecision(ctx, approval)
	if err != nil {
		return nil, err
	}
	terms, err := ParseProgramScheduleAction(action, nil)
	if err != nil || terms.Template == nil || terms.Schedule.RunnerSidecarId != runner {
		return nil, ErrProgramStandingNotCovered
	}
	catalog, err := programScheduleVersions(ctx, s.record, s.owner.VaultId)
	if err != nil {
		return nil, err
	}
	history, err := catalog.history()
	if err != nil {
		return nil, err
	}
	head := history.heads[terms.Schedule.ScheduleId]
	if head == nil || head.body.GetState() != programScheduleStateActive || len(head.body.GetNarrowedScopeJson()) != 0 {
		return nil, ErrProgramStandingNotCovered
	}
	active, err := history.activation(head)
	id := ApprovalActionId(approval, action)
	if err != nil || active == nil || active.entryId != entry || !bytes.Equal(active.actionId, id[:]) ||
		!bytes.Equal(active.body.GetApprovalId(), approval[:]) || !bytes.Equal(active.body.GetRunnerSidecarId(), runner[:]) {
		return nil, ErrProgramStandingNotCovered
	}
	if err := s.current(ctx, runner); err != nil {
		return nil, err
	}
	return bytes.Clone(action), nil
}
