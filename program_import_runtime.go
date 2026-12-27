//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The personal daemon retains the vault and the approvals gate. The
// provider installs only a scoped dispatcher in the measured guest.
package sidecar

import (
	"context"
	"errors"
	"strings"
)

// The enrolled provisioner's private transport. Installation is idempotent
// for this incarnation and never starts a turn or grants a lease.
type programImportRuntimeProvider interface {
	bindImportRuntime(ctx context.Context, binding programImportBinding, settings *ProgramSettings) error
}

// Each read proves the named repository, ref and active signed policy.
// An unavailable source, including an unproved default, refuses a write.
type programImportProtection struct {
	NetworkId Id
	RepoId    Id
	Ref       string
	Default   string
	Protected bool
}

// The person's own device answers for the repository (programImportStoreRepository),
// never the room or its provider. The local reader returns verified branch
// ownership and objects from the signed history. Staging has no right to
// publish. External writes require compare-and-swap of the reviewed head
// under the signed git endpoint rule.
type programImportRepository interface {
	protection(ctx context.Context, ref string) (*programImportProtection, error)
	branch(ctx context.Context, run ProgramImportExecution, ref string, tip EvsGitOid) (*programImportBranch, Id, []string, error)
	stage(ctx context.Context, run ProgramImportExecution, oldTip EvsGitOid, proposal programPullProposal, commits [][]byte) error
	read(ctx context.Context, proposal programPullProposal) (*programPullView, error)
	push(ctx context.Context, proposal programPullProposal, permit programPullPermit) error
}

// Immutable installation identity, shared by all calls on one container.
// A new run is allowed only under the same verified agent and incarnation.
type programImportRuntime struct {
	owner   *programImportOwner
	ref     *ProgramImportReference
	binding programImportBinding
	// One proof of the import as it stands. Nil for verifiedOnce.
	look func(ctx context.Context) (*programImportState, error)
	// One proof that its version is the one installed. Nil for installed's own.
	stands func(ctx context.Context) error
	// The request that opens a draft, as its service's rules judge it now. Nil for the member's own connections.
	sends func(ctx context.Context, call ServiceCall) (SidecarEffect, error)
}

var _ ProgramImportWriteHost = (*programImportRuntime)(nil)
var _ ProgramImportBranchHost = (*programImportRuntime)(nil)

// Read the signed program before exposing any runtime capability. A saved
// version may be reactivated only on a freshly measured matching instance.
func (self *programImportOwner) runtimeSettings(ctx context.Context, ref *ProgramImportReference) (*ProgramSettings, error) {
	if self.current(ctx) != nil || self.provider.programImportRuntimeProvider == nil {
		return nil, ErrProgramImportUnavailable
	}
	runtime := &programImportRuntime{owner: self, ref: ref.clone()}
	version, err := self.settings.importVersion(ctx, runtime.ref)
	if err != nil || version == nil || version.Program.Trusted {
		return nil, ErrProgramImportChanged
	}
	state, err := self.importState(ctx, version.EntryId)
	if errors.As(err, new(*programImportMovedError)) {
		return nil, err
	}
	if err != nil || state == nil {
		return nil, ErrProgramImportUnavailable
	}
	runtime.binding = state.binding
	active, err := runtime.verifiedOnce(ctx)
	if err == nil {
		err = state.moved(active)
	}
	if errors.As(err, new(*programImportMovedError)) {
		return nil, err
	}
	if err != nil {
		return nil, ErrProgramImportChanged
	}
	settings, err := self.settings.ImportRuntimeSettings(ctx, runtime.ref, self.networkId, self.deviceId, runtime, self.importClock())
	if err != nil || settings.importWrites().entryId != runtime.binding.EntryId {
		return nil, ErrProgramImportChanged
	}
	return settings, nil
}

// Re-read on both sides of registration. A failed or replaced instance
// cannot use any earlier callback even if its transport remains alive.
// An import that only moved under those reads, as each page read beside a Get's last step can find it, is read again.
func (self *programImportOwner) bindImportRuntime(ctx context.Context, ref *ProgramImportReference) error {
	return self.settings.readImport(ctx, self.importClock(), func() error { return self.bindImportRuntimeOnce(ctx, ref) })
}

// One binding of the import's runtime and payments, verified before and after it is registered.
func (self *programImportOwner) bindImportRuntimeOnce(ctx context.Context, ref *ProgramImportReference) error {
	settings, err := self.runtimeSettings(ctx, ref)
	if err != nil {
		return err
	}
	runtime := settings.importWrites().host.(*programImportRuntime)
	if err := self.bindImportPayments(ctx, runtime.binding); err != nil {
		return err
	}
	if err := self.provider.bindImportRuntime(ctx, runtime.binding, settings); err != nil {
		return ErrProgramImportUnavailable
	}
	_, err = runtime.verifiedOnce(ctx)
	return err
}

// The import as it stands, proved from the start again where it only moved under the proof: a turn that begins or ends, or
// a pull request that waits no longer, refuses nothing the import does at that moment (§43.12).
func (self *programImportRuntime) verified(ctx context.Context) (*programImportState, error) {
	look := self.look
	if look == nil {
		look = self.verifiedOnce
	}
	var state *programImportState
	err := self.lookOnce(ctx, func(ctx context.Context) (err error) {
		state, err = look(ctx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return state, nil
}

// One proof of the import, begun again where the import only moved under it. A proof looks at the person's record many
// times and reads it from the store once, and one that begins again reads it again (§43.12): it waits for nobody and
// writes nothing.
func (self *programImportRuntime) lookOnce(ctx context.Context, look func(ctx context.Context) error) error {
	return self.owner.settings.readImport(ctx, self.owner.importClock(), func() error {
		once, end := withRecordSyncOnce(ctx)
		defer end()
		return look(once)
	})
}

// Rebuild the installation proof without reading the list of pending
// reviews. A pending pull itself depends on this proof.
func (self *programImportRuntime) verifiedOnce(ctx context.Context) (*programImportState, error) {
	owner := self.owner
	if owner.current(ctx) != nil || owner.importClock() == nil {
		return nil, ErrProgramImportUnavailable
	}
	version, err := owner.settings.importVersion(ctx, self.ref)
	b := self.binding
	if err != nil || version == nil || version.EntryId != b.EntryId || version.Program.Id != b.ProgramId || version.Program.Trusted ||
		b.MemberId != owner.scope.memberId || b.Incarnation == 0 || b.EnclaveId == (Id{}) || b.AgentId == (Id{}) ||
		b.EnclaveId.String() != self.ref.Enclave || b.Snapshot.String() != self.ref.Snapshot || b.Seal == (ProgramSha256{}) {
		return nil, ErrProgramImportChanged
	}
	receipt, err := owner.importReceipt(ctx, version)
	if err != nil || receipt == nil || receipt.Seal != b.Seal {
		return nil, ErrProgramImportChanged
	}
	state, err := owner.importState(ctx, b.EntryId)
	if errors.As(err, new(*programImportMovedError)) {
		return nil, err
	}
	if err != nil || state == nil || state.uncertain || state.binding.Revision == (Id{}) ||
		state.binding.Phase != "ready" && state.binding.Phase != "running" {
		return nil, ErrProgramImportUnavailable
	}
	// A new revision can reflect a new turn or a confirmed control.
	b.Revision, b.Phase = state.binding.Revision, state.binding.Phase
	if state.binding != b || state.agentName != self.ref.Name || receipt.CheckInstall(ctx, state.enclave) != nil {
		return nil, ErrProgramImportChanged
	}
	if err := owner.checkImportPayment(ctx, receipt); err != nil {
		return nil, err
	}
	current, err := owner.importState(ctx, b.EntryId)
	if err != nil {
		return nil, importMoved("its last look", err)
	}
	if current == nil || current.uncertain || owner.current(ctx) != nil {
		return nil, ErrProgramImportChanged
	}
	if err := state.moved(current); err != nil {
		return nil, err
	}
	return current, nil
}

// An idle, stopped or unbound agent never inherits the previous turn.
func (self *programImportRuntime) CurrentImportRun(ctx context.Context) (*ProgramImportExecution, error) {
	state, err := self.verified(ctx)
	if err != nil {
		return nil, ErrProgramImportHeld
	}
	return state.execution(self.owner.networkId)
}

// The run an import is in, which acts only while it is at work.
func (self *programImportState) execution(networkId Id) (*ProgramImportExecution, error) {
	b := self.binding
	if self.session == (Id{}) || self.runId == (Id{}) || b.Phase != "running" {
		return nil, ErrProgramImportHeld
	}
	return &ProgramImportExecution{NetworkId: networkId, MemberId: b.MemberId, ProgramId: b.ProgramId, EntryId: b.EntryId,
		EnclaveId: b.EnclaveId, AgentId: b.AgentId, Incarnation: b.Incarnation, RunId: self.runId, Tainted: true}, nil
}

// See ProgramImportWriteHost. The settings, the guest's egress in force and the rules are read again at each call, so an
// egress or a rule changed since the install counts at the next one.
func (self *programImportRuntime) ImportReachesOut(ctx context.Context) bool {
	state, err := self.verified(ctx)
	return err != nil || !state.contained
}

// Require an affirmative fresh policy read. A protection response for a
// different ref, repository or network confers nothing.
func (self *programImportProtection) blocked(networkId, repoId Id, ref string) bool {
	return self == nil || networkId == (Id{}) || repoId == (Id{}) || ref == "" || self.NetworkId != networkId || self.RepoId != repoId || self.Ref != ref ||
		self.Protected || self.Default == "" || strings.HasPrefix(self.Default, "refs/") || GitCheckRefName(GitBranchPrefix+self.Default) != nil ||
		strings.EqualFold(self.Default, ref) || strings.EqualFold(GitBranchPrefix+self.Default, ref)
}

// A local branch exception can never override default or protected refs.
func (self *programImportRuntime) ImportBranchProtected(ctx context.Context, repoId Id, branch string) (bool, error) {
	if _, err := self.verified(ctx); err != nil || repoId == (Id{}) || branch == "" {
		return true, ErrProgramImportHeld
	}
	repo, err := self.repository(ctx, repoId)
	if err != nil {
		return true, ErrProgramImportHeld
	}
	protection, err := repo.protection(ctx, branch)
	if err != nil {
		return true, ErrProgramImportHeld
	}
	return protection.blocked(self.owner.networkId, repoId, branch), ctx.Err()
}
